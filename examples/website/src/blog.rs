//! Reusable S3-backed Blog Engine (`solid-storage` VFS mounted read-only at `/blog`),
//! RSS 2.0 feed generator, and dynamic Sitemap generator.
//!
//! Designed to be copied verbatim alongside `reader.rs` into any Solid WASI Preview 2
//! website (`grexie.com`, `solid.grexie.com`, etc.) by changing only `BlogSiteConfig`.
//!
//! Security & publishing guarantees:
//! - Dotfiles / dot-directories (`.*`), `README.txt` (case-insensitive), and `index.json`
//!   are NEVER listed or served publicly.
//! - Blog posts are ALWAYS rendered as HTML at `/blog/<slug>/` (never served as raw Markdown;
//!   `/blog/*.md` always returns 404 and `?raw=1` / `Accept: text/markdown` are ignored).
//! - Images stored in `/blog` are served strictly from an allowlisted set of image extensions
//!   (up to 8 MiB) with path-traversal protection and sandboxed CSP for SVG.
//! - Supports YAML frontmatter (`title`, `date`, optional `summary`/`description`, `author`,
//!   `tags`, `image`/`cover`), syntax-highlighted fenced code blocks (zero JS, strict-CSP safe),
//!   LaTeX -> native HTML5 MathML (`$...$`, `$$...$$`), `index.json` manifest fast-path with
//!   bounded `read_dir` fallback, heading anchors, sticky TOC, and recent posts sidebar.
//! - All raw HTML in Markdown is escaped as literal text (XSS protection).

use crate::reader::{
    escape, highlight_code, is_contact_dest, is_safe_mailto, render_contact_button, render_mathml,
    replace_hello_email_in_text, truncate_summary, CONTACT_LINK_SENTINEL,
};
use pulldown_cmark::{
    html, BrokenLink, CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd,
};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_POST_BYTES: usize = 512 * 1024;
const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;
const MAX_INDEX_BYTES: usize = 256 * 1024;
const MAX_SCAN_POSTS: usize = 200;
const MAX_DIR_ENTRIES: usize = 512;
const MAX_SCAN_TOTAL_BYTES: usize = 8 * 1024 * 1024;
const MAX_RSS_ITEMS: usize = 20;
const MAX_RSS_ITEM_HTML_BYTES: usize = 128 * 1024;
const MAX_RSS_TOTAL_CONTENT_BYTES: usize = 1_536 * 1024;

/// Per-site branding, metadata, and layout configuration for the reusable blog engine.
///
/// Copy `blog.rs` and `reader.rs` verbatim into another Solid site and supply a
/// site-specific `BlogSiteConfig` constant to inherit all rendering, security, RSS 2.0,
/// and sitemap functionality with that site's own identity and theme.
#[derive(Debug, Clone, Copy)]
pub struct BlogSiteConfig<'a> {
    pub site_name: &'a str,
    pub blog_title: &'a str,
    pub blog_description: &'a str,
    pub origin: &'a str,
    pub default_author: &'a str,
    pub default_image_path: &'a str,
    pub default_image_mime: &'a str,
    pub default_image_bytes: u64,
    pub blog_dir_env_var: &'a str,
    pub theme_css: &'a str,
    pub nav_html: &'a str,
    pub footer_html: &'a str,
    pub head_extra_html: &'a str,
}

impl<'a> BlogSiteConfig<'a> {
    pub fn origin_trimmed(&self) -> &'a str {
        self.origin.trim_end_matches('/')
    }

    pub fn blog_root(&self) -> String {
        if let Some(env_dir) = std::env::var(self.blog_dir_env_var)
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
        {
            return env_dir;
        }
        if Path::new("/blog").is_dir() {
            "/blog".to_string()
        } else if Path::new("blog").is_dir() {
            "blog".to_string()
        } else {
            "/blog".to_string()
        }
    }

    pub fn default_image_url(&self) -> String {
        let origin = self.origin_trimmed();
        if self.default_image_path.starts_with("https://") {
            self.default_image_path.to_string()
        } else if self.default_image_path.starts_with('/') {
            format!("{origin}{}", self.default_image_path)
        } else {
            format!("{origin}/{}", self.default_image_path)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlogPostMeta {
    pub slug: String,
    pub title: String,
    pub date: String,
    pub summary: String,
    pub author: String,
    pub tags: Vec<String>,
    pub image: Option<String>,
    pub reading_minutes: usize,
}

pub struct BlogPostSummaryRef<'a> {
    pub slug: &'a str,
    pub title: &'a str,
    pub date: &'a str,
    pub summary: &'a str,
    pub author: &'a str,
    pub reading_minutes: usize,
}

impl<'a> From<&'a BlogPostMeta> for BlogPostSummaryRef<'a> {
    fn from(m: &'a BlogPostMeta) -> Self {
        Self {
            slug: &m.slug,
            title: &m.title,
            date: &m.date,
            summary: &m.summary,
            author: &m.author,
            reading_minutes: m.reading_minutes,
        }
    }
}

#[derive(Debug, Default)]
struct Frontmatter {
    title: Option<String>,
    date: Option<String>,
    summary: Option<String>,
    author: Option<String>,
    tags: Vec<String>,
    image: Option<String>,
}

/// Rejects dotfiles, dot-directories, `README.txt` (any case), `index.json` (any case),
/// traversal, backslashes, or control characters.
pub fn is_forbidden_rel_path(rel: &str) -> bool {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return true;
    }
    for seg in rel.split('/') {
        if seg.is_empty()
            || seg.starts_with('.')
            || seg.eq_ignore_ascii_case("readme.txt")
            || seg.eq_ignore_ascii_case("index.json")
        {
            return true;
        }
    }
    false
}

pub fn is_valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 160
        && !slug.starts_with('.')
        && !slug.eq_ignore_ascii_case("readme")
        && !slug.eq_ignore_ascii_case("readme.txt")
        && !slug.eq_ignore_ascii_case("index")
        && !slug.eq_ignore_ascii_case("index.json")
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn image_content_type(rel: &str) -> Option<&'static str> {
    let (_, ext) = rel.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        "avif" => Some("image/avif"),
        "svg" => Some("image/svg+xml"),
        _ => None,
    }
}

fn strip_quotes(v: &str) -> String {
    let t = v.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].trim().to_string()
    } else {
        t.to_string()
    }
}

fn parse_frontmatter(raw: &str) -> (Frontmatter, &str) {
    let normalized_start = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let rest = if let Some(r) = normalized_start.strip_prefix("---\n") {
        r
    } else if let Some(r) = normalized_start.strip_prefix("---\r\n") {
        r
    } else {
        return (Frontmatter::default(), normalized_start);
    };

    let mut fm_end: Option<(usize, usize)> = None;
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed == "---" || trimmed == "..." {
            fm_end = Some((offset, offset + line.len()));
            break;
        }
        offset += line.len();
    }
    let Some((yaml_end, body_start)) = fm_end else {
        return (Frontmatter::default(), normalized_start);
    };

    let yaml = &rest[..yaml_end];
    let body = &rest[body_start..];
    let mut fm = Frontmatter::default();
    let mut in_tags_list = false;

    for raw_line in yaml.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if in_tags_list && line.starts_with("- ") {
            let tag = strip_quotes(line.trim_start_matches("- "));
            if !tag.is_empty() {
                fm.tags.push(tag);
            }
            continue;
        }
        in_tags_list = false;
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = strip_quotes(v);
        match key.as_str() {
            "title" if !val.is_empty() => fm.title = Some(val),
            "date" if !val.is_empty() => fm.date = Some(val),
            "summary" | "description" | "excerpt" if !val.is_empty() => fm.summary = Some(val),
            "author" if !val.is_empty() => fm.author = Some(val),
            "image" | "cover" if !val.is_empty() => fm.image = Some(val),
            "tags" => {
                if val.is_empty() {
                    in_tags_list = true;
                } else {
                    let inner = val.trim_start_matches('[').trim_end_matches(']');
                    for part in inner.split(',') {
                        let t = strip_quotes(part);
                        if !t.is_empty() {
                            fm.tags.push(t);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    (fm, body)
}

fn title_from_slug(slug: &str) -> String {
    slug.split(|c| c == '-' || c == '_')
        .filter(|s| !s.is_empty())
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn extract_excerpt(body: &str) -> String {
    let options = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    let mut in_para = false;
    let mut para = String::new();
    let mut list_depth = 0usize;
    let mut in_code = false;
    for ev in Parser::new_ext(body, options) {
        match ev {
            Event::Start(Tag::CodeBlock(_)) => in_code = true,
            Event::End(TagEnd::CodeBlock) => in_code = false,
            Event::Start(Tag::List(_)) => list_depth += 1,
            Event::End(TagEnd::List(_)) => list_depth = list_depth.saturating_sub(1),
            Event::Start(Tag::Paragraph) if !in_code && list_depth == 0 => {
                in_para = true;
                para.clear();
            }
            Event::End(TagEnd::Paragraph) if in_para => {
                in_para = false;
                let clean = para.split_whitespace().collect::<Vec<_>>().join(" ");
                if clean.len() >= 20 {
                    return truncate_summary(&clean, 190);
                }
            }
            Event::Text(t) | Event::Code(t) if in_para => para.push_str(&t),
            Event::SoftBreak | Event::HardBreak if in_para => para.push(' '),
            _ => {}
        }
    }
    String::new()
}

fn estimate_reading_minutes(body: &str) -> usize {
    let words = body.split_whitespace().count();
    (words / 220).max(1)
}

fn format_display_date(raw: &str) -> String {
    let date_part = raw.split('T').next().unwrap_or(raw).trim();
    let mut parts = date_part.split('-');
    let (Some(y), Some(m), Some(d)) = (parts.next(), parts.next(), parts.next()) else {
        return raw.trim().to_string();
    };
    let month = match m {
        "01" => "Jan",
        "02" => "Feb",
        "03" => "Mar",
        "04" => "Apr",
        "05" => "May",
        "06" => "Jun",
        "07" => "Jul",
        "08" => "Aug",
        "09" => "Sep",
        "10" => "Oct",
        "11" => "Nov",
        "12" => "Dec",
        _ => return raw.trim().to_string(),
    };
    let day = d.trim_start_matches('0');
    let day = if day.is_empty() { d } else { day };
    format!("{day} {month} {y}")
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn iso_date_only(raw: &str) -> Option<String> {
    let d = raw.split('T').next().unwrap_or(raw).trim();
    if d.len() == 10
        && d.as_bytes()[4] == b'-'
        && d.as_bytes()[7] == b'-'
        && d.bytes()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
    {
        let year: i32 = d[0..4].parse().ok()?;
        let month: u32 = d[5..7].parse().ok()?;
        let day: u32 = d[8..10].parse().ok()?;
        if (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month) {
            return Some(d.to_string());
        }
    }
    None
}

fn strip_leading_duplicate_h1<'a>(body: &'a str, fm_title: &str) -> &'a str {
    let trimmed = body.trim_start();
    if let Some((first, rest)) = trimmed.split_once('\n') {
        if let Some(h1) = first.trim().strip_prefix("# ") {
            if h1.trim().eq_ignore_ascii_case(fm_title.trim()) {
                return rest.trim_start();
            }
        }
    }
    trimmed
}

fn resolve_blog_image_url(raw_url: &str) -> Option<String> {
    let url = raw_url.trim();
    if url.is_empty()
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        || url.starts_with("//")
    {
        return None;
    }
    if url.starts_with("https://") {
        return Some(url.to_string());
    }
    if url.contains(':') {
        return None;
    }
    let rel = if let Some(r) = url.strip_prefix("/blog/") {
        r
    } else if url.starts_with('/') {
        if image_content_type(url).is_none() || url.contains("..") {
            return None;
        }
        return Some(url.to_string());
    } else {
        url.trim_start_matches("./")
    };
    if is_forbidden_rel_path(rel) || image_content_type(rel).is_none() {
        return None;
    }
    Some(format!("/blog/{rel}"))
}

fn resolve_blog_link_url(raw_url: &str) -> String {
    let url = raw_url.trim();
    if url.is_empty()
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        || url.starts_with("//")
    {
        return "#".into();
    }
    if url.starts_with("https://")
        || url.starts_with('/')
        || url.starts_with('#')
        || is_safe_mailto(url)
    {
        return url.into();
    }
    if url.contains(':') {
        return "#".into();
    }
    let clean = url.trim_start_matches("./");
    if let Some(slug) = clean.strip_suffix(".md") {
        if is_valid_slug(slug) {
            return format!("/blog/{slug}/");
        }
        return "#".into();
    }
    if is_forbidden_rel_path(clean) {
        return "#".into();
    }
    format!("/blog/{clean}")
}

/// Minimal zero-dependency JSON parser for `<blog_root>/index.json` manifests so listing
/// pages (`/`, `/blog/`, `/sitemap.xml`) perform a single VFS read instead of N+1 full-post reads.
fn parse_index_json(cfg: &BlogSiteConfig<'_>, raw: &str) -> Option<Vec<BlogPostMeta>> {
    struct JsonCursor<'a> {
        s: &'a str,
        b: &'a [u8],
        i: usize,
    }
    impl<'a> JsonCursor<'a> {
        fn skip_ws(&mut self) {
            while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
                self.i += 1;
            }
        }
        fn peek(&mut self) -> Option<u8> {
            self.skip_ws();
            self.b.get(self.i).copied()
        }
        fn expect(&mut self, ch: u8) -> Option<()> {
            self.skip_ws();
            if self.b.get(self.i) == Some(&ch) {
                self.i += 1;
                Some(())
            } else {
                None
            }
        }
        fn parse_string(&mut self) -> Option<String> {
            self.expect(b'"')?;
            let mut out = String::new();
            while self.i < self.b.len() {
                let plain_start = self.i;
                while self.i < self.b.len() && self.b[self.i] != b'"' && self.b[self.i] != b'\\' {
                    self.i += 1;
                }
                if self.i > plain_start {
                    out.push_str(&self.s[plain_start..self.i]);
                }
                if self.i >= self.b.len() {
                    return None;
                }
                let c = self.b[self.i];
                self.i += 1;
                if c == b'"' {
                    return Some(out);
                }
                let esc = *self.b.get(self.i)?;
                self.i += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.i + 4 > self.b.len() {
                            return None;
                        }
                        let hex_bytes = &self.b[self.i..self.i + 4];
                        if !hex_bytes.iter().all(|b| b.is_ascii_hexdigit()) {
                            return None;
                        }
                        let hex = &self.s[self.i..self.i + 4];
                        self.i += 4;
                        let code = u16::from_str_radix(hex, 16).ok()?;
                        if let Some(ch) = char::from_u32(code as u32) {
                            out.push(ch);
                        }
                    }
                    _ => return None,
                }
            }
            None
        }
        fn parse_usize(&mut self) -> Option<usize> {
            self.skip_ws();
            let start = self.i;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == start {
                return None;
            }
            self.s[start..self.i].parse().ok()
        }
        fn skip_value(&mut self, depth: usize) -> Option<()> {
            if depth > 16 {
                return None;
            }
            match self.peek()? {
                b'"' => {
                    self.parse_string()?;
                    Some(())
                }
                b'{' => {
                    self.i += 1;
                    if self.peek() == Some(b'}') {
                        self.i += 1;
                        return Some(());
                    }
                    loop {
                        self.parse_string()?;
                        self.expect(b':')?;
                        self.skip_value(depth + 1)?;
                        match self.peek()? {
                            b',' => self.i += 1,
                            b'}' => {
                                self.i += 1;
                                return Some(());
                            }
                            _ => return None,
                        }
                    }
                }
                b'[' => {
                    self.i += 1;
                    if self.peek() == Some(b']') {
                        self.i += 1;
                        return Some(());
                    }
                    loop {
                        self.skip_value(depth + 1)?;
                        match self.peek()? {
                            b',' => self.i += 1,
                            b']' => {
                                self.i += 1;
                                return Some(());
                            }
                            _ => return None,
                        }
                    }
                }
                b't' if self.b[self.i..].starts_with(b"true") => {
                    self.i += 4;
                    Some(())
                }
                b'f' if self.b[self.i..].starts_with(b"false") => {
                    self.i += 5;
                    Some(())
                }
                b'n' if self.b[self.i..].starts_with(b"null") => {
                    self.i += 4;
                    Some(())
                }
                b'-' | b'0'..=b'9' => {
                    while self.i < self.b.len()
                        && matches!(
                            self.b[self.i],
                            b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                        )
                    {
                        self.i += 1;
                    }
                    Some(())
                }
                _ => None,
            }
        }
    }

    let mut cur = JsonCursor {
        s: raw,
        b: raw.as_bytes(),
        i: 0,
    };
    cur.expect(b'[')?;
    let mut posts = Vec::new();
    if cur.peek() == Some(b']') {
        return Some(posts);
    }
    loop {
        cur.expect(b'{')?;
        let mut slug = None;
        let mut title = None;
        let mut date = String::new();
        let mut summary = String::new();
        let mut author = None;
        let mut tags = Vec::new();
        let mut image = None;
        let mut reading_minutes = 1usize;
        if cur.peek() != Some(b'}') {
            loop {
                let key = cur.parse_string()?;
                cur.expect(b':')?;
                match key.as_str() {
                    "slug" => slug = Some(cur.parse_string()?),
                    "title" => title = Some(cur.parse_string()?),
                    "date" => date = cur.parse_string()?,
                    "summary" | "description" => summary = cur.parse_string()?,
                    "author" => author = Some(cur.parse_string()?),
                    "image" | "cover" => {
                        if cur.peek() == Some(b'n') && cur.b[cur.i..].starts_with(b"null") {
                            cur.i += 4;
                        } else {
                            image = resolve_blog_image_url(&cur.parse_string()?);
                        }
                    }
                    "reading_minutes" => reading_minutes = cur.parse_usize()?.max(1),
                    "tags" => {
                        cur.expect(b'[')?;
                        if cur.peek() != Some(b']') {
                            loop {
                                let t = cur.parse_string()?;
                                if !t.is_empty() {
                                    tags.push(t);
                                }
                                match cur.peek()? {
                                    b',' => cur.i += 1,
                                    b']' => break,
                                    _ => return None,
                                }
                            }
                        }
                        cur.expect(b']')?;
                    }
                    _ => cur.skip_value(0)?,
                }
                match cur.peek()? {
                    b',' => cur.i += 1,
                    b'}' => break,
                    _ => return None,
                }
            }
        }
        cur.expect(b'}')?;
        if let Some(s) = slug.filter(|s| is_valid_slug(s)) {
            let t = title
                .filter(|x| !x.is_empty())
                .unwrap_or_else(|| title_from_slug(&s));
            posts.push(BlogPostMeta {
                slug: s,
                title: t,
                date,
                summary,
                author: author
                    .filter(|x| !x.is_empty())
                    .unwrap_or_else(|| cfg.default_author.to_string()),
                tags,
                image,
                reading_minutes,
            });
            if posts.len() >= MAX_SCAN_POSTS {
                break;
            }
        }
        match cur.peek()? {
            b',' => cur.i += 1,
            b']' => break,
            _ => return None,
        }
    }
    posts.sort_by(|a, b| b.date.cmp(&a.date).then_with(|| a.slug.cmp(&b.slug)));
    Some(posts)
}

fn read_bounded_bytes(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || (meta.len() as usize) > max_bytes {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

fn read_bounded_string(path: &Path, max_bytes: usize) -> Option<String> {
    let bytes = read_bounded_bytes(path, max_bytes)?;
    String::from_utf8(bytes).ok()
}

fn load_index_manifest(cfg: &BlogSiteConfig<'_>, root: &str) -> Option<Vec<BlogPostMeta>> {
    let idx_path = Path::new(root).join("index.json");
    let raw = read_bounded_string(&idx_path, MAX_INDEX_BYTES)?;
    parse_index_json(cfg, &raw)
}

fn parse_post_meta_and_body<'a>(
    cfg: &BlogSiteConfig<'_>,
    slug: &str,
    source: &'a str,
) -> (BlogPostMeta, &'a str) {
    let (fm, body) = parse_frontmatter(source);
    let title = fm.title.unwrap_or_else(|| title_from_slug(slug));
    let date = fm.date.unwrap_or_default();
    let body_clean = strip_leading_duplicate_h1(body, &title);
    let summary = fm
        .summary
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| extract_excerpt(body_clean));
    let image = fm.image.and_then(|u| resolve_blog_image_url(&u));
    let meta = BlogPostMeta {
        slug: slug.to_string(),
        title,
        date,
        summary,
        author: fm
            .author
            .unwrap_or_else(|| cfg.default_author.to_string()),
        tags: fm.tags,
        image,
        reading_minutes: estimate_reading_minutes(body_clean),
    };
    (meta, body_clean)
}

/// Checks whether a valid blog post exists without scanning the entire bucket.
#[allow(dead_code)]
pub fn post_exists(cfg: &BlogSiteConfig<'_>, slug: &str) -> bool {
    post_exists_in_dir(&cfg.blog_root(), slug)
}

pub fn post_exists_in_dir(root: &str, slug: &str) -> bool {
    if !is_valid_slug(slug) {
        return false;
    }
    let full = Path::new(root).join(format!("{slug}.md"));
    fs::metadata(&full)
        .ok()
        .is_some_and(|m| m.is_file() && (m.len() as usize) <= MAX_POST_BYTES)
}

/// Loads cached post metadata strictly from `<blog_root>/index.json` in O(1) without ever
/// falling back to a directory scan. Used by `/blog/<slug>/` so cache misses perform only
/// a direct `<slug>.md` read.
#[allow(dead_code)]
pub fn load_manifest_posts(cfg: &BlogSiteConfig<'_>) -> Option<Vec<BlogPostMeta>> {
    load_index_manifest(cfg, &cfg.blog_root())
}

pub fn load_manifest_posts_from_dir(
    cfg: &BlogSiteConfig<'_>,
    root: &str,
) -> Option<Vec<BlogPostMeta>> {
    load_index_manifest(cfg, root)
}

/// Lists all valid published blog posts from the mounted `/blog` VFS, sorted newest-first
/// by `date` desc, tie-broken by `slug` asc. Uses `<blog_root>/index.json` fast-path when present.
#[allow(dead_code)]
pub fn list_posts(cfg: &BlogSiteConfig<'_>) -> Vec<BlogPostMeta> {
    list_posts_from_dir(cfg, &cfg.blog_root())
}

pub fn list_posts_from_dir(cfg: &BlogSiteConfig<'_>, root: &str) -> Vec<BlogPostMeta> {
    if let Some(manifest) = load_index_manifest(cfg, root) {
        return manifest;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut posts = Vec::new();
    let mut total_bytes_read = 0usize;
    for entry in entries.take(MAX_DIR_ENTRIES).flatten() {
        if posts.len() >= MAX_SCAN_POSTS || total_bytes_read >= MAX_SCAN_TOTAL_BYTES {
            break;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if is_forbidden_rel_path(&name) {
            continue;
        }
        let Some(slug) = name.strip_suffix(".md") else {
            continue;
        };
        if !is_valid_slug(slug) {
            continue;
        }
        let remaining = MAX_SCAN_TOTAL_BYTES.saturating_sub(total_bytes_read);
        let full = Path::new(root).join(&name);
        let Some(source) = read_bounded_string(&full, MAX_POST_BYTES.min(remaining)) else {
            continue;
        };
        total_bytes_read = total_bytes_read.saturating_add(source.len());
        let (meta, _) = parse_post_meta_and_body(cfg, slug, &source);
        posts.push(meta);
    }
    posts.sort_by(|a, b| b.date.cmp(&a.date).then_with(|| a.slug.cmp(&b.slug)));
    posts
}

/// Reads an allowlisted image asset directly from the mounted `/blog` VFS.
#[allow(dead_code)]
pub fn read_blog_image(cfg: &BlogSiteConfig<'_>, rel_path: &str) -> Option<(&'static str, Vec<u8>)> {
    read_blog_image_from_dir(&cfg.blog_root(), rel_path)
}

pub fn read_blog_image_from_dir(root: &str, rel_path: &str) -> Option<(&'static str, Vec<u8>)> {
    if is_forbidden_rel_path(rel_path) {
        return None;
    }
    let ct = image_content_type(rel_path)?;
    let full = Path::new(root).join(rel_path);
    let bytes = read_bounded_bytes(&full, MAX_IMAGE_BYTES)?;
    if bytes.is_empty() {
        return None;
    }
    Some((ct, bytes))
}

/// Renders up to 2 most recent blog posts for injection into the site's home page (`/`).
pub fn render_home_recent_section(
    cfg: &BlogSiteConfig<'_>,
    posts: &[BlogPostSummaryRef<'_>],
) -> String {
    let mut cards = String::new();
    if posts.is_empty() {
        write!(
            cards,
            r#"<div class="blog-empty-card"><p>Engineering notes, product updates, and announcements are published on the {}.</p><a class="blog-home-link" href="/blog/">Visit the Blog &rarr;</a></div>"#,
            escape(cfg.blog_title)
        )
        .unwrap();
    } else {
        cards.push_str(r#"<div class="blog-home-grid">"#);
        for post in posts.iter().take(2) {
            let meta_html = if post.date.is_empty() {
                format!(
                    "{} min read &middot; {}",
                    post.reading_minutes,
                    escape(post.author)
                )
            } else {
                format!(
                    r#"<time datetime="{}">{}</time> &middot; {} min read"#,
                    escape(post.date),
                    escape(&format_display_date(post.date)),
                    post.reading_minutes
                )
            };
            let summary_html = if post.summary.is_empty() {
                String::new()
            } else {
                format!(r#"<p class="blog-home-summary">{}</p>"#, escape(post.summary))
            };
            write!(
                cards,
                r#"<article class="blog-home-card">
  <div class="blog-home-meta">{meta_html}</div>
  <h3 class="blog-home-title"><a href="/blog/{slug}/">{title}</a></h3>
  {summary_html}
  <a class="blog-home-link" href="/blog/{slug}/">Read post &rarr;</a>
</article>"#,
                meta_html = meta_html,
                slug = escape(post.slug),
                title = escape(post.title),
                summary_html = summary_html
            )
            .unwrap();
        }
        cards.push_str("</div>");
    }
    cards
}

const RSS_LINK_HTML: &str = r#"<a class="blog-back blog-rss-link" href="/blog/rss.xml"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 11a9 9 0 0 1 9 9"/><path d="M4 4a16 16 0 0 1 16 16"/><circle cx="5" cy="19" r="1"/></svg><span>RSS Feed</span></a>"#;

/// Renders the `/blog/` index page (always HTML).
pub fn render_blog_index_html(cfg: &BlogSiteConfig<'_>, posts: &[BlogPostMeta]) -> String {
    let mut items_html = String::new();
    let mut sidebar_links = String::new();
    if posts.is_empty() {
        write!(
            items_html,
            r#"<div class="blog-empty"><p>No blog posts have been published yet. Check back soon for updates and engineering notes from {}.</p></div>"#,
            escape(cfg.site_name)
        )
        .unwrap();
    } else {
        items_html.push_str(r#"<div class="blog-index-list">"#);
        for post in posts {
            let date_fmt = format_display_date(&post.date);
            let date_meta = if post.date.is_empty() {
                format!("{} min read", post.reading_minutes)
            } else {
                format!(
                    r#"<time datetime="{}">{}</time> &middot; {} min read"#,
                    escape(&post.date),
                    escape(&date_fmt),
                    post.reading_minutes
                )
            };
            let tags_html = if post.tags.is_empty() {
                String::new()
            } else {
                let mut t = String::from(r#"<div class="blog-tags">"#);
                for tag in &post.tags {
                    write!(t, r#"<span class="blog-tag">{}</span>"#, escape(tag)).unwrap();
                }
                t.push_str("</div>");
                t
            };
            let summary_html = if post.summary.is_empty() {
                String::new()
            } else {
                format!("<p>{}</p>", escape(&post.summary))
            };
            write!(
                items_html,
                r#"<article class="blog-list-item">
  <div class="blog-item-meta">{date_meta} &middot; {author}</div>
  <h2><a href="/blog/{slug}/">{title}</a></h2>
  {summary_html}
  {tags_html}
  <a class="blog-read-more" href="/blog/{slug}/">Read post &rarr;</a>
</article>"#,
                date_meta = date_meta,
                author = escape(&post.author),
                slug = escape(&post.slug),
                title = escape(&post.title),
                summary_html = summary_html,
                tags_html = tags_html,
            )
            .unwrap();
            write!(
                sidebar_links,
                r#"<a href="/blog/{slug}/">{title}</a>"#,
                slug = escape(&post.slug),
                title = escape(&post.title)
            )
            .unwrap();
        }
        items_html.push_str("</div>");
    }

    let sidebar_nav = if sidebar_links.is_empty() {
        RSS_LINK_HTML.to_string()
    } else {
        format!(
            r#"<details open class="blog-guide-nav"><summary>All Posts</summary><nav aria-label="Blog posts">{sidebar_links}</nav></details>{RSS_LINK_HTML}"#
        )
    };

    let back_label = format!("← {} Home", cfg.site_name);
    render_blog_shell(
        cfg,
        "Blog",
        &escape(cfg.blog_title),
        cfg.blog_description,
        "blog/",
        "website",
        None,
        cfg.blog_title,
        "",
        "",
        &sidebar_nav,
        "",
        "/",
        &back_label,
        &items_html,
    )
}

/// Renders a single blog post (`/blog/<slug>/`) strictly as HTML with sticky left-sidebar
/// TOC headed by the post title, recent posts sidebar, syntax highlighting, and native MathML.
#[allow(dead_code)]
pub fn render_blog_post_html(
    cfg: &BlogSiteConfig<'_>,
    slug: &str,
    all_posts: &[BlogPostMeta],
) -> Option<String> {
    render_blog_post_html_from_dir(cfg, &cfg.blog_root(), slug, all_posts)
}

pub fn render_blog_post_html_from_dir(
    cfg: &BlogSiteConfig<'_>,
    root: &str,
    slug: &str,
    all_posts: &[BlogPostMeta],
) -> Option<String> {
    if !is_valid_slug(slug) {
        return None;
    }
    let full = Path::new(root).join(format!("{slug}.md"));
    let source = read_bounded_string(&full, MAX_POST_BYTES)?;
    let (fm, raw_body) = parse_frontmatter(&source);
    let title = fm.title.unwrap_or_else(|| title_from_slug(slug));
    let date_raw = fm.date.unwrap_or_default();
    let author = fm
        .author
        .unwrap_or_else(|| cfg.default_author.to_string());
    let body = strip_leading_duplicate_h1(raw_body, &title);
    let reading_minutes = estimate_reading_minutes(body);
    let description = fm.summary.filter(|s| !s.is_empty()).unwrap_or_else(|| {
        let ex = extract_excerpt(body);
        if ex.is_empty() {
            format!("{title} — {}.", cfg.blog_title)
        } else {
            ex
        }
    });
    let og_image = fm.image.and_then(|u| resolve_blog_image_url(&u));

    let (article_html, toc_links) = render_blog_markdown(body);

    let toc_html = if toc_links.is_empty() {
        format!(
            r##"<details open class="blog-toc"><summary>{}</summary><nav aria-label="Table of contents"><a href="#top" aria-current="page">Top of post</a></nav></details>"##,
            escape(&title)
        )
    } else {
        format!(
            r##"<details open class="blog-toc"><summary>{}</summary><nav aria-label="Table of contents">{toc_links}</nav></details>"##,
            escape(&title)
        )
    };

    let mut posts_nav = String::new();
    for p in all_posts.iter().filter(|p| p.slug != slug).take(12) {
        write!(
            posts_nav,
            r#"<a href="/blog/{}/">{}</a>"#,
            escape(&p.slug),
            escape(&p.title)
        )
        .unwrap();
    }
    let section_nav = if posts_nav.is_empty() {
        RSS_LINK_HTML.to_string()
    } else {
        format!(
            r#"<details open class="blog-guide-nav"><summary>Recent Posts</summary><nav aria-label="Recent blog posts">{posts_nav}</nav></details>{RSS_LINK_HTML}"#
        )
    };

    let date_badge = if date_raw.is_empty() {
        String::new()
    } else {
        format!(
            r#"<time class="blog-date-pill" datetime="{}">{}</time>"#,
            escape(&date_raw),
            escape(&format_display_date(&date_raw))
        )
    };
    let category_meta = format!("{} &middot; {} min read", escape(&author), reading_minutes);

    let mut tags_banner = String::new();
    if !fm.tags.is_empty() {
        tags_banner.push_str(r#"<div class="blog-post-tags">"#);
        for t in &fm.tags {
            write!(tags_banner, r#"<span class="blog-tag">{}</span>"#, escape(t)).unwrap();
        }
        tags_banner.push_str("</div>");
    }

    let full_article = format!("{tags_banner}{article_html}");
    let canonical = format!("blog/{slug}/");

    Some(render_blog_shell(
        cfg,
        &title,
        &escape(&title),
        &description,
        &canonical,
        "article",
        og_image.as_deref(),
        "Blog",
        &date_badge,
        &category_meta,
        &toc_html,
        &section_nav,
        "/blog/",
        "← All blog posts",
        &full_article,
    ))
}

fn render_blog_markdown(input: &str) -> (String, String) {
    let options = Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_MATH;
    let mut events = Vec::new();
    let mut anchors: HashSet<String> = ["top", "article"].into_iter().map(String::from).collect();
    let mut toc = String::new();
    let mut heading: Option<usize> = None;
    let mut heading_label = String::new();
    let mut code_block: Option<(String, String)> = None;
    let mut img_state: Option<(String, String, String)> = None; // (src, title, alt)
    let mut contact_link: Option<String> = None;
    let mut custom_link_stack: Vec<bool> = Vec::new();
    let mut broken_cb = |bl: BrokenLink<'_>| {
        if bl.reference.trim().eq_ignore_ascii_case("contact") {
            Some((
                CONTACT_LINK_SENTINEL.into(),
                "Start a new support chat for this page".into(),
            ))
        } else {
            None
        }
    };

    for event in Parser::new_with_broken_link_callback(input, options, Some(&mut broken_cb)) {
        if let Some(mut clabel) = contact_link.take() {
            match event {
                Event::Text(t) | Event::Code(t) => {
                    clabel.push_str(&t);
                    contact_link = Some(clabel);
                    continue;
                }
                Event::SoftBreak | Event::HardBreak => {
                    clabel.push(' ');
                    contact_link = Some(clabel);
                    continue;
                }
                Event::End(TagEnd::Link) => {
                    events.push(Event::InlineHtml(render_contact_button(&clabel).into()));
                    continue;
                }
                _ => {
                    contact_link = Some(clabel);
                    continue;
                }
            }
        }
        if let Some((src, title, mut alt)) = img_state.take() {
            match event {
                Event::Text(t) | Event::Code(t) => {
                    alt.push_str(&t);
                    img_state = Some((src, title, alt));
                    continue;
                }
                Event::SoftBreak | Event::HardBreak => {
                    alt.push(' ');
                    img_state = Some((src, title, alt));
                    continue;
                }
                Event::End(TagEnd::Image) => {
                    if let Some(safe_src) = resolve_blog_image_url(&src) {
                        let caption = if title.trim().is_empty() {
                            String::new()
                        } else {
                            format!("<figcaption>{}</figcaption>", escape(title.trim()))
                        };
                        events.push(Event::Html(
                            format!(
                                r#"<figure class="blog-figure"><img src="{}" alt="{}" loading="lazy" decoding="async">{caption}</figure>"#,
                                escape(&safe_src),
                                escape(alt.trim())
                            )
                            .into(),
                        ));
                    }
                    continue;
                }
                _ => {
                    img_state = Some((src, title, alt));
                    continue;
                }
            }
        }

        if let Some((lang, mut buf)) = code_block.take() {
            match event {
                Event::Text(t) => {
                    buf.push_str(&t);
                    code_block = Some((lang, buf));
                    continue;
                }
                Event::End(TagEnd::CodeBlock) => {
                    let cls = if lang.is_empty() {
                        String::new()
                    } else {
                        format!(r#" class="language-{}""#, escape(&lang))
                    };
                    let highlighted = highlight_code(&lang, &buf);
                    events.push(Event::Html(
                        format!("<pre><code{cls}>{highlighted}</code></pre>\n").into(),
                    ));
                    continue;
                }
                other => {
                    code_block = Some((lang, buf));
                    events.push(other);
                    continue;
                }
            }
        }

        if let Event::Start(Tag::CodeBlock(kind)) = &event {
            let lang = match kind {
                CodeBlockKind::Fenced(info) => {
                    info.split_whitespace().next().unwrap_or("").to_string()
                }
                CodeBlockKind::Indented => String::new(),
            };
            code_block = Some((lang, String::new()));
            continue;
        }

        if let Event::Start(Tag::Image {
            dest_url, title, ..
        }) = &event
        {
            img_state = Some((dest_url.to_string(), title.to_string(), String::new()));
            continue;
        }

        match &event {
            Event::Start(Tag::Heading { .. }) => {
                heading = Some(events.len());
                heading_label.clear();
            }
            Event::Text(t) | Event::Code(t) if heading.is_some() => heading_label.push_str(t),
            Event::End(TagEnd::Heading(level)) => {
                if let Some(start) = heading.take() {
                    let stem = heading_label
                        .to_lowercase()
                        .split(|c: char| !c.is_alphanumeric())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join("-");
                    let stem = if stem.is_empty() { "section" } else { &stem };
                    let mut id = stem.to_string();
                    for i in 2.. {
                        if anchors.insert(id.clone()) {
                            break;
                        }
                        id = format!("{stem}-{i}");
                    }
                    if let Event::Start(Tag::Heading { id: attr, .. }) = &mut events[start] {
                        *attr = Some(id.clone().into());
                    }
                    match *level {
                        HeadingLevel::H2 => {
                            write!(toc, r##"<a href="#{id}">{}</a>"##, escape(&heading_label))
                                .unwrap();
                        }
                        HeadingLevel::H3 => {
                            write!(
                                toc,
                                r##"<a class="toc-sub" href="#{id}">{}</a>"##,
                                escape(&heading_label)
                            )
                            .unwrap();
                        }
                        _ => {}
                    }
                    events.push(Event::InlineHtml(
                        format!(
                            r##"<a class="anchor" href="#{id}" aria-label="Link to {}">#</a>"##,
                            escape(&heading_label)
                        )
                        .into(),
                    ));
                }
            }
            _ => {}
        }

        // Escape ALL raw HTML/MathML in Markdown unconditionally as literal text (XSS protection).
        // Native MathML is produced solely via pulldown-cmark LaTeX `$...$` / `$$...$$` -> `render_mathml`.
        let safe = match event {
            Event::Html(text) | Event::InlineHtml(text) => Event::Text(text),
            Event::InlineMath(latex) => Event::InlineHtml(render_mathml(&latex, false).into()),
            Event::DisplayMath(latex) => Event::InlineHtml(render_mathml(&latex, true).into()),
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                title,
                id,
            }) => {
                if is_contact_dest(&dest_url) {
                    contact_link = Some(String::new());
                    continue;
                }
                let resolved = resolve_blog_link_url(&dest_url);
                if resolved.starts_with('#') || resolved.starts_with("mailto:") {
                    custom_link_stack.push(false);
                    Event::Start(Tag::Link {
                        link_type,
                        dest_url: resolved.into(),
                        title,
                        id,
                    })
                } else {
                    custom_link_stack.push(true);
                    let title_attr = if title.is_empty() {
                        String::new()
                    } else {
                        format!(r#" title="{}""#, escape(&title))
                    };
                    let ext_attrs = if resolved.starts_with("https://") {
                        r#" target="_blank" rel="noopener noreferrer""#
                    } else {
                        ""
                    };
                    Event::InlineHtml(
                        format!(
                            r#"<a href="{}"{ext_attrs}{title_attr}>"#,
                            escape(&resolved)
                        )
                        .into(),
                    )
                }
            }
            Event::End(TagEnd::Link) => {
                if custom_link_stack.pop().unwrap_or(false) {
                    Event::InlineHtml("</a>".into())
                } else {
                    Event::End(TagEnd::Link)
                }
            }
            Event::Text(ref t) if custom_link_stack.is_empty() => {
                if let Some(replaced) = replace_hello_email_in_text(t) {
                    Event::InlineHtml(replaced.into())
                } else {
                    event
                }
            }
            Event::Start(Tag::Table(_)) => {
                events.push(Event::Html(
                    r#"<div class="table-scroll" role="region" aria-label="Scrollable table" tabindex="0">"#
                        .into(),
                ));
                event
            }
            Event::End(TagEnd::Table) => {
                events.push(event);
                Event::Html("</div>".into())
            }
            other => other,
        };
        events.push(safe);
    }

    let mut out = String::new();
    html::push_html(&mut out, events.into_iter());
    (out, toc)
}

#[allow(clippy::too_many_arguments)]
fn render_blog_shell(
    cfg: &BlogSiteConfig<'_>,
    title_plain: &str,
    title_html: &str,
    description: &str,
    canonical_path: &str,
    og_type: &str,
    og_image_rel: Option<&str>,
    label: &str,
    status_html: &str,
    category_html: &str,
    aside_primary: &str,
    aside_secondary: &str,
    back_href: &str,
    back_label: &str,
    article_html: &str,
) -> String {
    let origin = cfg.origin_trimmed();
    let og_image = match og_image_rel {
        Some(u) if u.starts_with("https://") => u.to_string(),
        Some(u) if u.starts_with('/') => format!("{origin}{u}"),
        _ => cfg.default_image_url(),
    };
    let twitter_card = if og_image_rel.is_some() {
        "summary_large_image"
    } else {
        "summary"
    };
    let page_title = format!("{title_plain} | {}", cfg.site_name);
    format!(
        r##"<!doctype html>
<html lang="en-GB" id="top">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <title>{page_title}</title>
  <meta name="description" content="{description}">
  <meta property="og:site_name" content="{site_name}">
  <meta property="og:locale" content="en_GB">
  <meta property="og:type" content="{og_type}">
  <meta property="og:url" content="{origin}/{canonical_path}">
  <meta property="og:title" content="{page_title}">
  <meta property="og:description" content="{description}">
  <meta property="og:image" content="{og_image}">
  <meta property="og:image:alt" content="{page_title}">
  <meta name="twitter:card" content="{twitter_card}">
  <meta name="twitter:title" content="{page_title}">
  <meta name="twitter:description" content="{description}">
  <meta name="twitter:image" content="{og_image}">
  <link rel="canonical" href="{origin}/{canonical_path}">
  <link rel="alternate" type="application/rss+xml" title="{blog_title}" href="{origin}/blog/rss.xml">
  <link rel="stylesheet" href="/blog/blog.css?v=2">
  {head_extra}
  <script defer src="/blog/blog.js"></script>
</head>
<body class="blog-reader">
  <a class="blog-skip" href="#article">Skip to content</a>
  {nav_html}
  <div class="blog-progress" aria-hidden="true"></div>
  <main>
    <div class="blog-mast">
      <div class="blog-measure">
        <div class="blog-identity"><strong>{label}</strong>{status_html}<span class="blog-category">{category_html}</span></div>
        <h1>{title_html}</h1>
      </div>
    </div>
    <div class="blog-measure blog-layout">
      <aside class="blog-aside">{aside_primary}{aside_secondary}<a class="blog-back" href="{back_href}">{back_label}</a></aside>
      <!--email_off--><article id="article" class="blog-article">{article_html}</article><!--/email_off-->
    </div>
  </main>
  {footer_html}
</body>
</html>"##,
        page_title = escape(&page_title),
        description = escape(description),
        site_name = escape(cfg.site_name),
        blog_title = escape(cfg.blog_title),
        og_type = escape(og_type),
        origin = escape(origin),
        canonical_path = escape(canonical_path),
        og_image = escape(&og_image),
        twitter_card = twitter_card,
        head_extra = cfg.head_extra_html,
        nav_html = cfg.nav_html,
        label = escape(label),
        status_html = status_html,
        category_html = category_html,
        title_html = title_html,
        aside_primary = aside_primary,
        aside_secondary = aside_secondary,
        back_href = escape(back_href),
        back_label = escape(back_label),
        article_html = article_html,
        footer_html = cfg.footer_html,
    )
}

fn strip_xml_illegal_c0(s: &str) -> String {
    if !s
        .bytes()
        .any(|b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
    {
        return s.to_string();
    }
    s.chars()
        .filter(|&c| {
            let u = c as u32;
            u >= 0x20 || matches!(u, 0x09 | 0x0A | 0x0D)
        })
        .collect()
}

fn escape_xml(s: &str) -> String {
    escape(&strip_xml_illegal_c0(s))
}

/// Generates `/sitemap.xml` merging static site URLs, `/blog/`, and all published
/// `/blog/<slug>/` entries with `<lastmod>`.
pub fn render_sitemap_xml(
    cfg: &BlogSiteConfig<'_>,
    static_paths: &[&str],
    posts: &[BlogPostMeta],
) -> String {
    let origin = cfg.origin_trimmed();
    let mut xml = String::with_capacity(2048 + posts.len() * 160);
    xml.push_str(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
"#,
    );

    let mut has_blog_index = false;
    for path in static_paths {
        if *path == "/blog/" {
            has_blog_index = true;
            if let Some(latest) = posts.first().and_then(|p| iso_date_only(&p.date)) {
                write!(
                    xml,
                    "  <url><loc>{origin}/blog/</loc><lastmod>{latest}</lastmod></url>\n"
                )
                .unwrap();
            } else {
                write!(xml, "  <url><loc>{origin}/blog/</loc></url>\n").unwrap();
            }
        } else {
            write!(
                xml,
                "  <url><loc>{origin}{}</loc></url>\n",
                escape_xml(path)
            )
            .unwrap();
        }
    }

    if !has_blog_index {
        if let Some(latest) = posts.first().and_then(|p| iso_date_only(&p.date)) {
            write!(
                xml,
                "  <url><loc>{origin}/blog/</loc><lastmod>{latest}</lastmod></url>\n"
            )
            .unwrap();
        } else {
            write!(xml, "  <url><loc>{origin}/blog/</loc></url>\n").unwrap();
        }
    }

    for post in posts {
        let loc = format!("{origin}/blog/{}/", escape_xml(&post.slug));
        if let Some(lastmod) = iso_date_only(&post.date) {
            write!(
                xml,
                "  <url><loc>{loc}</loc><lastmod>{lastmod}</lastmod></url>\n"
            )
            .unwrap();
        } else {
            write!(xml, "  <url><loc>{loc}</loc></url>\n").unwrap();
        }
    }
    xml.push_str("</urlset>\n");
    xml
}

/// Formats an ISO-8601 date (`YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ`) into RFC 822/2822
/// for RSS `<pubDate>` and `<lastBuildDate>`.
pub fn format_rfc2822_date(raw: &str) -> Option<String> {
    let iso = iso_date_only(raw)?;
    let year: i32 = iso[0..4].parse().ok()?;
    let month: u32 = iso[5..7].parse().ok()?;
    let day: u32 = iso[8..10].parse().ok()?;
    let (hour, min, sec) = if raw.len() >= 19
        && (raw.as_bytes()[10] == b'T' || raw.as_bytes()[10] == b' ')
        && raw.as_bytes()[13] == b':'
        && raw.as_bytes()[16] == b':'
    {
        (
            raw[11..13].parse::<u32>().ok().filter(|&v| v < 24).unwrap_or(0),
            raw[14..16].parse::<u32>().ok().filter(|&v| v < 60).unwrap_or(0),
            raw[17..19].parse::<u32>().ok().filter(|&v| v < 60).unwrap_or(0),
        )
    } else {
        (0, 0, 0)
    };
    format_rfc2822_ymd_hms(year, month, day, hour, min, sec)
}

fn format_rfc2822_ymd_hms(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<String> {
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    // Sakamoto's algorithm: 0 = Sunday .. 6 = Saturday
    const T: [i32; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    let y = if month < 3 { year - 1 } else { year };
    let dow = (y + y / 4 - y / 100 + y / 400 + T[(month - 1) as usize] + day as i32)
        .rem_euclid(7) as usize;
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    Some(format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000",
        DAYS[dow],
        day,
        MONTHS[(month - 1) as usize],
        year,
        hour,
        min,
        sec
    ))
}

fn current_rfc2822_date() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if secs == 0 {
        return "Thu, 01 Jan 2026 00:00:00 +0000".to_string();
    }
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil_from_days algorithm (days since 1970-01-01)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = (yoe as i64 + era * 400) as i32;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    if month <= 2 {
        year += 1;
    }
    format_rfc2822_ymd_hms(year, month, day, hour, min, sec)
        .unwrap_or_else(|| "Thu, 01 Jan 2026 00:00:00 +0000".to_string())
}

fn absolutize_tag_root_relative_attrs(origin: &str, tag: &str) -> String {
    let mut out = String::with_capacity(tag.len() + 32);
    let bytes = tag.as_bytes();
    let mut i = 0usize;
    let href_replacement = format!(r#"href="{origin}/"#);
    let src_replacement = format!(r#"src="{origin}/"#);
    while i < bytes.len() {
        let prev_is_ws = i > 0 && bytes[i - 1].is_ascii_whitespace();
        let matched = if prev_is_ws && tag[i..].starts_with(r#"href="/"#) {
            Some((r#"href="/"#, href_replacement.as_str()))
        } else if prev_is_ws && tag[i..].starts_with(r#"src="/"#) {
            Some((r#"src="/"#, src_replacement.as_str()))
        } else {
            None
        };
        if let Some((prefix, replacement)) = matched {
            let after_slash = i + prefix.len();
            if bytes.get(after_slash) != Some(&b'/') {
                out.push_str(replacement);
                i = after_slash;
                continue;
            }
        }
        let ch = tag[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn absolutize_rss_html(origin: &str, html: String) -> String {
    let mut out = String::with_capacity(html.len() + 64);
    let mut i = 0usize;
    let bytes = html.as_bytes();
    let mut code_depth = 0usize;
    let mut pre_depth = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let Some(rel_end) = html[i..].find('>') else {
                out.push_str(&html[i..]);
                break;
            };
            let tag = &html[i..i + rel_end + 1];
            let inner = tag[1..tag.len() - 1].trim_start();
            let lower_prefix: String = inner
                .chars()
                .take(8)
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if lower_prefix.starts_with("code")
                && matches!(
                    inner.as_bytes().get(4),
                    None | Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'/')
                )
            {
                code_depth += 1;
                out.push_str(tag);
            } else if lower_prefix.starts_with("/code") {
                code_depth = code_depth.saturating_sub(1);
                out.push_str(tag);
            } else if lower_prefix.starts_with("pre")
                && matches!(
                    inner.as_bytes().get(3),
                    None | Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'/')
                )
            {
                pre_depth += 1;
                out.push_str(tag);
            } else if lower_prefix.starts_with("/pre") {
                pre_depth = pre_depth.saturating_sub(1);
                out.push_str(tag);
            } else if code_depth == 0 && pre_depth == 0 {
                out.push_str(&absolutize_tag_root_relative_attrs(origin, tag));
            } else {
                out.push_str(tag);
            }
            i += rel_end + 1;
        } else {
            let next_lt = html[i..].find('<').map(|p| i + p).unwrap_or(bytes.len());
            out.push_str(&html[i..next_lt]);
            i = next_lt;
        }
    }
    out
}

fn resolve_rss_media<'a>(
    cfg: &BlogSiteConfig<'a>,
    blog_root: &str,
    post: &BlogPostMeta,
) -> (String, u64, &'a str) {
    let origin = cfg.origin_trimmed();
    if let Some(img) = post.image.as_deref() {
        if let Some(rel) = img.strip_prefix("/blog/") {
            if !is_forbidden_rel_path(rel) {
                if let Some(mime) = image_content_type(rel) {
                    if let Ok(meta) = fs::metadata(Path::new(blog_root).join(rel)) {
                        if meta.is_file()
                            && meta.len() > 0
                            && (meta.len() as usize) <= MAX_IMAGE_BYTES
                        {
                            return (format!("{origin}{img}"), meta.len(), mime);
                        }
                    }
                }
            }
        }
    }
    (
        cfg.default_image_url(),
        cfg.default_image_bytes,
        cfg.default_image_mime,
    )
}

fn render_post_body_html_for_rss(
    cfg: &BlogSiteConfig<'_>,
    root: &str,
    slug: &str,
    title: &str,
) -> Option<String> {
    if !is_valid_slug(slug) {
        return None;
    }
    let full = Path::new(root).join(format!("{slug}.md"));
    let source = read_bounded_string(&full, MAX_POST_BYTES)?;
    let (_, raw_body) = parse_frontmatter(&source);
    let body = strip_leading_duplicate_h1(raw_body, title);
    let (html, _) = render_blog_markdown(body);
    Some(absolutize_rss_html(cfg.origin_trimmed(), html))
}

fn render_rss_from_items(
    cfg: &BlogSiteConfig<'_>,
    blog_root: &str,
    items: &[(BlogPostMeta, Option<String>)],
) -> String {
    let origin = cfg.origin_trimmed();
    let mut xml = String::with_capacity(4096 + items.len().min(MAX_RSS_ITEMS) * 1024);
    let last_build_date = items
        .first()
        .and_then(|(p, _)| format_rfc2822_date(&p.date))
        .unwrap_or_else(current_rfc2822_date);

    write!(
        xml,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom" xmlns:content="http://purl.org/rss/1.0/modules/content/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:media="http://search.yahoo.com/mrss/">
  <channel>
    <title>{title}</title>
    <link>{origin}/blog/</link>
    <description>{description}</description>
    <language>en-gb</language>
    <lastBuildDate>{last_build_date}</lastBuildDate>
    <atom:link href="{origin}/blog/rss.xml" rel="self" type="application/rss+xml"/>
"#,
        title = escape_xml(cfg.blog_title),
        origin = escape_xml(origin),
        description = escape_xml(cfg.blog_description),
        last_build_date = last_build_date,
    )
    .unwrap();

    let mut content_bytes_used = 0usize;
    for (post, body_html) in items.iter().take(MAX_RSS_ITEMS) {
        let link = format!("{origin}/blog/{}/", escape_xml(&post.slug));
        let pub_date = format_rfc2822_date(&post.date)
            .unwrap_or_else(|| "Thu, 01 Jan 1970 00:00:00 +0000".to_string());
        let author = if post.author.trim().is_empty() {
            cfg.default_author
        } else {
            post.author.as_str()
        };
        let description = if post.summary.trim().is_empty() {
            post.title.as_str()
        } else {
            post.summary.as_str()
        };
        let (media_url, media_bytes, media_mime) = resolve_rss_media(cfg, blog_root, post);

        xml.push_str("    <item>\n");
        write!(xml, "      <title>{}</title>\n", escape_xml(&post.title)).unwrap();
        write!(xml, "      <link>{link}</link>\n").unwrap();
        write!(xml, "      <guid isPermaLink=\"true\">{link}</guid>\n").unwrap();
        write!(xml, "      <pubDate>{pub_date}</pubDate>\n").unwrap();
        write!(
            xml,
            "      <description>{}</description>\n",
            escape_xml(description)
        )
        .unwrap();
        write!(xml, "      <dc:creator>{}</dc:creator>\n", escape_xml(author)).unwrap();

        let mut emitted_category = false;
        for tag in &post.tags {
            let trimmed = tag.trim();
            if !trimmed.is_empty() {
                write!(xml, "      <category>{}</category>\n", escape_xml(trimmed)).unwrap();
                emitted_category = true;
            }
        }
        if !emitted_category {
            xml.push_str("      <category>Blog</category>\n");
        }

        write!(
            xml,
            "      <enclosure url=\"{}\" length=\"{}\" type=\"{}\"/>\n",
            escape_xml(&media_url),
            media_bytes,
            escape_xml(media_mime)
        )
        .unwrap();
        write!(
            xml,
            "      <media:content url=\"{}\" medium=\"image\" type=\"{}\"/>\n",
            escape_xml(&media_url),
            escape_xml(media_mime)
        )
        .unwrap();

        let cdata_source = if let Some(html) = body_html {
            if html.len() <= MAX_RSS_ITEM_HTML_BYTES
                && content_bytes_used + html.len() <= MAX_RSS_TOTAL_CONTENT_BYTES
            {
                html.as_str()
            } else {
                ""
            }
        } else {
            ""
        };
        let fallback_html;
        let final_html = if !cdata_source.is_empty() {
            absolutize_rss_html(origin, cdata_source.to_string())
        } else {
            fallback_html = format!("<p>{}</p>", escape(description));
            fallback_html
        };
        let safe_cdata = strip_xml_illegal_c0(&final_html).replace("]]>", "]]]]><![CDATA[>");
        content_bytes_used += safe_cdata.len();
        write!(
            xml,
            "      <content:encoded><![CDATA[{safe_cdata}]]></content:encoded>\n"
        )
        .unwrap();
        xml.push_str("    </item>\n");
    }
    xml.push_str("  </channel>\n</rss>\n");
    xml
}

/// Single-pass, memory-bounded RSS 2.0 renderer reading each `.md` file at most once.
#[allow(dead_code)]
pub fn render_blog_rss_xml_from_fs(cfg: &BlogSiteConfig<'_>) -> String {
    render_blog_rss_xml_from_dir(cfg, &cfg.blog_root())
}

pub fn render_blog_rss_xml_from_dir(cfg: &BlogSiteConfig<'_>, root: &str) -> String {
    if let Some(manifest) = load_index_manifest(cfg, root) {
        let mut items = Vec::with_capacity(manifest.len().min(MAX_RSS_ITEMS));
        let mut content_bytes_used = 0usize;
        for post in manifest.into_iter().take(MAX_RSS_ITEMS) {
            let html = if content_bytes_used < MAX_RSS_TOTAL_CONTENT_BYTES {
                render_post_body_html_for_rss(cfg, root, &post.slug, &post.title).filter(|h| {
                    if h.len() <= MAX_RSS_ITEM_HTML_BYTES
                        && content_bytes_used + h.len() <= MAX_RSS_TOTAL_CONTENT_BYTES
                    {
                        content_bytes_used += h.len();
                        true
                    } else {
                        false
                    }
                })
            } else {
                None
            };
            items.push((post, html));
        }
        return render_rss_from_items(cfg, root, &items);
    }

    let Ok(entries) = fs::read_dir(root) else {
        return render_rss_from_items(cfg, root, &[]);
    };
    let mut top: Vec<(BlogPostMeta, String)> = Vec::new();
    let mut scanned = 0usize;
    let mut total_bytes_read = 0usize;
    for entry in entries.take(MAX_DIR_ENTRIES).flatten() {
        if scanned >= MAX_SCAN_POSTS || total_bytes_read >= MAX_SCAN_TOTAL_BYTES {
            break;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if is_forbidden_rel_path(&name) {
            continue;
        }
        let Some(slug) = name.strip_suffix(".md") else {
            continue;
        };
        if !is_valid_slug(slug) {
            continue;
        }
        let remaining = MAX_SCAN_TOTAL_BYTES.saturating_sub(total_bytes_read);
        let full = Path::new(root).join(&name);
        let Some(source) = read_bounded_string(&full, MAX_POST_BYTES.min(remaining)) else {
            continue;
        };
        total_bytes_read = total_bytes_read.saturating_add(source.len());
        scanned += 1;
        let (meta, body_clean) = parse_post_meta_and_body(cfg, slug, &source);
        top.push((meta, body_clean.to_string()));
        top.sort_by(|(a, _), (b, _)| b.date.cmp(&a.date).then_with(|| a.slug.cmp(&b.slug)));
        if top.len() > MAX_RSS_ITEMS {
            top.truncate(MAX_RSS_ITEMS);
        }
    }

    let origin = cfg.origin_trimmed();
    let mut items = Vec::with_capacity(top.len());
    let mut content_bytes_used = 0usize;
    for (meta, body) in top {
        let html = if content_bytes_used < MAX_RSS_TOTAL_CONTENT_BYTES {
            let (rendered, _) = render_blog_markdown(&body);
            let abs = absolutize_rss_html(origin, rendered);
            if abs.len() <= MAX_RSS_ITEM_HTML_BYTES
                && content_bytes_used + abs.len() <= MAX_RSS_TOTAL_CONTENT_BYTES
            {
                content_bytes_used += abs.len();
                Some(abs)
            } else {
                None
            }
        } else {
            None
        };
        items.push((meta, html));
    }
    render_rss_from_items(cfg, root, &items)
}

/// Renders the complete stylesheet for `/blog/blog.css`, combining the shared editorial
/// layout rules with the site's custom `BlogSiteConfig::theme_css`.
pub fn render_blog_stylesheet(cfg: &BlogSiteConfig<'_>) -> String {
    let mut css = String::with_capacity(BASE_BLOG_CSS.len() + cfg.theme_css.len() + 4);
    css.push_str(BASE_BLOG_CSS);
    if !cfg.theme_css.is_empty() {
        css.push('\n');
        css.push_str(cfg.theme_css);
        css.push('\n');
    }
    css
}

/// Progressive enhancement script served at `/blog/blog.js` (strict-CSP external script;
/// the entire blog renders and navigates cleanly without JavaScript).
pub fn render_blog_script() -> &'static str {
    BLOG_CLIENT_JS
}

const BASE_BLOG_CSS: &str = r#":root {
  --blog-bg: #ffffff;
  --blog-ink: #17243b;
  --blog-body: #2d3748;
  --blog-muted: #5c6574;
  --blog-accent: #3568cb;
  --blog-accent-hover: #17243b;
  --blog-line: #e3e7ed;
  --blog-tint: #f2f6fc;
  --blog-surface: #ffffff;
  --blog-code-bg: #141923;
  --blog-code-border: #242d3d;
  --blog-code-ink: #edf2f7;
  --blog-font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Arial, Helvetica, sans-serif;
  --blog-font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

*, *::before, *::after { box-sizing: border-box; }
html { height: 100%; scroll-behavior: smooth; }
@media (prefers-reduced-motion: reduce) { html { scroll-behavior: auto; } }

body.blog-reader {
  margin: 0;
  min-height: 100vh;
  min-height: 100dvh;
  display: flex;
  flex-direction: column;
  background: var(--blog-bg);
  color: var(--blog-ink);
  font-family: var(--blog-font-sans);
  -webkit-font-smoothing: antialiased;
}

body.blog-reader > main {
  flex: 1 0 auto;
  width: 100%;
}

body.blog-reader > footer {
  margin-top: auto;
  flex-shrink: 0;
}

.blog-reader a {
  color: var(--blog-accent);
  text-underline-offset: 0.25em;
}
.blog-reader a:hover { color: var(--blog-accent-hover); }
.blog-reader :focus-visible {
  outline: 2px solid var(--blog-accent);
  outline-offset: 3px;
  border-radius: 2px;
}

.blog-skip {
  position: fixed;
  left: 12px;
  top: -150px;
  background: var(--blog-ink);
  color: #ffffff;
  padding: 10px 16px;
  border-radius: 6px;
  z-index: 120;
  text-decoration: none;
  font-size: 14px;
  font-weight: 500;
}
.blog-skip:focus { top: 12px; color: #ffffff; }

.blog-progress {
  position: sticky;
  top: 0;
  z-index: 40;
  height: 2px;
  background: var(--blog-accent);
  transform-origin: left;
  transform: scaleX(0);
}

.blog-measure {
  width: min(1120px, calc(100% - 96px));
  margin-inline: auto;
}

.blog-mast {
  background: var(--blog-tint);
  border-bottom: 1px solid var(--blog-line);
}
.blog-mast .blog-measure {
  padding-block: clamp(36px, 4.5vw, 56px);
}

.blog-identity {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px 14px;
  margin-bottom: 14px;
  font-size: 13.5px;
  line-height: 1.4;
}
.blog-identity strong {
  color: var(--blog-ink);
  font-family: var(--blog-font-mono);
  font-size: 12.5px;
  font-weight: 600;
  letter-spacing: 0.02em;
  text-transform: uppercase;
}
.blog-category {
  color: var(--blog-muted);
  font-size: 13.5px;
}
.blog-date-pill {
  padding: 2px 9px;
  border-radius: 4px;
  background: var(--blog-surface);
  color: var(--blog-ink);
  border: 1px solid var(--blog-line);
  font-size: 12px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}

.blog-mast h1 {
  margin: 0;
  color: var(--blog-ink);
  max-width: 24ch;
  font-size: clamp(30px, 3.8vw, 46px);
  font-weight: 600;
  line-height: 1.12;
  letter-spacing: -0.035em;
  overflow-wrap: anywhere;
}

.blog-layout {
  display: grid;
  grid-template-columns: 236px minmax(0, 1fr);
  gap: clamp(32px, 5vw, 64px);
  align-items: start;
  padding-block: 44px 80px;
}

.blog-aside {
  position: sticky;
  top: 28px;
  max-height: calc(100vh - 56px);
  overflow-y: auto;
  padding: 0 4px 12px 0;
  scrollbar-width: thin;
}

.blog-aside .blog-toc,
.blog-aside .blog-guide-nav {
  margin-bottom: 22px;
  padding-bottom: 18px;
  border-bottom: 1px solid var(--blog-line);
}

.blog-aside summary {
  color: var(--blog-ink);
  letter-spacing: 0.05em;
  text-transform: uppercase;
  font-size: 11.5px;
  font-weight: 700;
  cursor: pointer;
}
.blog-aside .blog-toc summary {
  text-transform: none;
  letter-spacing: -0.015em;
  font-size: 13.5px;
  line-height: 1.35;
}
.blog-aside summary::marker { color: var(--blog-muted); }

.blog-aside nav {
  display: grid;
  margin-top: 12px;
}
.blog-aside a {
  text-decoration: none;
  font-size: 13.5px;
  line-height: 1.45;
  overflow-wrap: anywhere;
}
.blog-aside nav a {
  border-left: 2px solid var(--blog-line);
  padding: 6px 10px 6px 14px;
  color: var(--blog-muted);
}
.blog-aside nav a.toc-sub {
  padding-left: 24px;
  font-size: 12.5px;
}
.blog-aside nav a:hover,
.blog-aside nav a[aria-current] {
  color: var(--blog-ink);
  border-color: var(--blog-accent);
  text-decoration: none;
}
.blog-aside nav a[aria-current] {
  font-weight: 600;
  background: var(--blog-tint);
}

.blog-back {
  display: block;
  width: fit-content;
  margin-top: 18px;
  font-size: 13.5px;
  font-weight: 600;
  color: var(--blog-muted);
}
.blog-back:hover { color: var(--blog-ink); }
.blog-back.blog-rss-link {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.blog-article {
  font-size: 16.5px;
  line-height: 1.75;
  color: var(--blog-body);
  overflow-wrap: anywhere;
  min-width: 0;
  max-width: 72ch;
}
.blog-article :is(h2, h3, h4, h5, h6) {
  scroll-margin-top: 28px;
  font-weight: 600;
  color: var(--blog-ink);
  margin: 1.75em 0 0.55em;
  line-height: 1.25;
  letter-spacing: -0.025em;
}
.blog-article h2 { font-size: clamp(23px, 2.2vw, 29px); }
.blog-article h3 { font-size: 20px; }
.blog-article h4 { font-size: 17px; }
.blog-article > :first-child { margin-top: 0; }

.blog-article .anchor {
  font: 500 0.78em var(--blog-font-mono);
  text-decoration: none;
  color: var(--blog-muted);
  margin-left: 0.35em;
  opacity: 0;
}
.blog-article :is(h2, h3, h4, h5, h6):is(:hover, :target) .anchor,
.blog-article .anchor:focus { opacity: 1; }

.blog-article p { margin: 0.75em 0 1.2em; }
.blog-article strong { color: var(--blog-ink); font-weight: 600; }
.blog-article :is(ul, ol) { padding-left: 1.45em; }
.blog-article li { margin: 0.42em 0; }
.blog-article li::marker { color: var(--blog-muted); font-weight: 600; }

.blog-article blockquote {
  margin: 1.4em 0;
  padding: 0.6em 1.25em;
  border-left: 3px solid var(--blog-accent);
  background: var(--blog-tint);
  border-radius: 0 8px 8px 0;
  color: var(--blog-ink);
}
.blog-article hr {
  border: 0;
  border-top: 1px solid var(--blog-line);
  margin-block: 2em;
}

.blog-article :not(pre) > code {
  font-family: var(--blog-font-mono);
  padding: 0.14em 0.38em;
  background: var(--blog-tint);
  border: 1px solid var(--blog-line);
  border-radius: 4px;
  color: var(--blog-ink);
  font-size: 0.87em;
}

.blog-article pre,
.blog-listing {
  margin: 1.45em 0;
  background: var(--blog-code-bg);
  color: var(--blog-code-ink);
  border-radius: 10px;
  border: 1px solid var(--blog-code-border);
}
.blog-article pre {
  overflow: auto;
  padding: 18px 20px;
  line-height: 1.6;
  tab-size: 4;
  font-family: var(--blog-font-mono);
  font-size: 14px;
}
.blog-listing pre { margin: 0; border: 0; }

.blog-tools {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid var(--blog-code-border);
  padding: 8px 16px;
  color: #9aa7b8;
  font: 12px var(--blog-font-mono);
}
.blog-tools button {
  color: #f4f7fb;
  background: #232c3b;
  border: 1px solid #354258;
  border-radius: 6px;
  font: 500 12px var(--blog-font-sans);
  padding: 4px 10px;
  cursor: pointer;
}
.blog-tools button:hover { background: #2d384c; }

.blog-article pre code .tok-kw { color: #93c5fd; font-weight: 550; }
.blog-article pre code .tok-ty { color: #7dd3fc; }
.blog-article pre code .tok-fn { color: #fde047; }
.blog-article pre code .tok-str { color: #86efac; }
.blog-article pre code .tok-num { color: #fdba74; }
.blog-article pre code .tok-com { color: #9ca3af; font-style: italic; }
.blog-article pre code .tok-key { color: #a5b4fc; }
.blog-article pre code .tok-builtin { color: #f9a8d4; }

.table-scroll {
  overflow-x: auto;
  margin: 1.4em 0 1.85em;
  border-radius: 10px;
  border: 1px solid var(--blog-line);
}
.blog-article table {
  width: 100%;
  border-collapse: collapse;
  line-height: 1.55;
  font-size: 14.5px;
}
.blog-article :is(th, td) {
  padding: 12px 15px;
  text-align: left;
  vertical-align: top;
}
.blog-article th {
  background: var(--blog-tint);
  color: var(--blog-ink);
  font-weight: 600;
  font-size: 12.5px;
  text-transform: uppercase;
  letter-spacing: 0.03em;
}
.blog-article td { border-top: 1px solid var(--blog-line); }

.math-display {
  display: block;
  overflow-x: auto;
  padding: 0.75rem 1rem;
  margin: 1rem 0;
  text-align: center;
}
.math-inline { display: inline-block; vertical-align: baseline; }
math { font-size: 1.02em; }

.blog-figure { margin: 1.6em 0; }
.blog-figure img {
  display: block;
  max-width: 100%;
  height: auto;
  border-radius: 10px;
  border: 1px solid var(--blog-line);
  background: var(--blog-tint);
}
.blog-figure figcaption {
  margin-top: 8px;
  font-size: 13px;
  color: var(--blog-muted);
  line-height: 1.45;
}

.blog-index-list { display: grid; gap: 22px; }
.blog-list-item {
  padding: 24px 26px;
  border: 1px solid var(--blog-line);
  border-radius: 12px;
  background: var(--blog-surface);
  transition: border-color 150ms ease, background-color 150ms ease;
}
.blog-list-item:hover {
  border-color: var(--blog-accent);
  background: var(--blog-tint);
}
.blog-list-item h2 {
  margin: 8px 0 10px;
  font-size: clamp(20px, 2vw, 25px);
  line-height: 1.25;
}
.blog-list-item h2 a { color: var(--blog-ink); text-decoration: none; }
.blog-list-item h2 a:hover { color: var(--blog-accent); text-decoration: underline; }
.blog-list-item p { margin: 0 0 14px; color: var(--blog-muted); font-size: 15.5px; line-height: 1.65; }
.blog-item-meta {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--blog-muted);
  font-variant-numeric: tabular-nums;
}

.blog-tags,
.blog-post-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 14px;
}
.blog-post-tags { margin-bottom: 24px; }
.blog-tag {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 4px;
  background: var(--blog-tint);
  border: 1px solid var(--blog-line);
  color: var(--blog-muted);
  font-size: 11.5px;
  font-weight: 600;
}
.blog-read-more { font-size: 14px; font-weight: 600; text-decoration: none; }
.blog-read-more:hover { text-decoration: underline; }

.blog-empty {
  padding: 28px;
  border: 1px dashed var(--blog-line);
  border-radius: 12px;
  background: var(--blog-tint);
  color: var(--blog-muted);
}

.blog-contact-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 12px;
  margin: 0 2px;
  border-radius: 999px;
  border: 1px solid var(--blog-line);
  background: var(--blog-tint);
  color: var(--blog-accent);
  font: inherit;
  font-size: 0.92em;
  font-weight: 600;
  line-height: 1.4;
  cursor: pointer;
  transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
}
.blog-contact-btn:hover {
  background: var(--blog-accent);
  border-color: var(--blog-accent);
  color: #ffffff;
}

@media (max-width: 860px) {
  .blog-layout { display: block; padding-top: 24px; }
  .blog-aside { position: static; max-height: none; padding: 0 0 22px; }
  .blog-aside details {
    background: var(--blog-tint);
    padding: 14px 16px;
    border-radius: 10px;
    border: 1px solid var(--blog-line);
  }
  .blog-article { font-size: 16px; }
}
@media (max-width: 767px) {
  .blog-measure { width: calc(100% - 40px); }
}
@media print {
  .blog-progress, .blog-aside, .blog-tools, .blog-article .anchor { display: none; }
  .blog-layout { display: block; padding: 0; }
}
"#;

const BLOG_CLIENT_JS: &str = r#"(() => {
  const menus = [...document.querySelectorAll(".blog-aside details")];
  const compact = matchMedia("(max-width: 860px)");
  for (const menu of menus) {
    menu.open = !compact.matches;
    compact.addEventListener("change", () => { menu.open = !compact.matches; });
    menu.addEventListener("click", (event) => {
      if (compact.matches && event.target.closest("a")) menu.open = false;
    });
  }

  const tocLinks = [...document.querySelectorAll(".blog-toc nav a")];
  const headings = tocLinks.map((a) => document.getElementById(decodeURIComponent(a.hash.slice(1))));
  const bar = document.querySelector(".blog-progress");
  let current = null;
  let pending = false;

  function update() {
    pending = false;
    const max = document.documentElement.scrollHeight - innerHeight;
    const fraction = max > 0 ? Math.min(1, Math.max(0, scrollY / max)) : 0;
    if (bar) bar.style.transform = "scaleX(" + fraction + ")";
    let i = headings.length - 1;
    if (fraction < 0.999) {
      while (i > 0 && (!headings[i] || headings[i].getBoundingClientRect().top > 115)) i--;
    }
    if (tocLinks[i] !== current) {
      current?.removeAttribute("aria-current");
      current = tocLinks[i];
      current?.setAttribute("aria-current", "location");
    }
  }

  function schedule() {
    if (!pending) {
      pending = true;
      requestAnimationFrame(update);
    }
  }
  addEventListener("scroll", schedule, { passive: true });
  addEventListener("resize", schedule);

  for (const code of document.querySelectorAll(".blog-article pre > code")) {
    const pre = code.parentElement;
    const listing = document.createElement("div");
    listing.className = "blog-listing";
    const tools = document.createElement("div");
    tools.className = "blog-tools";
    const text = code.textContent.replace(/\n$/, "");
    tools.textContent = code.className.replace(/^language-/, "") || "code";
    const copy = document.createElement("button");
    copy.type = "button";
    copy.textContent = "Copy";
    copy.setAttribute("aria-live", "polite");
    let timer;
    copy.addEventListener("click", async () => {
      clearTimeout(timer);
      try {
        await navigator.clipboard.writeText(text);
        copy.textContent = "Copied";
      } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        getSelection().removeAllRanges();
        getSelection().addRange(range);
        copy.textContent = "Selected";
      }
      timer = setTimeout(() => { copy.textContent = "Copy"; }, 2200);
    });
    tools.append(copy);
    pre.before(listing);
    listing.append(tools, pre);
  }
  update();

  if (!window.__grexieBlogContactWired) {
    window.__grexieBlogContactWired = true;
    document.addEventListener("click", (event) => {
      const trigger = event.target && typeof event.target.closest === "function"
        ? event.target.closest('[data-grexie-support-action="new-chat"]')
        : null;
      if (!trigger) return;
      if (typeof event.preventDefault === "function") event.preventDefault();
      const api = window.GrexieSupport;
      if (api && typeof api.newChat === "function") {
        api.newChat();
      } else if (api && typeof api.openNewChat === "function") {
        api.openNewChat();
      } else if (api && typeof api.open === "function") {
        api.open();
      } else {
        window.open("https://hello.grexie.com/", "_blank", "noopener,noreferrer");
      }
    });
  }
})();
"#;

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CFG: BlogSiteConfig<'static> = BlogSiteConfig {
        site_name: "Grexie",
        blog_title: "Grexie Blog",
        blog_description: "Engineering updates and product announcements from Grexie.",
        origin: "https://grexie.com",
        default_author: "Grexie Team",
        default_image_path: "/brands/grexie.png",
        default_image_mime: "image/png",
        default_image_bytes: 11_787,
        blog_dir_env_var: "GREXIE_BLOG_DIR",
        theme_css: ":root { --blog-accent: #3568cb; }",
        nav_html: "<header><a href=\"/\">Grexie</a></header>",
        footer_html: "<footer><a href=\"/blog/rss.xml\">RSS</a></footer>",
        head_extra_html: "",
    };

    /// Lightweight strict XML 1.0 well-formedness verifier for RSS & Sitemap tests.
    fn assert_well_formed_xml(xml: &str) {
        assert!(
            xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"),
            "missing XML declaration"
        );
        assert!(
            !xml.bytes()
                .any(|b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')),
            "XML contains illegal C0 control byte"
        );
        let bytes = xml.as_bytes();
        let mut i = xml.find("?>").expect("xml decl close") + 2;
        let mut stack: Vec<String> = Vec::new();
        while i < bytes.len() {
            if xml[i..].starts_with("<![CDATA[") {
                let end = xml[i + 9..]
                    .find("]]>")
                    .expect("unterminated CDATA section");
                i += 9 + end + 3;
                continue;
            }
            if xml[i..].starts_with("<!--") {
                let end = xml[i + 4..].find("-->").expect("unterminated XML comment");
                i += 4 + end + 3;
                continue;
            }
            if bytes[i] == b'<' {
                let rel_end = xml[i..].find('>').expect("unterminated XML tag");
                let raw_tag = &xml[i + 1..i + rel_end];
                assert!(!raw_tag.is_empty(), "empty XML tag");
                if let Some(close_name) = raw_tag.strip_prefix('/') {
                    let expected = stack.pop().expect("unexpected closing tag");
                    assert_eq!(
                        expected,
                        close_name.trim(),
                        "mismatched closing tag </{close_name}>, expected </{expected}>"
                    );
                } else {
                    let self_closing = raw_tag.ends_with('/');
                    let inner = raw_tag.trim_end_matches('/').trim();
                    let name = inner
                        .split(|c: char| c.is_ascii_whitespace())
                        .next()
                        .expect("tag name");
                    assert!(!name.is_empty());
                    // Verify quoted attribute values have no bare `<` or unescaped `&`
                    let attr_part = &inner[name.len()..];
                    let mut in_quote: Option<u8> = None;
                    for ab in attr_part.bytes() {
                        match in_quote {
                            Some(q) if ab == q => in_quote = None,
                            Some(_) => assert_ne!(ab, b'<', "raw < inside XML attribute"),
                            None if ab == b'"' || ab == b'\'' => in_quote = Some(ab),
                            None => {}
                        }
                    }
                    assert!(in_quote.is_none(), "unclosed attribute quote in <{raw_tag}>");
                    if !self_closing {
                        stack.push(name.to_string());
                    }
                }
                i += rel_end + 1;
            } else {
                // Verify text nodes contain no bare `&` outside valid XML entities
                if bytes[i] == b'&' {
                    let tail = &xml[i + 1..];
                    let valid = tail.starts_with("amp;")
                        || tail.starts_with("lt;")
                        || tail.starts_with("gt;")
                        || tail.starts_with("quot;")
                        || tail.starts_with("apos;")
                        || tail.starts_with("#39;")
                        || tail.starts_with("#x");
                    assert!(valid, "unescaped & in XML text near: {}", &xml[i..(i + 24).min(xml.len())]);
                }
                let ch = xml[i..].chars().next().unwrap();
                i += ch.len_utf8();
            }
        }
        assert!(stack.is_empty(), "unclosed XML tags remain: {stack:?}");
    }

    #[test]
    fn private_and_draft_paths_are_rejected() {
        for bad in [
            "README.txt",
            "readme.txt",
            "Readme.TXT",
            "index.json",
            "INDEX.JSON",
            ".draft.md",
            ".DS_Store",
            "images/.hidden.png",
            ".hidden/pic.png",
            "../secret.png",
            "images/../secret.png",
            "a\\b.png",
            "/leading.png",
            "trailing/",
            "",
        ] {
            assert!(
                is_forbidden_rel_path(bad),
                "expected `{bad}` to be forbidden"
            );
        }
        assert!(!is_forbidden_rel_path("images/post-one/hero.png"));
        assert!(!is_forbidden_rel_path("welcome.md"));

        assert!(!is_valid_slug(".draft"));
        assert!(!is_valid_slug("README"));
        assert!(!is_valid_slug("README.txt"));
        assert!(!is_valid_slug("index"));
        assert!(!is_valid_slug("index.json"));
        assert!(!is_valid_slug("post.md"));
        assert!(!is_valid_slug("a/b"));
        assert!(is_valid_slug("welcome-to-the-grexie-blog"));
    }

    #[test]
    fn posts_sort_newest_first_with_slug_tie_break_and_exclude_private_files() {
        let dir = std::env::temp_dir().join(format!("grexie_blog_sort_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join("README.txt"), "internal guide").unwrap();
        fs::write(dir.join(".draft.md"), "---\ntitle: Secret Draft\ndate: 2027-01-01\n---\nHidden\n").unwrap();
        fs::write(dir.join(".DS_Store"), b"\x00\x01\x02").unwrap();
        fs::write(
            dir.join("zebra-post.md"),
            "---\ntitle: Zebra\ndate: 2026-06-15\nsummary: Zebra summary.\n---\nBody.\n",
        )
        .unwrap();
        fs::write(
            dir.join("alpha-post.md"),
            "---\ntitle: Alpha\ndate: 2026-06-15\nsummary: Alpha summary.\n---\nBody.\n",
        )
        .unwrap();
        fs::write(
            dir.join("newest-post.md"),
            "---\ntitle: Newest\ndate: 2026-07-01\ntags:\n  - engineering\n  - solid\n---\n\n# Newest\n\nThis is an introductory paragraph with enough words for an automatic excerpt.\n",
        )
        .unwrap();
        // Malformed binary garbage pretending to be .md must not crash listing
        fs::write(dir.join("corrupt-post.md"), [0xff, 0xfe, 0x00, 0x80]).unwrap();

        let posts = list_posts_from_dir(&TEST_CFG, dir.to_str().unwrap());
        let slugs: Vec<&str> = posts.iter().map(|p| p.slug.as_str()).collect();
        assert_eq!(slugs, vec!["newest-post", "alpha-post", "zebra-post"]);
        assert_eq!(posts[0].author, "Grexie Team");
        assert_eq!(posts[0].tags, vec!["engineering", "solid"]);
        assert!(posts[0].summary.contains("introductory paragraph"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn raw_html_xss_escaped_and_markdown_features_rendered() {
        let md = r#"
<script>alert(1)</script>
<math/onclick=alert(1)>x</math>

## Overview

Inline math $a < b$ and display math:

$$x^2 + y^2 = z^2$$

```rust
pub fn greet() {
    let html = "<script>bad</script>";
}
```

![Architecture diagram](images/demo/arch.png "Independent S3 blog architecture")

| Site | Bucket |
| --- | --- |
| Grexie | Private |

- [x] Done task
- ~~Old approach~~
"#;
        let (html, toc) = render_blog_markdown(md);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<math/onclick"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("<math"));
        assert!(html.contains("tok-kw"));
        assert!(html.contains(r#"<figure class="blog-figure"><img src="/blog/images/demo/arch.png" alt="Architecture diagram" loading="lazy" decoding="async"><figcaption>Independent S3 blog architecture</figcaption></figure>"#));
        assert!(html.contains("<div class=\"table-scroll\""));
        assert!(html.contains("<del>Old approach</del>"));
        assert!(html.contains("type=\"checkbox\""));
        assert!(toc.contains(r##"href="#overview""##));
    }

    #[test]
    fn rss_2_0_metadata_is_complete_and_well_formed() {
        let dir = std::env::temp_dir().join(format!("grexie_blog_rss_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("images/with-cover")).unwrap();

        let cover_bytes = vec![0x89u8, b'P', b'N', b'G', 0, 1, 2, 3, 4, 5, 6, 7];
        fs::write(dir.join("images/with-cover/hero.png"), &cover_bytes).unwrap();
        fs::write(dir.join("README.txt"), "private readme").unwrap();
        fs::write(dir.join(".secret-draft.md"), "---\ntitle: Draft\ndate: 2027-01-01\n---\nHidden\n").unwrap();

        fs::write(
            dir.join("with-cover.md"),
            "---\ntitle: Cover Post & Launch\ndate: 2026-08-10\nsummary: Post with custom cover image & tags.\nauthor: Alice Smith\ntags: Solid, Architecture\nimage: images/with-cover/hero.png\n---\n\nSee [home](/) and ![hero](images/with-cover/hero.png \"Hero\") and `href=\"/literal\"` and ]]> end.\n",
        )
        .unwrap();

        fs::write(
            dir.join("untagged-default.md"),
            "---\ntitle: Untagged Post\ndate: 2026-08-05\n---\n\nThis post has no explicit tags or cover image, so defaults must apply cleanly.\n",
        )
        .unwrap();

        let rss = render_blog_rss_xml_from_dir(&TEST_CFG, dir.to_str().unwrap());
        assert_well_formed_xml(&rss);

        // Channel metadata & namespaces
        assert!(rss.contains(r#"xmlns:atom="http://www.w3.org/2005/Atom""#));
        assert!(rss.contains(r#"xmlns:content="http://purl.org/rss/1.0/modules/content/""#));
        assert!(rss.contains(r#"xmlns:dc="http://purl.org/dc/elements/1.1/""#));
        assert!(rss.contains(r#"xmlns:media="http://search.yahoo.com/mrss/""#));
        assert!(rss.contains("<language>en-gb</language>"));
        assert!(rss.contains("<lastBuildDate>Mon, 10 Aug 2026 00:00:00 +0000</lastBuildDate>"));
        assert!(rss.contains(r#"<atom:link href="https://grexie.com/blog/rss.xml" rel="self" type="application/rss+xml"/>"#));

        // Private / draft exclusion
        assert!(!rss.contains("secret-draft"));
        assert!(!rss.contains("README"));

        // Ordering: newest first
        let idx_cover = rss.find("with-cover").unwrap();
        let idx_untagged = rss.find("untagged-default").unwrap();
        assert!(idx_cover < idx_untagged, "RSS items must be ordered newest-first");

        // Post with custom cover image uses local file byte length & MIME
        assert!(rss.contains("<title>Cover Post &amp; Launch</title>"));
        assert!(rss.contains("<guid isPermaLink=\"true\">https://grexie.com/blog/with-cover/</guid>"));
        assert!(rss.contains("<pubDate>Mon, 10 Aug 2026 00:00:00 +0000</pubDate>"));
        assert!(rss.contains("<dc:creator>Alice Smith</dc:creator>"));
        assert!(rss.contains("<category>Solid</category>"));
        assert!(rss.contains("<category>Architecture</category>"));
        assert!(rss.contains(&format!(
            r#"<enclosure url="https://grexie.com/blog/images/with-cover/hero.png" length="{}" type="image/png"/>"#,
            cover_bytes.len()
        )));
        assert!(rss.contains(
            r#"<media:content url="https://grexie.com/blog/images/with-cover/hero.png" medium="image" type="image/png"/>"#
        ));

        // Absolutized links/images in CDATA, literal code untouched
        assert!(rss.contains(r#"href="https://grexie.com/""#));
        assert!(rss.contains(r#"src="https://grexie.com/blog/images/with-cover/hero.png""#));
        assert!(rss.contains(r#"<code>href=&quot;/literal&quot;</code>"#) || rss.contains(r#"<code>href="/literal"</code>"#));

        // Direct CDATA `]]>` escaping and C0 stripping check
        let cdata_edge = render_rss_from_items(
            &TEST_CFG,
            dir.to_str().unwrap(),
            &[(
                BlogPostMeta {
                    slug: "cdata-edge".into(),
                    title: "Edge\x00Title".into(),
                    date: "2026-08-01".into(),
                    summary: "Sum\x07mary".into(),
                    author: "Grexie Team".into(),
                    tags: vec![],
                    image: None,
                    reading_minutes: 1,
                },
                Some("<p>Raw ]]> marker\x00 and <a href=\"/blog/\">Blog</a></p>".into()),
            )],
        );
        assert_well_formed_xml(&cdata_edge);
        assert!(cdata_edge.contains("]]]]><![CDATA[>"));
        assert!(cdata_edge.contains(r#"href="https://grexie.com/blog/""#));

        // Untagged post without cover uses default category `Blog`, default author, and site default image
        assert!(rss.contains("<category>Blog</category>"));
        assert!(rss.contains("<dc:creator>Grexie Team</dc:creator>"));
        assert!(rss.contains(
            r#"<enclosure url="https://grexie.com/brands/grexie.png" length="11787" type="image/png"/>"#
        ));
        assert!(rss.contains(
            r#"<media:content url="https://grexie.com/brands/grexie.png" medium="image" type="image/png"/>"#
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sitemap_merges_static_blog_index_and_posts_with_lastmod() {
        let posts = vec![
            BlogPostMeta {
                slug: "second".into(),
                title: "Second".into(),
                date: "2026-09-02".into(),
                summary: "S".into(),
                author: "Grexie Team".into(),
                tags: vec![],
                image: None,
                reading_minutes: 2,
            },
            BlogPostMeta {
                slug: "first".into(),
                title: "First".into(),
                date: "2026-08-01".into(),
                summary: "F".into(),
                author: "Grexie Team".into(),
                tags: vec![],
                image: None,
                reading_minutes: 1,
            },
        ];
        let xml = render_sitemap_xml(&TEST_CFG, &["/"], &posts);
        assert_well_formed_xml(&xml);
        assert!(xml.contains("<loc>https://grexie.com/</loc>"));
        assert!(xml.contains("<loc>https://grexie.com/blog/</loc><lastmod>2026-09-02</lastmod>"));
        assert!(xml.contains("<loc>https://grexie.com/blog/second/</loc><lastmod>2026-09-02</lastmod>"));
        assert!(xml.contains("<loc>https://grexie.com/blog/first/</loc><lastmod>2026-08-01</lastmod>"));
    }

    #[test]
    fn missing_blog_dir_and_malformed_index_degrade_gracefully() {
        let missing = "/tmp/grexie_blog_nonexistent_dir_xyz_999999";
        let posts = list_posts_from_dir(&TEST_CFG, missing);
        assert!(posts.is_empty());

        let index_html = render_blog_index_html(&TEST_CFG, &posts);
        assert!(index_html.contains("No blog posts have been published yet"));
        assert!(index_html.contains(r#"lang="en-GB""#));
        assert!(index_html.contains(r#"href="https://grexie.com/blog/rss.xml""#));

        let rss = render_blog_rss_xml_from_dir(&TEST_CFG, missing);
        assert_well_formed_xml(&rss);
        assert!(rss.contains("<language>en-gb</language>"));
        assert!(rss.contains("<lastBuildDate>"));
        assert_eq!(rss.matches("<item>").count(), 0);

        let sitemap = render_sitemap_xml(&TEST_CFG, &["/"], &posts);
        assert_well_formed_xml(&sitemap);
        assert!(sitemap.contains("<loc>https://grexie.com/blog/</loc>"));

        // Corrupt index.json falls back cleanly to directory scan
        let dir = std::env::temp_dir().join(format!("grexie_blog_corrupt_idx_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("index.json"), "{ not valid json [[[").unwrap();
        fs::write(
            dir.join("fallback-post.md"),
            "---\ntitle: Fallback Works\ndate: 2026-05-01\n---\nFallback paragraph content.\n",
        )
        .unwrap();
        let fallback_posts = list_posts_from_dir(&TEST_CFG, dir.to_str().unwrap());
        assert_eq!(fallback_posts.len(), 1);
        assert_eq!(fallback_posts[0].slug, "fallback-post");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn site_config_reuse_for_another_brand_has_zero_grexie_leakage() {
        let solid_cfg = BlogSiteConfig {
            site_name: "Solid",
            blog_title: "Solid Blog",
            blog_description: "Portable WASI Preview 2 engineering notes from Solid.",
            origin: "https://solid.grexie.com",
            default_author: "Solid Team",
            default_image_path: "/og-image.png",
            default_image_mime: "image/png",
            default_image_bytes: 24_576,
            blog_dir_env_var: "SOLID_BLOG_DIR",
            theme_css: ":root { --blog-accent: #0071e3; }",
            nav_html: "<header><a href=\"/\">Solid</a></header>",
            footer_html: "<footer>Solid Footer</footer>",
            head_extra_html: "",
        };
        let html = render_blog_index_html(&solid_cfg, &[]);
        assert!(html.contains("Solid Blog"));
        assert!(html.contains("https://solid.grexie.com/blog/rss.xml"));
        assert!(html.contains("https://solid.grexie.com/og-image.png"));
        assert!(!html.contains("Grexie Team"));

        let rss = render_rss_from_items(
            &solid_cfg,
            "/nonexistent",
            &[(
                BlogPostMeta {
                    slug: "hello-solid".into(),
                    title: "Hello Solid".into(),
                    date: "2026-09-01".into(),
                    summary: "Introducing Solid.".into(),
                    author: String::new(),
                    tags: vec![],
                    image: None,
                    reading_minutes: 3,
                },
                Some("<p>See <a href=\"/runtime/\">Runtime</a>.</p>".into()),
            )],
        );
        assert_well_formed_xml(&rss);
        assert!(rss.contains("<dc:creator>Solid Team</dc:creator>"));
        assert!(rss.contains(r#"<enclosure url="https://solid.grexie.com/og-image.png" length="24576" type="image/png"/>"#));
        assert!(rss.contains(r#"href="https://solid.grexie.com/runtime/""#));
    }

    #[test]
    fn index_manifest_fast_path_reading_time_and_date_validation() {
        let dir = std::env::temp_dir().join(format!("grexie_blog_manifest_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let manifest = r#"[
          {"slug":"older","title":"Older","date":"2026-03-01","summary":"Old","author":"Alice","tags":["a"],"reading_minutes":2},
          {"slug":"newer","title":"Newer","date":"2026-04-01","summary":"New","tags":[],"image":"images/newer/cover.webp","reading_minutes":5}
        ]"#;
        fs::write(dir.join("index.json"), manifest).unwrap();
        let posts = list_posts_from_dir(&TEST_CFG, dir.to_str().unwrap());
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[0].slug, "newer");
        assert_eq!(posts[0].author, "Grexie Team");
        assert_eq!(posts[0].image.as_deref(), Some("/blog/images/newer/cover.webp"));
        assert_eq!(posts[0].reading_minutes, 5);
        assert_eq!(posts[1].slug, "older");
        assert_eq!(posts[1].author, "Alice");

        // Reading time calculation
        assert_eq!(estimate_reading_minutes("short post"), 1);
        assert_eq!(estimate_reading_minutes(&"word ".repeat(660)), 3);

        // Strict calendar date validation for RFC 822 / sitemap
        assert!(format_rfc2822_date("2026-02-28").is_some());
        assert!(format_rfc2822_date("2024-02-29").is_some()); // leap year
        assert!(format_rfc2822_date("2026-02-29").is_none()); // non-leap year
        assert!(format_rfc2822_date("2026-02-30").is_none());
        assert!(format_rfc2822_date("2026-13-01").is_none());

        // Oversized image (> 8 MiB) must be rejected safely
        let huge = dir.join("huge.png");
        fs::write(&huge, vec![0u8; MAX_IMAGE_BYTES + 1]).unwrap();
        assert!(read_blog_image_from_dir(dir.to_str().unwrap(), "huge.png").is_none());

        // Stylesheet combines base editorial CSS + site theme CSS
        let css = render_blog_stylesheet(&TEST_CFG);
        assert!(css.contains(".blog-layout"));
        assert!(css.contains("--blog-accent: #3568cb"));
        assert!(render_blog_script().contains("blog-tools"));

        let _ = fs::remove_dir_all(&dir);
    }
}
