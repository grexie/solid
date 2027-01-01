//! Solid Website, Quickstart, Documentation & Blog Server (`wasi:http/incoming-handler`).
//!
//! Serves:
//! - Solid Hosted landing page, `/quickstart` (plus downloadable files & zips), `/runtime/`,
//!   `/console/`, `/langs/<slug>` (HTML + `?raw=1` Markdown), `/downloads/*`, `/plugins/*`,
//!   Agent Skills (`/skill/SKILL.md`, `/skill/hosted/SKILL.md`, `/llms.txt`), and WIT specs
//!   directly from `/public` with streaming O(1) memory I/O.
//! - Live S3-backed Solid Blog mounted read-only at `/blog` (`solid-storage` VFS) using the
//!   shared pure-Rust blog engine (`blog.rs` + `reader.rs`), with RSS 2.0 (`/blog/rss.xml`),
//!   dynamic `/sitemap.xml`, `/robots.txt`, strict draft/dotfile/raw-Markdown filtering,
//!   SVG sandbox CSP, and home-page recent posts injection (`<!-- BLOG_RECENT_POSTS -->`).

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

mod blog;
mod reader;

use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
};

const MAX_INDEX_HTML_BYTES: usize = 2 * 1024 * 1024;

const BLOG_CSP: &str = "default-src 'self'; img-src 'self' data: https:; style-src 'self' https://hello.grexie.com; script-src 'self' https://p.grexie.com https://hello.grexie.com; connect-src 'self' https://p.grexie.com https://hello.grexie.com wss://hello.grexie.com; font-src 'self'; object-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";

const SVG_SANDBOX_CSP: &str = "default-src 'none'; sandbox";

const ROBOTS_TXT: &[u8] =
    b"User-agent: *\nAllow: /\n\nSitemap: https://solid.grexie.com/sitemap.xml\n";

const SOLID_STATIC_SITEMAP_PATHS: &[&str] = &[
    "/",
    "/quickstart",
    "/runtime/",
    "/langs/",
    "/langs/typescript/",
    "/langs/rust/",
    "/langs/go/",
    "/langs/c/",
    "/langs/cpp/",
    "/langs/java/",
    "/langs/python/",
    "/langs/fortran/",
    "/langs/haskell/",
    "/langs/ruby/",
    "/langs/swift/",
    "/langs/cs/",
    "/langs/vb/",
    "/langs/apl/",
    "/langs/cobol/",
    "/langs/kotlin/",
    "/langs/zig/",
    "/langs/erlang/",
    "/langs/lua/",
    "/langs/pascal/",
    "/langs/ada/",
    "/langs/prolog/",
    "/langs/pages/",
    "/console/",
];

const SOLID_THEME_CSS: &str = r#":root {
  --blog-bg: #ffffff;
  --blog-ink: #1d1d1f;
  --blog-body: #333336;
  --blog-muted: #6e6e73;
  --blog-accent: #0071e3;
  --blog-accent-hover: #005bb5;
  --blog-line: rgba(0, 0, 0, 0.09);
  --blog-tint: #f5f5f7;
  --blog-surface: #ffffff;
  --blog-font-sans: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Inter", system-ui, sans-serif;
}

.solid-nav {
  position: sticky;
  top: 0;
  z-index: 100;
  height: 52px;
  background: rgba(251, 251, 253, 0.78);
  backdrop-filter: saturate(180%) blur(20px);
  -webkit-backdrop-filter: saturate(180%) blur(20px);
  border-bottom: 1px solid rgba(0, 0, 0, 0.08);
}

.solid-nav-inner {
  max-width: 1140px;
  height: 100%;
  margin: 0 auto;
  padding: 0 24px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 20px;
}

body.blog-reader .solid-brand,
body.blog-reader .solid-brand:visited,
body.blog-reader .solid-brand:hover {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  font-weight: 600;
  font-size: 17px;
  letter-spacing: -0.02em;
  color: #1d1d1f;
  text-decoration: none;
  flex-shrink: 0;
}
body.blog-reader .solid-brand img {
  width: 26px;
  height: 26px;
  display: block;
  flex-shrink: 0;
}

.solid-nav-links {
  display: flex;
  align-items: center;
  gap: 26px;
  flex-wrap: wrap;
}
body.blog-reader .solid-nav-links a,
body.blog-reader .solid-nav-links a:visited {
  font-size: 13px;
  font-weight: 400;
  color: #6e6e73;
  text-decoration: none;
  transition: color 0.18s ease;
}
body.blog-reader .solid-nav-links a:hover {
  color: #1d1d1f;
  text-decoration: none;
}
body.blog-reader .solid-nav-links a.is-active {
  color: #1d1d1f;
  font-weight: 600;
}

body.blog-reader .solid-nav-links a.solid-nav-cta,
body.blog-reader .solid-nav-links a.solid-nav-cta:visited {
  display: inline-flex;
  align-items: center;
  padding: 6px 14px;
  border-radius: 980px;
  background: #0071e3;
  color: #ffffff;
  font-size: 12.5px;
  font-weight: 500;
  transition: background 0.18s ease, transform 0.18s ease;
}
body.blog-reader .solid-nav-links a.solid-nav-cta:hover {
  background: #0077ed;
  color: #ffffff;
  transform: translateY(-0.5px);
}

.solid-footer {
  border-top: 1px solid rgba(0, 0, 0, 0.08);
  background: #f5f5f7;
  padding: 32px 24px;
  margin-top: auto;
  font-size: 13px;
  color: #6e6e73;
  text-align: center;
}
.solid-footer-inner {
  max-width: 1140px;
  margin: 0 auto;
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 8px 14px;
  align-items: center;
}
body.blog-reader .solid-footer a,
body.blog-reader .solid-footer a:visited {
  color: #6e6e73;
  text-decoration: none;
}
body.blog-reader .solid-footer a:hover { color: #1d1d1f; text-decoration: none; }

@media (max-width: 920px) {
  .solid-nav { height: auto; }
  .solid-nav-inner { height: auto; padding: 10px 16px; flex-wrap: wrap; gap: 10px 16px; }
  .solid-nav-links { gap: 14px; }
}
@media print {
  .solid-nav, .solid-footer { display: none; }
}
"#;

const SOLID_NAV_HTML: &str = r##"<header class="solid-nav">
    <div class="solid-nav-inner">
      <a class="solid-brand" href="/">
        <img src="/solid-mark.svg?v=20261224d" alt="" width="26" height="26">
        <span>Solid Hosted</span>
      </a>
      <nav class="solid-nav-links" aria-label="Primary">
        <a href="/quickstart">Quickstart</a>
        <a href="/#capabilities">Platform</a>
        <a href="/#skills">Skills &amp; MCP</a>
        <a href="/#pricing">Pricing</a>
        <a href="/runtime/">Solid Runtime</a>
        <a href="/langs/">Languages</a>
        <a href="/blog/" class="is-active" aria-current="page">Blog</a>
        <a class="solid-nav-cta" href="/console/">Sign in with Passkey</a>
      </nav>
    </div>
  </header>"##;

const SOLID_FOOTER_HTML: &str = r##"<footer class="solid-footer">
    <div class="solid-footer-inner">
      <strong>Solid Hosted</strong>
      <span>&middot;</span>
      <a href="/quickstart">Quickstart</a>
      <span>&middot;</span>
      <a href="/runtime/">Solid Runtime</a>
      <span>&middot;</span>
      <a href="/blog/">Blog</a>
      <span>&middot;</span>
      <a href="/blog/rss.xml">RSS</a>
      <span>&middot;</span>
      <a href="/console/">Passkey Console</a>
      <span>&middot;</span>
      <a href="/skill/hosted/SKILL.md">Hosted Skill</a>
      <span>&middot;</span>
      <a href="/skill/SKILL.md">Runtime Skill</a>
      <span>&middot;</span>
      <a href="/llms.txt">llms.txt</a>
    </div>
  </footer>"##;

const SOLID_HEAD_EXTRA_HTML: &str = r##"<meta name="theme-color" content="#ffffff">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg?v=20270101e">
  <link rel="apple-touch-icon" href="/apple-touch-icon.png?v=20261224d">
  <meta name="posthog-token" content="phc_tSF2nrSdG2W2uPfxxtgde7UYxqQZSD6PSs4MvJdoETLx">
  <meta name="posthog-host" content="https://p.grexie.com">
  <meta name="posthog-ui-host" content="https://us.posthog.com">
  <meta name="posthog-app" content="solid-hosted">
  <script src="/console-guard.js"></script>
  <script defer src="/posthog.js?v=20261231"></script>
  <script defer src="https://hello.grexie.com/support.js"></script>"##;

pub const SOLID_BLOG_CONFIG: blog::BlogSiteConfig<'static> = blog::BlogSiteConfig {
    site_name: "Solid",
    blog_title: "Solid Blog",
    blog_description: "Engineering notes, release updates, and guides for the Solid WASI Preview 2 runtime and Solid Hosted.",
    origin: "https://solid.grexie.com",
    default_author: "Solid Team",
    default_image_path: "/og-image.png",
    default_image_mime: "image/png",
    default_image_bytes: 273_583,
    blog_dir_env_var: "SOLID_BLOG_DIR",
    theme_css: SOLID_THEME_CSS,
    nav_html: SOLID_NAV_HTML,
    footer_html: SOLID_FOOTER_HTML,
    head_extra_html: SOLID_HEAD_EXTRA_HTML,
};

struct WebsiteServer;

#[cfg(target_arch = "wasm32")]
wasi::http::proxy::export!(WebsiteServer);

#[derive(Debug)]
enum Outcome {
    Bytes {
        status: u16,
        content_type: &'static str,
        cache_control: Option<&'static str>,
        csp: Option<&'static str>,
        location: Option<String>,
        body: Vec<u8>,
    },
    File {
        status: u16,
        content_type: &'static str,
        cache_control: Option<&'static str>,
        path: PathBuf,
        len: u64,
    },
}

impl wasi::exports::http::incoming_handler::Guest for WebsiteServer {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        let method = request.method();
        let is_head = matches!(method, Method::Head);
        let is_get_or_head = matches!(method, Method::Get | Method::Head);
        let raw_path = request.path_with_query().unwrap_or_else(|| "/".to_string());
        let public_root = resolve_public_root();
        let blog_root = SOLID_BLOG_CONFIG.blog_root();

        let outcome = route_request(is_get_or_head, &raw_path, &public_root, &blog_root);
        match outcome {
            Outcome::Bytes {
                status,
                content_type,
                cache_control,
                csp,
                location,
                body,
            } => send_response(
                response_out,
                status,
                content_type,
                cache_control,
                csp,
                location.as_deref(),
                &body,
                is_head,
            ),
            Outcome::File {
                status,
                content_type,
                cache_control,
                path,
                len,
            } => match File::open(&path) {
                Ok(file) => send_file_response(
                    response_out,
                    status,
                    content_type,
                    cache_control,
                    len,
                    file,
                    is_head,
                ),
                Err(_) => send_404(response_out, is_head),
            },
        }
    }
}

fn resolve_public_root() -> String {
    if let Ok(val) = std::env::var("SOLID_PUBLIC_DIR") {
        let trimmed = val.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if Path::new("/public").is_dir() {
        return "/public".to_string();
    }
    if Path::new("public").is_dir() {
        return "public".to_string();
    }
    "/public".to_string()
}

fn route_request(
    is_get_or_head: bool,
    raw_path: &str,
    public_root: &str,
    blog_root: &str,
) -> Outcome {
    if !is_get_or_head {
        return Outcome::Bytes {
            status: 405,
            content_type: "text/plain; charset=utf-8",
            cache_control: Some("no-store"),
            csp: None,
            location: None,
            body: b"405 Method Not Allowed".to_vec(),
        };
    }

    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_path, ""),
    };
    let wants_raw = query.split('&').any(|kv| kv == "raw=1" || kv == "raw=true");

    if path == "/healthz" {
        return Outcome::Bytes {
            status: 200,
            content_type: "application/json; charset=utf-8",
            cache_control: Some("no-store"),
            csp: None,
            location: None,
            body: br#"{"status":"ok","runtime":"solid-wasip2","embedded":true,"blog_vfs":true}"#.to_vec(),
        };
    }

    // Strict path sanitisation: reject traversal or null bytes.
    if path.contains("..") || path.contains('\0') || path.contains('\\') {
        return Outcome::Bytes {
            status: 400,
            content_type: "text/plain; charset=utf-8",
            cache_control: Some("no-store"),
            csp: None,
            location: None,
            body: b"400 Bad Request".to_vec(),
        };
    }

    // Robots & Sitemap
    if path == "/robots.txt" {
        return Outcome::Bytes {
            status: 200,
            content_type: "text/plain; charset=utf-8",
            cache_control: Some("public, max-age=3600"),
            csp: None,
            location: None,
            body: ROBOTS_TXT.to_vec(),
        };
    }
    if path == "/sitemap.xml" {
        let posts = blog::list_posts_from_dir(&SOLID_BLOG_CONFIG, blog_root);
        let xml = blog::render_sitemap_xml(&SOLID_BLOG_CONFIG, SOLID_STATIC_SITEMAP_PATHS, &posts);
        return Outcome::Bytes {
            status: 200,
            content_type: "application/xml; charset=utf-8",
            cache_control: Some("public, max-age=300"),
            csp: None,
            location: None,
            body: xml.into_bytes(),
        };
    }

    // RSS convenience redirects & canonical feed
    if path == "/rss.xml" || path == "/feed.xml" || path == "/blog/feed.xml" {
        return redirect_outcome(301, "/blog/rss.xml", "");
    }
    if path == "/blog/rss.xml" {
        let xml = blog::render_blog_rss_xml_from_dir(&SOLID_BLOG_CONFIG, blog_root);
        return Outcome::Bytes {
            status: 200,
            content_type: "application/rss+xml; charset=utf-8",
            cache_control: Some("public, max-age=300"),
            csp: Some(BLOG_CSP),
            location: None,
            body: xml.into_bytes(),
        };
    }

    // Blog assets & routes
    if path == "/blog/blog.css" {
        let css = blog::render_blog_stylesheet(&SOLID_BLOG_CONFIG);
        return Outcome::Bytes {
            status: 200,
            content_type: "text/css; charset=utf-8",
            cache_control: Some("public, max-age=3600"),
            csp: Some(BLOG_CSP),
            location: None,
            body: css.into_bytes(),
        };
    }
    if path == "/blog/blog.js" {
        return Outcome::Bytes {
            status: 200,
            content_type: "application/javascript; charset=utf-8",
            cache_control: Some("public, max-age=3600"),
            csp: Some(BLOG_CSP),
            location: None,
            body: blog::render_blog_script().as_bytes().to_vec(),
        };
    }
    if path == "/install.sh" {
        let p = Path::new(public_root).join("install.sh");
        if let Ok(meta) = fs::metadata(&p) {
            if meta.is_file() {
                return Outcome::File {
                    status: 200,
                    content_type: "text/x-shellscript; charset=utf-8",
                    cache_control: Some("public, max-age=60, must-revalidate"),
                    path: p,
                    len: meta.len(),
                };
            }
        }
        return not_found_outcome();
    }

    // Versioned, immutable downloads under `/downloads/*` (backed by `/downloads` S3 VFS mount,
    // falling back to `<public_root>/downloads` for local tests).
    if let Some(rest) = path.strip_prefix("/downloads/") {
        return route_downloads_subpath(rest, public_root);
    }

    // Legacy unversioned `/plugins/<lang>.solid-plugin` URLs are retired in favour of
    // versioned immutable `/downloads/solid-plugin-<lang>-<ver>.solid-plugin`.
    if path.starts_with("/plugins/") {
        return Outcome::Bytes {
            status: 410,
            content_type: "text/plain; charset=utf-8",
            cache_control: Some("no-store"),
            csp: None,
            location: None,
            body: b"Unversioned /plugins/ URLs have been replaced by versioned immutable downloads under /downloads/ (see /downloads/latest.json and /install.sh).\n".to_vec(),
        };
    }

    // Legacy unversioned `/compilers/solid-<lang>.wasm` -> short-lived 302 redirect to
    // versioned immutable `/downloads/solid-compiler-<lang>-<ver>.wasm` (max-age=60).
    if let Some(rest) = path.strip_prefix("/compilers/") {
        if let Some(lang) = rest
            .strip_prefix("solid-")
            .and_then(|s| s.strip_suffix(".wasm"))
        {
            if !lang.is_empty() && !lang.contains('/') {
                if let Some(ver) = read_latest_release_version(public_root) {
                    return Outcome::Bytes {
                        status: 302,
                        content_type: "text/plain; charset=utf-8",
                        cache_control: Some("public, max-age=60, must-revalidate"),
                        csp: None,
                        location: Some(format!("/downloads/solid-compiler-{lang}-{ver}.wasm")),
                        body: Vec::new(),
                    };
                }
            }
        }
    }

    if path == "/blog" {
        return redirect_outcome(301, "/blog/", query);
    }
    if path == "/blog/" {
        let posts = blog::list_posts_from_dir(&SOLID_BLOG_CONFIG, blog_root);
        let html = blog::render_blog_index_html(&SOLID_BLOG_CONFIG, &posts);
        return Outcome::Bytes {
            status: 200,
            content_type: "text/html; charset=utf-8",
            cache_control: Some("public, max-age=60, stale-while-revalidate=300"),
            csp: Some(BLOG_CSP),
            location: None,
            body: html.into_bytes(),
        };
    }
    if let Some(rest) = path.strip_prefix("/blog/") {
        return route_blog_subpath(rest, query, blog_root);
    }

    // Canonical `/quickstart` route: serve 200 directly at `/quickstart` and
    // redirect `/quickstart/` -> `/quickstart` preserving query string.
    if path == "/quickstart/" || path == "/quickstart/index.html" {
        return redirect_outcome(308, "/quickstart", query);
    }
    if path == "/quickstart" {
        let qs_index = Path::new(public_root).join("quickstart/index.html");
        if let Ok(meta) = fs::metadata(&qs_index) {
            if meta.is_file() {
                return Outcome::File {
                    status: 200,
                    content_type: "text/html; charset=utf-8",
                    cache_control: Some("public, max-age=60, stale-while-revalidate=300"),
                    path: qs_index,
                    len: meta.len(),
                };
            }
        }
        return not_found_outcome();
    }

    // Quickstart downloadable example files & archives (`/quickstart/<slug>.zip`,
    // `/quickstart/<slug>/<path>`, `/quickstart/quickstart-data.json`, etc.)
    // Note: intentionally allows `.dockerignore` and `.env.example` under `/quickstart/`.
    if let Some(rest) = path.strip_prefix("/quickstart/") {
        if rest == "erlang/rebar.config" {
            return redirect_outcome(301, "/quickstart/erlang/rebar.config.txt", query);
        }
        if !rest.is_empty() && !rest.ends_with('/') {
            let candidate = Path::new(public_root).join("quickstart").join(rest);
            if let Ok(meta) = fs::metadata(&candidate) {
                if meta.is_file() {
                    return Outcome::File {
                        status: 200,
                        content_type: content_type_for(rest),
                        cache_control: Some("public, max-age=300"),
                        path: candidate,
                        len: meta.len(),
                    };
                }
            }
        }
        return not_found_outcome();
    }

    // Canonical clean URLs: strip `.html` extension via 308 Permanent Redirect
    if path == "/index.html" {
        return redirect_outcome(308, "/", query);
    }
    if let Some(dir) = path.strip_suffix("/index.html") {
        let trimmed_dir = dir.trim_start_matches('/');
        let candidate = if trimmed_dir.is_empty() {
            Path::new(public_root).join("index.html")
        } else {
            Path::new(public_root).join(trimmed_dir).join("index.html")
        };
        if is_file(&candidate) {
            let target = if trimmed_dir.is_empty() {
                "/".to_string()
            } else {
                format!("/{trimmed_dir}/")
            };
            return redirect_outcome(308, &target, query);
        }
    }
    if let Some(stem_path) = path.strip_suffix(".html") {
        if !(path.starts_with("/langs/") && wants_raw) {
            let stem = stem_path.trim_start_matches('/');
            if !stem.is_empty() && is_file(&Path::new(public_root).join(format!("{stem}.html"))) {
                return redirect_outcome(308, &format!("/{stem}/"), query);
            }
        }
    }

    // Home page (`/`): inject up to 2 most recent blog posts into `<!-- BLOG_RECENT_POSTS -->`
    if path == "/" {
        let index_path = Path::new(public_root).join("index.html");
        if let Ok(meta) = fs::metadata(&index_path) {
            if meta.is_file() && (meta.len() as usize) <= MAX_INDEX_HTML_BYTES {
                if let Ok(raw_html) = fs::read_to_string(&index_path) {
                    let final_html = if raw_html.contains("<!-- BLOG_RECENT_POSTS -->") {
                        let posts = blog::list_posts_from_dir(&SOLID_BLOG_CONFIG, blog_root);
                        let refs: Vec<blog::BlogPostSummaryRef<'_>> =
                            posts.iter().take(2).map(Into::into).collect();
                        let section =
                            blog::render_home_recent_section(&SOLID_BLOG_CONFIG, &refs);
                        raw_html.replace("<!-- BLOG_RECENT_POSTS -->", &section)
                    } else {
                        raw_html
                    };
                    return Outcome::Bytes {
                        status: 200,
                        content_type: "text/html; charset=utf-8",
                        cache_control: Some("public, max-age=60, stale-while-revalidate=300"),
                        csp: None,
                        location: None,
                        body: final_html.into_bytes(),
                    };
                }
            }
        }
    }

    let clean_rel = match path {
        "/" => "index.html".to_string(),
        "/skill" | "/skill/" => "skill/SKILL.md".to_string(),
        "/langs" => {
            if wants_raw {
                "langs/index.md".to_string()
            } else {
                return redirect_outcome(308, "/langs/", query);
            }
        }
        "/langs/" => {
            if wants_raw {
                "langs/index.md".to_string()
            } else {
                "langs/index.html".to_string()
            }
        }
        p if p.starts_with("/langs/") => {
            let has_slash = p.ends_with('/');
            let rest = p.trim_start_matches("/langs/").trim_end_matches('/');
            if rest.is_empty() {
                if wants_raw {
                    "langs/index.md".to_string()
                } else {
                    "langs/index.html".to_string()
                }
            } else if rest.ends_with(".md") {
                if wants_raw {
                    format!("langs/{rest}")
                } else {
                    let stem = rest.trim_end_matches(".md");
                    if is_file(&Path::new(public_root).join(format!("langs/{stem}.html"))) {
                        return redirect_outcome(308, &format!("/langs/{stem}/"), query);
                    }
                    format!("langs/{stem}.html")
                }
            } else if rest.ends_with(".html") {
                format!("langs/{}.md", rest.trim_end_matches(".html"))
            } else if !rest.contains('.') {
                if wants_raw {
                    format!("langs/{rest}.md")
                } else if !has_slash
                    && is_file(&Path::new(public_root).join(format!("langs/{rest}.html")))
                {
                    return redirect_outcome(308, &format!("/langs/{rest}/"), query);
                } else {
                    format!("langs/{rest}.html")
                }
            } else {
                format!("langs/{rest}")
            }
        }
        p if p.ends_with('/') => {
            let stem = p.trim_matches('/');
            let dir_index = format!("{stem}/index.html");
            let flat_html = format!("{stem}.html");
            if is_file(&Path::new(public_root).join(&dir_index)) {
                dir_index
            } else if is_file(&Path::new(public_root).join(&flat_html)) {
                flat_html
            } else {
                dir_index
            }
        }
        p => {
            let trimmed = p.trim_start_matches('/');
            let direct = Path::new(public_root).join(trimmed);
            if is_file(&direct) {
                trimmed.to_string()
            } else if is_file(&Path::new(public_root).join(format!("{trimmed}/index.html")))
                || is_file(&Path::new(public_root).join(format!("{trimmed}.html")))
            {
                return redirect_outcome(308, &format!("/{trimmed}/"), query);
            } else {
                trimmed.to_string()
            }
        }
    };

    let full_path = Path::new(public_root).join(&clean_rel);
    match fs::metadata(&full_path) {
        Ok(meta) if meta.is_file() => Outcome::File {
            status: 200,
            content_type: content_type_for(&clean_rel),
            cache_control: None,
            path: full_path,
            len: meta.len(),
        },
        _ => not_found_outcome(),
    }
}

fn is_versioned_download_filename(name: &str) -> bool {
    if name.is_empty() || name.contains('/') || name.contains("..") {
        return false;
    }
    // Checksum manifests: SHA256SUMS-<x.y.z>.txt(.sig)
    if let Some(rest) = name.strip_prefix("SHA256SUMS-") {
        if let Some(ver) = rest
            .strip_suffix(".txt.sig")
            .or_else(|| rest.strip_suffix(".txt"))
        {
            return is_semver_token(ver);
        }
        return false;
    }
    // Versioned tarballs, plugins, and browser compilers:
    //   solid-<platform>-<ver>.tar.gz
    //   solid-pkg-<platform>-<ver>.tar.gz
    //   solid-plugins-<ver>.tar.gz
    //   solid-plugin-<lang>-<ver>.solid-plugin
    //   solid-compiler-<lang>-<ver>.wasm
    let stem = name
        .strip_suffix(".tar.gz")
        .or_else(|| name.strip_suffix(".solid-plugin"))
        .or_else(|| name.strip_suffix(".wasm"));
    let Some(stem) = stem else {
        return false;
    };
    if let Some((_, ver)) = stem.rsplit_once('-') {
        return is_semver_token(ver);
    }
    false
}

fn is_semver_token(s: &str) -> bool {
    let mut parts = s.split('.');
    let (Some(a), Some(b), Some(c)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let valid_num = |p: &str| !p.is_empty() && p.bytes().all(|x| x.is_ascii_digit());
    let c_num = c.split('-').next().unwrap_or(c);
    valid_num(a) && valid_num(b) && valid_num(c_num)
}

fn find_download_file(name: &str, public_root: &str) -> Option<(PathBuf, u64)> {
    // Prefer dedicated S3 VFS `/downloads` mount; fall back to `<public_root>/downloads` for local tests.
    for root in [Path::new("/downloads"), &Path::new(public_root).join("downloads")] {
        let cand = root.join(name);
        if let Ok(meta) = fs::metadata(&cand) {
            if meta.is_file() {
                return Some((cand, meta.len()));
            }
        }
    }
    None
}

fn read_latest_release_version(public_root: &str) -> Option<String> {
    let (p, _) = find_download_file("latest.json", public_root)?;
    let raw = fs::read_to_string(p).ok()?;
    let idx = raw.find("\"version\"")?;
    let rest = &raw[idx + 9..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let after = after.strip_prefix('"')?;
    let end = after.find('"')?;
    let ver = &after[..end];
    if is_semver_token(ver) {
        Some(ver.to_string())
    } else {
        None
    }
}

fn route_downloads_subpath(rest: &str, public_root: &str) -> Outcome {
    if rest.is_empty() || rest.contains('/') || rest.starts_with('.') {
        return not_found_outcome();
    }
    if rest == "latest.json" {
        if let Some((path, len)) = find_download_file("latest.json", public_root) {
            return Outcome::File {
                status: 200,
                content_type: "application/json; charset=utf-8",
                cache_control: Some("public, max-age=60, must-revalidate"),
                path,
                len,
            };
        }
        return not_found_outcome();
    }

    if is_versioned_download_filename(rest) {
        if let Some((path, len)) = find_download_file(rest, public_root) {
            let ct = if rest.ends_with(".sig") {
                "text/plain; charset=utf-8"
            } else {
                content_type_for(rest)
            };
            return Outcome::File {
                status: 200,
                content_type: ct,
                cache_control: Some("public, max-age=31536000, immutable"),
                path,
                len,
            };
        }
        return Outcome::Bytes {
            status: 404,
            content_type: "text/plain; charset=utf-8",
            cache_control: Some("no-store"),
            csp: None,
            location: None,
            body: b"Versioned download artefact not found.\n".to_vec(),
        };
    }

    // Legacy unversioned download URLs (e.g. SHA256SUMS, solid-linux-amd64.tar.gz, solid-plugins.tar.gz):
    // return 410 Gone with `no-store` so mutable legacy URLs are never cached long-term.
    Outcome::Bytes {
        status: 410,
        content_type: "text/plain; charset=utf-8",
        cache_control: Some("no-store"),
        csp: None,
        location: None,
        body: b"Unversioned download URLs have been retired. Use https://solid.grexie.com/install.sh or read https://solid.grexie.com/downloads/latest.json for immutable versioned artefact URLs.\n".to_vec(),
    }
}

fn route_blog_subpath(rest: &str, query: &str, blog_root: &str) -> Outcome {
    let lower = rest.to_ascii_lowercase();
    if rest.is_empty()
        || rest.split('/').any(|seg| seg.starts_with('.') || seg.eq_ignore_ascii_case("readme.txt"))
        || lower == "index.json"
        || lower.ends_with("/index.json")
        || lower.ends_with(".md")
        || lower.ends_with(".md/")
    {
        return not_found_outcome();
    }

    // 1. Canonical post route `/blog/<slug>/` (always HTML, ignoring `?raw=1`)
    if let Some(slug) = rest.strip_suffix('/') {
        if !slug.contains('/') && blog::is_valid_slug(slug) {
            let sidebar_posts =
                blog::load_manifest_posts_from_dir(&SOLID_BLOG_CONFIG, blog_root)
                    .unwrap_or_default();
            if let Some(html) = blog::render_blog_post_html_from_dir(
                &SOLID_BLOG_CONFIG,
                blog_root,
                slug,
                &sidebar_posts,
            ) {
                return Outcome::Bytes {
                    status: 200,
                    content_type: "text/html; charset=utf-8",
                    cache_control: Some("public, max-age=60, stale-while-revalidate=300"),
                    csp: Some(BLOG_CSP),
                    location: None,
                    body: html.into_bytes(),
                };
            }
        }
        return not_found_outcome();
    }

    // 2. Non-trailing-slash slug (`/blog/<slug>`) -> 301 `/blog/<slug>/`
    if !rest.contains('/') && blog::post_exists_in_dir(blog_root, rest) {
        return redirect_outcome(301, &format!("/blog/{rest}/"), query);
    }

    // 3. Allowlisted image asset under `/blog`
    if let Some((ct, bytes)) = blog::read_blog_image_from_dir(blog_root, rest) {
        let csp = if ct == "image/svg+xml" {
            SVG_SANDBOX_CSP
        } else {
            BLOG_CSP
        };
        return Outcome::Bytes {
            status: 200,
            content_type: ct,
            cache_control: Some("public, max-age=3600"),
            csp: Some(csp),
            location: None,
            body: bytes,
        };
    }

    not_found_outcome()
}

fn not_found_outcome() -> Outcome {
    Outcome::Bytes {
        status: 404,
        content_type: "text/html; charset=utf-8",
        cache_control: Some("no-store"),
        csp: None,
        location: None,
        body: b"<!doctype html><html lang=\"en-GB\"><head><meta charset=utf-8><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>404 - Solid</title></head><body style='font-family:-apple-system,sans-serif;padding:64px;text-align:center;background:#fbfbfd;color:#1d1d1f'><h1>404</h1><p>Page not found.</p><p><a href='/' style='color:#0071e3'>Return to Solid</a> &middot; <a href='/quickstart' style='color:#0071e3'>Quickstart</a> &middot; <a href='/blog/' style='color:#0071e3'>Blog</a></p></body></html>".to_vec(),
    }
}

fn redirect_outcome(status: u16, target: &str, query: &str) -> Outcome {
    let location = if query.is_empty() {
        target.to_string()
    } else {
        format!("{target}?{query}")
    };
    Outcome::Bytes {
        status,
        content_type: "text/plain; charset=utf-8",
        cache_control: Some("public, max-age=300"),
        csp: None,
        location: Some(location),
        body: Vec::new(),
    }
}

fn is_file(path: &Path) -> bool {
    fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
}

fn content_type_for(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else if lower.ends_with(".wasm") {
        "application/wasm"
    } else if lower.ends_with(".zip") {
        "application/zip"
    } else if lower.ends_with(".md") {
        "text/markdown; charset=utf-8"
    } else if lower.ends_with(".sh") {
        "text/x-shellscript; charset=utf-8"
    } else if lower.ends_with(".gz") || lower.ends_with(".tgz") {
        "application/gzip"
    } else if lower.ends_with(".xml") {
        "application/xml; charset=utf-8"
    } else if lower.ends_with(".wit")
        || lower.ends_with(".txt")
        || lower.ends_with(".toml")
        || lower.ends_with(".yml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".ts")
        || lower.ends_with(".rs")
        || lower.ends_with(".go")
        || lower.ends_with(".mod")
        || lower.ends_with(".c")
        || lower.ends_with(".cpp")
        || lower.ends_with(".h")
        || lower.ends_with(".hpp")
        || lower.ends_with(".java")
        || lower.ends_with(".kts")
        || lower.ends_with(".py")
        || lower.ends_with(".f90")
        || lower.ends_with(".hs")
        || lower.ends_with(".cabal")
        || lower.ends_with(".rb")
        || lower.ends_with(".swift")
        || lower.ends_with(".cs")
        || lower.ends_with(".csproj")
        || lower.ends_with(".vb")
        || lower.ends_with(".vbproj")
        || lower.ends_with(".apl")
        || lower.ends_with(".cob")
        || lower.ends_with(".kt")
        || lower.ends_with(".zig")
        || lower.ends_with(".erl")
        || lower.ends_with(".config")
        || lower.ends_with(".lua")
        || lower.ends_with(".pas")
        || lower.ends_with(".adb")
        || lower.ends_with(".gpr")
        || lower.ends_with(".pl")
        || lower.ends_with("dockerfile")
        || lower.ends_with(".dockerignore")
        || lower.ends_with("caddyfile")
        || lower.ends_with("gemfile")
        || lower.ends_with("makefile")
        || lower.ends_with(".example")
    {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

fn send_404(out: ResponseOutparam, is_head: bool) {
    if let Outcome::Bytes {
        status,
        content_type,
        cache_control,
        csp,
        location,
        body,
    } = not_found_outcome()
    {
        send_response(
            out,
            status,
            content_type,
            cache_control,
            csp,
            location.as_deref(),
            &body,
            is_head,
        );
    }
}

fn send_file_response(
    out: ResponseOutparam,
    status: u16,
    content_type: &str,
    cache_control: Option<&str>,
    len: u64,
    mut file: File,
    is_head: bool,
) {
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[content_type.as_bytes().to_vec()]);
    let _ = headers.set(
        &"content-length".to_string(),
        &[len.to_string().into_bytes()],
    );
    if let Some(cc) = cache_control {
        let _ = headers.set(&"cache-control".to_string(), &[cc.as_bytes().to_vec()]);
    }
    let _ = headers.set(&"x-content-type-options".to_string(), &[b"nosniff".to_vec()]);
    let _ = headers.set(&"x-powered-by".to_string(), &[b"solid-wasip2".to_vec()]);

    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let ob = resp.body().expect("outgoing body");
    ResponseOutparam::set(out, Ok(resp));

    if !is_head {
        if let Ok(stream) = ob.write() {
            let mut buf = [0u8; 4096];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if stream.blocking_write_and_flush(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            drop(stream);
        }
    }
    let _ = OutgoingBody::finish(ob, None);
}

#[allow(clippy::too_many_arguments)]
fn send_response(
    out: ResponseOutparam,
    status: u16,
    content_type: &str,
    cache_control: Option<&str>,
    csp: Option<&str>,
    location: Option<&str>,
    body: &[u8],
    is_head: bool,
) {
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[content_type.as_bytes().to_vec()]);
    let _ = headers.set(
        &"content-length".to_string(),
        &[body.len().to_string().into_bytes()],
    );
    if let Some(cc) = cache_control {
        let _ = headers.set(&"cache-control".to_string(), &[cc.as_bytes().to_vec()]);
    }
    if let Some(c) = csp {
        let _ = headers.set(
            &"content-security-policy".to_string(),
            &[c.as_bytes().to_vec()],
        );
    }
    if let Some(loc) = location {
        let _ = headers.set(&"location".to_string(), &[loc.as_bytes().to_vec()]);
    }
    let _ = headers.set(&"x-content-type-options".to_string(), &[b"nosniff".to_vec()]);
    let _ = headers.set(&"x-powered-by".to_string(), &[b"solid-wasip2".to_vec()]);

    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let ob = resp.body().expect("outgoing body");
    ResponseOutparam::set(out, Ok(resp));

    if !is_head {
        if let Ok(stream) = ob.write() {
            for chunk in body.chunks(4096) {
                if stream.blocking_write_and_flush(chunk).is_err() {
                    break;
                }
            }
            drop(stream);
        }
    }
    let _ = OutgoingBody::finish(ob, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "solid_website_test_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("public/quickstart/typescript")).unwrap();
        fs::create_dir_all(dir.join("blog/images/hello-solid")).unwrap();
        fs::write(
            dir.join("public/index.html"),
            "<!doctype html><html lang=\"en-GB\"><body><!-- BLOG_RECENT_POSTS --></body></html>",
        )
        .unwrap();
        fs::write(
            dir.join("public/quickstart/index.html"),
            "<!doctype html><title>Solid Quickstart</title>",
        )
        .unwrap();
        fs::write(
            dir.join("public/quickstart/typescript/.dockerignore"),
            "node_modules\n",
        )
        .unwrap();
        fs::write(
            dir.join("blog/hello-solid.md"),
            "---\ntitle: Introducing the Solid quickstart\ndate: 2027-01-01\nsummary: Build and run your first Solid app.\nauthor: Solid Team\ntags: quickstart, solid\n---\n\nHello **Solid**.\n",
        )
        .unwrap();
        fs::write(dir.join("blog/README.txt"), "internal guide").unwrap();
        fs::write(
            dir.join("blog/.draft.md"),
            "---\ntitle: Secret\ndate: 2027-01-02\n---\nDraft",
        )
        .unwrap();
        fs::write(
            dir.join("blog/images/hello-solid/badge.svg"),
            "<svg xmlns='http://www.w3.org/2000/svg'></svg>",
        )
        .unwrap();
        dir
    }

    #[test]
    fn quickstart_and_blog_routes_work_and_keep_private_files_hidden() {
        let dir = mk_tmp("routes");
        let pub_dir = dir.join("public").to_string_lossy().to_string();
        let blog_dir = dir.join("blog").to_string_lossy().to_string();

        // /quickstart -> 200 file
        match route_request(true, "/quickstart", &pub_dir, &blog_dir) {
            Outcome::File { status: 200, .. } => {}
            other => panic!("expected 200 file for /quickstart, got {other:?}"),
        }
        // /quickstart/?lang=rust -> 308 /quickstart?lang=rust
        match route_request(true, "/quickstart/?lang=rust", &pub_dir, &blog_dir) {
            Outcome::Bytes {
                status: 308,
                location: Some(loc),
                ..
            } => assert_eq!(loc, "/quickstart?lang=rust"),
            other => panic!("expected 308 redirect, got {other:?}"),
        }
        // /quickstart/typescript/.dockerignore -> 200 allowed
        match route_request(true, "/quickstart/typescript/.dockerignore", &pub_dir, &blog_dir) {
            Outcome::File { status: 200, .. } => {}
            other => panic!("expected 200 for quickstart .dockerignore, got {other:?}"),
        }
        // /blog -> 301 /blog/
        match route_request(true, "/blog", &pub_dir, &blog_dir) {
            Outcome::Bytes {
                status: 301,
                location: Some(loc),
                ..
            } => assert_eq!(loc, "/blog/"),
            other => panic!("expected 301 for /blog, got {other:?}"),
        }
        // /blog/ -> 200 with post title
        match route_request(true, "/blog/", &pub_dir, &blog_dir) {
            Outcome::Bytes { status: 200, body, .. } => {
                let html = String::from_utf8(body).unwrap();
                assert!(html.contains("Introducing the Solid quickstart"));
                assert!(!html.contains("Secret"));
            }
            other => panic!("expected 200 for /blog/, got {other:?}"),
        }
        // /blog/hello-solid/?raw=1 -> 200 HTML (not raw markdown)
        match route_request(true, "/blog/hello-solid/?raw=1", &pub_dir, &blog_dir) {
            Outcome::Bytes { status: 200, content_type, body, .. } => {
                assert_eq!(content_type, "text/html; charset=utf-8");
                let html = String::from_utf8(body).unwrap();
                assert!(html.contains("<strong>Solid</strong>"));
            }
            other => panic!("expected 200 HTML, got {other:?}"),
        }
        // Private files blocked
        for blocked in [
            "/blog/hello-solid.md",
            "/blog/README.txt",
            "/blog/.draft.md",
            "/blog/index.json",
        ] {
            match route_request(true, blocked, &pub_dir, &blog_dir) {
                Outcome::Bytes { status: 404, .. } => {}
                other => panic!("expected 404 for {blocked}, got {other:?}"),
            }
        }
        // SVG image gets sandbox CSP
        match route_request(true, "/blog/images/hello-solid/badge.svg", &pub_dir, &blog_dir) {
            Outcome::Bytes {
                status: 200,
                content_type: "image/svg+xml",
                csp: Some(csp),
                ..
            } => assert_eq!(csp, SVG_SANDBOX_CSP),
            other => panic!("expected sandboxed SVG, got {other:?}"),
        }
        // RSS 2.0 en-gb + full metadata
        match route_request(true, "/blog/rss.xml", &pub_dir, &blog_dir) {
            Outcome::Bytes {
                status: 200,
                content_type: "application/rss+xml; charset=utf-8",
                body,
                ..
            } => {
                let xml = String::from_utf8(body).unwrap();
                assert!(xml.contains("<language>en-gb</language>"));
                assert!(xml.contains("https://solid.grexie.com/blog/hello-solid/"));
                assert!(xml.contains("<dc:creator>Solid Team</dc:creator>"));
                assert!(xml.contains("<enclosure url=\"https://solid.grexie.com/og-image.png\" length=\"273583\" type=\"image/png\""));
                assert!(xml.contains("<media:content"));
                assert!(xml.contains("<content:encoded>"));
            }
            other => panic!("expected 200 RSS, got {other:?}"),
        }
        // Home page injects recent blog post
        match route_request(true, "/", &pub_dir, &blog_dir) {
            Outcome::Bytes { status: 200, body, .. } => {
                let html = String::from_utf8(body).unwrap();
                assert!(html.contains("Introducing the Solid quickstart"));
                assert!(!html.contains("<!-- BLOG_RECENT_POSTS -->"));
            }
            other => panic!("expected 200 home, got {other:?}"),
        }
        // Sitemap includes /quickstart, /blog/, and /blog/hello-solid/
        match route_request(true, "/sitemap.xml", &pub_dir, &blog_dir) {
            Outcome::Bytes { status: 200, body, .. } => {
                let xml = String::from_utf8(body).unwrap();
                assert!(xml.contains("https://solid.grexie.com/quickstart"));
                assert!(xml.contains("https://solid.grexie.com/blog/"));
                assert!(xml.contains("https://solid.grexie.com/blog/hello-solid/"));
            }
            other => panic!("expected 200 sitemap, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn versioned_immutable_downloads_and_mutable_cache_headers_enforced() {
        let dir = mk_tmp("downloads_cache");
        let pub_dir = dir.join("public");
        let dl_dir = pub_dir.join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::write(pub_dir.join("install.sh"), "#!/bin/sh\necho ok\n").unwrap();
        fs::write(
            dl_dir.join("latest.json"),
            r#"{"version":"0.9.1","checksums":"/downloads/SHA256SUMS-0.9.1.txt"}"#,
        )
        .unwrap();
        for f in [
            "solid-linux-amd64-0.9.1.tar.gz",
            "solid-pkg-windows-arm64-0.9.1.tar.gz",
            "solid-plugin-typescript-0.9.1.solid-plugin",
            "solid-plugins-0.9.1.tar.gz",
            "solid-compiler-typescript-0.9.1.wasm",
            "SHA256SUMS-0.9.1.txt",
            "SHA256SUMS-0.9.1.txt.sig",
        ] {
            fs::write(dl_dir.join(f), b"test").unwrap();
        }
        let p = pub_dir.to_string_lossy().to_string();
        let b = dir.join("blog").to_string_lossy().to_string();

        // Mutable discovery files MUST have max-age<=60 and NEVER immutable.
        for mutable in ["/downloads/latest.json", "/install.sh"] {
            match route_request(true, mutable, &p, &b) {
                Outcome::File {
                    status: 200,
                    cache_control: Some(cc),
                    ..
                } => {
                    assert_eq!(cc, "public, max-age=60, must-revalidate", "bad cc for {mutable}");
                    assert!(!cc.contains("immutable"));
                }
                other => panic!("expected 200 file for {mutable}, got {other:?}"),
            }
        }

        // Every versioned download MUST be served immutable (max-age=31536000, immutable).
        for versioned in [
            "/downloads/solid-linux-amd64-0.9.1.tar.gz",
            "/downloads/solid-pkg-windows-arm64-0.9.1.tar.gz",
            "/downloads/solid-plugin-typescript-0.9.1.solid-plugin",
            "/downloads/solid-plugins-0.9.1.tar.gz",
            "/downloads/solid-compiler-typescript-0.9.1.wasm",
            "/downloads/SHA256SUMS-0.9.1.txt",
            "/downloads/SHA256SUMS-0.9.1.txt.sig",
        ] {
            match route_request(true, versioned, &p, &b) {
                Outcome::File {
                    status: 200,
                    cache_control: Some(cc),
                    ..
                } => assert_eq!(cc, "public, max-age=31536000, immutable", "bad cc for {versioned}"),
                other => panic!("expected 200 immutable file for {versioned}, got {other:?}"),
            }
        }

        // Legacy unversioned URLs MUST return 410 Gone with `no-store`.
        for legacy in [
            "/downloads/SHA256SUMS",
            "/downloads/solid-linux-amd64.tar.gz",
            "/downloads/solid-plugins.tar.gz",
            "/plugins/typescript.solid-plugin",
        ] {
            match route_request(true, legacy, &p, &b) {
                Outcome::Bytes {
                    status: 410,
                    cache_control: Some("no-store"),
                    ..
                } => {}
                other => panic!("expected 410 no-store for {legacy}, got {other:?}"),
            }
        }

        // Legacy /compilers/solid-<lang>.wasm returns short-lived 302 redirect (max-age=60).
        match route_request(true, "/compilers/solid-typescript.wasm", &p, &b) {
            Outcome::Bytes {
                status: 302,
                cache_control: Some("public, max-age=60, must-revalidate"),
                location: Some(loc),
                ..
            } => assert_eq!(loc, "/downloads/solid-compiler-typescript-0.9.1.wasm"),
            other => panic!("expected 302 short-lived redirect for legacy compiler, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
