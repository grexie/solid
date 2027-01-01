//! Grexie Pages (`solid build --pages` / `solid run --pages`) compiler.
//!
//! Compiles a directory of GitHub Flavored Markdown (`*.md`), cascading stylesheets
//! (`index.css`, `header.css`, `sidebar.css`, `footer.css`), layout fragments
//! (`header.md`, `sidebar.md`, `footer.md`), and supporting static assets into a
//! self-contained portable `.solid` bundle (`wasi:http/incoming-handler` runtime + `/public` VFS).
//!
//! Conventions (https://pages.grexie.com):
//! - `/index.md`          -> `/` (home page)
//! - `/index.css`         -> site CSS (styles `/` and all descendant pages)
//! - `/folder.md`         -> `/folder/`
//! - `/folder2/index.md`  -> `/folder2/`
//! - `/folder2/index.css` -> appended after `/index.css` for `/folder2/` and pages below
//! - `/header.md`, `/sidebar.md`, `/footer.md` -> site header, sidebar, and footer fragments;
//!   placing `/mypage/footer.md` (or `header.md` / `sidebar.md`) replaces it for `/mypage/` and below
//! - `/header.css`, `/sidebar.css`, `/footer.css` -> scoped CSS for header, sidebar, and footer
//!   (cascading from root down to nested folders)

use crate::error::{CompilerError, CompilerResult};
use crate::manifest::{load_sibling_solid_toml, sanitize_artifact_name, SolidManifest};
use pulldown_cmark::{html, BlockQuoteKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

/// Compact WASI Preview 2 HTTP runtime that serves rendered HTML pages, dynamically cascaded
/// `index.css` / `header.css` / `sidebar.css` / `footer.css` stylesheets, raw Markdown (`?raw=1`),
/// and supporting static files from `/public`.
#[cfg(feature = "native")]
pub const PAGES_SERVER_WASM: &[u8] = include_bytes!("../assets/pages-server.wasm");

/// Layout chrome fragments & stylesheets resolved for a single page route.
#[derive(Debug, Clone, Default)]
pub struct PageLayout {
    pub index_css: Option<String>,
    pub header_html: Option<String>,
    pub header_css: Option<String>,
    pub sidebar_html: Option<String>,
    pub sidebar_css: Option<String>,
    pub footer_html: Option<String>,
    pub footer_css: Option<String>,
}

/// Compiled Grexie Pages site ready to be packaged into a `.solid` bundle VFS or served directly
/// in `solid run --pages` watch mode.
#[derive(Debug, Clone)]
pub struct CompiledPagesSite {
    pub artifact_name: String,
    pub project_root: PathBuf,
    pub manifest: Option<SolidManifest>,
    /// Files placed under `/public` in the `.solid` bundle's read-only `EmbeddedFs` VFS.
    pub vfs_files: BTreeMap<String, Vec<u8>>,
    /// All source `.md`, `.css`, static asset, and `solid.toml` files participating in the build.
    pub watched_files: Vec<PathBuf>,
    /// Number of Markdown pages rendered.
    pub page_count: usize,
}

/// Compiles a Grexie Pages directory (or single `.md` file) into rendered HTML pages,
/// layout chrome (`header.md`, `sidebar.md`, `footer.md`), cascading CSS references
/// (`index.css`, `header.css`, `sidebar.css`, `footer.css`), raw Markdown copies,
/// and supporting VFS files.
pub fn compile_pages_tree(
    input: &Path,
    name_override: Option<&str>,
) -> CompilerResult<CompiledPagesSite> {
    if !input.exists() {
        return Err(CompilerError::Resolve {
            specifier: input.display().to_string(),
            from: PathBuf::from("."),
            reason: "Grexie Pages input path does not exist".to_string(),
        });
    }

    let abs = std::fs::canonicalize(input).unwrap_or_else(|_| input.to_path_buf());
    let (project_root, single_md) = if abs.is_dir() {
        (abs.clone(), None)
    } else {
        let parent = abs.parent().unwrap_or(Path::new(".")).to_path_buf();
        (parent, Some(abs.clone()))
    };

    let artifact_name = name_override
        .map(sanitize_artifact_name)
        .or_else(|| {
            project_root
                .file_name()
                .and_then(|s| s.to_str())
                .map(sanitize_artifact_name)
        })
        .unwrap_or_else(|| "pages-site".to_string());

    let mut watched_files = Vec::new();
    let solid_toml = project_root.join("solid.toml");
    if let Ok(meta) = std::fs::symlink_metadata(&solid_toml) {
        if meta.file_type().is_symlink() {
            return Err(CompilerError::Resolve {
                specifier: solid_toml.display().to_string(),
                from: project_root.clone(),
                reason: "refusing symlinked solid.toml manifest".to_string(),
            });
        }
        if meta.is_file() {
            watched_files.push(solid_toml);
        }
    }
    let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

    // Collect all files in the tree
    let mut raw_files: Vec<(String, PathBuf)> = Vec::new();
    if let Some(single) = single_md {
        let fname = single
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("index.md")
            .to_string();
        raw_files.push((fname, single));
    } else {
        collect_pages_dir(&project_root, &project_root, &mut raw_files)?;
    }

    // Track cascading stylesheet directories for index.css, header.css, sidebar.css, footer.css.
    let mut index_css_dirs: BTreeSet<String> = BTreeSet::new();
    let mut header_css_dirs: BTreeSet<String> = BTreeSet::new();
    let mut sidebar_css_dirs: BTreeSet<String> = BTreeSet::new();
    let mut footer_css_dirs: BTreeSet<String> = BTreeSet::new();

    // Track nearest-ancestor replacement layout markdown fragments (`header.md`, `sidebar.md`, `footer.md`).
    let mut header_mds: BTreeMap<String, String> = BTreeMap::new();
    let mut sidebar_mds: BTreeMap<String, String> = BTreeMap::new();
    let mut footer_mds: BTreeMap<String, String> = BTreeMap::new();

    let mut vfs_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    vfs_files.insert(
        "_pages/gfm.css".to_string(),
        DEFAULT_GFM_CSS.as_bytes().to_vec(),
    );

    let mut page_md_entries: Vec<(String, PathBuf)> = Vec::new();

    for (rel, full_path) in raw_files {
        watched_files.push(full_path.clone());
        if rel == "solid.toml" {
            continue;
        }

        if let Some(dir) = match_named_file_dir(&rel, "index.css") {
            index_css_dirs.insert(dir);
        } else if let Some(dir) = match_named_file_dir(&rel, "header.css") {
            header_css_dirs.insert(dir);
        } else if let Some(dir) = match_named_file_dir(&rel, "sidebar.css") {
            sidebar_css_dirs.insert(dir);
        } else if let Some(dir) = match_named_file_dir(&rel, "footer.css") {
            footer_css_dirs.insert(dir);
        }

        let bytes = std::fs::read(&full_path).map_err(|e| {
            CompilerError::Codegen(format!("failed to read '{}': {e}", full_path.display()))
        })?;

        if rel.ends_with(".md") {
            // Always preserve raw markdown in VFS (for `?raw=1` or explicit `.md` access).
            vfs_files.insert(rel.clone(), bytes.clone());

            // Check special chrome fragments (`header.md`, `sidebar.md`, `footer.md`):
            // these are rendered into page layouts rather than standalone pages!
            if let Some(dir) = match_named_file_dir(&rel, "header.md") {
                header_mds.insert(dir, String::from_utf8_lossy(&bytes).into_owned());
            } else if let Some(dir) = match_named_file_dir(&rel, "sidebar.md") {
                sidebar_mds.insert(dir, String::from_utf8_lossy(&bytes).into_owned());
            } else if let Some(dir) = match_named_file_dir(&rel, "footer.md") {
                footer_mds.insert(dir, String::from_utf8_lossy(&bytes).into_owned());
            } else {
                page_md_entries.push((rel, full_path));
            }
        } else {
            // Store all supporting files (`index.css`, `header.css`, `sidebar.css`, `footer.css`,
            // images, JS, fonts, etc.) directly in the `.solid` bundle's `/public` VFS.
            vfs_files.insert(rel, bytes);
        }
    }

    // Render every regular Markdown page into its Grexie Pages HTML route
    let mut page_count = 0usize;
    for (rel_md, full_path) in page_md_entries {
        let md_src_raw = std::fs::read_to_string(&full_path).map_err(|e| {
            CompilerError::Codegen(format!(
                "failed to read UTF-8 '{}': {e}",
                full_path.display()
            ))
        })?;
        let source_dir = parent_dir_of(&rel_md);
        let (fm_check, body_part) = parse_frontmatter(&md_src_raw);
        let expanded_body = expand_markdown_imports(body_part, source_dir, &vfs_files);
        let md_src = if md_src_raw.len() != body_part.len() {
            let fm_prefix = &md_src_raw[..md_src_raw.len() - body_part.len()];
            format!("{fm_prefix}{expanded_body}")
        } else {
            expanded_body
        };
        let _ = fm_check;

        let (route_dir, out_html) = markdown_rel_to_route(&rel_md);

        // Resolve nearest-ancestor chrome fragments (`header.md`, `sidebar.md`, `footer.md`)
        // so e.g. `/mypage/footer.md` replaces `/footer.md` for `/mypage/` and all pages below!
        let header_html = resolve_nearest_fragment(&route_dir, &header_mds).map(|(frag_dir, md)| {
            let exp = expand_markdown_imports(md, frag_dir, &vfs_files);
            render_gfm_fragment(&exp, frag_dir).0
        });
        let sidebar_html =
            resolve_nearest_fragment(&route_dir, &sidebar_mds).map(|(frag_dir, md)| {
                let exp = expand_markdown_imports(md, frag_dir, &vfs_files);
                render_gfm_fragment(&exp, frag_dir).0
            });
        let footer_html = resolve_nearest_fragment(&route_dir, &footer_mds).map(|(frag_dir, md)| {
            let exp = expand_markdown_imports(md, frag_dir, &vfs_files);
            render_gfm_fragment(&exp, frag_dir).0
        });

        let layout = PageLayout {
            index_css: resolve_cascaded_stylesheet_href(&route_dir, &index_css_dirs, "index.css"),
            header_html,
            header_css: resolve_cascaded_stylesheet_href(
                &route_dir,
                &header_css_dirs,
                "header.css",
            ),
            sidebar_html,
            sidebar_css: resolve_cascaded_stylesheet_href(
                &route_dir,
                &sidebar_css_dirs,
                "sidebar.css",
            ),
            footer_html,
            footer_css: resolve_cascaded_stylesheet_href(
                &route_dir,
                &footer_css_dirs,
                "footer.css",
            ),
        };

        let fallback_title = if route_dir.is_empty() {
            artifact_name.clone()
        } else {
            route_dir
                .rsplit('/')
                .next()
                .unwrap_or(&artifact_name)
                .to_string()
        };

        let rendered_html = render_gfm_html(&md_src, &fallback_title, &route_dir, &layout);
        vfs_files.insert(out_html, rendered_html.into_bytes());
        page_count += 1;
    }

    Ok(CompiledPagesSite {
        artifact_name,
        project_root,
        manifest,
        vfs_files,
        watched_files,
        page_count,
    })
}

/// Packages a compiled Grexie Pages site directly into a portable `.solid` HTTP server bundle
/// (`pages-server` runtime + read-only `/public` VFS containing all rendered pages, CSS, and assets).
#[cfg(feature = "native")]
pub fn build_pages_bundle(
    input: &Path,
    output: Option<PathBuf>,
    name_override: Option<&str>,
    precompile: bool,
    signing_key: Option<&ed25519_dalek::SigningKey>,
) -> CompilerResult<crate::BuildSummary> {
    use bytes::Bytes;
    use solid_core::{MeteringConfig, SolidEngine};
    use solid_pkg::{
        package_bundle_with_mounts, AppMode, AppSection, EmbedSection, MeteringSection,
        PackedMount, SolidArtifact, SolidManifest,
    };

    let site = compile_pages_tree(input, name_override)?;
    let entry_name = format!("{}.solid", sanitize_artifact_name(&site.artifact_name));
    let mut manifest = site.manifest.unwrap_or_else(|| SolidManifest {
        app: AppSection {
            name: site.artifact_name.clone(),
            entry: entry_name.clone(),
            mode: AppMode::Auto,
            http_bind: Some("0.0.0.0:8080".to_string()),
        },
        metering: MeteringSection::default(),
        embed: EmbedSection::default(),
        signing: None,
        playground: None,
        storage: None,
        build_meta: None,
    });
    if manifest.app.entry.is_empty() {
        manifest.app.entry = entry_name.clone();
    }
    if manifest.app.http_bind.is_none() {
        manifest.app.http_bind = Some("0.0.0.0:8080".to_string());
    }

    let engine = if precompile {
        let epoch_ms = manifest
            .metering
            .epoch_interval_ms
            .or_else(|| manifest.metering.timeout_ms.map(|_| 10));
        let metering = MeteringConfig {
            fuel: manifest.metering.fuel_default,
            epoch_interval: epoch_ms.map(std::time::Duration::from_millis),
            max_memory_bytes: manifest.metering.max_memory_bytes,
        };
        Some(
            SolidEngine::new(metering)
                .map_err(|e| CompilerError::Codegen(format!("failed to init SolidEngine: {e}")))?,
        )
    } else {
        None
    };

    let stub_bytes = crate::runtime_stub::pages_runtime_stub_bytes();
    let entry_art = SolidArtifact::build_from_bytes(
        PAGES_SERVER_WASM,
        &site.artifact_name,
        engine.as_ref(),
        signing_key,
    )
    .and_then(|a| {
        a.with_runtime_stub(
            "pages",
            crate::RUNTIME_STUB_VERSION,
            stub_bytes,
            signing_key,
        )
    })
    .map_err(|e| CompilerError::Codegen(format!("failed to build pages runtime artifact: {e}")))?;

    let entry_bytes = entry_art
        .to_bytes()
        .map_err(|e| CompilerError::Codegen(e.to_string()))?;
    let mut modules = BTreeMap::new();
    modules.insert(manifest.app.entry.clone(), entry_bytes);

    let mut public_files = BTreeMap::new();
    for (k, v) in site.vfs_files {
        public_files.insert(k, Bytes::from(v));
    }
    let mounts = vec![PackedMount {
        target: "/public".to_string(),
        readonly: true,
        files: public_files,
    }];

    let output_path = output.unwrap_or_else(|| {
        PathBuf::from(format!(
            "{}.solid",
            sanitize_artifact_name(&site.artifact_name)
        ))
    });

    let footer = package_bundle_with_mounts(&manifest, modules, mounts, &output_path, signing_key)
        .map_err(|e| {
            CompilerError::Codegen(format!("failed to package pages .solid bundle: {e}"))
        })?;

    let bytes_written = std::fs::metadata(&output_path)
        .map(|m| m.len() as usize)
        .unwrap_or(footer.archive_len as usize);

    Ok(crate::BuildSummary {
        language: crate::Language::TypeScript, // unused for pages summary display
        output_path,
        artifact_name: manifest.app.name,
        bytes_written,
        is_bundle: true,
        sha256_prefix: hex::encode(footer.archive_sha256)[..12].to_string(),
        entry: "wasi:http/incoming-handler".to_string(),
        signed: footer.sig_flags == 1,
        watched_files: site.watched_files,
    })
}

/// If `rel` is `<filename>` or `<dir>/<filename>`, returns `Some(<dir>)` (`""` for root).
fn match_named_file_dir(rel: &str, filename: &str) -> Option<String> {
    if rel == filename {
        return Some(String::new());
    }
    let suffix = format!("/{filename}");
    rel.strip_suffix(&suffix).map(|d| d.to_string())
}

fn parent_dir_of(rel_path: &str) -> &str {
    let clean = rel_path.trim_start_matches('/');
    match clean.rfind('/') {
        Some(pos) => &clean[..pos],
        None => "",
    }
}

/// Resolves a relative or root-anchored `[import ...]` path safely within the site tree,
/// blocking traversal above root and any dotfile segment (`SOLID-020`).
pub fn resolve_import_rel_path(base_dir: &str, raw_target: &str) -> Option<String> {
    let target = raw_target
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '<' || c == '>');
    if target.is_empty() || target.contains('\0') || target.contains('\\') {
        return None;
    }
    let mut stack: Vec<&str> = Vec::new();
    if !target.starts_with('/') {
        for seg in base_dir.split('/').filter(|s| !s.is_empty()) {
            if seg.starts_with('.') {
                return None;
            }
            stack.push(seg);
        }
    }
    for seg in target.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                stack.pop()?;
            }
            s if s.starts_with('.') => {
                return None;
            }
            s => stack.push(s),
        }
    }
    if stack.is_empty() {
        return None;
    }
    Some(stack.join("/"))
}

/// Maximum total expanded bytes produced across `[import ...]` directives for a single page (2 MiB).
const MAX_IMPORT_EXPANDED_BYTES: usize = 2 * 1024 * 1024;
/// Maximum total `[import ...]` directive expansions performed for a single page.
const MAX_IMPORT_EXPAND_COUNT: usize = 256;

/// Expands `[import ../../file.md]` directives at the current position, skipping
/// fenced code blocks and inline code spans, with recursion depth limit, cycle guard,
/// and cumulative output byte / expansion count caps (anti-DAG-bomb).
pub fn expand_markdown_imports(
    md: &str,
    base_dir: &str,
    vfs_files: &BTreeMap<String, Vec<u8>>,
) -> String {
    let mut visited = HashSet::new();
    let mut total_bytes = md.len();
    let mut expand_count = 0usize;
    expand_markdown_imports_inner(
        md,
        base_dir,
        vfs_files,
        &mut visited,
        0,
        &mut total_bytes,
        &mut expand_count,
    )
}

fn expand_markdown_imports_inner(
    md: &str,
    base_dir: &str,
    vfs_files: &BTreeMap<String, Vec<u8>>,
    visited: &mut HashSet<String>,
    depth: usize,
    total_bytes: &mut usize,
    expand_count: &mut usize,
) -> String {
    if depth >= 16
        || *expand_count >= MAX_IMPORT_EXPAND_COUNT
        || *total_bytes >= MAX_IMPORT_EXPANDED_BYTES
        || !md.contains("[import ")
    {
        return md.to_string();
    }
    let mut out = String::with_capacity(md.len());
    let mut in_fence: Option<char> = None;

    for line in md.split_inclusive('\n') {
        let trimmed_start = line.trim_start();
        if let Some(fch) = in_fence {
            if (fch == '`' && trimmed_start.starts_with("```"))
                || (fch == '~' && trimmed_start.starts_with("~~~"))
            {
                in_fence = None;
            }
            out.push_str(line);
            continue;
        }
        if trimmed_start.starts_with("```") {
            in_fence = Some('`');
            out.push_str(line);
            continue;
        }
        if trimmed_start.starts_with("~~~") {
            in_fence = Some('~');
            out.push_str(line);
            continue;
        }
        if !line.contains("[import ") {
            out.push_str(line);
            continue;
        }

        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut in_inline_code = false;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                in_inline_code = !in_inline_code;
                out.push('`');
                i += 1;
                continue;
            }
            if !in_inline_code && line[i..].starts_with("[import ") {
                if let Some(close_rel) = line[i + 8..].find(']') {
                    let target_raw = &line[i + 8..i + 8 + close_rel];
                    if !target_raw.contains('\n') && !target_raw.contains('[') {
                        if let Some(resolved) = resolve_import_rel_path(base_dir, target_raw) {
                            if !visited.contains(&resolved)
                                && *expand_count < MAX_IMPORT_EXPAND_COUNT
                                && *total_bytes < MAX_IMPORT_EXPANDED_BYTES
                            {
                                if let Some(raw_bytes) = vfs_files.get(&resolved) {
                                    if let Ok(imported_raw) = std::str::from_utf8(raw_bytes) {
                                        let lower = resolved.to_ascii_lowercase();
                                        let imported_body = if lower.ends_with(".md")
                                            || lower.ends_with(".markdown")
                                        {
                                            let (fm, body) = parse_frontmatter(imported_raw);
                                            // Never inline draft or group-restricted pages into static HTML (`SOLID-020`).
                                            if fm.draft || !fm.groups.is_empty() {
                                                i += 8 + close_rel + 1;
                                                continue;
                                            }
                                            body
                                        } else {
                                            imported_raw
                                        };
                                        let next_bytes =
                                            total_bytes.saturating_add(imported_body.len());
                                        if next_bytes <= MAX_IMPORT_EXPANDED_BYTES {
                                            *expand_count += 1;
                                            *total_bytes = next_bytes;
                                            visited.insert(resolved.clone());
                                            let child_dir = parent_dir_of(&resolved);
                                            let expanded = expand_markdown_imports_inner(
                                                imported_body,
                                                child_dir,
                                                vfs_files,
                                                visited,
                                                depth + 1,
                                                total_bytes,
                                                expand_count,
                                            );
                                            visited.remove(&resolved);
                                            out.push_str(expanded.trim_end_matches('\n'));
                                            i += 8 + close_rel + 1;
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(ch) = line[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    out
}

/// Returns true only for safe hyperlink / image URLs (`SOLID-020`).
fn is_safe_markdown_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("mailto:")
        || lower.starts_with('/')
        || lower.starts_with("./")
        || lower.starts_with("../")
        || lower.starts_with('#')
        || lower.starts_with('?')
    {
        return !lower.starts_with("//");
    }
    let first_sep = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
    !trimmed[..first_sep].contains(':')
}

/// Maps a relative Markdown path to `(route_dir, output_html_rel)`.
pub fn markdown_rel_to_route(rel_md: &str) -> (String, String) {
    let clean = rel_md.trim_start_matches('/');
    if clean == "index.md" {
        return (String::new(), "index.html".to_string());
    }
    if let Some(dir) = clean.strip_suffix("/index.md") {
        let d = dir.trim_end_matches('/').to_string();
        let html = if d.is_empty() {
            "index.html".to_string()
        } else {
            format!("{d}/index.html")
        };
        return (d, html);
    }
    let stem = clean.strip_suffix(".md").unwrap_or(clean).trim_end_matches('/');
    (stem.to_string(), format!("{stem}/index.html"))
}

/// Resolves the nearest-ancestor layout fragment (`header.md`, `sidebar.md`, `footer.md`)
/// along the directory chain from root `""` down to `route_dir`.
/// A nested fragment (e.g. `/mypage/footer.md`) replaces any higher fragment for `/mypage` and below.
pub fn resolve_nearest_fragment<'a>(
    route_dir: &str,
    fragments: &'a BTreeMap<String, String>,
) -> Option<(&'a str, &'a str)> {
    let mut best: Option<(&'a str, &'a str)> = fragments
        .get_key_value("")
        .map(|(k, v)| (k.as_str(), v.as_str()));
    if !route_dir.is_empty() {
        let mut prefix = String::new();
        for seg in route_dir.split('/').filter(|s| !s.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if let Some((k, v)) = fragments.get_key_value(&prefix) {
                best = Some((k.as_str(), v.as_str()));
            }
        }
    }
    best
}

/// Finds the deepest `<css_name>` (`index.css`, `header.css`, `sidebar.css`, `footer.css`)
/// along the ancestor chain from root `""` to `route_dir`.
pub fn resolve_cascaded_stylesheet_href(
    route_dir: &str,
    css_dirs: &BTreeSet<String>,
    css_name: &str,
) -> Option<String> {
    let mut deepest: Option<String> = None;
    if css_dirs.contains("") {
        deepest = Some(format!("/{css_name}"));
    }
    if !route_dir.is_empty() {
        let mut prefix = String::new();
        for seg in route_dir.split('/').filter(|s| !s.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if css_dirs.contains(&prefix) {
                deepest = Some(format!("/{prefix}/{css_name}"));
            }
        }
    }
    deepest
}

/// Renders a GitHub Flavored Markdown fragment into `(html, Option<first_h1_title>)`.
pub fn render_gfm_fragment(markdown: &str, route_dir: &str) -> (String, Option<String>) {
    let options = Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_FOOTNOTES
        | Options::ENABLE_HEADING_ATTRIBUTES
        | Options::ENABLE_GFM;

    let mut events: Vec<Event<'_>> = Vec::new();
    let mut anchors: HashSet<String> = HashSet::new();
    let mut heading_start: Option<usize> = None;
    let mut heading_text = String::new();
    let mut page_title: Option<String> = None;
    let mut in_link = false;
    let mut in_code_block = false;
    let mut active_embed: Option<(SocialEmbed, String)> = None;

    let mut raw_events: Vec<Event<'_>> = Vec::new();
    for ev in Parser::new_ext(markdown, options) {
        if let Event::Text(t) = ev {
            if let Some(Event::Text(prev)) = raw_events.last_mut() {
                let mut merged = prev.to_string();
                merged.push_str(&t);
                *prev = merged.into();
                continue;
            }
            raw_events.push(Event::Text(t));
        } else {
            raw_events.push(ev);
        }
    }

    for event in raw_events {
        if let Some((ref embed, ref mut alt_buf)) = active_embed {
            match event {
                Event::Text(ref t) | Event::Code(ref t) => {
                    alt_buf.push_str(t);
                    continue;
                }
                Event::End(TagEnd::Image) => {
                    let html_embed = render_social_embed(embed, alt_buf.trim());
                    events.push(Event::Html(html_embed.into()));
                    active_embed = None;
                    continue;
                }
                _ => continue,
            }
        }

        match event {
            // Escape untrusted raw HTML from Markdown to prevent stored XSS (`SOLID-020`).
            Event::Html(raw) | Event::InlineHtml(raw) => {
                events.push(Event::Text(raw));
            }
            Event::Start(Tag::CodeBlock(_)) => {
                in_code_block = true;
                events.push(event);
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code_block = false;
                events.push(event);
            }
            Event::Start(Tag::Image {
                link_type,
                dest_url,
                title,
                id,
            }) => {
                if let Some(embed) = detect_social_embed(&dest_url) {
                    active_embed = Some((embed, String::new()));
                } else {
                    let safe_url = if is_safe_markdown_url(&dest_url) {
                        dest_url
                    } else {
                        "".into()
                    };
                    events.push(Event::Start(Tag::Image {
                        link_type,
                        dest_url: safe_url,
                        title,
                        id,
                    }));
                }
            }
            Event::Start(Tag::Heading {
                level,
                id,
                classes,
                attrs,
            }) => {
                heading_start = Some(events.len());
                heading_text.clear();
                let safe_attrs = attrs
                    .into_iter()
                    .filter(|(k, _)| {
                        let kl = k.to_ascii_lowercase();
                        !kl.starts_with("on")
                            && kl != "style"
                            && kl != "srcdoc"
                            && kl != "formaction"
                    })
                    .collect();
                events.push(Event::Start(Tag::Heading {
                    level,
                    id,
                    classes,
                    attrs: safe_attrs,
                }));
            }
            Event::Text(ref t) if heading_start.is_some() => {
                heading_text.push_str(t);
                events.push(event);
            }
            Event::Code(ref t) if heading_start.is_some() => {
                heading_text.push_str(t);
                events.push(event);
            }
            Event::Text(ref t) if !in_link && !in_code_block && t.contains("[login]") => {
                expand_login_token(t, &mut events);
            }
            Event::End(TagEnd::Heading(level)) => {
                if let Some(start_idx) = heading_start.take() {
                    if page_title.is_none()
                        && level == HeadingLevel::H1
                        && !heading_text.trim().is_empty()
                    {
                        page_title = Some(heading_text.trim().to_string());
                    }
                    let id = unique_slug(&heading_text, &mut anchors);
                    if let Event::Start(Tag::Heading {
                        id: ref mut slot, ..
                    }) = events[start_idx]
                    {
                        if slot.is_none() {
                            *slot = Some(id.clone().into());
                        }
                    }
                    events.push(Event::InlineHtml(
                        format!(
                            "<a class=\"anchor\" href=\"#{id}\" aria-label=\"Link to {}\">#</a>",
                            html_escape(&heading_text)
                        )
                        .into(),
                    ));
                }
                events.push(Event::End(TagEnd::Heading(level)));
            }
            Event::Start(Tag::BlockQuote(Some(kind))) => {
                let (cls, label) = match kind {
                    BlockQuoteKind::Note => ("note", "Note"),
                    BlockQuoteKind::Tip => ("tip", "Tip"),
                    BlockQuoteKind::Important => ("important", "Important"),
                    BlockQuoteKind::Warning => ("warning", "Warning"),
                    BlockQuoteKind::Caution => ("caution", "Caution"),
                };
                events.push(Event::Html(
                    format!(
                        "<div class=\"markdown-alert markdown-alert-{cls}\"><p class=\"markdown-alert-title\">{label}</p>"
                    )
                    .into(),
                ));
            }
            Event::End(TagEnd::BlockQuote(Some(_))) => {
                events.push(Event::Html("</div>".into()));
            }
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                title,
                id,
            }) => {
                in_link = true;
                let rewritten = if is_safe_markdown_url(&dest_url) {
                    rewrite_markdown_link(&dest_url, route_dir)
                } else {
                    "#".to_string()
                };
                events.push(Event::Start(Tag::Link {
                    link_type,
                    dest_url: rewritten.into(),
                    title,
                    id,
                }));
            }
            Event::End(TagEnd::Link) => {
                in_link = false;
                events.push(event);
            }
            other => events.push(other),
        }
    }

    let mut out = String::new();
    html::push_html(&mut out, events.into_iter());
    (out, page_title)
}

/// Parses optional leading YAML frontmatter (`---` ... `---`) extracting `title`, `date`, `author`, `draft`, `groups`, `categories`, `tags`.
#[derive(Debug, Clone, Default)]
pub struct PageFrontmatter {
    pub title: Option<String>,
    pub date: Option<String>,
    pub author: Option<String>,
    pub draft: bool,
    pub groups: Vec<String>,
    pub categories: Vec<String>,
    pub tags: Vec<String>,
}

pub fn parse_frontmatter(raw: &str) -> (PageFrontmatter, &str) {
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let after_open = if let Some(r) = trimmed.strip_prefix("---\r\n") {
        r
    } else if let Some(r) = trimmed.strip_prefix("---\n") {
        r
    } else {
        return (PageFrontmatter::default(), raw);
    };
    let mut fm_end: Option<(usize, usize)> = None;
    let mut offset = 0usize;
    for line in after_open.split_inclusive('\n') {
        let stripped = line.trim_end_matches(|c| c == '\r' || c == '\n');
        if stripped == "---" || stripped == "..." {
            fm_end = Some((offset, offset + line.len()));
            break;
        }
        offset += line.len();
    }
    let Some((end_yaml, body_start)) = fm_end else {
        return (PageFrontmatter::default(), raw);
    };
    let yaml_block = &after_open[..end_yaml];
    let body = &after_open[body_start..];
    let mut fm = PageFrontmatter::default();
    let mut active_list: Option<&str> = None;

    for line in yaml_block.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(kind) = active_list {
            if let Some(item) = t.strip_prefix("- ") {
                let raw_item = item.trim().trim_matches(|c| c == '"' || c == '\'');
                if !raw_item.is_empty() {
                    match kind {
                        "groups" => fm.groups.push(raw_item.to_string()),
                        "categories" => {
                            let s = slugify_path_term(raw_item);
                            if !s.is_empty() && !fm.categories.contains(&s) {
                                fm.categories.push(s);
                            }
                        }
                        "tags" => {
                            let s = slugify_path_term(raw_item);
                            if !s.is_empty() && !fm.tags.contains(&s) {
                                fm.tags.push(s);
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            } else {
                active_list = None;
            }
        }
        if let Some((k, v)) = t.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "title" => {
                    let clean = val.trim_matches(|c| c == '"' || c == '\'');
                    if !clean.is_empty() {
                        fm.title = Some(clean.to_string());
                    }
                }
                "date" => {
                    let clean = val.trim_matches(|c| c == '"' || c == '\'').trim();
                    if !clean.is_empty() {
                        fm.date = Some(clean.to_string());
                    }
                }
                "author" => {
                    let clean = val.trim_matches(|c| c == '"' || c == '\'').trim();
                    let s = slugify_path_term(clean);
                    if !s.is_empty() {
                        fm.author = Some(s);
                    }
                }
                "draft" => {
                    fm.draft = val.eq_ignore_ascii_case("true")
                        || val == "1"
                        || val.eq_ignore_ascii_case("yes");
                }
                "groups" => {
                    if val.is_empty() {
                        active_list = Some("groups");
                    } else {
                        for part in val.trim_start_matches('[').trim_end_matches(']').split(',') {
                            let g = part.trim().trim_matches(|c| c == '"' || c == '\'');
                            if !g.is_empty() {
                                fm.groups.push(g.to_string());
                            }
                        }
                    }
                }
                "categories" => {
                    if val.is_empty() {
                        active_list = Some("categories");
                    } else {
                        for part in val.trim_start_matches('[').trim_end_matches(']').split(',') {
                            let s = slugify_path_term(part.trim().trim_matches(|c| c == '"' || c == '\''));
                            if !s.is_empty() && !fm.categories.contains(&s) {
                                fm.categories.push(s);
                            }
                        }
                    }
                }
                "tags" => {
                    if val.is_empty() {
                        active_list = Some("tags");
                    } else {
                        for part in val.trim_start_matches('[').trim_end_matches(']').split(',') {
                            let s = slugify_path_term(part.trim().trim_matches(|c| c == '"' || c == '\''));
                            if !s.is_empty() && !fm.tags.contains(&s) {
                                fm.tags.push(s);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    (fm, body)
}

fn slugify_path_term(raw: &str) -> String {
    raw.split('/')
        .map(|seg| {
            seg.to_lowercase()
                .split(|c: char| !c.is_alphanumeric())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("-")
        })
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

/// Renders a GitHub Flavored Markdown document into a complete semantic HTML5 page with
/// optional header, sidebar, footer fragments, frontmatter taxonomy pills, and cascading stylesheets.
pub fn render_gfm_html(
    markdown: &str,
    fallback_title: &str,
    route_dir: &str,
    layout: &PageLayout,
) -> String {
    let (fm, body_md) = parse_frontmatter(markdown);
    let (rendered_body, h1_title) = render_gfm_fragment(body_md, route_dir);
    let mut body_html = String::new();
    if let Some(t) = &fm.title {
        body_html.push_str(&format!("<h1 class=\"pages-title\">{}</h1>\n", html_escape(t)));
    }
    if fm.author.is_some() || fm.date.is_some() {
        body_html.push_str("<div class=\"pages-meta\">");
        if let Some(a) = &fm.author {
            let esc = html_escape(a);
            body_html.push_str(&format!(
                "<a class=\"pages-author\" href=\"/authors/{esc}\" rel=\"author\">{esc}</a>"
            ));
            if fm.date.is_some() {
                body_html.push_str(" <span class=\"pages-meta-sep\">·</span> ");
            }
        }
        if let Some(d) = &fm.date {
            let esc = html_escape(d);
            body_html.push_str(&format!(
                "<time class=\"pages-date\" datetime=\"{esc}\">{esc}</time>"
            ));
        }
        body_html.push_str("</div>\n");
    }
    body_html.push_str(&rendered_body);
    if !fm.categories.is_empty() || !fm.tags.is_empty() {
        body_html.push_str("\n<div class=\"pages-taxonomy\">");
        if !fm.categories.is_empty() {
            body_html.push_str("<div class=\"pages-tax-group\"><span>Categories:</span>");
            for c in &fm.categories {
                let esc = html_escape(c);
                body_html.push_str(&format!(
                    " <a class=\"pages-tax-pill pages-cat\" href=\"/{esc}/\">{esc}</a>"
                ));
            }
            body_html.push_str("</div>");
        }
        if !fm.tags.is_empty() {
            body_html.push_str("<div class=\"pages-tax-group\"><span>Tags:</span>");
            for t in &fm.tags {
                let esc = html_escape(t);
                body_html.push_str(&format!(
                    " <a class=\"pages-tax-pill pages-tag\" href=\"/tags/{esc}\">#{esc}</a>"
                ));
            }
            body_html.push_str("</div>");
        }
        body_html.push_str("</div>");
    }
    let title = fm
        .title
        .as_deref()
        .or(h1_title.as_deref())
        .unwrap_or(fallback_title);
    let raw_href = if route_dir.is_empty() {
        "/?raw=1".to_string()
    } else {
        format!("/{route_dir}/?raw=1")
    };

    let mut css_links = String::new();
    for href in [
        layout.index_css.as_deref(),
        layout.header_css.as_deref(),
        layout.sidebar_css.as_deref(),
        layout.footer_css.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        css_links.push_str(&format!(
            "\n  <link rel=\"stylesheet\" href=\"{}\">",
            html_escape(href)
        ));
    }

    let header_block = match &layout.header_html {
        Some(h) => format!("\n  <header class=\"pages-header\">\n{h}\n  </header>"),
        None => String::new(),
    };

    let body_shell = match &layout.sidebar_html {
        Some(sb) => format!(
            "\n  <div class=\"pages-shell has-sidebar\">\n    <aside class=\"pages-sidebar\">\n{sb}\n    </aside>\n    <main class=\"markdown-body\">\n{body_html}\n    </main>\n  </div>"
        ),
        None => format!(
            "\n  <div class=\"pages-shell\">\n    <main class=\"markdown-body\">\n{body_html}\n    </main>\n  </div>"
        ),
    };

    let footer_block = match &layout.footer_html {
        Some(f) => format!("\n  <footer class=\"pages-footer\">\n{f}\n  </footer>"),
        None => format!(
            "\n  <footer class=\"pages-footer\">\n    <span>Built with <a href=\"https://pages.grexie.com\" rel=\"noopener\">Grexie Pages</a> on <a href=\"https://solid.grexie.com\" rel=\"noopener\">Solid</a></span>\n    <a href=\"{raw}\">View Markdown</a>\n  </footer>",
            raw = html_escape(&raw_href)
        ),
    };

    let date_meta = fm
        .date
        .as_deref()
        .map(|d| {
            format!(
                "\n  <meta property=\"article:published_time\" content=\"{}\">",
                html_escape(d)
            )
        })
        .unwrap_or_default();

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>{date_meta}
  <link rel="alternate" type="text/markdown" href="{raw_href}">
  <link rel="stylesheet" href="/_pages/gfm.css">{css_links}
</head>
<body>{header_block}{body_shell}{footer_block}
</body>
</html>
"#,
        title = html_escape(title),
        date_meta = date_meta,
        raw_href = html_escape(&raw_href),
        css_links = css_links,
        header_block = header_block,
        body_shell = body_shell,
        footer_block = footer_block,
    )
}

fn rewrite_markdown_link(url: &str, route_dir: &str) -> String {
    if url.starts_with("http://")
        || url.starts_with("https://")
        || url.starts_with("mailto:")
        || url.starts_with('#')
    {
        return url.to_string();
    }
    let (path_part, frag) = match url.split_once('#') {
        Some((p, f)) => (p, Some(f)),
        None => (url, None),
    };
    if !path_part.ends_with(".md") {
        return url.to_string();
    }
    let normalized = if path_part.starts_with('/') {
        path_part.trim_start_matches('/').to_string()
    } else {
        let rel = path_part.trim_start_matches("./");
        if route_dir.is_empty() {
            rel.to_string()
        } else {
            format!("{route_dir}/{rel}")
        }
    };
    let (target_dir, _) = markdown_rel_to_route(&normalized);
    let mut out = if target_dir.is_empty() {
        "/".to_string()
    } else {
        format!("/{target_dir}/")
    };
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

fn unique_slug(label: &str, used: &mut HashSet<String>) -> String {
    let base: String = label
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let stem = if base.is_empty() { "section" } else { &base };
    let mut cand = stem.to_string();
    let mut n = 2usize;
    while !used.insert(cand.clone()) {
        cand = format!("{stem}-{n}");
        n += 1;
    }
    cand
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn collect_pages_dir(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> CompilerResult<()> {
    let rd = std::fs::read_dir(dir).map_err(|e| {
        CompilerError::Codegen(format!("failed to read dir '{}': {e}", dir.display()))
    })?;
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();

    for p in entries {
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname.is_empty()
            || matches!(
                fname,
                ".git" | "node_modules" | "target" | "dist" | ".DS_Store"
            )
            || (fname.starts_with('.')
                && !matches!(
                    fname,
                    ".well-known" | ".categories.yml" | ".tags.yml" | ".authors.yml"
                ))
        {
            continue;
        }
        let meta = std::fs::symlink_metadata(&p).map_err(|e| {
            CompilerError::Codegen(format!("failed to stat '{}': {e}", p.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(CompilerError::Codegen(format!(
                "symlinks are forbidden in Grexie Pages source tree: '{}'",
                p.display()
            )));
        }
        if meta.is_dir() {
            collect_pages_dir(root, &p, out)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, p));
        }
    }
    Ok(())
}

const DEFAULT_GFM_CSS: &str = r#"/* Grexie Pages — GitHub Flavored Markdown Base Stylesheet (https://pages.grexie.com) */
:root {
  color-scheme: light dark;
  --fg: #1f2328;
  --fg-muted: #59636e;
  --bg: #ffffff;
  --bg-subtle: #f6f8fa;
  --border: #d1d9e0;
  --accent: #0969da;
}
@media (prefers-color-scheme: dark) {
  :root {
    --fg: #e6edf3;
    --fg-muted: #9198a1;
    --bg: #0d1117;
    --bg-subtle: #161b22;
    --border: #30363d;
    --accent: #58a6ff;
  }
}
*, *::before, *::after { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans", Helvetica, Arial, sans-serif;
  font-size: 16px;
  line-height: 1.65;
}
.pages-header {
  border-bottom: 1px solid var(--border);
  background: var(--bg-subtle);
  padding: 14px 24px;
}
.pages-header > :first-child { margin-top: 0; }
.pages-header > :last-child { margin-bottom: 0; }
.pages-shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: 36px 24px 64px;
}
.pages-shell.has-sidebar {
  display: grid;
  grid-template-columns: 240px minmax(0, 1fr);
  gap: 40px;
  align-items: start;
}
.pages-sidebar {
  position: sticky;
  top: 24px;
  padding: 16px 18px;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--bg-subtle);
  font-size: 14.5px;
}
.pages-sidebar > :first-child { margin-top: 0; }
.pages-sidebar > :last-child { margin-bottom: 0; }
.pages-sidebar ul { padding-left: 1.1em; margin: 0.4em 0; }
.pages-sidebar a { color: var(--accent); text-decoration: none; }
.pages-sidebar a:hover { text-decoration: underline; }
.markdown-body {
  max-width: 860px;
  margin: 0 auto;
  width: 100%;
  min-width: 0;
}
.pages-shell.has-sidebar .markdown-body { margin: 0; max-width: none; }
.markdown-body h1, .markdown-body h2, .markdown-body h3, .markdown-body h4 {
  margin-top: 1.5em;
  margin-bottom: 0.6em;
  font-weight: 600;
  line-height: 1.25;
}
.markdown-body h1 { font-size: 2em; padding-bottom: 0.3em; border-bottom: 1px solid var(--border); }
.markdown-body h2 { font-size: 1.5em; padding-bottom: 0.25em; border-bottom: 1px solid var(--border); }
.markdown-body a { color: var(--accent); text-decoration: none; }
.markdown-body a:hover { text-decoration: underline; }
.markdown-body .anchor { margin-left: 0.35em; opacity: 0; font-weight: 400; }
.markdown-body :is(h1,h2,h3,h4):hover .anchor { opacity: 0.7; }
.markdown-body code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.88em;
  padding: 0.15em 0.38em;
  border-radius: 6px;
  background: var(--bg-subtle);
}
.markdown-body pre {
  padding: 16px;
  overflow: auto;
  border-radius: 8px;
  background: var(--bg-subtle);
  border: 1px solid var(--border);
}
.markdown-body pre code { padding: 0; background: transparent; }
.markdown-body blockquote {
  margin: 1em 0;
  padding: 0.2em 1em;
  color: var(--fg-muted);
  border-left: 3px solid var(--border);
}
.markdown-body table {
  border-collapse: collapse;
  width: 100%;
  margin: 1.2em 0;
  overflow: auto;
}
.markdown-body th, .markdown-body td {
  padding: 8px 13px;
  border: 1px solid var(--border);
  text-align: left;
}
.markdown-body th { background: var(--bg-subtle); font-weight: 600; }
.markdown-body img { max-width: 100%; height: auto; }
.markdown-body hr { border: 0; border-top: 1px solid var(--border); margin: 2em 0; }
.markdown-alert {
  padding: 0.75em 1em;
  margin: 1em 0;
  border-left: 4px solid var(--accent);
  background: var(--bg-subtle);
  border-radius: 0 8px 8px 0;
}
.markdown-alert-title { font-weight: 600; margin: 0 0 0.35em; }
.markdown-alert-tip { border-left-color: #2da44e; }
.markdown-alert-important { border-left-color: #8250df; }
.markdown-alert-warning { border-left-color: #bf8700; }
.markdown-alert-caution { border-left-color: #cf222e; }
.pages-footer {
  max-width: 1120px;
  margin: 0 auto;
  padding: 16px 24px 40px;
  border-top: 1px solid var(--border);
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  font-size: 13px;
  color: var(--fg-muted);
}
.pages-footer a { color: var(--accent); text-decoration: none; }
.pages-taxonomy {
  margin-top: 2em;
  padding-top: 1em;
  border-top: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  gap: 10px 18px;
  font-size: 13px;
  color: var(--fg-muted);
}
.pages-tax-group { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.pages-tax-pill {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  color: var(--accent) !important;
  text-decoration: none !important;
  font-weight: 500;
}
.pages-tax-pill:hover { border-color: var(--accent); }
.pages-taxonomy-header {
  margin-bottom: 1.8em;
  padding-bottom: 1.2em;
  border-bottom: 1px solid var(--border);
}
.pages-taxonomy-header > :first-child { margin-top: 0; }
.pages-taxonomy-header > :last-child { margin-bottom: 0; }
.pages-breadcrumb {
  font-size: 13.5px;
  color: var(--fg-muted);
  margin: -0.5em 0 1.2em;
}
.pages-meta {
  font-size: 13.5px;
  color: var(--fg-muted);
  margin: -0.4em 0 1.4em;
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}
.pages-meta-avatar {
  width: 22px;
  height: 22px;
  border-radius: 999px;
  object-fit: cover;
}
.pages-author-card {
  margin-bottom: 1.8em;
  padding-bottom: 1.2em;
  border-bottom: 1px solid var(--border);
}
.pages-author-avatar {
  width: 64px;
  height: 64px;
  border-radius: 999px;
  object-fit: cover;
  margin-bottom: 10px;
}
.pages-author-bio { color: var(--fg-muted); }
.pages-author-socials {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 10px;
}
.pages-social-link {
  display: inline-flex;
  align-items: center;
  padding: 2px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 500;
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  color: var(--accent) !important;
  text-decoration: none !important;
}
.pages-social-link:hover { border-color: var(--accent); }
.pages-meta-social { font-size: 11.5px; padding: 1px 8px; }
.pages-list-date {
  font-size: 12.5px;
  color: var(--fg-muted);
  margin-left: 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
.pages-login-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 7px 16px;
  border-radius: 999px;
  background: var(--accent);
  color: #ffffff !important;
  font-size: 14px;
  font-weight: 600;
  text-decoration: none !important;
  transition: opacity 0.15s ease, transform 0.15s ease;
}
.pages-login-btn:hover { opacity: 0.9; transform: translateY(-1px); }
.pages-embed {
  margin: 1.5em 0;
  border-radius: 12px;
  overflow: hidden;
  border: 1px solid var(--border);
  background: var(--bg-subtle);
}
.pages-embed-youtube { position: relative; aspect-ratio: 16 / 9; }
.pages-embed-youtube.is-short { max-width: 360px; aspect-ratio: 9 / 16; }
.pages-embed-youtube iframe {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  border: 0;
}
.pages-embed-tiktok { max-width: 360px; }
.pages-embed-tiktok iframe { width: 100%; height: 640px; border: 0; display: block; }
.pages-embed-instagram { max-width: 440px; }
.pages-embed-instagram iframe { width: 100%; height: 560px; border: 0; display: block; }
.pages-embed-instagram-story {
  max-width: 380px;
  padding: 18px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
}
.pages-embed-story-meta { display: flex; flex-direction: column; gap: 2px; }
.pages-embed-story-meta strong { font-size: 14.5px; }
.pages-embed-story-meta span { font-size: 13px; color: var(--fg-muted); }
.pages-embed-story-link {
  padding: 7px 14px;
  border-radius: 999px;
  background: linear-gradient(135deg, #f58529, #dd2a7b, #8134af);
  color: #ffffff !important;
  font-size: 13px;
  font-weight: 600;
  text-decoration: none !important;
  white-space: nowrap;
}
@media (max-width: 820px) {
  .pages-shell.has-sidebar { display: block; }
  .pages-sidebar { position: static; margin-bottom: 24px; }
}
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
enum SocialEmbed {
    YouTube { id: String, is_short: bool },
    TikTok { video_id: String, url: String },
    InstagramMedia { kind: String, code: String },
    InstagramStory { user: String, story_id: String, url: String },
}

fn is_safe_id(s: &str, min_len: usize, max_len: usize) -> bool {
    s.len() >= min_len
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn detect_social_embed(raw_url: &str) -> Option<SocialEmbed> {
    let url = raw_url.trim();
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let (host_raw, rest) = match without_scheme.split_once('/') {
        Some((h, r)) => (h, r),
        None => (without_scheme, ""),
    };
    let host = host_raw
        .split(':')
        .next()
        .unwrap_or(host_raw)
        .to_ascii_lowercase();
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p.trim_end_matches('/'), q),
        None => (rest.trim_end_matches('/'), ""),
    };
    let path_clean = path.split('#').next().unwrap_or(path);
    let query_clean = query.split('#').next().unwrap_or(query);

    // 1. YouTube (watch?v=, youtu.be/, /shorts/, /embed/)
    if matches!(
        host.as_str(),
        "youtube.com"
            | "www.youtube.com"
            | "m.youtube.com"
            | "youtu.be"
            | "www.youtube-nocookie.com"
            | "youtube-nocookie.com"
    ) {
        if host == "youtu.be" {
            let id = path_clean.split('/').next().unwrap_or("");
            if is_safe_id(id, 6, 20) {
                return Some(SocialEmbed::YouTube {
                    id: id.to_string(),
                    is_short: false,
                });
            }
        } else if path_clean == "watch" {
            for kv in query_clean.split('&') {
                if let Some(id) = kv.strip_prefix("v=") {
                    if is_safe_id(id, 6, 20) {
                        return Some(SocialEmbed::YouTube {
                            id: id.to_string(),
                            is_short: false,
                        });
                    }
                }
            }
        } else if let Some(rest_id) = path_clean.strip_prefix("shorts/") {
            let id = rest_id.split('/').next().unwrap_or("");
            if is_safe_id(id, 6, 20) {
                return Some(SocialEmbed::YouTube {
                    id: id.to_string(),
                    is_short: true,
                });
            }
        } else if let Some(rest_id) = path_clean.strip_prefix("embed/") {
            let id = rest_id.split('/').next().unwrap_or("");
            if is_safe_id(id, 6, 20) {
                return Some(SocialEmbed::YouTube {
                    id: id.to_string(),
                    is_short: false,
                });
            }
        }
    }

    // 2. TikTok (`/@user/video/<id>`, `/embed/v2/<id>`, `/v/<id>.html`)
    if matches!(
        host.as_str(),
        "tiktok.com" | "www.tiktok.com" | "m.tiktok.com" | "vm.tiktok.com"
    ) {
        let segs: Vec<&str> = path_clean.split('/').filter(|s| !s.is_empty()).collect();
        let mut vid: Option<&str> = None;
        for w in segs.windows(2) {
            if matches!(w[0], "video" | "v" | "v2") {
                let candidate = w[1].strip_suffix(".html").unwrap_or(w[1]);
                if !candidate.is_empty() && candidate.bytes().all(|b| b.is_ascii_digit()) {
                    vid = Some(candidate);
                    break;
                }
            }
        }
        if let Some(video_id) = vid {
            return Some(SocialEmbed::TikTok {
                video_id: video_id.to_string(),
                url: url.to_string(),
            });
        }
    }

    // 3. Instagram Stories (`/stories/<user>/<id>`), Reels (`/reel/<code>`), Posts (`/p/<code>`)
    if matches!(
        host.as_str(),
        "instagram.com" | "www.instagram.com" | "m.instagram.com"
    ) {
        let segs: Vec<&str> = path_clean.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() >= 3 && segs[0] == "stories" {
            let user = segs[1];
            let story_id = segs[2];
            if is_safe_id(user, 1, 40) && is_safe_id(story_id, 4, 30) {
                return Some(SocialEmbed::InstagramStory {
                    user: user.to_string(),
                    story_id: story_id.to_string(),
                    url: format!("https://www.instagram.com/stories/{user}/{story_id}/"),
                });
            }
        } else if segs.len() >= 2 && matches!(segs[0], "p" | "reel" | "reels" | "tv") {
            let kind = if segs[0] == "reels" { "reel" } else { segs[0] };
            let code = segs[1];
            if is_safe_id(code, 5, 40) {
                return Some(SocialEmbed::InstagramMedia {
                    kind: kind.to_string(),
                    code: code.to_string(),
                });
            }
        }
    }

    None
}

fn render_social_embed(embed: &SocialEmbed, alt: &str) -> String {
    match embed {
        SocialEmbed::YouTube { id, is_short } => {
            let title = if alt.is_empty() { "YouTube video" } else { alt };
            let short_cls = if *is_short { " is-short" } else { "" };
            format!(
                "<figure class=\"pages-embed pages-embed-youtube{short_cls}\" data-embed-provider=\"youtube\"><iframe src=\"https://www.youtube-nocookie.com/embed/{id}\" title=\"{title}\" loading=\"lazy\" allow=\"accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share\" referrerpolicy=\"strict-origin-when-cross-origin\" allowfullscreen></iframe></figure>",
                id = html_escape(id),
                title = html_escape(title),
            )
        }
        SocialEmbed::TikTok { video_id, url } => {
            let title = if alt.is_empty() { "TikTok video" } else { alt };
            format!(
                "<figure class=\"pages-embed pages-embed-tiktok\" data-embed-provider=\"tiktok\" data-tiktok-url=\"{url}\"><iframe src=\"https://www.tiktok.com/embed/v2/{vid}\" title=\"{title}\" loading=\"lazy\" allow=\"encrypted-media;\" allowfullscreen></iframe></figure>",
                url = html_escape(url),
                vid = html_escape(video_id),
                title = html_escape(title),
            )
        }
        SocialEmbed::InstagramMedia { kind, code } => {
            let title = if alt.is_empty() { "Instagram embed" } else { alt };
            format!(
                "<figure class=\"pages-embed pages-embed-instagram\" data-embed-provider=\"instagram\"><iframe src=\"https://www.instagram.com/{kind}/{code}/embed\" title=\"{title}\" loading=\"lazy\" allowtransparency=\"true\"></iframe></figure>",
                kind = html_escape(kind),
                code = html_escape(code),
                title = html_escape(title),
            )
        }
        SocialEmbed::InstagramStory {
            user,
            story_id,
            url,
        } => {
            let caption = if alt.is_empty() {
                format!("Instagram Story by @{user}")
            } else {
                alt.to_string()
            };
            format!(
                "<figure class=\"pages-embed pages-embed-instagram-story\" data-embed-provider=\"instagram-story\" data-instagram-user=\"{user}\" data-instagram-story-id=\"{sid}\"><div class=\"pages-embed-story-meta\"><strong>{caption}</strong><span>@{user} · Instagram Story</span></div><a class=\"pages-embed-story-link\" href=\"{url}\" target=\"_blank\" rel=\"noopener noreferrer\">Watch Story</a></figure>",
                user = html_escape(user),
                sid = html_escape(story_id),
                caption = html_escape(&caption),
                url = html_escape(url),
            )
        }
    }
}

fn expand_login_token<'a>(text: &str, events: &mut Vec<Event<'a>>) {
    let mut rest = text;
    while let Some(pos) = rest.find("[login]") {
        let before = &rest[..pos];
        if !before.is_empty() {
            events.push(Event::Text(before.to_string().into()));
        }
        events.push(Event::InlineHtml(
            "<a class=\"pages-login-btn\" href=\"/login\" data-pages-login=\"true\">Log in</a>"
                .into(),
        ));
        rest = &rest[pos + "[login]".len()..];
    }
    if !rest.is_empty() {
        events.push(Event::Text(rest.to_string().into()));
    }
}
