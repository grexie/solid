//! Grexie Pages (`solid build --pages` / `solid run --pages`) WASI Preview 2 HTTP runtime.
//!
//! Features:
//! - Serves rendered Markdown pages (`/`, `/folder/`, `/folder2/`) and raw Markdown (`?raw=1`)
//!   from the embedded read-only VFS (`/public`), with live writable overrides in `/content`
//!   (local filesystem, writable VFS, or BYO S3 `solid-storage` bucket!).
//! - Dynamically cascades `index.css` (unscoped) and scoped `header.css`, `sidebar.css`,
//!   `footer.css` from root down to nested subdirectories.
//! - Enforces YAML frontmatter access control:
//!   - `draft: true` hides pages from public (unauthenticated) view (`404 Not Found`).
//!   - `groups: [...]` restricts viewing to authenticated users belonging to an allowed group.
//! - Injects a WordPress-style top admin bar for logged-in users with an in-place Markdown
//!   editor that saves edits directly to writable `/content` (or `/public` if writable).

use pulldown_cmark::{html, BlockQuoteKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
};

struct PagesServer;

wasi::http::proxy::export!(PagesServer);

#[derive(Debug, Clone, Default)]
struct AuthUser {
    username: String,
    groups: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct Frontmatter {
    title: Option<String>,
    date: Option<String>,
    author: Option<String>,
    draft: bool,
    groups: Vec<String>,
    categories: Vec<String>,
    tags: Vec<String>,
}

impl wasi::exports::http::incoming_handler::Guest for PagesServer {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        let method = request.method();
        let raw_path = request
            .path_with_query()
            .unwrap_or_else(|| "/".to_string());
        let (path, query) = match raw_path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_path.as_str(), ""),
        };
        let wants_raw = query.split('&').any(|kv| kv == "raw=1" || kv == "raw=true");

        let headers_map = read_request_headers(&request);
        let auth_user = extract_auth_user(&headers_map);

        if path == "/healthz" {
            send_response(
                response_out,
                200,
                "application/json; charset=utf-8",
                br#"{"status":"ok","engine":"grexie-pages","runtime":"solid-wasip2"}"#,
                &[],
            );
            return;
        }

        // Strict path sanitization: reject traversal, null bytes, or backslashes.
        if path.contains("..") || path.contains('\0') || path.contains('\\') {
            send_response(
                response_out,
                400,
                "text/plain; charset=utf-8",
                b"400 Bad Request",
                &[],
            );
            return;
        }

        // Never serve dotfiles (e.g. `/.categories.yml`, `/.tags.yml`, `/.authors.yml`, `/.env`, `/.git/...`),
        // except the RFC 8615 top-level `/.well-known/` directory (whose inner segments still cannot be dotfiles).
        if path.split('/').enumerate().any(|(idx, seg)| {
            seg.starts_with('.') && !(idx == 1 && seg == ".well-known")
        }) {
            send_not_found(response_out);
            return;
        }

        // Built-in `/login` and `/logout` endpoints.
        // Passwordless `/login` is strictly gated behind `PAGES_DEV_LOGIN=1` + `PAGES_AUTH_SECRET`.
        if path == "/login" {
            if !is_dev_login_enabled() {
                send_response(
                    response_out,
                    403,
                    "text/plain; charset=utf-8",
                    b"403 Forbidden: passwordless /login requires PAGES_DEV_LOGIN=1 and PAGES_AUTH_SECRET",
                    &[],
                );
                return;
            }
            match method {
                Method::Post => {
                    let body = read_request_body(request);
                    handle_login_post(&body, response_out);
                }
                _ => {
                    let next = query_param(query, "next").unwrap_or_else(|| "/".to_string());
                    let html = render_login_page(&next, auth_user.as_ref());
                    send_response(response_out, 200, "text/html; charset=utf-8", html.as_bytes(), &[]);
                }
            }
            return;
        }
        if path == "/logout" {
            let logout_cookie = format!(
                "pages_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{}",
                cookie_secure_attr()
            );
            send_redirect_with_headers(
                response_out,
                302,
                "/",
                &[("set-cookie", logout_cookie.as_str())],
            );
            return;
        }

        // Built-in WordPress-style admin bar script & stylesheet
        if path == "/_pages/admin.js" {
            send_response(
                response_out,
                200,
                "application/javascript; charset=utf-8",
                ADMIN_BAR_JS.as_bytes(),
                &[],
            );
            return;
        }
        if path == "/_pages/admin.css" {
            send_response(
                response_out,
                200,
                "text/css; charset=utf-8",
                ADMIN_BAR_CSS.as_bytes(),
                &[],
            );
            return;
        }

        // Admin Editor API: GET `/_pages/api/page?path=/folder/`
        if path == "/_pages/api/page" && matches!(method, Method::Get) {
            let Some(user) = auth_user.as_ref() else {
                send_response(
                    response_out,
                    401,
                    "application/json; charset=utf-8",
                    br#"{"error":"authentication required"}"#,
                    &[],
                );
                return;
            };
            let target_route = query_param(query, "path").unwrap_or_else(|| "/".to_string());
            let Some(clean_dir) = validate_api_route_path(&target_route) else {
                send_response(
                    response_out,
                    400,
                    "application/json; charset=utf-8",
                    br#"{"error":"invalid page path"}"#,
                    &[],
                );
                return;
            };
            let (source_rel, md_text) = match load_page_markdown(&clean_dir) {
                Some(pair) => pair,
                None => {
                    // Allow authoring a new custom header `.md` on category, tag, or author routes!
                    let is_taxonomy_header_target = clean_dir == "tags"
                        || clean_dir.starts_with("tags/")
                        || clean_dir == "authors"
                        || clean_dir.starts_with("authors/")
                        || (!clean_dir.is_empty()
                            && load_categories_tree()
                                .iter()
                                .any(|c| c.path_slug == clean_dir));
                    if is_taxonomy_header_target {
                        (format!("{clean_dir}.md"), String::new())
                    } else {
                        send_response(
                            response_out,
                            404,
                            "application/json; charset=utf-8",
                            br#"{"error":"page source markdown not found"}"#,
                            &[],
                        );
                        return;
                    }
                }
            };
            let (fm, body_md) = parse_frontmatter(&md_text);
            if !can_view_page(&fm, Some(user)) {
                send_response(
                    response_out,
                    403,
                    "application/json; charset=utf-8",
                    br#"{"error":"forbidden: missing required group"}"#,
                    &[],
                );
                return;
            }
            let writable = is_storage_writable() && can_edit_page(Some(&fm), user);
            let avail_cats: Vec<String> = load_categories_tree()
                .into_iter()
                .map(|c| c.path_slug)
                .collect();
            let avail_tags: Vec<String> = load_displayed_tags()
                .unwrap_or_default()
                .into_iter()
                .map(|(s, _)| s)
                .collect();
            let avail_authors: Vec<String> = load_authors()
                .into_iter()
                .map(|a| a.slug)
                .collect();
            let json = format!(
                "{{\"path\":\"{}\",\"source_md\":\"{}\",\"writable\":{},\"title\":\"{}\",\"date\":\"{}\",\"author\":\"{}\",\"draft\":{},\"groups\":{},\"categories\":{},\"tags\":{},\"available_categories\":{},\"available_tags\":{},\"available_authors\":{},\"body\":\"{}\",\"markdown\":\"{}\"}}",
                json_escape(&target_route),
                json_escape(&source_rel),
                writable,
                json_escape(fm.title.as_deref().unwrap_or("")),
                json_escape(fm.date.as_deref().unwrap_or("")),
                json_escape(fm.author.as_deref().unwrap_or("")),
                fm.draft,
                json_string_array(&fm.groups),
                json_string_array(&fm.categories),
                json_string_array(&fm.tags),
                json_string_array(&avail_cats),
                json_string_array(&avail_tags),
                json_string_array(&avail_authors),
                json_escape(body_md),
                json_escape(&md_text)
            );
            send_response(
                response_out,
                200,
                "application/json; charset=utf-8",
                json.as_bytes(),
                &[],
            );
            return;
        }

        // Admin Editor API: POST `/_pages/api/save`
        if path == "/_pages/api/save" && matches!(method, Method::Post) {
            let Some(user) = auth_user.as_ref() else {
                send_response(
                    response_out,
                    401,
                    "application/json; charset=utf-8",
                    br#"{"error":"authentication required"}"#,
                    &[],
                );
                return;
            };
            let body = read_request_body(request);
            handle_save_page(&body, user, response_out);
            return;
        }

        let trimmed = path.trim_start_matches('/');

        // 1. Cascading stylesheet resolution:
        //    - `index.css`   -> site/page CSS (unscoped, cascades root -> nested dirs)
        //    - `header.css`  -> scoped to `.pages-header`
        //    - `sidebar.css` -> scoped to `.pages-sidebar`
        //    - `footer.css`  -> scoped to `.pages-footer`
        if let Some((dir_rel, css_name, scope_sel)) = parse_cascading_css_route(trimmed) {
            let cascaded = build_cascaded_css(dir_rel, css_name, scope_sel);
            send_response(
                response_out,
                200,
                "text/css; charset=utf-8",
                cascaded.as_bytes(),
                &[],
            );
            return;
        }

        // 2. Raw Markdown view (`?raw=1`) — enforces draft & group frontmatter checks!
        if wants_raw {
            let clean_dir = trimmed.trim_end_matches('/');
            if let Some((_, md_text)) = load_page_markdown(clean_dir) {
                let (fm, _) = parse_frontmatter(&md_text);
                if let Some(err_status) = check_access_status(&fm, auth_user.as_ref()) {
                    send_access_denied(response_out, err_status, path);
                    return;
                }
                send_response(
                    response_out,
                    200,
                    "text/markdown; charset=utf-8",
                    md_text.as_bytes(),
                    &[],
                );
                return;
            }
        }

        // 2b. Tags routes: `/tags/` and `/tags/<tag/slug>` (honoring `/.tags.yml` and optional `/tags/<tag/slug>.md` header)
        let norm_trim = trimmed.trim_end_matches('/');
        if norm_trim == "tags" || norm_trim.starts_with("tags/") {
            match render_tag_route(norm_trim, auth_user.as_ref()) {
                PageResult::Ok(html_bytes) => {
                    send_response(response_out, 200, "text/html; charset=utf-8", &html_bytes, &[]);
                    return;
                }
                PageResult::Denied(status, route_path) => {
                    send_access_denied(response_out, status, &route_path);
                    return;
                }
                PageResult::NotFound => {}
            }
        }
        // 2b2. Authors routes: `/authors/` and `/authors/<author-slug>` (honoring `/.authors.yml` and optional `/authors/<slug>.md` header)
        if norm_trim == "authors" || norm_trim.starts_with("authors/") {
            match render_author_route(norm_trim, auth_user.as_ref()) {
                PageResult::Ok(html_bytes) => {
                    send_response(response_out, 200, "text/html; charset=utf-8", &html_bytes, &[]);
                    return;
                }
                PageResult::Denied(status, route_path) => {
                    send_access_denied(response_out, status, &route_path);
                    return;
                }
                PageResult::NotFound => {}
            }
        }
        // Optional `/categories/` root overview of the `/.categories.yml` tree
        if norm_trim == "categories" {
            let html = render_all_categories_page(auth_user.as_ref());
            send_response(
                response_out,
                200,
                "text/html; charset=utf-8",
                html.as_bytes(),
                &[],
            );
            return;
        }

        // 2c. Category tree index pages served at `/<tree/slug/of/category>` (from `/.categories.yml`)
        //     Supports an optional custom header Markdown page at `/<tree/slug/of/category>.md`
        //     (or `/<tree/slug/of/category>/index.md`) rendered above subcategories & pages!
        if !norm_trim.is_empty() && !trimmed.ends_with(".md") && !trimmed.ends_with(".css") {
            let cats = load_categories_tree();
            if let Some(cat_node) = cats.iter().find(|c| c.path_slug == norm_trim) {
                match render_category_tree_page(cat_node, &cats, auth_user.as_ref()) {
                    PageResult::Ok(html_bytes) => {
                        send_response(
                            response_out,
                            200,
                            "text/html; charset=utf-8",
                            &html_bytes,
                            &[],
                        );
                        return;
                    }
                    PageResult::Denied(status, route_path) => {
                        send_access_denied(response_out, status, &route_path);
                        return;
                    }
                    PageResult::NotFound => {}
                }
            }
        }

        // 2d. Canonical clean URLs: strip `.html` extension via 308 Permanent Redirect
        //     (`/index.html` -> `/`, `/dir/index.html` -> `/dir/`, `/page.html` -> `/page/`).
        if trimmed == "index.html" {
            let loc = if query.is_empty() {
                "/".to_string()
            } else {
                format!("/?{query}")
            };
            send_redirect_with_headers(response_out, 308, &loc, &[]);
            return;
        }
        if let Some(dir) = trimmed.strip_suffix("/index.html") {
            let md = load_page_markdown(dir);
            if let Some((_, ref md_text)) = md {
                let (fm, _) = parse_frontmatter(md_text);
                if fm.draft && auth_user.is_none() {
                    send_not_found(response_out);
                    return;
                }
            }
            let has_page = md.is_some()
                || fs::metadata(format!("/public/{dir}/index.html"))
                    .map(|m| m.is_file())
                    .unwrap_or(false)
                || open_vfs_file(trimmed).is_some();
            if has_page {
                let loc = if query.is_empty() {
                    format!("/{dir}/")
                } else {
                    format!("/{dir}/?{query}")
                };
                send_redirect_with_headers(response_out, 308, &loc, &[]);
                return;
            }
        }
        if let Some(stem) = trimmed.strip_suffix(".html") {
            if !stem.is_empty() && trimmed != "404.html" {
                if let Some((_, md_text)) = load_page_markdown(stem) {
                    let (fm, _) = parse_frontmatter(&md_text);
                    if fm.draft && auth_user.is_none() {
                        send_not_found(response_out);
                        return;
                    }
                }
                if open_vfs_file(trimmed).is_some() {
                    let loc = if query.is_empty() {
                        format!("/{stem}/")
                    } else {
                        format!("/{stem}/?{query}")
                    };
                    send_redirect_with_headers(response_out, 308, &loc, &[]);
                    return;
                }
            }
        }

        // 3. Markdown page routes (`/` or `/folder/` or `/folder2/`):
        //    Check frontmatter (`draft:`, `groups:`), prefer writable `/content` override if edited,
        //    and inject the WordPress-style admin bar when a user is logged in!
        let maybe_page_dir: Option<&str> = if trimmed.is_empty() {
            Some("")
        } else if trimmed.ends_with('/') {
            Some(trimmed.trim_end_matches('/'))
        } else {
            None
        };

        if let Some(page_dir) = maybe_page_dir {
            match resolve_markdown_page(page_dir, auth_user.as_ref()) {
                PageResult::Ok(html_bytes) => {
                    send_response(response_out, 200, "text/html; charset=utf-8", &html_bytes, &[]);
                    return;
                }
                PageResult::Denied(status, route_path) => {
                    send_access_denied(response_out, status, &route_path);
                    return;
                }
                PageResult::NotFound => {}
            }
        }

        // 4. Direct static file in S3 / writable VFS (`/content`, `/s3`, `/storage`) or embedded `/public`
        //    Streams arbitrary assets (e.g., `/my-page.png`, `/video.mp4`, `/doc.pdf`) directly from S3/VFS
        //    in 4 KiB chunks so large files never blow guest memory!
        if !trimmed.is_empty() {
            // Prevent bypassing draft/group checks by fetching raw `.md` files directly!
            if trimmed.ends_with(".md") {
                if let Some(md_text) = read_vfs_text(trimmed) {
                    let (fm, _) = parse_frontmatter(&md_text);
                    if let Some(err_status) = check_access_status(&fm, auth_user.as_ref()) {
                        send_access_denied(response_out, err_status, path);
                        return;
                    }
                    send_response(
                        response_out,
                        200,
                        "text/markdown; charset=utf-8",
                        md_text.as_bytes(),
                        &[],
                    );
                    return;
                }
            } else if let Some((file, len)) = open_vfs_file(trimmed) {
                let ct = content_type_for(trimmed);
                let head_only = matches!(method, Method::Head);
                send_file_response(
                    response_out,
                    200,
                    ct,
                    len,
                    file,
                    head_only,
                    &[("cache-control", "public, max-age=300")],
                );
                return;
            }
        }

        // 5. Clean folder redirect `/folder` -> `/folder/` when page or `<folder>.html` exists
        if !trimmed.is_empty() && !trimmed.ends_with('/') {
            let as_dir_html = format!("/public/{trimmed}/index.html");
            let as_flat_html = format!("{trimmed}.html");
            let has_override = load_page_markdown(trimmed).is_some();
            if has_override
                || fs::metadata(&as_dir_html).map(|m| m.is_file()).unwrap_or(false)
                || open_vfs_file(&as_flat_html).is_some()
            {
                // Don't leak draft existence via redirect for unauthenticated users!
                if let Some((_, md_text)) = load_page_markdown(trimmed) {
                    let (fm, _) = parse_frontmatter(&md_text);
                    if fm.draft && auth_user.is_none() {
                        send_not_found(response_out);
                        return;
                    }
                }
                let loc = if query.is_empty() {
                    format!("/{trimmed}/")
                } else {
                    format!("/{trimmed}/?{query}")
                };
                send_redirect_with_headers(response_out, 308, &loc, &[]);
                return;
            }
        }

        send_not_found(response_out);
    }
}

enum PageResult {
    Ok(Vec<u8>),
    Denied(u16, String),
    NotFound,
}

fn resolve_markdown_page(page_dir: &str, auth_user: Option<&AuthUser>) -> PageResult {
    let route_path = if page_dir.is_empty() {
        "/".to_string()
    } else {
        format!("/{page_dir}/")
    };

    // Check S3 / writable content mounts first (`/content`, `/s3`, `/storage`, or env override)!
    let content_override = overlay_storage_roots()
        .iter()
        .find_map(|r| load_markdown_from_root(r, page_dir));
    let source_md = content_override
        .clone()
        .or_else(|| load_markdown_from_root("/public", page_dir));

    if let Some((source_rel, md_text)) = source_md {
        let (fm, body_md) = parse_frontmatter(&md_text);
        if let Some(err_status) = check_access_status(&fm, auth_user) {
            return PageResult::Denied(err_status, route_path);
        }

        // If edited in `/content/` (live override) or if the page declares taxonomy/author metadata
        // (so `/.tags.yml`, `/.categories.yml`, and `/.authors.yml` are always resolved live),
        // re-render Markdown dynamically!
        let mut html_str = if content_override.is_some()
            || !fm.categories.is_empty()
            || !fm.tags.is_empty()
            || fm.author.is_some()
        {
            render_dynamic_page(page_dir, &source_rel, &fm, body_md, auth_user)
        } else {
            let html_path = if page_dir.is_empty() {
                "/public/index.html".to_string()
            } else {
                format!("/public/{page_dir}/index.html")
            };
            match fs::read_to_string(&html_path) {
                Ok(s) => s,
                Err(_) => render_dynamic_page(page_dir, &source_rel, &fm, body_md, auth_user),
            }
        };

        // Inject WordPress-style admin bar for logged-in users!
        if let Some(user) = auth_user {
            html_str = inject_admin_bar(&html_str, user, &route_path, &source_rel, &fm);
        }
        return PageResult::Ok(html_str.into_bytes());
    }

    // Fallback: static pre-rendered HTML without source `.md` (either `<dir>/index.html` or `<dir>.html`)
    let static_html = if page_dir.is_empty() {
        fs::read_to_string("/public/index.html").ok()
    } else {
        fs::read_to_string(format!("/public/{page_dir}/index.html"))
            .ok()
            .or_else(|| read_vfs_text(&format!("{page_dir}.html")))
    };
    if let Some(mut html_str) = static_html {
        if let Some(user) = auth_user {
            html_str = inject_admin_bar(
                &html_str,
                user,
                &route_path,
                "index.md",
                &Frontmatter::default(),
            );
        }
        return PageResult::Ok(html_str.into_bytes());
    }

    PageResult::NotFound
}

fn check_access_status(fm: &Frontmatter, auth_user: Option<&AuthUser>) -> Option<u16> {
    if fm.draft && auth_user.is_none() {
        return Some(404);
    }
    if !fm.groups.is_empty() {
        match auth_user {
            None => return Some(403),
            Some(user) => {
                let allowed = fm.groups.iter().any(|req_g| {
                    user.groups
                        .iter()
                        .any(|ug| ug.eq_ignore_ascii_case(req_g))
                });
                if !allowed {
                    return Some(403);
                }
            }
        }
    }
    None
}

fn can_view_page(fm: &Frontmatter, auth_user: Option<&AuthUser>) -> bool {
    check_access_status(fm, auth_user).is_none()
}

/// Returns the configured list of groups permitted to edit/save pages via `POST /_pages/api/save`.
/// Reads comma-separated `PAGES_EDITOR_GROUPS`, defaulting to `["admin", "admins", "editor", "editors"]` (`SOLID-020`).
fn allowed_editor_groups() -> Vec<String> {
    if let Ok(raw) = std::env::var("PAGES_EDITOR_GROUPS") {
        let parsed: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    vec![
        "admin".to_string(),
        "admins".to_string(),
        "editor".to_string(),
        "editors".to_string(),
    ]
}

/// Enforces explicit editor-group authorization for saving pages (`SOLID-020`).
/// Plain authenticated viewers (without an editor/admin group) are denied with 403.
fn can_edit_page(existing_fm: Option<&Frontmatter>, user: &AuthUser) -> bool {
    let editor_groups = allowed_editor_groups();
    let is_editor = user.groups.iter().any(|ug| {
        editor_groups
            .iter()
            .any(|eg| ug.eq_ignore_ascii_case(eg))
    });
    if !is_editor {
        return false;
    }
    let is_admin = user
        .groups
        .iter()
        .any(|ug| ug.eq_ignore_ascii_case("admin") || ug.eq_ignore_ascii_case("admins"));
    if let Some(fm) = existing_fm {
        if !is_admin && !can_view_page(fm, Some(user)) {
            return false;
        }
    }
    true
}

fn send_access_denied(response_out: ResponseOutparam, status: u16, route: &str) {
    if status == 404 {
        send_not_found(response_out);
        return;
    }
    let next = url_encode(route);
    let body = format!(
        "<!doctype html><html><head><meta charset=utf-8><title>403 Forbidden</title><link rel=stylesheet href=/_pages/gfm.css><link rel=stylesheet href=/index.css></head><body><main class=markdown-body><h1>403 Forbidden</h1><p>You do not have permission to view this page.</p><p><a class=\"pages-login-btn\" href=\"/login?next={next}\">Log in</a></p></main></body></html>"
    );
    send_response(
        response_out,
        403,
        "text/html; charset=utf-8",
        body.as_bytes(),
        &[],
    );
}

fn send_not_found(response_out: ResponseOutparam) {
    if let Ok(custom_404) = fs::read("/public/404.html") {
        send_response(response_out, 404, "text/html; charset=utf-8", &custom_404, &[]);
        return;
    }
    send_response(
        response_out,
        404,
        "text/html; charset=utf-8",
        b"<!doctype html><html><head><meta charset=utf-8><title>404 - Not Found</title><link rel=stylesheet href=/_pages/gfm.css><link rel=stylesheet href=/index.css></head><body><main class=markdown-body><h1>404</h1><p>Page not found.</p><p><a href=/>Return home</a></p></main></body></html>",
        &[],
    );
}

/// S3 / writable overlay mount roots checked BEFORE the embedded `/public` VFS.
fn overlay_storage_roots() -> Vec<String> {
    let mut roots = Vec::new();
    for env_key in ["PAGES_CONTENT_DIR", "SOLID_STORAGE_MOUNT", "S3_MOUNT_DIR"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim().trim_end_matches('/');
            if trimmed.starts_with('/') && !trimmed.is_empty() && trimmed != "/public" {
                let s = trimmed.to_string();
                if !roots.contains(&s) {
                    roots.push(s);
                }
            }
        }
    }
    for def in ["/content", "/s3", "/storage"] {
        let s = def.to_string();
        if !roots.contains(&s) {
            roots.push(s);
        }
    }
    roots
}

/// Ordered VFS roots (S3 / writable overlays first, embedded `/public` fallback last).
fn all_storage_roots() -> Vec<String> {
    let mut roots = overlay_storage_roots();
    roots.push("/public".to_string());
    roots
}

fn load_page_markdown(clean_dir: &str) -> Option<(String, String)> {
    for root in all_storage_roots() {
        if let Some(found) = load_markdown_from_root(&root, clean_dir) {
            return Some(found);
        }
    }
    None
}

fn load_markdown_from_root(root: &str, clean_dir: &str) -> Option<(String, String)> {
    if clean_dir.is_empty() {
        let p = format!("{root}/index.md");
        if let Ok(s) = fs::read_to_string(&p) {
            return Some(("index.md".to_string(), s));
        }
        return None;
    }
    let idx_rel = format!("{clean_dir}/index.md");
    if let Ok(s) = fs::read_to_string(format!("{root}/{idx_rel}")) {
        return Some((idx_rel, s));
    }
    let flat_rel = format!("{clean_dir}.md");
    if let Ok(s) = fs::read_to_string(format!("{root}/{flat_rel}")) {
        return Some((flat_rel, s));
    }
    None
}

fn open_vfs_file(rel: &str) -> Option<(File, u64)> {
    for root in all_storage_roots() {
        let full = format!("{root}/{rel}");
        if let Ok(meta) = fs::metadata(&full) {
            if meta.is_file() {
                if let Ok(file) = File::open(&full) {
                    return Some((file, meta.len()));
                }
            }
        }
    }
    None
}

fn read_vfs_bytes(rel: &str) -> Option<Vec<u8>> {
    for root in all_storage_roots() {
        if let Ok(b) = fs::read(format!("{root}/{rel}")) {
            return Some(b);
        }
    }
    None
}

fn read_vfs_text(rel: &str) -> Option<String> {
    for root in all_storage_roots() {
        if let Ok(s) = fs::read_to_string(format!("{root}/{rel}")) {
            return Some(s);
        }
    }
    None
}

fn is_storage_writable() -> bool {
    for base in all_storage_roots() {
        let probe = format!("{base}/.pages_write_probe");
        if fs::write(&probe, b"ok").is_ok() {
            let _ = fs::remove_file(&probe);
            return true;
        }
    }
    false
}

/// Strict relative-path validator rejecting `..`, `.`, leading `/`, `\`, `\0`, empty segments,
/// and any dot-prefixed segment.
fn validate_strict_rel_path(rel: &str) -> Result<(), &'static str> {
    if rel.starts_with('/') || rel.contains('\\') || rel.contains('\0') {
        return Err("invalid relative path");
    }
    if rel.is_empty() {
        return Ok(());
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return Err("invalid path segment");
        }
    }
    Ok(())
}

/// Normalizes an API route path (e.g. `"/"` or `"/folder2/"` or `"folder2"`) by stripping at most
/// one leading `/` and one trailing `/`, then validates the resulting relative path strictly.
fn validate_api_route_path(raw: &str) -> Option<String> {
    if raw.contains('\\') || raw.contains('\0') || raw.contains("..") {
        return None;
    }
    let trimmed = raw.strip_prefix('/').unwrap_or(raw);
    let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    validate_strict_rel_path(trimmed).ok()?;
    Some(trimmed.to_string())
}

fn write_markdown_to_writable_vfs(rel_path: &str, content: &str) -> Result<String, String> {
    if rel_path.is_empty() || validate_strict_rel_path(rel_path).is_err() {
        return Err("invalid relative markdown path".to_string());
    }
    let mut last_err = String::new();
    for base in all_storage_roots() {
        let full = format!("{base}/{rel_path}");
        if let Some(parent) = Path::new(&full).parent() {
            let _ = fs::create_dir_all(parent);
        }
        match fs::write(&full, content.as_bytes()) {
            Ok(()) => return Ok(full),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!(
        "Storage is read-only ({last_err}); mount a writable local directory, VFS, or S3 bucket at /content or /s3 to save edits."
    ))
}

fn handle_save_page(body: &[u8], user: &AuthUser, response_out: ResponseOutparam) {
    let body_str = String::from_utf8_lossy(body);
    let path_val = extract_json_string(&body_str, "path").unwrap_or_else(|| "/".to_string());
    let Some(clean_dir) = validate_api_route_path(&path_val) else {
        send_response(
            response_out,
            400,
            "application/json; charset=utf-8",
            br#"{"error":"invalid page path"}"#,
            &[],
        );
        return;
    };
    let Some(markdown) = extract_json_string(&body_str, "markdown") else {
        send_response(
            response_out,
            400,
            "application/json; charset=utf-8",
            br#"{"error":"missing 'markdown' field"}"#,
            &[],
        );
        return;
    };

    let source_rel = load_page_markdown(&clean_dir)
        .map(|(rel, _)| rel)
        .unwrap_or_else(|| {
            if clean_dir.is_empty() {
                "index.md".to_string()
            } else if clean_dir == "tags"
                || clean_dir.starts_with("tags/")
                || clean_dir == "authors"
                || clean_dir.starts_with("authors/")
                || load_categories_tree()
                    .iter()
                    .any(|c| c.path_slug == clean_dir)
            {
                // Category, tag & author headers follow `/tree/slug/of/category.md`, `/tags/tag/slug.md`, `/authors/slug.md`
                format!("{clean_dir}.md")
            } else {
                format!("{clean_dir}/index.md")
            }
        });

    // Require explicit editor/admin group authorization on POST /_pages/api/save (`SOLID-020`).
    let existing_fm = load_page_markdown(&clean_dir).map(|(_, existing)| parse_frontmatter(&existing).0);
    if !can_edit_page(existing_fm.as_ref(), user) {
        send_response(
            response_out,
            403,
            "application/json; charset=utf-8",
            br#"{"error":"forbidden: editor group required to save pages"}"#,
            &[],
        );
        return;
    }

    match write_markdown_to_writable_vfs(&source_rel, &markdown) {
        Ok(saved_to) => {
            let resp = format!(
                "{{\"ok\":true,\"source_md\":\"{}\",\"saved_to\":\"{}\"}}",
                json_escape(&source_rel),
                json_escape(&saved_to)
            );
            send_response(
                response_out,
                200,
                "application/json; charset=utf-8",
                resp.as_bytes(),
                &[],
            );
        }
        Err(msg) => {
            let resp = format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&msg));
            send_response(
                response_out,
                409,
                "application/json; charset=utf-8",
                resp.as_bytes(),
                &[],
            );
        }
    }
}

/// Parses optional leading YAML frontmatter (`---` ... `---`) extracting `title`, `draft`, `groups`.
fn parse_frontmatter(raw: &str) -> (Frontmatter, &str) {
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let after_open = if let Some(r) = trimmed.strip_prefix("---\r\n") {
        r
    } else if let Some(r) = trimmed.strip_prefix("---\n") {
        r
    } else {
        return (Frontmatter::default(), raw);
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
        return (Frontmatter::default(), raw);
    };

    let yaml_block = &after_open[..end_yaml];
    let body = &after_open[body_start..];
    let mut fm = Frontmatter::default();
    let mut active_list: Option<&str> = None;

    for line in yaml_block.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(list_kind) = active_list {
            if let Some(item) = t.strip_prefix("- ") {
                let raw_item = item.trim().trim_matches(|c| c == '"' || c == '\'');
                if !raw_item.is_empty() {
                    match list_kind {
                        "groups" => fm.groups.push(raw_item.to_string()),
                        "categories" => {
                            let s = slugify_term(raw_item);
                            if !s.is_empty() && !fm.categories.contains(&s) {
                                fm.categories.push(s);
                            }
                        }
                        "tags" => {
                            let s = slugify_term(raw_item);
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
                    let s = slugify_term(clean);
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
                        let inner = val.trim_start_matches('[').trim_end_matches(']');
                        for part in inner.split(',') {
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
                        let inner = val.trim_start_matches('[').trim_end_matches(']');
                        for part in inner.split(',') {
                            let s = slugify_term(part.trim().trim_matches(|c| c == '"' || c == '\''));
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
                        let inner = val.trim_start_matches('[').trim_end_matches(']');
                        for part in inner.split(',') {
                            let s = slugify_term(part.trim().trim_matches(|c| c == '"' || c == '\''));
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

fn slugify_term(raw: &str) -> String {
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

#[derive(Debug, Clone)]
struct CategoryNode {
    path_slug: String,
    title: String,
    parent_path: Option<String>,
}

/// Parses `/.categories.yml` into a flat list of hierarchical category tree nodes.
/// Supports both nested mapping form (`engineering:\n  wasm:\n    solid:`) and
/// explicit `title:` / `children:` YAML blocks.
fn load_categories_tree() -> Vec<CategoryNode> {
    let Some(raw) = read_vfs_text(".categories.yml") else {
        return Vec::new();
    };
    parse_categories_yml(&raw)
}

fn parse_categories_yml(raw: &str) -> Vec<CategoryNode> {
    let mut nodes: Vec<CategoryNode> = Vec::new();
    // Stack of (indent, path_slug, node_index)
    let mut stack: Vec<(usize, String, usize)> = Vec::new();
    let mut children_wrapper_indents: Vec<usize> = Vec::new();

    for line in raw.lines() {
        let stripped_comment = match line.find('#') {
            Some(pos) => &line[..pos],
            None => line,
        };
        let trimmed = stripped_comment.trim();
        if trimmed.is_empty() || trimmed == "---" {
            continue;
        }
        let indent = stripped_comment.chars().take_while(|c| *c == ' ' || *c == '\t').count();

        while let Some(&wi) = children_wrapper_indents.last() {
            if indent <= wi {
                children_wrapper_indents.pop();
            } else {
                break;
            }
        }

        // Check `title: ...` or `children:` property on the current top-of-stack category
        if let Some((k, v)) = trimmed.split_once(':') {
            let key_raw = k.trim().trim_start_matches("- ").trim();
            let val_raw = v.trim().trim_matches(|c| c == '"' || c == '\'');

            if key_raw == "title" {
                if let Some(&(top_indent, _, idx)) = stack.last() {
                    if indent > top_indent && !val_raw.is_empty() {
                        nodes[idx].title = val_raw.to_string();
                        continue;
                    }
                }
            }
            if key_raw == "children" && val_raw.is_empty() {
                children_wrapper_indents.push(indent);
                continue;
            }
            if key_raw == "slug" && !val_raw.is_empty() {
                continue;
            }

            while let Some(&(top_indent, _, _)) = stack.last() {
                if indent <= top_indent {
                    stack.pop();
                } else {
                    break;
                }
            }

            let seg = slugify_term(key_raw);
            if seg.is_empty() {
                continue;
            }
            let parent_path = stack.last().map(|(_, p, _)| p.clone());
            let path_slug = match &parent_path {
                Some(p) => format!("{p}/{seg}"),
                None => seg.clone(),
            };
            let title = if !val_raw.is_empty() {
                val_raw.to_string()
            } else {
                key_raw.to_string()
            };
            let idx = nodes.len();
            nodes.push(CategoryNode {
                path_slug: path_slug.clone(),
                title,
                parent_path,
            });
            stack.push((indent, path_slug, idx));
        } else if let Some(item) = trimmed.strip_prefix("- ") {
            let clean = item.trim().trim_matches(|c| c == '"' || c == '\'');
            let seg = slugify_term(clean);
            if seg.is_empty() {
                continue;
            }
            while let Some(&(top_indent, _, _)) = stack.last() {
                if indent <= top_indent {
                    stack.pop();
                } else {
                    break;
                }
            }
            let parent_path = stack.last().map(|(_, p, _)| p.clone());
            let path_slug = match &parent_path {
                Some(p) => format!("{p}/{seg}"),
                None => seg.clone(),
            };
            let idx = nodes.len();
            nodes.push(CategoryNode {
                path_slug: path_slug.clone(),
                title: clean.to_string(),
                parent_path,
            });
            stack.push((indent, path_slug, idx));
        }
    }
    nodes
}

/// Parses `/.tags.yml` into an ordered list of `(tag_slug, display_label)`.
/// Returns `None` if `/.tags.yml` does not exist.
fn load_displayed_tags() -> Option<Vec<(String, String)>> {
    let raw = read_vfs_text(".tags.yml")?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let stripped = match line.find('#') {
            Some(pos) => &line[..pos],
            None => line,
        };
        let t = stripped.trim();
        if t.is_empty() || t == "---" {
            continue;
        }
        if let Some(item) = t.strip_prefix("- ") {
            let clean = item.trim().trim_matches(|c| c == '"' || c == '\'');
            if let Some((k, v)) = clean.split_once(':') {
                let s = slugify_term(k.trim());
                let label = v.trim().trim_matches(|c| c == '"' || c == '\'');
                if !s.is_empty() {
                    out.push((s.clone(), if label.is_empty() { s } else { label.to_string() }));
                }
            } else {
                let s = slugify_term(clean);
                if !s.is_empty() {
                    out.push((s, clean.to_string()));
                }
            }
        } else if let Some((k, v)) = t.split_once(':') {
            let s = slugify_term(k.trim().trim_matches(|c| c == '"' || c == '\''));
            let label = v.trim().trim_matches(|c| c == '"' || c == '\'');
            if !s.is_empty() {
                out.push((s.clone(), if label.is_empty() { s } else { label.to_string() }));
            }
        }
    }
    Some(out)
}

fn json_string_array(items: &[String]) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    format!("[{}]", inner.join(","))
}

fn render_taxonomy_pills(fm: &Frontmatter) -> String {
    let cats_tree = load_categories_tree();
    let displayed_tags = load_displayed_tags();

    let visible_tags: Vec<(String, String)> = fm
        .tags
        .iter()
        .filter_map(|t| match &displayed_tags {
            Some(allowed) => allowed
                .iter()
                .find(|(slug, _)| slug == t)
                .map(|(s, lbl)| (s.clone(), lbl.clone())),
            None => Some((t.clone(), t.clone())),
        })
        .collect();

    if fm.categories.is_empty() && visible_tags.is_empty() {
        return String::new();
    }
    let mut out = String::from("\n<div class=\"pages-taxonomy\">");
    if !fm.categories.is_empty() {
        out.push_str("<div class=\"pages-tax-group\"><span>Categories:</span>");
        for c in &fm.categories {
            // Resolve full tree path slug if defined in `/.categories.yml`
            let (href_slug, label) = cats_tree
                .iter()
                .find(|n| n.path_slug == *c || n.path_slug.ends_with(&format!("/{c}")))
                .map(|n| (n.path_slug.as_str(), n.title.as_str()))
                .unwrap_or((c.as_str(), c.as_str()));
            out.push_str(&format!(
                " <a class=\"pages-tax-pill pages-cat\" href=\"/{}/\">{label}</a>",
                html_escape(href_slug),
                label = html_escape(label)
            ));
        }
        out.push_str("</div>");
    }
    if !visible_tags.is_empty() {
        out.push_str("<div class=\"pages-tax-group\"><span>Tags:</span>");
        for (slug, label) in &visible_tags {
            out.push_str(&format!(
                " <a class=\"pages-tax-pill pages-tag\" href=\"/tags/{}\">#{}</a>",
                html_escape(slug),
                html_escape(label)
            ));
        }
        out.push_str("</div>");
    }
    out.push_str("</div>");
    out
}

fn collect_all_pages(auth_user: Option<&AuthUser>) -> Vec<(String, String, Frontmatter)> {
    let mut by_rel = std::collections::BTreeMap::<String, String>::new();
    fn walk(base: &str, dir: &str, out: &mut std::collections::BTreeMap<String, String>) {
        let full = if dir.is_empty() {
            base.to_string()
        } else {
            format!("{base}/{dir}")
        };
        let Ok(rd) = fs::read_dir(&full) else {
            return;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let fname = ent.file_name().to_string_lossy().into_owned();
            if fname.starts_with('.') || fname == "_pages" {
                continue;
            }
            let rel = if dir.is_empty() {
                fname.clone()
            } else {
                format!("{dir}/{fname}")
            };
            if p.is_dir() {
                walk(base, &rel, out);
            } else if fname.ends_with(".md")
                && !matches!(fname.as_str(), "header.md" | "sidebar.md" | "footer.md")
            {
                if let Ok(text) = fs::read_to_string(&p) {
                    out.insert(rel, text);
                }
            }
        }
    }
    // Walk embedded `/public` first, then overlay S3/writable roots in reverse priority so highest-priority wins!
    walk("/public", "", &mut by_rel);
    for root in overlay_storage_roots().into_iter().rev() {
        walk(&root, "", &mut by_rel);
    }

    let cats_tree = load_categories_tree();
    let mut pages = Vec::new();
    for (rel, text) in by_rel {
        let route_slug = if rel == "index.md" {
            ""
        } else if let Some(d) = rel.strip_suffix("/index.md") {
            d
        } else {
            rel.strip_suffix(".md").unwrap_or(&rel)
        };
        // Exclude custom category/tag/author header Markdown pages from regular post listings
        if route_slug == "tags"
            || route_slug.starts_with("tags/")
            || route_slug == "authors"
            || route_slug.starts_with("authors/")
            || route_slug == "categories"
            || (!route_slug.is_empty() && cats_tree.iter().any(|c| c.path_slug == route_slug))
        {
            continue;
        }
        let (fm, body) = parse_frontmatter(&text);
        if !can_view_page(&fm, auth_user) {
            continue;
        }
        let route = if route_slug.is_empty() {
            "/".to_string()
        } else {
            format!("/{route_slug}/")
        };
        let title = fm
            .title
            .clone()
            .or_else(|| {
                body.lines()
                    .find_map(|l| l.trim().strip_prefix("# ").map(|s| s.trim().to_string()))
            })
            .unwrap_or_else(|| route.clone());
        pages.push((route, title, fm));
    }
    // Sort newest-first by ISO `date:` when present, then lexicographically by route
    pages.sort_by(|a, b| match (&b.2.date, &a.2.date) {
        (Some(bd), Some(ad)) => bd.cmp(ad).then_with(|| a.0.cmp(&b.0)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.0.cmp(&b.0),
    });
    pages
}

fn page_in_category(fm: &Frontmatter, target_path: &str, all_cats: &[CategoryNode]) -> bool {
    fm.categories.iter().any(|c| {
        let resolved = all_cats
            .iter()
            .find(|n| n.path_slug == *c || n.path_slug.ends_with(&format!("/{c}")))
            .map(|n| n.path_slug.as_str())
            .unwrap_or(c.as_str());
        resolved == target_path || resolved.starts_with(&format!("{target_path}/"))
    })
}

fn first_h1(md: &str) -> Option<String> {
    md.lines()
        .find_map(|l| l.trim().strip_prefix("# ").map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
}

fn render_category_tree_page(
    cat: &CategoryNode,
    all_cats: &[CategoryNode],
    auth_user: Option<&AuthUser>,
) -> PageResult {
    let route_path = format!("/{}/", cat.path_slug);

    // Optional custom header page at `/<tree/slug/of/category>.md` (or `/<tree/slug/of/category>/index.md`)
    let mut header_title = cat.title.clone();
    let mut admin_source_rel = format!("{}.md", cat.path_slug);
    let mut admin_fm = Frontmatter::default();
    let mut h = String::new();

    if let Some((src_rel, md_text)) = load_page_markdown(&cat.path_slug) {
        let (fm, body_md) = parse_frontmatter(&md_text);
        if let Some(err_status) = check_access_status(&fm, auth_user) {
            return PageResult::Denied(err_status, route_path);
        }
        if let Some(t) = fm.title.clone().or_else(|| first_h1(body_md)) {
            header_title = t;
        }
        let custom_html = format!(
            "{}{}",
            render_frontmatter_header(&fm),
            render_gfm_in_dir(body_md, parent_dir_of(&src_rel), auth_user)
        );
        h.push_str(&format!(
            "<section class=\"pages-taxonomy-header\" data-taxonomy-header=\"{}\">\n{custom_html}\n</section>\n",
            html_escape(&src_rel)
        ));
        admin_source_rel = src_rel;
        admin_fm = fm;
    } else {
        h.push_str(&format!("<h1>{}</h1>\n", html_escape(&cat.title)));
    }

    // Breadcrumb for nested tree categories
    if let Some(parent) = &cat.parent_path {
        let parent_title = all_cats
            .iter()
            .find(|n| &n.path_slug == parent)
            .map(|n| n.title.as_str())
            .unwrap_or(parent.as_str());
        h.push_str(&format!(
            "<p class=\"pages-breadcrumb\"><a href=\"/{}/\">← {}</a></p>\n",
            html_escape(parent),
            html_escape(parent_title)
        ));
    }

    let pages = collect_all_pages(auth_user);

    // Direct child subcategories
    let children: Vec<&CategoryNode> = all_cats
        .iter()
        .filter(|n| n.parent_path.as_deref() == Some(cat.path_slug.as_str()))
        .collect();
    if !children.is_empty() {
        h.push_str("<h2>Subcategories</h2>\n<ul>");
        for ch in children {
            h.push_str(&format!(
                "<li><a href=\"/{}/\">{}</a></li>",
                html_escape(&ch.path_slug),
                html_escape(&ch.title)
            ));
        }
        h.push_str("</ul>\n");
    }

    // Pages in this category (or descendant categories)
    h.push_str("<h2>Pages</h2>\n<ul>");
    for (route, ptitle, fm) in &pages {
        if page_in_category(fm, &cat.path_slug, all_cats) {
            let date_html = fm
                .date
                .as_deref()
                .map(|d| {
                    let esc = html_escape(d);
                    format!(" <time class=\"pages-list-date\" datetime=\"{esc}\">{esc}</time>")
                })
                .unwrap_or_default();
            h.push_str(&format!(
                "<li><a href=\"{}\">{}</a>{date_html}</li>",
                html_escape(route),
                html_escape(ptitle)
            ));
        }
    }
    h.push_str("</ul>");

    let html = wrap_taxonomy_page(
        &header_title,
        &cat.path_slug,
        &route_path,
        &admin_source_rel,
        &admin_fm,
        &h,
        auth_user,
    );
    PageResult::Ok(html.into_bytes())
}

fn render_all_categories_page(auth_user: Option<&AuthUser>) -> String {
    let cats = load_categories_tree();
    let pages = collect_all_pages(auth_user);
    let mut h = String::from("<h1>Categories</h1>\n<ul>");
    for cat in &cats {
        let count = pages
            .iter()
            .filter(|(_, _, fm)| page_in_category(fm, &cat.path_slug, &cats))
            .count();
        h.push_str(&format!(
            "<li><a href=\"/{}/\">{}</a> <code>/{}</code> ({count})</li>",
            html_escape(&cat.path_slug),
            html_escape(&cat.title),
            html_escape(&cat.path_slug)
        ));
    }
    h.push_str("</ul>");
    wrap_taxonomy_page(
        "Categories",
        "categories",
        "/categories/",
        "categories.md",
        &Frontmatter::default(),
        &h,
        auth_user,
    )
}

fn render_tag_route(norm_trim: &str, auth_user: Option<&AuthUser>) -> PageResult {
    let pages = collect_all_pages(auth_user);
    let displayed = load_displayed_tags();

    if norm_trim == "tags" {
        let mut page_title = "Tags".to_string();
        let mut admin_src = "tags.md".to_string();
        let mut admin_fm = Frontmatter::default();
        let mut h = String::new();
        if let Some((src_rel, md_text)) = load_page_markdown("tags") {
            let (fm, body_md) = parse_frontmatter(&md_text);
            if let Some(err_status) = check_access_status(&fm, auth_user) {
                return PageResult::Denied(err_status, "/tags/".to_string());
            }
            if let Some(t) = fm.title.clone().or_else(|| first_h1(body_md)) {
                page_title = t;
            }
            let custom_html = render_gfm_in_dir(body_md, parent_dir_of(&src_rel), auth_user);
            h.push_str(&format!(
                "<section class=\"pages-taxonomy-header\" data-taxonomy-header=\"{}\">\n{custom_html}\n</section>\n",
                html_escape(&src_rel)
            ));
            admin_src = src_rel;
            admin_fm = fm;
        } else {
            h.push_str("<h1>Tags</h1>\n");
        }
        h.push_str("<ul>");
        if let Some(allowed) = displayed {
            for (slug, label) in allowed {
                let cnt = pages
                    .iter()
                    .filter(|(_, _, fm)| fm.tags.iter().any(|t| t == &slug))
                    .count();
                h.push_str(&format!(
                    "<li><a href=\"/tags/{}\">#{}</a> ({cnt})</li>",
                    html_escape(&slug),
                    html_escape(&label)
                ));
            }
        } else {
            let mut counts = std::collections::BTreeMap::<String, usize>::new();
            for (_, _, fm) in &pages {
                for t in &fm.tags {
                    *counts.entry(t.clone()).or_insert(0) += 1;
                }
            }
            for (slug, cnt) in counts {
                let esc = html_escape(&slug);
                h.push_str(&format!("<li><a href=\"/tags/{esc}\">#{esc}</a> ({cnt})</li>"));
            }
        }
        h.push_str("</ul>");
        let html = wrap_taxonomy_page(
            &page_title,
            "tags",
            "/tags/",
            &admin_src,
            &admin_fm,
            &h,
            auth_user,
        );
        return PageResult::Ok(html.into_bytes());
    }

    let raw_slug = norm_trim.strip_prefix("tags/").unwrap_or("");
    let target = slugify_term(raw_slug);
    let label = displayed
        .as_ref()
        .and_then(|list| list.iter().find(|(s, _)| s == &target).map(|(_, l)| l.clone()))
        .unwrap_or_else(|| target.clone());
    let route_path = format!("/tags/{target}");
    let tag_dir = format!("tags/{target}");

    // Optional custom header page at `/tags/<tag/slug>.md` (or `/tags/<tag/slug>/index.md`)
    let mut page_title = format!("Tag: #{label}");
    let mut admin_src = format!("tags/{target}.md");
    let mut admin_fm = Frontmatter::default();
    let mut h = String::new();

    let header_md = load_page_markdown(&tag_dir).or_else(|| {
        if raw_slug != target && !raw_slug.is_empty() {
            load_page_markdown(&format!("tags/{raw_slug}"))
        } else {
            None
        }
    });
    if let Some((src_rel, md_text)) = header_md {
        let (fm, body_md) = parse_frontmatter(&md_text);
        if let Some(err_status) = check_access_status(&fm, auth_user) {
            return PageResult::Denied(err_status, route_path);
        }
        if let Some(t) = fm.title.clone().or_else(|| first_h1(body_md)) {
            page_title = t;
        }
        let custom_html = format!(
            "{}{}",
            render_frontmatter_header(&fm),
            render_gfm_in_dir(body_md, parent_dir_of(&src_rel), auth_user)
        );
        h.push_str(&format!(
            "<section class=\"pages-taxonomy-header\" data-taxonomy-header=\"{}\">\n{custom_html}\n</section>\n",
            html_escape(&src_rel)
        ));
        admin_src = src_rel;
        admin_fm = fm;
    } else {
        h.push_str(&format!("<h1>Tag: #{}</h1>\n", html_escape(&label)));
    }

    h.push_str("<ul>");
    for (route, ptitle, fm) in &pages {
        if fm.tags.iter().any(|t| t == &target) {
            let date_html = fm
                .date
                .as_deref()
                .map(|d| {
                    let esc = html_escape(d);
                    format!(" <time class=\"pages-list-date\" datetime=\"{esc}\">{esc}</time>")
                })
                .unwrap_or_default();
            h.push_str(&format!(
                "<li><a href=\"{}\">{}</a>{date_html}</li>",
                html_escape(route),
                html_escape(ptitle)
            ));
        }
    }
    h.push_str("</ul><p><a href=\"/tags/\">← All tags</a></p>");
    let html = wrap_taxonomy_page(
        &page_title,
        &tag_dir,
        &route_path,
        &admin_src,
        &admin_fm,
        &h,
        auth_user,
    );
    PageResult::Ok(html.into_bytes())
}

fn wrap_taxonomy_page(
    title: &str,
    dir_rel: &str,
    route_path: &str,
    source_rel: &str,
    fm: &Frontmatter,
    body_html: &str,
    auth_user: Option<&AuthUser>,
) -> String {
    let index_css = find_deepest_vfs_css(dir_rel, "index.css");
    let header_css = find_deepest_vfs_css(dir_rel, "header.css");
    let sidebar_css = find_deepest_vfs_css(dir_rel, "sidebar.css");
    let footer_css = find_deepest_vfs_css(dir_rel, "footer.css");
    let mut css_tags = String::new();
    for href in [index_css, header_css, sidebar_css, footer_css]
        .into_iter()
        .flatten()
    {
        css_tags.push_str(&format!("\n  <link rel=\"stylesheet\" href=\"{href}\">"));
    }

    let header_block = find_nearest_vfs_md(dir_rel, "header.md")
        .map(|(fdir, md)| {
            format!(
                "\n  <header class=\"pages-header\">\n{}\n  </header>",
                render_gfm_in_dir(&md, &fdir, auth_user)
            )
        })
        .unwrap_or_default();
    let sidebar_html = find_nearest_vfs_md(dir_rel, "sidebar.md")
        .map(|(fdir, md)| render_gfm_in_dir(&md, &fdir, auth_user));
    let footer_block = find_nearest_vfs_md(dir_rel, "footer.md")
        .map(|(fdir, md)| {
            format!(
                "\n  <footer class=\"pages-footer\">\n{}\n  </footer>",
                render_gfm_in_dir(&md, &fdir, auth_user)
            )
        })
        .unwrap_or_else(|| {
            "\n  <footer class=\"pages-footer\"><span>Built with <a href=\"https://pages.grexie.com\">Grexie Pages</a> on <a href=\"https://solid.grexie.com\">Solid</a></span></footer>".to_string()
        });
    let shell = match sidebar_html {
        Some(sb) => format!(
            "\n  <div class=\"pages-shell has-sidebar\">\n    <aside class=\"pages-sidebar\">\n{sb}\n    </aside>\n    <main class=\"markdown-body\">\n{body_html}\n    </main>\n  </div>"
        ),
        None => format!(
            "\n  <div class=\"pages-shell\">\n    <main class=\"markdown-body\">\n{body_html}\n    </main>\n  </div>"
        ),
    };
    let mut html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title><link rel=\"stylesheet\" href=\"/_pages/gfm.css\">{css_tags}</head><body>{header_block}{shell}{footer_block}</body></html>",
        html_escape(title)
    );
    if let Some(u) = auth_user {
        html = inject_admin_bar(&html, u, route_path, source_rel, fm);
    }
    html
}

#[derive(Debug, Clone)]
struct AuthorProfile {
    slug: String,
    name: String,
    bio: Option<String>,
    avatar: Option<String>,
    url: Option<String>,
    socials: Vec<(String, String)>,
}

fn normalize_social_url(platform: &str, raw: &str) -> Option<String> {
    let val = raw.trim();
    if val.is_empty() || val.chars().any(|c| c.is_control()) {
        return None;
    }
    let lower = val.to_ascii_lowercase();
    let candidate = if lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("mailto:")
    {
        val.to_string()
    } else if val.contains(':') {
        // Reject explicit non-http(s)/mailto schemes like `javascript:` or `data:` (`SOLID-020`).
        return None;
    } else {
        let handle = val.trim_start_matches('@');
        match platform {
            "github" => format!("https://github.com/{handle}"),
            "x" | "twitter" => format!("https://x.com/{handle}"),
            "youtube" => format!("https://youtube.com/@{handle}"),
            "instagram" => format!("https://instagram.com/{handle}"),
            "tiktok" => format!("https://tiktok.com/@{handle}"),
            "linkedin" => format!("https://linkedin.com/in/{handle}"),
            "bluesky" | "bsky" => format!("https://bsky.app/profile/{handle}"),
            "threads" => format!("https://www.threads.net/@{handle}"),
            "twitch" => format!("https://twitch.tv/{handle}"),
            "email" => format!("mailto:{val}"),
            _ => format!("https://{val}"),
        }
    };
    if is_safe_markdown_url(&candidate) {
        Some(candidate)
    } else {
        None
    }
}

fn social_platform_label(platform: &str) -> String {
    match platform {
        "github" => "GitHub".to_string(),
        "x" => "X".to_string(),
        "twitter" => "Twitter".to_string(),
        "youtube" => "YouTube".to_string(),
        "instagram" => "Instagram".to_string(),
        "tiktok" => "TikTok".to_string(),
        "linkedin" => "LinkedIn".to_string(),
        "mastodon" => "Mastodon".to_string(),
        "bluesky" | "bsky" => "Bluesky".to_string(),
        "threads" => "Threads".to_string(),
        "twitch" => "Twitch".to_string(),
        "website" | "web" => "Website".to_string(),
        "email" => "Email".to_string(),
        other => {
            let mut c = other.chars();
            match c.next() {
                None => String::new(),
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
            }
        }
    }
}

/// Parses `/.authors.yml` defining site authors by slug, including display name,
/// avatar, bio, website URL, and social profiles (either nested under `social:` / `socials:` /
/// `profiles:` or directly as platform keys like `github:`, `x:`, `youtube:`, etc.).
fn load_authors() -> Vec<AuthorProfile> {
    let Some(raw) = read_vfs_text(".authors.yml") else {
        return Vec::new();
    };
    parse_authors_yaml(&raw)
}

fn parse_authors_yaml(raw: &str) -> Vec<AuthorProfile> {
    let mut authors: Vec<AuthorProfile> = Vec::new();
    let mut current: Option<usize> = None;
    let mut in_socials_indent: Option<usize> = None;

    for line in raw.lines() {
        let stripped = match line.find('#') {
            Some(pos) => &line[..pos],
            None => line,
        };
        let t = stripped.trim();
        if t.is_empty() || t == "---" {
            continue;
        }
        let indent = stripped.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        if let Some(si) = in_socials_indent {
            if indent <= si {
                in_socials_indent = None;
            }
        }

        if indent == 0 {
            in_socials_indent = None;
            if let Some((k, v)) = t.split_once(':') {
                let raw_slug = k
                    .trim()
                    .trim_start_matches("- ")
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'');
                let slug = slugify_term(raw_slug);
                let val = v.trim().trim_matches(|c| c == '"' || c == '\'');
                if !slug.is_empty() {
                    let name = if !val.is_empty() {
                        val.to_string()
                    } else {
                        raw_slug.to_string()
                    };
                    let idx = authors.len();
                    authors.push(AuthorProfile {
                        slug,
                        name,
                        bio: None,
                        avatar: None,
                        url: None,
                        socials: Vec::new(),
                    });
                    current = Some(idx);
                }
            }
        } else if let Some(idx) = current {
            if let Some((k, v)) = t.split_once(':') {
                let key = k
                    .trim()
                    .trim_start_matches("- ")
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_ascii_lowercase();
                let val = v.trim().trim_matches(|c| c == '"' || c == '\'');

                if in_socials_indent.is_some() {
                    if !key.is_empty() && !val.is_empty() {
                        if let Some(url) = normalize_social_url(&key, val) {
                            authors[idx].socials.push((key, url));
                        }
                    }
                    continue;
                }

                if matches!(key.as_str(), "social" | "socials" | "profiles") && val.is_empty() {
                    in_socials_indent = Some(indent);
                    continue;
                }
                if val.is_empty() {
                    continue;
                }
                match key.as_str() {
                    "name" | "display_name" | "displayname" | "title" => {
                        authors[idx].name = val.to_string();
                    }
                    "bio" | "description" => authors[idx].bio = Some(val.to_string()),
                    "avatar" | "image" | "photo" => {
                        if is_safe_markdown_url(val) {
                            authors[idx].avatar = Some(val.to_string());
                        }
                    }
                    "url" | "website" | "link" => {
                        if is_safe_markdown_url(val) {
                            authors[idx].url = Some(val.to_string());
                        }
                    }
                    "github" | "x" | "twitter" | "youtube" | "instagram" | "tiktok"
                    | "linkedin" | "mastodon" | "bluesky" | "bsky" | "threads" | "twitch"
                    | "email" => {
                        if let Some(url) = normalize_social_url(&key, val) {
                            authors[idx].socials.push((key, url));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    authors
}

fn render_author_socials(profile: &AuthorProfile) -> String {
    let safe_url = profile.url.as_deref().filter(|u| is_safe_markdown_url(u));
    let safe_socials: Vec<(&str, &str)> = profile
        .socials
        .iter()
        .filter(|(_, href)| is_safe_markdown_url(href))
        .map(|(p, h)| (p.as_str(), h.as_str()))
        .collect();
    if safe_socials.is_empty() && safe_url.is_none() {
        return String::new();
    }
    let mut out = String::from("<div class=\"pages-author-socials\">");
    if let Some(url) = safe_url {
        out.push_str(&format!(
            "<a class=\"pages-social-link\" data-platform=\"website\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer me\">Website</a>",
            html_escape(url)
        ));
    }
    for (platform, href) in safe_socials {
        out.push_str(&format!(
            "<a class=\"pages-social-link\" data-platform=\"{}\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer me\">{}</a>",
            html_escape(platform),
            html_escape(href),
            html_escape(&social_platform_label(platform))
        ));
    }
    out.push_str("</div>");
    out
}

fn find_author<'a>(slug: &str, authors: &'a [AuthorProfile]) -> Option<&'a AuthorProfile> {
    authors.iter().find(|a| a.slug == slug)
}

fn render_author_route(norm_trim: &str, auth_user: Option<&AuthUser>) -> PageResult {
    let pages = collect_all_pages(auth_user);
    let authors = load_authors();

    if norm_trim == "authors" {
        let mut page_title = "Authors".to_string();
        let mut admin_src = "authors.md".to_string();
        let mut admin_fm = Frontmatter::default();
        let mut h = String::new();
        if let Some((src_rel, md_text)) = load_page_markdown("authors") {
            let (fm, body_md) = parse_frontmatter(&md_text);
            if let Some(err_status) = check_access_status(&fm, auth_user) {
                return PageResult::Denied(err_status, "/authors/".to_string());
            }
            if let Some(t) = fm.title.clone().or_else(|| first_h1(body_md)) {
                page_title = t;
            }
            let custom_html = format!(
                "{}{}",
                render_frontmatter_header(&fm),
                render_gfm_in_dir(body_md, parent_dir_of(&src_rel), auth_user)
            );
            h.push_str(&format!(
                "<section class=\"pages-taxonomy-header\" data-taxonomy-header=\"{}\">\n{custom_html}\n</section>\n",
                html_escape(&src_rel)
            ));
            admin_src = src_rel;
            admin_fm = fm;
        } else {
            h.push_str("<h1>Authors</h1>\n");
        }
        h.push_str("<ul class=\"pages-author-list\">");
        if !authors.is_empty() {
            for a in &authors {
                let cnt = pages
                    .iter()
                    .filter(|(_, _, fm)| fm.author.as_deref() == Some(a.slug.as_str()))
                    .count();
                let av_html = a
                    .avatar
                    .as_deref()
                    .filter(|av| is_safe_markdown_url(av))
                    .map(|av| {
                        format!(
                            "<img class=\"pages-meta-avatar\" src=\"{}\" alt=\"{}\"> ",
                            html_escape(av),
                            html_escape(&a.name)
                        )
                    })
                    .unwrap_or_default();
                let socials_html = render_author_socials(a);
                h.push_str(&format!(
                    "<li>{av_html}<a href=\"/authors/{}\"><strong>{}</strong></a> ({cnt}){socials_html}</li>",
                    html_escape(&a.slug),
                    html_escape(&a.name)
                ));
            }
        } else {
            let mut counts = std::collections::BTreeMap::<String, usize>::new();
            for (_, _, fm) in &pages {
                if let Some(a) = &fm.author {
                    *counts.entry(a.clone()).or_insert(0) += 1;
                }
            }
            for (slug, cnt) in counts {
                let esc = html_escape(&slug);
                h.push_str(&format!(
                    "<li><a href=\"/authors/{esc}\">{esc}</a> ({cnt})</li>"
                ));
            }
        }
        h.push_str("</ul>");
        let html = wrap_taxonomy_page(
            &page_title,
            "authors",
            "/authors/",
            &admin_src,
            &admin_fm,
            &h,
            auth_user,
        );
        return PageResult::Ok(html.into_bytes());
    }

    let raw_slug = norm_trim.strip_prefix("authors/").unwrap_or("");
    let target = slugify_term(raw_slug);
    let profile = find_author(&target, &authors);
    let display_name = profile
        .map(|a| a.name.clone())
        .unwrap_or_else(|| target.clone());
    let route_path = format!("/authors/{target}");
    let author_dir = format!("authors/{target}");

    let mut page_title = display_name.clone();
    let mut admin_src = format!("authors/{target}.md");
    let mut admin_fm = Frontmatter::default();
    let mut h = String::new();

    if let Some((src_rel, md_text)) = load_page_markdown(&author_dir) {
        let (fm, body_md) = parse_frontmatter(&md_text);
        if let Some(err_status) = check_access_status(&fm, auth_user) {
            return PageResult::Denied(err_status, route_path);
        }
        if let Some(t) = fm.title.clone().or_else(|| first_h1(body_md)) {
            page_title = t;
        }
        let custom_html = format!(
            "{}{}",
            render_frontmatter_header(&fm),
            render_gfm_in_dir(body_md, parent_dir_of(&src_rel), auth_user)
        );
        h.push_str(&format!(
            "<section class=\"pages-taxonomy-header\" data-taxonomy-header=\"{}\">\n{custom_html}\n</section>\n",
            html_escape(&src_rel)
        ));
        admin_src = src_rel;
        admin_fm = fm;
    } else {
        h.push_str("<section class=\"pages-author-card\">");
        if let Some(av) = profile
            .and_then(|p| p.avatar.as_deref())
            .filter(|av| is_safe_markdown_url(av))
        {
            h.push_str(&format!(
                "<img class=\"pages-author-avatar\" src=\"{}\" alt=\"{}\">",
                html_escape(av),
                html_escape(&display_name)
            ));
        }
        h.push_str(&format!("<h1>{}</h1>", html_escape(&display_name)));
        if let Some(bio) = profile.and_then(|p| p.bio.as_deref()) {
            h.push_str(&format!("<p class=\"pages-author-bio\">{}</p>", html_escape(bio)));
        }
        if let Some(p) = profile {
            h.push_str(&render_author_socials(p));
        }
        h.push_str("</section>\n");
    }

    h.push_str("<h2>Pages</h2>\n<ul>");
    for (route, ptitle, fm) in &pages {
        if fm.author.as_deref() == Some(target.as_str()) {
            let date_html = fm
                .date
                .as_deref()
                .map(|d| {
                    let esc = html_escape(d);
                    format!(" <time class=\"pages-list-date\" datetime=\"{esc}\">{esc}</time>")
                })
                .unwrap_or_default();
            h.push_str(&format!(
                "<li><a href=\"{}\">{}</a>{date_html}</li>",
                html_escape(route),
                html_escape(ptitle)
            ));
        }
    }
    h.push_str("</ul><p><a href=\"/authors/\">← All authors</a></p>");
    let html = wrap_taxonomy_page(
        &page_title,
        &author_dir,
        &route_path,
        &admin_src,
        &admin_fm,
        &h,
        auth_user,
    );
    PageResult::Ok(html.into_bytes())
}

fn render_frontmatter_header(fm: &Frontmatter) -> String {
    let mut out = String::new();
    if let Some(t) = &fm.title {
        out.push_str(&format!("<h1 class=\"pages-title\">{}</h1>\n", html_escape(t)));
    }
    let has_date = fm.date.is_some();
    let has_author = fm.author.is_some();
    if has_date || has_author {
        out.push_str("<div class=\"pages-meta\">");
        if let Some(slug) = &fm.author {
            let authors = load_authors();
            let profile = find_author(slug, &authors);
            let name = profile.map(|a| a.name.as_str()).unwrap_or(slug.as_str());
            if let Some(av) = profile
                .and_then(|a| a.avatar.as_deref())
                .filter(|av| is_safe_markdown_url(av))
            {
                out.push_str(&format!(
                    "<img class=\"pages-meta-avatar\" src=\"{}\" alt=\"{}\"> ",
                    html_escape(av),
                    html_escape(name)
                ));
            }
            out.push_str(&format!(
                "<a class=\"pages-author\" href=\"/authors/{}\" rel=\"author\">{}</a>",
                html_escape(slug),
                html_escape(name)
            ));
            if let Some(p) = profile {
                for (platform, href) in &p.socials {
                    if !is_safe_markdown_url(href) {
                        continue;
                    }
                    out.push_str(&format!(
                        " <a class=\"pages-social-link pages-meta-social\" data-platform=\"{}\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer me\">{}</a>",
                        html_escape(platform),
                        html_escape(href),
                        html_escape(&social_platform_label(platform))
                    ));
                }
            }
            if has_date {
                out.push_str(" <span class=\"pages-meta-sep\">·</span> ");
            }
        }
        if let Some(d) = &fm.date {
            let esc = html_escape(d);
            out.push_str(&format!(
                "<time class=\"pages-date\" datetime=\"{esc}\">{esc}</time>"
            ));
        }
        out.push_str("</div>\n");
    }
    out
}

fn render_dynamic_page(
    page_dir: &str,
    source_rel: &str,
    fm: &Frontmatter,
    body_md: &str,
    auth_user: Option<&AuthUser>,
) -> String {
    let mut body_html = render_frontmatter_header(fm);
    body_html.push_str(&render_gfm_in_dir(body_md, parent_dir_of(source_rel), auth_user));
    body_html.push_str(&render_taxonomy_pills(fm));
    let title = fm
        .title
        .clone()
        .or_else(|| first_h1(body_md))
        .unwrap_or_else(|| if page_dir.is_empty() { "Home".into() } else { page_dir.into() });
    let date_meta = fm
        .date
        .as_deref()
        .map(|d| format!("\n  <meta property=\"article:published_time\" content=\"{}\">", html_escape(d)))
        .unwrap_or_default();
    let author_meta = fm
        .author
        .as_deref()
        .map(|slug| {
            let authors = load_authors();
            let name = find_author(slug, &authors)
                .map(|a| a.name.as_str())
                .unwrap_or(slug);
            format!("\n  <meta name=\"author\" content=\"{}\">", html_escape(name))
        })
        .unwrap_or_default();
    let raw_href = if page_dir.is_empty() {
        "/?raw=1".to_string()
    } else {
        format!("/{page_dir}/?raw=1")
    };
    let index_css = find_deepest_vfs_css(page_dir, "index.css");
    let header_css = find_deepest_vfs_css(page_dir, "header.css");
    let sidebar_css = find_deepest_vfs_css(page_dir, "sidebar.css");
    let footer_css = find_deepest_vfs_css(page_dir, "footer.css");

    let mut css_tags = String::new();
    for href in [index_css, header_css, sidebar_css, footer_css]
        .into_iter()
        .flatten()
    {
        css_tags.push_str(&format!("\n  <link rel=\"stylesheet\" href=\"{href}\">"));
    }

    let header_block = find_nearest_vfs_md(page_dir, "header.md")
        .map(|(fdir, md)| {
            format!(
                "\n  <header class=\"pages-header\">\n{}\n  </header>",
                render_gfm_in_dir(&md, &fdir, auth_user)
            )
        })
        .unwrap_or_default();
    let sidebar_html = find_nearest_vfs_md(page_dir, "sidebar.md")
        .map(|(fdir, md)| render_gfm_in_dir(&md, &fdir, auth_user));
    let footer_block = find_nearest_vfs_md(page_dir, "footer.md")
        .map(|(fdir, md)| {
            format!(
                "\n  <footer class=\"pages-footer\">\n{}\n  </footer>",
                render_gfm_in_dir(&md, &fdir, auth_user)
            )
        })
        .unwrap_or_else(|| {
            format!(
                "\n  <footer class=\"pages-footer\"><span>Built with <a href=\"https://pages.grexie.com\">Grexie Pages</a> on <a href=\"https://solid.grexie.com\">Solid</a></span><a href=\"{raw_href}\">View Markdown</a></footer>"
            )
        });

    let shell = match sidebar_html {
        Some(sb) => format!(
            "\n  <div class=\"pages-shell has-sidebar\">\n    <aside class=\"pages-sidebar\">\n{sb}\n    </aside>\n    <main class=\"markdown-body\">\n{body_html}\n    </main>\n  </div>"
        ),
        None => format!(
            "\n  <div class=\"pages-shell\">\n    <main class=\"markdown-body\">\n{body_html}\n    </main>\n  </div>"
        ),
    };

    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title>{}</title>{date_meta}{author_meta}\n  <link rel=\"alternate\" type=\"text/markdown\" href=\"{raw_href}\">\n  <link rel=\"stylesheet\" href=\"/_pages/gfm.css\">{css_tags}\n</head>\n<body>{header_block}{shell}{footer_block}\n</body>\n</html>\n",
        html_escape(&title)
    )
}

fn find_deepest_vfs_css(dir_rel: &str, css_name: &str) -> Option<String> {
    let mut deepest = None;
    if read_vfs_bytes(css_name).is_some() {
        deepest = Some(format!("/{css_name}"));
    }
    if !dir_rel.is_empty() {
        let mut prefix = String::new();
        for seg in dir_rel.split('/').filter(|s| !s.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            let rel = format!("{prefix}/{css_name}");
            if read_vfs_bytes(&rel).is_some() {
                deepest = Some(format!("/{rel}"));
            }
        }
    }
    deepest
}

fn find_nearest_vfs_md(dir_rel: &str, md_name: &str) -> Option<(String, String)> {
    let mut best = read_vfs_text(md_name).map(|s| (String::new(), s));
    if !dir_rel.is_empty() {
        let mut prefix = String::new();
        for seg in dir_rel.split('/').filter(|s| !s.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if let Some(s) = read_vfs_text(&format!("{prefix}/{md_name}")) {
                best = Some((prefix.clone(), s));
            }
        }
    }
    best
}

fn parent_dir_of(rel_path: &str) -> &str {
    let clean = rel_path.trim_start_matches('/');
    match clean.rfind('/') {
        Some(pos) => &clean[..pos],
        None => "",
    }
}

/// Resolves a relative or root-anchored `[import ...]` path safely within the VFS root.
/// Returns `None` if traversal escapes above site root, touches any dotfile segment (e.g.
/// `/.env`, `/.git/...`, `/.categories.yml`), or contains invalid characters (`SOLID-020`).
fn resolve_import_rel_path(base_dir: &str, raw_target: &str) -> Option<String> {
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
                // Strictly block dotfiles in `[import ...]` (`SOLID-020`).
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

/// Expands `[import <path>]` directives in Markdown at the current position, skipping
/// fenced code blocks and inline code spans, blocking dotfiles, enforcing `can_view_page`
/// ACLs on imported files, and applying recursion depth, cycle, count, and byte caps (`SOLID-020`).
fn expand_vfs_imports(md: &str, base_dir: &str, auth_user: Option<&AuthUser>) -> String {
    expand_vfs_imports_with_reader(md, base_dir, auth_user, &read_vfs_text)
}

fn expand_vfs_imports_with_reader<R>(
    md: &str,
    base_dir: &str,
    auth_user: Option<&AuthUser>,
    reader: &R,
) -> String
where
    R: Fn(&str) -> Option<String>,
{
    let mut visited = HashSet::new();
    let mut expansions = 0usize;
    let mut total_bytes = md.len();
    expand_vfs_imports_inner(
        md,
        base_dir,
        auth_user,
        reader,
        &mut visited,
        0,
        &mut expansions,
        &mut total_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
fn expand_vfs_imports_inner<R>(
    md: &str,
    base_dir: &str,
    auth_user: Option<&AuthUser>,
    reader: &R,
    visited: &mut HashSet<String>,
    depth: usize,
    expansions: &mut usize,
    total_bytes: &mut usize,
) -> String
where
    R: Fn(&str) -> Option<String>,
{
    if depth >= 16
        || *expansions >= MAX_IMPORT_EXPAND_COUNT
        || *total_bytes >= MAX_IMPORT_EXPANDED_BYTES
        || !md.contains("[import ")
    {
        return md.to_string();
    }
    let mut out = String::with_capacity(md.len().min(MAX_IMPORT_EXPANDED_BYTES));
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

        // Scan the line respecting inline backtick spans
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
            if !in_inline_code
                && *expansions < MAX_IMPORT_EXPAND_COUNT
                && *total_bytes < MAX_IMPORT_EXPANDED_BYTES
                && line[i..].starts_with("[import ")
            {
                if let Some(close_rel) = line[i + 8..].find(']') {
                    let target_raw = &line[i + 8..i + 8 + close_rel];
                    if !target_raw.contains('\n') && !target_raw.contains('[') {
                        if let Some(resolved) = resolve_import_rel_path(base_dir, target_raw) {
                            if !visited.contains(&resolved) {
                                if let Some(imported_raw) = reader(&resolved) {
                                    // Enforce `can_view_page` ACL on imported Markdown AND enclosing directory index (`SOLID-020`).
                                    let lower = resolved.to_ascii_lowercase();
                                    let (allowed, imported_body) = if lower.ends_with(".md")
                                        || lower.ends_with(".markdown")
                                    {
                                        let (fm, body) = parse_frontmatter(&imported_raw);
                                        (can_view_page(&fm, auth_user), body)
                                    } else {
                                        let child_dir = parent_dir_of(&resolved);
                                        let dir_index = if child_dir.is_empty() {
                                            "index.md".to_string()
                                        } else {
                                            format!("{child_dir}/index.md")
                                        };
                                        let dir_allowed = reader(&dir_index)
                                            .map(|idx_raw| {
                                                let (fm, _) = parse_frontmatter(&idx_raw);
                                                can_view_page(&fm, auth_user)
                                            })
                                            .unwrap_or(true);
                                        (dir_allowed, imported_raw.as_str())
                                    };

                                    if !allowed {
                                        // Silently drop unauthorized import directive without leaking file contents/existence.
                                        i += 8 + close_rel + 1;
                                        continue;
                                    }

                                    if total_bytes.saturating_add(imported_body.len())
                                        <= MAX_IMPORT_EXPANDED_BYTES
                                    {
                                        *expansions += 1;
                                        *total_bytes = total_bytes.saturating_add(imported_body.len());
                                        visited.insert(resolved.clone());
                                        let child_dir = parent_dir_of(&resolved);
                                        let expanded = expand_vfs_imports_inner(
                                            imported_body,
                                            child_dir,
                                            auth_user,
                                            reader,
                                            visited,
                                            depth + 1,
                                            expansions,
                                            total_bytes,
                                        );
                                        visited.remove(&resolved);
                                        let trimmed_exp = expanded.trim_end_matches('\n');
                                        if out.len().saturating_add(trimmed_exp.len())
                                            <= MAX_IMPORT_EXPANDED_BYTES
                                        {
                                            out.push_str(trimmed_exp);
                                            i += 8 + close_rel + 1;
                                            continue;
                                        }
                                    }
                                }
                            }
                        } else {
                            // Blocked path (e.g. dotfile `/.env` or traversal): strip directive cleanly.
                            i += 8 + close_rel + 1;
                            continue;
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

fn render_gfm_in_dir(md: &str, source_dir: &str, auth_user: Option<&AuthUser>) -> String {
    let expanded = expand_vfs_imports(md, source_dir, auth_user);
    render_gfm_simple(&expanded)
}

/// Returns true only for safe hyperlink / image URLs (blocks `javascript:`, `vbscript:`, `data:`,
/// and control-character scheme obfuscation, `SOLID-020`).
fn is_safe_markdown_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    // Reject ASCII control characters / newlines that browsers strip before scheme parsing.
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
    // Allow plain relative URLs only if no scheme colon appears before the first '/', '?', or '#'.
    let first_sep = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
    !trimmed[..first_sep].contains(':')
}

fn render_gfm_simple(md: &str) -> String {
    let options = Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_FOOTNOTES
        | Options::ENABLE_HEADING_ATTRIBUTES
        | Options::ENABLE_GFM;
    let mut events = Vec::new();
    let mut anchors = HashSet::new();
    let mut heading_start: Option<usize> = None;
    let mut heading_text = String::new();
    let mut in_link = false;
    let mut in_code = false;
    let mut active_embed: Option<(SocialEmbed, String)> = None;

    let mut raw_events: Vec<Event<'_>> = Vec::new();
    for ev in Parser::new_ext(md, options) {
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

    for ev in raw_events {
        if let Some((ref embed, ref mut alt_buf)) = active_embed {
            match ev {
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
        match ev {
            // Escape all untrusted raw HTML from Markdown to prevent stored XSS (`SOLID-020`).
            Event::Html(raw) | Event::InlineHtml(raw) => {
                events.push(Event::Text(raw));
            }
            Event::Start(Tag::CodeBlock(_)) => {
                in_code = true;
                events.push(ev);
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code = false;
                events.push(ev);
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
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                title,
                id,
            }) => {
                in_link = true;
                let safe_url = if is_safe_markdown_url(&dest_url) {
                    dest_url
                } else {
                    "#".into()
                };
                events.push(Event::Start(Tag::Link {
                    link_type,
                    dest_url: safe_url,
                    title,
                    id,
                }));
            }
            Event::End(TagEnd::Link) => {
                in_link = false;
                events.push(ev);
            }
            Event::Start(Tag::Heading {
                level,
                id,
                classes,
                attrs,
            }) => {
                heading_start = Some(events.len());
                heading_text.clear();
                // Strip dangerous heading attributes (`on*`, `style`, `srcdoc`, `formaction`, `SOLID-020`).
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
            Event::Text(ref t) | Event::Code(ref t) if heading_start.is_some() => {
                heading_text.push_str(t);
                events.push(ev);
            }
            Event::End(TagEnd::Heading(level)) => {
                if let Some(st) = heading_start.take() {
                    let base: String = heading_text
                        .to_lowercase()
                        .split(|c: char| !c.is_alphanumeric())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join("-");
                    let stem = if base.is_empty() { "section" } else { &base };
                    let mut id = stem.to_string();
                    let mut n = 2;
                    while !anchors.insert(id.clone()) {
                        id = format!("{stem}-{n}");
                        n += 1;
                    }
                    if let Event::Start(Tag::Heading {
                        id: ref mut slot, ..
                    }) = events[st]
                    {
                        if slot.is_none() {
                            *slot = Some(id.into());
                        }
                    }
                }
                events.push(Event::End(TagEnd::Heading(level)));
            }
            Event::Text(ref t) if !in_link && !in_code && t.contains("[login]") => {
                let mut rest: &str = t;
                while let Some(pos) = rest.find("[login]") {
                    if pos > 0 {
                        events.push(Event::Text(rest[..pos].to_string().into()));
                    }
                    events.push(Event::InlineHtml(
                        "<a class=\"pages-login-btn\" href=\"/login\" data-pages-login=\"true\">Log in</a>".into(),
                    ));
                    rest = &rest[pos + 7..];
                }
                if !rest.is_empty() {
                    events.push(Event::Text(rest.to_string().into()));
                }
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
                    format!("<div class=\"markdown-alert markdown-alert-{cls}\"><p class=\"markdown-alert-title\">{label}</p>").into(),
                ));
            }
            Event::End(TagEnd::BlockQuote(Some(_))) => events.push(Event::Html("</div>".into())),
            other => events.push(other),
        }
    }
    let _ = HeadingLevel::H1;
    let mut out = String::new();
    html::push_html(&mut out, events.into_iter());
    out
}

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

    if matches!(
        host.as_str(),
        "tiktok.com" | "www.tiktok.com" | "m.tiktok.com" | "vm.tiktok.com"
    ) {
        let segs: Vec<&str> = path_clean.split('/').filter(|s| !s.is_empty()).collect();
        for w in segs.windows(2) {
            if matches!(w[0], "video" | "v" | "v2") {
                let candidate = w[1].strip_suffix(".html").unwrap_or(w[1]);
                if !candidate.is_empty() && candidate.bytes().all(|b| b.is_ascii_digit()) {
                    return Some(SocialEmbed::TikTok {
                        video_id: candidate.to_string(),
                        url: url.to_string(),
                    });
                }
            }
        }
    }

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

fn inject_admin_bar(
    html: &str,
    user: &AuthUser,
    route_path: &str,
    source_rel: &str,
    fm: &Frontmatter,
) -> String {
    let draft_pill = if fm.draft {
        "<span class=\"pab-pill pab-draft\">DRAFT</span>"
    } else {
        ""
    };
    let groups_pill = if !fm.groups.is_empty() {
        format!(
            "<span class=\"pab-pill pab-groups\">Groups: {}</span>",
            html_escape(&fm.groups.join(", "))
        )
    } else {
        String::new()
    };
    let writable = is_storage_writable();
    let mode_label = if writable {
        "Writable VFS"
    } else {
        "Read-Only VFS"
    };

    let head_inject = "\n  <link rel=\"stylesheet\" href=\"/_pages/admin.css\">\n  <script defer src=\"/_pages/admin.js\"></script>\n</head>";
    let bar_html = format!(
        "<div class=\"pages-admin-bar\" id=\"pages-admin-bar\" data-route=\"{route}\" data-source=\"{src}\" data-writable=\"{writable}\">\
<div class=\"pab-left\">\
<a class=\"pab-brand\" href=\"/\">Grexie Pages</a>\
<span class=\"pab-path\">{route}</span>\
{draft_pill}{groups_pill}\
<span class=\"pab-pill\">{mode_label}</span>\
</div>\
<div class=\"pab-right\">\
<button type=\"button\" class=\"pab-btn pab-btn-primary\" id=\"pab-edit-btn\">Edit Page</button>\
<a class=\"pab-link\" href=\"{route}?raw=1\">Raw MD</a>\
<span class=\"pab-user\">@{user}</span>\
<a class=\"pab-link\" href=\"/logout\">Log out</a>\
</div>\
</div>\
<div class=\"pages-editor-modal\" id=\"pages-editor-modal\" hidden>\
<div class=\"pages-editor-sheet\">\
<div class=\"pages-editor-head\">\
<strong>Editing {src}</strong>\
<span id=\"pages-editor-status\"></span>\
<div class=\"pages-editor-actions\">\
<button type=\"button\" class=\"pab-btn pab-btn-primary\" id=\"pab-save-btn\">Save Changes</button>\
<button type=\"button\" class=\"pab-btn\" id=\"pab-close-btn\">Close</button>\
</div>\
</div>\
<div class=\"pages-editor-fields\">\
<label><span>Title</span><input id=\"pab-field-title\" type=\"text\" placeholder=\"Page title\"></label>\
<label><span>Date (ISO)</span><input id=\"pab-field-date\" type=\"text\" placeholder=\"2026-12-23\"></label>\
<label><span>Author (slug)</span><input id=\"pab-field-author\" type=\"text\" placeholder=\"author-slug\"></label>\
<label><span>Categories (slugs)</span><input id=\"pab-field-categories\" type=\"text\" placeholder=\"engineering, wasm\"></label>\
<label><span>Tags (slugs)</span><input id=\"pab-field-tags\" type=\"text\" placeholder=\"solid, rust, pages\"></label>\
<label><span>Allowed Groups</span><input id=\"pab-field-groups\" type=\"text\" placeholder=\"admin, editors\"></label>\
<label class=\"pab-check\"><input id=\"pab-field-draft\" type=\"checkbox\"><span>Draft (hide from public)</span></label>\
</div>\
<textarea id=\"pages-editor-textarea\" spellcheck=\"false\" aria-label=\"Page Markdown source\"></textarea>\
</div>\
</div>",
        route = html_escape(route_path),
        src = html_escape(source_rel),
        user = html_escape(&user.username),
    );

    let with_head = html.replacen("</head>", head_inject, 1);
    if let Some(pos) = with_head.find("<body") {
        if let Some(gt) = with_head[pos..].find('>') {
            let insert_at = pos + gt + 1;
            let mut out = String::with_capacity(with_head.len() + bar_html.len() + 2);
            out.push_str(&with_head[..insert_at]);
            out.push('\n');
            out.push_str(&bar_html);
            out.push_str(&with_head[insert_at..]);
            return out;
        }
    }
    format!("{bar_html}\n{with_head}")
}

fn render_login_page(next: &str, existing: Option<&AuthUser>) -> String {
    let status_note = match existing {
        Some(u) => format!(
            "<p>Signed in as <strong>@{}</strong> (groups: <code>{}</code>). <a href=\"/logout\">Log out</a></p>",
            html_escape(&u.username),
            html_escape(&u.groups.join(", "))
        ),
        None => String::new(),
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Log in · Grexie Pages</title><link rel=\"stylesheet\" href=\"/_pages/gfm.css\"><link rel=\"stylesheet\" href=\"/index.css\"></head><body><main class=\"markdown-body\" style=\"max-width:440px;padding-top:64px\"><h1>Log in</h1>{status_note}<form method=\"POST\" action=\"/login\" style=\"display:grid;gap:14px;margin-top:20px\"><input type=\"hidden\" name=\"next\" value=\"{next}\"><label style=\"display:grid;gap:6px\"><strong>Username</strong><input name=\"username\" required placeholder=\"admin\" style=\"padding:10px 12px;border-radius:8px;border:1px solid var(--border);background:var(--bg);color:var(--fg)\"></label><label style=\"display:grid;gap:6px\"><strong>Groups (comma-separated)</strong><input name=\"groups\" placeholder=\"admin, editors\" value=\"admin\" style=\"padding:10px 12px;border-radius:8px;border:1px solid var(--border);background:var(--bg);color:var(--fg)\"></label><button type=\"submit\" class=\"pages-login-btn\" style=\"border:0;cursor:pointer;padding:11px 18px\">Sign in</button></form></main></body></html>",
        next = html_escape(next)
    )
}

fn pages_auth_secret() -> Option<String> {
    std::env::var("PAGES_AUTH_SECRET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn is_dev_login_enabled() -> bool {
    let dev_flag = std::env::var("PAGES_DEV_LOGIN")
        .ok()
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    dev_flag && pages_auth_secret().is_some()
}

fn trust_proxy_headers_enabled() -> bool {
    std::env::var("PAGES_TRUST_PROXY_HEADERS")
        .ok()
        .map(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sha256_bytes(msg: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(msg.len() + 72);
    padded.extend_from_slice(msg);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256_hex(secret: &[u8], msg: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    if secret.len() > 64 {
        let h = sha256_bytes(secret);
        key_block[..32].copy_from_slice(&h);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_hash);
    let tag = sha256_bytes(&outer);

    let mut hex = String::with_capacity(64);
    for b in tag {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

const DEFAULT_SESSION_TTL_SECS: u64 = 86_400; // 24 hours

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn session_ttl_secs() -> u64 {
    std::env::var("PAGES_SESSION_TTL_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|v| v.clamp(60, 30 * 86_400))
        .unwrap_or(DEFAULT_SESSION_TTL_SECS)
}

fn cookie_secure_attr() -> &'static str {
    // Emit `Secure` by default; allow opting out ONLY explicitly for local plain-HTTP dev (`SOLID-020`).
    let allow_insecure = std::env::var("PAGES_ALLOW_INSECURE_COOKIE")
        .ok()
        .map(|v| matches!(v.trim(), "1" | "true" | "yes"))
        .unwrap_or(false);
    if allow_insecure {
        ""
    } else {
        "; Secure"
    }
}

fn build_session_cookie(
    secret: &str,
    clean_user: &str,
    clean_groups: &str,
    now_secs: u64,
    ttl_secs: u64,
) -> String {
    let exp = now_secs.saturating_add(ttl_secs);
    let sig_input = format!("session_v2:{clean_user}|{clean_groups}|{exp}");
    let mac = hmac_sha256_hex(secret.as_bytes(), sig_input.as_bytes());
    format!(
        "pages_session={clean_user}|{clean_groups}|{exp}|{mac}; Path=/; Max-Age={ttl_secs}; HttpOnly; SameSite=Lax{}",
        cookie_secure_attr()
    )
}

fn verify_session_cookie_value(
    secret: &str,
    val: &str,
    now_secs: u64,
) -> Option<AuthUser> {
    let val = val.trim();
    if val.is_empty() {
        return None;
    }
    let mut segs = val.splitn(4, '|');
    let (Some(user), Some(grp_str), Some(exp_str), Some(mac_hex)) =
        (segs.next(), segs.next(), segs.next(), segs.next())
    else {
        return None;
    };
    let user = user.trim();
    let grp_str = grp_str.trim();
    let exp: u64 = exp_str.trim().parse().ok()?;
    let mac_hex = mac_hex.trim().to_ascii_lowercase();
    if user.is_empty() || mac_hex.len() != 64 {
        return None;
    }
    // Reject expired sessions (`SOLID-020`).
    if now_secs > exp {
        return None;
    }
    let msg = format!("session_v2:{user}|{grp_str}|{exp}");
    let expected = hmac_sha256_hex(secret.as_bytes(), msg.as_bytes());
    if ct_eq_bytes(mac_hex.as_bytes(), expected.as_bytes()) {
        let groups = grp_str
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        return Some(AuthUser {
            username: user.to_string(),
            groups,
        });
    }
    None
}

fn handle_login_post(body: &[u8], response_out: ResponseOutparam) {
    let Some(secret) = pages_auth_secret() else {
        send_response(
            response_out,
            403,
            "text/plain; charset=utf-8",
            b"403 Forbidden: PAGES_AUTH_SECRET not configured",
            &[],
        );
        return;
    };
    let form = String::from_utf8_lossy(body);
    let mut username = String::new();
    let mut groups = String::new();
    let mut next = "/".to_string();
    for pair in form.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let dec = url_decode(v);
            match k {
                "username" => username = dec.trim().to_string(),
                "groups" => groups = dec.trim().to_string(),
                "next"
                    if dec.starts_with('/')
                        && !dec.starts_with("//")
                        && !dec.starts_with("/\\")
                        && !dec.contains('\r')
                        && !dec.contains('\n') =>
                {
                    next = dec
                }
                _ => {}
            }
        }
    }
    if username.is_empty() {
        username = "editor".to_string();
    }
    let clean_user: String = username
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect();
    let clean_groups: String = groups
        .split(',')
        .map(|s| {
            s.trim()
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    let cookie = build_session_cookie(
        &secret,
        &clean_user,
        &clean_groups,
        now_unix_secs(),
        session_ttl_secs(),
    );
    send_redirect_with_headers(response_out, 302, &next, &[("set-cookie", &cookie)]);
}

fn extract_auth_user(headers: &[(String, String)]) -> Option<AuthUser> {
    // Fail closed to anonymous read-only whenever PAGES_AUTH_SECRET is not configured!
    let secret = pages_auth_secret()?;

    let mut hdr_user: Option<String> = None;
    let mut hdr_groups: Vec<String> = Vec::new();
    let mut proxy_sig: Option<String> = None;
    let mut cookie_headers: Vec<&str> = Vec::new();

    for (k, v) in headers {
        if k == "x-pages-user" || k == "x-forwarded-user" {
            let u = v.trim();
            if !u.is_empty() {
                hdr_user = Some(u.to_string());
            }
        } else if k == "x-pages-groups" || k == "x-forwarded-groups" {
            for g in v.split(',') {
                let g = g.trim();
                if !g.is_empty() {
                    hdr_groups.push(g.to_string());
                }
            }
        } else if k == "x-pages-auth-sig" || k == "x-pages-proxy-sig" {
            let s = v.trim();
            if !s.is_empty() {
                proxy_sig = Some(s.to_ascii_lowercase());
            }
        } else if k == "cookie" {
            cookie_headers.push(v.as_str());
        }
    }

    // 1. Reverse-proxy headers: ONLY accepted when PAGES_TRUST_PROXY_HEADERS is explicitly enabled
    //    AND accompanied by a valid constant-time HMAC-SHA256 signature under PAGES_AUTH_SECRET!
    if trust_proxy_headers_enabled() {
        if let (Some(username), Some(sig_hex)) = (hdr_user, proxy_sig) {
            if !username.contains('|') && hdr_groups.iter().all(|g| !g.contains('|')) {
                let groups_joined = hdr_groups.join(",");
                let msg = format!("proxy:{username}|{groups_joined}");
                let expected = hmac_sha256_hex(secret.as_bytes(), msg.as_bytes());
                if ct_eq_bytes(sig_hex.as_bytes(), expected.as_bytes()) {
                    return Some(AuthUser {
                        username,
                        groups: hdr_groups,
                    });
                }
            }
        }
    }

    // 2. Signed expiring `pages_session=<user>|<g1>,<g2>|<exp_unix>|<hmac_hex>` cookie (`SOLID-020`).
    if !cookie_headers.is_empty() {
        let now = now_unix_secs();
        let joined_cookies = cookie_headers.join("; ");
        for part in joined_cookies.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix("pages_session=") {
                if let Some(user) = verify_session_cookie_value(&secret, val, now) {
                    return Some(user);
                }
            }
        }
    }
    None
}

fn read_request_headers(req: &IncomingRequest) -> Vec<(String, String)> {
    req.headers()
        .entries()
        .into_iter()
        .map(|(k, v)| {
            (
                k.to_ascii_lowercase(),
                String::from_utf8_lossy(&v).into_owned(),
            )
        })
        .collect()
}

fn read_request_body(req: IncomingRequest) -> Vec<u8> {
    let mut out = Vec::new();
    let Ok(body) = req.consume() else {
        return out;
    };
    let Ok(stream) = body.stream() else {
        return out;
    };
    loop {
        match stream.blocking_read(8192) {
            Ok(chunk) if !chunk.is_empty() => {
                if out.len() + chunk.len() > 2 * 1024 * 1024 {
                    break;
                }
                out.extend_from_slice(&chunk);
            }
            _ => break,
        }
    }
    drop(stream);
    out
}

fn parse_cascading_css_route(
    trimmed: &str,
) -> Option<(&str, &'static str, Option<&'static str>)> {
    const SLOTS: [(&str, Option<&str>); 4] = [
        ("index.css", None),
        ("header.css", Some(".pages-header")),
        ("sidebar.css", Some(".pages-sidebar")),
        ("footer.css", Some(".pages-footer")),
    ];
    for (fname, scope) in SLOTS {
        if trimmed == fname {
            return Some(("", fname, scope));
        }
        let suffix = format!("/{fname}");
        if let Some(dir) = trimmed.strip_suffix(&suffix) {
            return Some((dir.trim_end_matches('/'), fname, scope));
        }
    }
    None
}

fn build_cascaded_css(dir_rel: &str, css_name: &str, scope_sel: Option<&str>) -> String {
    let mut raw = String::new();
    if let Some(root_css) = read_vfs_text(css_name) {
        raw.push_str(&format!("/* /{css_name} */\n"));
        raw.push_str(&root_css);
        if !raw.ends_with('\n') {
            raw.push('\n');
        }
    }
    if !dir_rel.is_empty() {
        let mut prefix = String::new();
        for seg in dir_rel.split('/').filter(|s| !s.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if let Some(css) = read_vfs_text(&format!("{prefix}/{css_name}")) {
                if !raw.is_empty() {
                    raw.push('\n');
                }
                raw.push_str(&format!("/* /{prefix}/{css_name} */\n"));
                raw.push_str(&css);
                if !raw.ends_with('\n') {
                    raw.push('\n');
                }
            }
        }
    }
    if raw.is_empty() {
        return raw;
    }
    match scope_sel {
        Some(sel) => format!("@scope ({sel}) {{\n{raw}}}\n"),
        None => raw,
    }
}

fn query_param(query: &str, name: &str) -> Option<String> {
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            if k == name {
                return Some(url_decode(v));
            }
        }
    }
    None
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Minimal JSON string extractor for `{ "key": "value" }` payloads (no serde dependency needed).
fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let pos = json.find(&pat)?;
    let rest = &json[pos + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let mut chars = after[1..].chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '/' => out.push('/'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                }
                other => out.push(other),
            }
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
    }
    None
}

fn content_type_for(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") || lower.ends_with(".htm") {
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
    } else if lower.ends_with(".avif") {
        "image/avif"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else if lower.ends_with(".mp4") {
        "video/mp4"
    } else if lower.ends_with(".webm") {
        "video/webm"
    } else if lower.ends_with(".mp3") {
        "audio/mpeg"
    } else if lower.ends_with(".wav") {
        "audio/wav"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".woff2") {
        "font/woff2"
    } else if lower.ends_with(".woff") {
        "font/woff"
    } else if lower.ends_with(".ttf") {
        "font/ttf"
    } else if lower.ends_with(".otf") {
        "font/otf"
    } else if lower.ends_with(".wasm") {
        "application/wasm"
    } else if lower.ends_with(".zip") {
        "application/zip"
    } else if lower.ends_with(".gz") || lower.ends_with(".tgz") {
        "application/gzip"
    } else if lower.ends_with(".xml") {
        "application/xml; charset=utf-8"
    } else if lower.ends_with(".md") {
        "text/markdown; charset=utf-8"
    } else if lower.ends_with(".sh") {
        "text/x-shellscript; charset=utf-8"
    } else if lower.ends_with(".txt")
        || lower.ends_with(".toml")
        || lower.ends_with(".wit")
        || lower.ends_with(".yml")
        || lower.ends_with(".yaml")
    {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

fn send_file_response(
    out: ResponseOutparam,
    status: u16,
    content_type: &str,
    len: u64,
    mut file: File,
    head_only: bool,
    extra: &[(&str, &str)],
) {
    let headers = Fields::new();
    let _ = headers.set(
        &"content-type".to_string(),
        &[content_type.as_bytes().to_vec()],
    );
    let _ = headers.set(
        &"content-length".to_string(),
        &[len.to_string().into_bytes()],
    );
    let _ = headers.set(&"x-powered-by".to_string(), &[b"grexie-pages/solid".to_vec()]);
    let _ = headers.set(&"x-content-type-options".to_string(), &[b"nosniff".to_vec()]);
    if content_type.starts_with("image/svg+xml")
        || content_type.starts_with("text/html")
        || content_type.starts_with("application/xml")
        || content_type.starts_with("text/xml")
        || content_type.contains("+xml")
    {
        let _ = headers.set(
            &"content-security-policy".to_string(),
            &[b"sandbox".to_vec()],
        );
    }
    for (k, v) in extra {
        let _ = headers.set(&(*k).to_string(), &[v.as_bytes().to_vec()]);
    }

    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let ob = resp.body().expect("outgoing body");
    ResponseOutparam::set(out, Ok(resp));

    if !head_only {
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

fn send_redirect_with_headers(
    out: ResponseOutparam,
    status: u16,
    location: &str,
    extra: &[(&str, &str)],
) {
    let headers = Fields::new();
    let _ = headers.set(&"location".to_string(), &[location.as_bytes().to_vec()]);
    let _ = headers.set(&"content-length".to_string(), &[b"0".to_vec()]);
    let _ = headers.set(&"x-powered-by".to_string(), &[b"grexie-pages/solid".to_vec()]);
    let _ = headers.set(&"x-content-type-options".to_string(), &[b"nosniff".to_vec()]);
    for (k, v) in extra {
        let _ = headers.set(&(*k).to_string(), &[v.as_bytes().to_vec()]);
    }
    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let ob = resp.body().expect("outgoing body");
    ResponseOutparam::set(out, Ok(resp));
    let _ = OutgoingBody::finish(ob, None);
}

fn send_response(
    out: ResponseOutparam,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra: &[(&str, &str)],
) {
    let headers = Fields::new();
    let _ = headers.set(
        &"content-type".to_string(),
        &[content_type.as_bytes().to_vec()],
    );
    let _ = headers.set(
        &"content-length".to_string(),
        &[body.len().to_string().into_bytes()],
    );
    let _ = headers.set(&"x-powered-by".to_string(), &[b"grexie-pages/solid".to_vec()]);
    let _ = headers.set(&"x-content-type-options".to_string(), &[b"nosniff".to_vec()]);
    if content_type.starts_with("text/html") {
        let _ = headers.set(
            &"content-security-policy".to_string(),
            &[b"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' https: data:; frame-src 'self' https://www.youtube-nocookie.com https://www.youtube.com https://www.tiktok.com https://www.instagram.com; object-src 'none'; base-uri 'none'".to_vec()],
        );
    }
    for (k, v) in extra {
        let _ = headers.set(&(*k).to_string(), &[v.as_bytes().to_vec()]);
    }

    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let ob = resp.body().expect("outgoing body");
    ResponseOutparam::set(out, Ok(resp));

    if let Ok(stream) = ob.write() {
        for chunk in body.chunks(4096) {
            if stream.blocking_write_and_flush(chunk).is_err() {
                break;
            }
        }
        drop(stream);
    }
    let _ = OutgoingBody::finish(ob, None);
}

const ADMIN_BAR_CSS: &str = r#"/* Grexie Pages Logged-In WordPress-Style Admin Bar */
body { padding-top: 40px; }
.pages-admin-bar {
  position: fixed;
  top: 0;
  left: 0;
  right: 0;
  z-index: 9999;
  height: 40px;
  background: #1d2327;
  color: #f0f0f1;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  font-size: 13px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 14px;
  box-shadow: 0 1px 4px rgba(0,0,0,0.35);
}
.pab-left, .pab-right { display: flex; align-items: center; gap: 10px; }
.pab-brand { font-weight: 700; color: #fff; text-decoration: none; }
.pab-path { font-family: ui-monospace, monospace; font-size: 12px; color: #9ec5fe; }
.pab-pill {
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  background: rgba(255,255,255,0.12);
  color: #e2e8f0;
}
.pab-draft { background: #d97706; color: #fff; }
.pab-groups { background: #2563eb; color: #fff; }
.pab-btn {
  padding: 4px 11px;
  border-radius: 6px;
  border: 1px solid rgba(255,255,255,0.22);
  background: rgba(255,255,255,0.08);
  color: #fff;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
}
.pab-btn:hover { background: rgba(255,255,255,0.18); }
.pab-btn-primary { background: #0071e3; border-color: #0071e3; }
.pab-btn-primary:hover { background: #0077ed; }
.pab-link { color: #c3c4c7; text-decoration: none; font-size: 12.5px; }
.pab-link:hover { color: #fff; }
.pab-user { color: #94a3b8; font-size: 12.5px; }
.pages-editor-modal {
  position: fixed;
  inset: 40px 0 0 0;
  z-index: 9998;
  background: rgba(10, 14, 20, 0.72);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
}
.pages-editor-modal[hidden] { display: none; }
.pages-editor-sheet {
  width: min(920px, 96vw);
  height: min(680px, 84vh);
  background: #0d1117;
  color: #e6edf3;
  border: 1px solid rgba(255,255,255,0.15);
  border-radius: 14px;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  box-shadow: 0 24px 80px rgba(0,0,0,0.55);
}
.pages-editor-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 16px;
  background: #161b22;
  border-bottom: 1px solid rgba(255,255,255,0.12);
  font-size: 13.5px;
}
.pages-editor-actions { display: flex; gap: 8px; }
#pages-editor-status { font-size: 12.5px; color: #8af5ad; margin-right: auto; }
.pages-editor-fields {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 10px 14px;
  padding: 12px 16px;
  background: #121720;
  border-bottom: 1px solid rgba(255,255,255,0.1);
}
.pages-editor-fields label {
  display: grid;
  gap: 4px;
  font-size: 11.5px;
  color: #94a3b8;
}
.pages-editor-fields input[type="text"] {
  padding: 6px 9px;
  border-radius: 6px;
  border: 1px solid rgba(255,255,255,0.16);
  background: #0d1117;
  color: #e6edf3;
  font-size: 12.5px;
  font-family: ui-monospace, monospace;
}
.pages-editor-fields label.pab-check {
  display: flex;
  align-items: center;
  gap: 8px;
  align-self: end;
  padding-bottom: 6px;
  color: #e2e8f0;
  font-size: 12.5px;
}
#pages-editor-textarea {
  flex: 1;
  width: 100%;
  border: 0;
  padding: 16px 18px;
  background: #0d1117;
  color: #e6edf3;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 13.5px;
  line-height: 1.6;
  resize: none;
  outline: none;
}
"#;

const ADMIN_BAR_JS: &str = r#"(function () {
  "use strict";
  const bar = document.getElementById("pages-admin-bar");
  const modal = document.getElementById("pages-editor-modal");
  const editBtn = document.getElementById("pab-edit-btn");
  const saveBtn = document.getElementById("pab-save-btn");
  const closeBtn = document.getElementById("pab-close-btn");
  const ta = document.getElementById("pages-editor-textarea");
  const statusEl = document.getElementById("pages-editor-status");
  const fTitle = document.getElementById("pab-field-title");
  const fDate = document.getElementById("pab-field-date");
  const fAuthor = document.getElementById("pab-field-author");
  const fCats = document.getElementById("pab-field-categories");
  const fTags = document.getElementById("pab-field-tags");
  const fGroups = document.getElementById("pab-field-groups");
  const fDraft = document.getElementById("pab-field-draft");
  if (!bar || !modal || !editBtn || !saveBtn || !closeBtn || !ta) return;

  const route = bar.getAttribute("data-route") || "/";

  function splitSlugs(raw) {
    return (raw || "")
      .split(",")
      .map((s) =>
        s
          .trim()
          .split("/")
          .map((seg) => seg.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, ""))
          .filter(Boolean)
          .join("/")
      )
      .filter(Boolean);
  }

  function splitGroups(raw) {
    return (raw || "").split(",").map((s) => s.trim()).filter(Boolean);
  }

  function buildFullMarkdown() {
    const fmLines = [];
    if (fTitle && fTitle.value.trim()) fmLines.push("title: " + fTitle.value.trim());
    if (fDate && fDate.value.trim()) fmLines.push("date: " + fDate.value.trim());
    if (fAuthor && fAuthor.value.trim()) fmLines.push("author: " + splitSlugs(fAuthor.value).join(""));
    if (fDraft && fDraft.checked) fmLines.push("draft: true");
    const groups = fGroups ? splitGroups(fGroups.value) : [];
    if (groups.length) fmLines.push("groups: [" + groups.join(", ") + "]");
    const cats = fCats ? splitSlugs(fCats.value) : [];
    if (cats.length) fmLines.push("categories: [" + cats.join(", ") + "]");
    const tags = fTags ? splitSlugs(fTags.value) : [];
    if (tags.length) fmLines.push("tags: [" + tags.join(", ") + "]");
    if (fmLines.length === 0) return ta.value;
    return "---\n" + fmLines.join("\n") + "\n---\n\n" + ta.value.replace(/^\n+/, "");
  }

  editBtn.addEventListener("click", async () => {
    statusEl.textContent = "Loading...";
    modal.hidden = false;
    try {
      const resp = await fetch("/_pages/api/page?path=" + encodeURIComponent(route));
      const data = await resp.json();
      if (!resp.ok) {
        statusEl.textContent = data.error || "Failed to load page";
        return;
      }
      if (fTitle) fTitle.value = data.title || "";
      if (fDate) fDate.value = data.date || "";
      if (fAuthor) fAuthor.value = data.author || "";
      if (fDraft) fDraft.checked = !!data.draft;
      if (fGroups) fGroups.value = (data.groups || []).join(", ");
      if (fCats) fCats.value = (data.categories || []).join(", ");
      if (fTags) fTags.value = (data.tags || []).join(", ");
      ta.value = data.body != null ? data.body : (data.markdown || "");
      statusEl.textContent = data.writable ? "Ready (writable VFS)" : "Read-only storage";
    } catch (e) {
      statusEl.textContent = String(e);
    }
  });

  closeBtn.addEventListener("click", () => {
    modal.hidden = true;
  });

  saveBtn.addEventListener("click", async () => {
    saveBtn.disabled = true;
    statusEl.textContent = "Saving...";
    try {
      const resp = await fetch("/_pages/api/save", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ path: route, markdown: buildFullMarkdown() }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.ok) {
        statusEl.textContent = data.error || "Save failed";
      } else {
        statusEl.textContent = "Saved! Reloading...";
        window.location.reload();
      }
    } catch (e) {
      statusEl.textContent = String(e);
    } finally {
      saveBtn.disabled = false;
    }
  });
})();
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solid_020_import_blocks_dotfiles_and_enforces_can_view_page_acl() {
        // 1. Dotfiles and traversal must be rejected by resolve_import_rel_path.
        assert_eq!(resolve_import_rel_path("", "/.env"), None);
        assert_eq!(resolve_import_rel_path("", ".env"), None);
        assert_eq!(resolve_import_rel_path("", "/.git/config"), None);
        assert_eq!(resolve_import_rel_path("docs", "../.categories.yml"), None);
        assert_eq!(resolve_import_rel_path("docs", "sub/.secret.md"), None);
        assert_eq!(resolve_import_rel_path("docs", "../../etc/passwd"), None);
        assert_eq!(
            resolve_import_rel_path("docs", "/admin/index.md").as_deref(),
            Some("admin/index.md")
        );

        // 2. [import /admin/index.md] enforces can_view_page ACL!
        let reader = |rel: &str| -> Option<String> {
            match rel {
                ".env" => Some("SECRET_KEY=topsecret".to_string()),
                "admin/index.md" => Some(
                    "---\ntitle: Admin\ngroups:\n  - admin\n---\nSUPER_SECRET_ADMIN_DATA"
                        .to_string(),
                ),
                "draft/index.md" => {
                    Some("---\ndraft: true\n---\nUNPUBLISHED_DRAFT_SECRET".to_string())
                }
                "public/snippet.md" => Some("PUBLIC_SNIPPET_OK".to_string()),
                _ => None,
            }
        };

        let md = "Before [import /.env] [import /admin/index.md] [import /draft/index.md] [import /public/snippet.md] After";
        // Anonymous user must NOT see .env, admin/index.md, or draft/index.md — ONLY public snippet!
        let anon_out = expand_vfs_imports_with_reader(md, "", None, &reader);
        assert!(!anon_out.contains("topsecret"));
        assert!(!anon_out.contains("SUPER_SECRET_ADMIN_DATA"));
        assert!(!anon_out.contains("UNPUBLISHED_DRAFT_SECRET"));
        assert!(anon_out.contains("PUBLIC_SNIPPET_OK"));

        // Plain viewer user still cannot import admin-only page!
        let viewer = AuthUser {
            username: "bob".into(),
            groups: vec!["viewer".into()],
        };
        let viewer_out = expand_vfs_imports_with_reader(md, "", Some(&viewer), &reader);
        assert!(!viewer_out.contains("SUPER_SECRET_ADMIN_DATA"));
        assert!(viewer_out.contains("PUBLIC_SNIPPET_OK"));

        // Admin user can import admin/index.md, but STILL cannot import /.env!
        let admin = AuthUser {
            username: "alice".into(),
            groups: vec!["admin".into()],
        };
        let admin_out = expand_vfs_imports_with_reader(md, "", Some(&admin), &reader);
        assert!(!admin_out.contains("topsecret"));
        assert!(admin_out.contains("SUPER_SECRET_ADMIN_DATA"));
    }

    #[test]
    fn solid_020_save_requires_editor_group_and_markdown_sanitizes_xss_and_session_expires() {
        // 1. Plain viewer MUST NOT pass can_edit_page (returns 403 on save); editor/admin MUST pass!
        let viewer = AuthUser {
            username: "bob".into(),
            groups: vec!["viewer".into()],
        };
        let no_groups = AuthUser {
            username: "guest".into(),
            groups: vec![],
        };
        let editor = AuthUser {
            username: "carol".into(),
            groups: vec!["editor".into()],
        };
        let admin = AuthUser {
            username: "alice".into(),
            groups: vec!["admin".into()],
        };
        assert!(!can_edit_page(None, &viewer));
        assert!(!can_edit_page(None, &no_groups));
        assert!(can_edit_page(None, &editor));
        assert!(can_edit_page(None, &admin));

        // 2. Stored XSS vectors in Markdown must be HTML-escaped / neutralized!
        let xss_md = r#"
Hello <script>alert(1)</script>
<img src=x onerror=alert(2)>
[click](javascript:alert(3))
![img](data:text/html,<script>alert(4)</script>)
# Heading {#h1 onclick=alert(5)}
"#;
        let rendered = render_gfm_simple(xss_md);
        assert!(!rendered.contains("<script>"), "raw <script> must be escaped: {rendered}");
        assert!(rendered.contains("&lt;script&gt;"), "raw <script> should be HTML-escaped text: {rendered}");
        assert!(!rendered.contains("<img src=x"), "raw <img onerror=...> must be escaped: {rendered}");
        assert!(rendered.contains("&lt;img src=x"), "raw <img ...> should be HTML-escaped text: {rendered}");
        assert!(!rendered.contains("javascript:"), "javascript: URL must be blocked: {rendered}");
        assert!(!rendered.contains("data:text/html"), "data: URL must be blocked: {rendered}");
        assert!(!rendered.contains("onclick="), "heading onclick attr must be stripped: {rendered}");

        // 3. Session cookie includes Secure + Max-Age and rejects expired timestamps!
        let secret = "super-strong-pages-secret";
        let cookie = build_session_cookie(secret, "alice", "admin", 1_000_000, 3600);
        assert!(cookie.contains("; Secure"), "cookie must include Secure: {cookie}");
        assert!(cookie.contains("; Max-Age=3600"), "cookie must include Max-Age: {cookie}");
        assert!(cookie.contains("; HttpOnly"), "cookie must include HttpOnly: {cookie}");

        let raw_val = cookie
            .strip_prefix("pages_session=")
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        // Valid before expiry.
        let ok = verify_session_cookie_value(secret, raw_val, 1_001_000)
            .expect("unexpired session cookie should verify");
        assert_eq!(ok.username, "alice");
        assert_eq!(ok.groups, vec!["admin"]);
        // Expired after 1_000_000 + 3600 -> rejected!
        assert!(
            verify_session_cookie_value(secret, raw_val, 1_003_601).is_none(),
            "expired pages_session cookie must be rejected"
        );
        // Legacy immortal 3-part session cookie -> rejected!
        let legacy_mac = hmac_sha256_hex(secret.as_bytes(), b"session:alice|admin");
        assert!(
            verify_session_cookie_value(secret, &format!("alice|admin|{legacy_mac}"), 1_001_000)
                .is_none(),
            "legacy non-expiring session cookie must be rejected"
        );
    }

    #[test]
    fn solid_020_authors_yml_sanitizes_unsafe_url_avatar_and_socials() {
        let yaml = r#"
evil:
  name: Evil Author
  url: javascript:alert(1)
  avatar: data:text/html,<script>alert(2)</script>
  socials:
    website: javascript:alert(3)
    custom: vbscript:msgbox(4)
    github: validuser
good:
  name: Good Author
  url: https://example.com
  avatar: /images/good.png
  github: gooduser
"#;
        let authors = parse_authors_yaml(yaml);
        assert_eq!(authors.len(), 2);

        let evil = &authors[0];
        assert!(evil.url.is_none(), "javascript: url must be rejected: {:?}", evil.url);
        assert!(evil.avatar.is_none(), "data: avatar must be rejected: {:?}", evil.avatar);
        assert_eq!(evil.socials.len(), 1, "only valid github social should survive: {:?}", evil.socials);
        assert_eq!(evil.socials[0], ("github".into(), "https://github.com/validuser".into()));

        let evil_html = render_author_socials(evil);
        assert!(!evil_html.contains("javascript:"));
        assert!(!evil_html.contains("vbscript:"));
        assert!(evil_html.contains("https://github.com/validuser"));

        let good = &authors[1];
        assert_eq!(good.url.as_deref(), Some("https://example.com"));
        assert_eq!(good.avatar.as_deref(), Some("/images/good.png"));
        assert_eq!(good.socials.len(), 1);
        assert_eq!(good.socials[0], ("github".into(), "https://github.com/gooduser".into()));
    }
}
