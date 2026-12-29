//! Solid Website & Documentation Server (`wasi:http/incoming-handler`).
//!
//! Serves the Apple-inspired Solid website, full technical documentation,
//! Agent Skill (`/skill/SKILL.md`, `/llms.txt`), and WIT specs (`/wit/*.wit`)
//! directly from read-only `EmbeddedFs` inside a single `solid pkg` executable
//! with zero temp-dir extraction.

use std::fs::{self, File};
use std::io::Read;
use wasi::http::types::{
    Fields, IncomingRequest, OutgoingBody, OutgoingResponse, ResponseOutparam,
};

struct WebsiteServer;

wasi::http::proxy::export!(WebsiteServer);

impl wasi::exports::http::incoming_handler::Guest for WebsiteServer {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        let raw_path = request
            .path_with_query()
            .unwrap_or_else(|| "/".to_string());
        let (path, query) = match raw_path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_path.as_str(), ""),
        };
        let wants_raw = query.split('&').any(|kv| kv == "raw=1" || kv == "raw=true");

        if path == "/healthz" {
            send_response(
                response_out,
                200,
                "application/json; charset=utf-8",
                br#"{"status":"ok","runtime":"solid-wasip2","embedded":true}"#,
            );
            return;
        }

        // Strict path sanitization: reject traversal or null bytes.
        if path.contains("..") || path.contains('\0') || path.contains('\\') {
            send_response(
                response_out,
                400,
                "text/plain; charset=utf-8",
                b"400 Bad Request",
            );
            return;
        }

        // Canonical clean URLs: strip `.html` extension via 308 Permanent Redirect
        // (e.g. `/index.html` -> `/`, `/runtime.html` -> `/runtime/`, `/langs/rust.html` -> `/langs/rust/`).
        if path == "/index.html" {
            send_redirect(response_out, 308, "/", query);
            return;
        }
        if let Some(dir) = path.strip_suffix("/index.html") {
            let trimmed_dir = dir.trim_start_matches('/');
            let candidate = if trimmed_dir.is_empty() {
                "/public/index.html".to_string()
            } else {
                format!("/public/{trimmed_dir}/index.html")
            };
            if is_file(&candidate) {
                let target = if trimmed_dir.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{trimmed_dir}/")
                };
                send_redirect(response_out, 308, &target, query);
                return;
            }
        }
        if let Some(stem_path) = path.strip_suffix(".html") {
            if !(path.starts_with("/langs/") && wants_raw) {
                let stem = stem_path.trim_start_matches('/');
                if !stem.is_empty() && is_file(&format!("/public/{stem}.html")) {
                    send_redirect(response_out, 308, &format!("/{stem}/"), query);
                    return;
                }
            }
        }

        let clean = match path {
            "/" => "/public/index.html".to_string(),
            "/skill" | "/skill/" => "/public/skill/SKILL.md".to_string(),
            "/langs" => {
                if wants_raw {
                    "/public/langs/index.md".to_string()
                } else {
                    send_redirect(response_out, 308, "/langs/", query);
                    return;
                }
            }
            "/langs/" => {
                if wants_raw {
                    "/public/langs/index.md".to_string()
                } else {
                    "/public/langs/index.html".to_string()
                }
            }
            p if p.starts_with("/langs/") => {
                let has_slash = p.ends_with('/');
                let rest = p.trim_start_matches("/langs/").trim_end_matches('/');
                if rest.is_empty() {
                    if wants_raw {
                        "/public/langs/index.md".to_string()
                    } else {
                        "/public/langs/index.html".to_string()
                    }
                } else if rest.ends_with(".md") {
                    if wants_raw {
                        format!("/public/langs/{rest}")
                    } else {
                        let stem = rest.trim_end_matches(".md");
                        if is_file(&format!("/public/langs/{stem}.html")) {
                            send_redirect(response_out, 308, &format!("/langs/{stem}/"), query);
                            return;
                        }
                        format!("/public/langs/{stem}.html")
                    }
                } else if rest.ends_with(".html") {
                    // Only reachable here when `wants_raw` is true (non-raw already redirected above).
                    format!("/public/langs/{}.md", rest.trim_end_matches(".html"))
                } else if !rest.contains('.') {
                    if wants_raw {
                        format!("/public/langs/{rest}.md")
                    } else if !has_slash && is_file(&format!("/public/langs/{rest}.html")) {
                        send_redirect(response_out, 308, &format!("/langs/{rest}/"), query);
                        return;
                    } else {
                        format!("/public/langs/{rest}.html")
                    }
                } else {
                    format!("/public/langs/{rest}")
                }
            }
            p if p.ends_with('/') => {
                let stem = p.trim_matches('/');
                let dir_index = format!("/public/{stem}/index.html");
                let flat_html = format!("/public/{stem}.html");
                if is_file(&dir_index) {
                    dir_index
                } else if is_file(&flat_html) {
                    flat_html
                } else {
                    dir_index
                }
            }
            p => {
                let trimmed = p.trim_start_matches('/');
                let direct = format!("/public/{trimmed}");
                if is_file(&direct) {
                    direct
                } else if is_file(&format!("/public/{trimmed}/index.html"))
                    || is_file(&format!("/public/{trimmed}.html"))
                {
                    send_redirect(response_out, 308, &format!("/{trimmed}/"), query);
                    return;
                } else {
                    direct
                }
            }
        };

        match (fs::metadata(&clean), File::open(&clean)) {
            (Ok(meta), Ok(file)) if meta.is_file() => {
                let ct = content_type_for(&clean);
                send_file_response(response_out, 200, ct, meta.len(), file);
            }
            _ => {
                send_response(
                    response_out,
                    404,
                    "text/html; charset=utf-8",
                    b"<!doctype html><html><head><meta charset=utf-8><title>404 - Solid</title></head><body style='font-family:-apple-system,sans-serif;padding:64px;text-align:center;background:#fbfbfd;color:#1d1d1f'><h1>404</h1><p>Resource not found in embedded Solid bundle.</p><p><a href='/' style='color:#0071e3'>Return to Solid</a></p></body></html>",
                );
            }
        }
    }
}

fn is_file(path: &str) -> bool {
    fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
}

fn send_redirect(out: ResponseOutparam, status: u16, target: &str, query: &str) {
    let location = if query.is_empty() {
        target.to_string()
    } else {
        format!("{target}?{query}")
    };
    let headers = Fields::new();
    let _ = headers.set(&"location".to_string(), &[location.into_bytes()]);
    let _ = headers.set(&"content-length".to_string(), &[b"0".to_vec()]);
    let _ = headers.set(&"x-powered-by".to_string(), &[b"solid-wasip2".to_vec()]);

    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let ob = resp.body().expect("outgoing body");
    ResponseOutparam::set(out, Ok(resp));
    let _ = OutgoingBody::finish(ob, None);
}

fn content_type_for(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else if path.ends_with(".wasm") {
        "application/wasm"
    } else if path.ends_with(".md") {
        "text/markdown; charset=utf-8"
    } else if path.ends_with(".sh") {
        "text/x-shellscript; charset=utf-8"
    } else if path.ends_with(".gz") || path.ends_with(".tgz") {
        "application/gzip"
    } else if path.ends_with(".wit") || path.ends_with(".txt") || path.ends_with(".toml") {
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
) {
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[content_type.as_bytes().to_vec()]);
    let _ = headers.set(
        &"content-length".to_string(),
        &[len.to_string().into_bytes()],
    );
    let _ = headers.set(&"x-powered-by".to_string(), &[b"solid-wasip2".to_vec()]);

    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let ob = resp.body().expect("outgoing body");
    ResponseOutparam::set(out, Ok(resp));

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
    let _ = OutgoingBody::finish(ob, None);
}

fn send_response(out: ResponseOutparam, status: u16, content_type: &str, body: &[u8]) {
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[content_type.as_bytes().to_vec()]);
    let _ = headers.set(
        &"content-length".to_string(),
        &[body.len().to_string().into_bytes()],
    );
    let _ = headers.set(&"x-powered-by".to_string(), &[b"solid-wasip2".to_vec()]);

    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let ob = resp.body().expect("outgoing body");
    ResponseOutparam::set(out, Ok(resp));

    if let Ok(stream) = ob.write() {
        // WASI p2 blocking_write_and_flush allows up to 4096 bytes per call.
        for chunk in body.chunks(4096) {
            if stream.blocking_write_and_flush(chunk).is_err() {
                break;
            }
        }
        drop(stream);
    }
    let _ = OutgoingBody::finish(ob, None);
}
