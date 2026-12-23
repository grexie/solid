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

        let clean = match path {
            "/" | "/index.html" => "/public/index.html".to_string(),
            "/skill" | "/skill/" => "/public/skill/SKILL.md".to_string(),
            "/langs" | "/langs/" => {
                if wants_raw {
                    "/public/langs/index.md".to_string()
                } else {
                    "/public/langs/index.html".to_string()
                }
            }
            p if p.starts_with("/langs/") => {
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
                        format!("/public/langs/{}.html", rest.trim_end_matches(".md"))
                    }
                } else if rest.ends_with(".html") {
                    if wants_raw {
                        format!("/public/langs/{}.md", rest.trim_end_matches(".html"))
                    } else {
                        format!("/public/langs/{rest}")
                    }
                } else if !rest.contains('.') {
                    if wants_raw {
                        format!("/public/langs/{rest}.md")
                    } else {
                        format!("/public/langs/{rest}.html")
                    }
                } else {
                    format!("/public/langs/{rest}")
                }
            }
            p => format!("/public/{}", p.trim_start_matches('/')),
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

fn content_type_for(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".js") {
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
