//! Zero-Trust Tunneled Egress Worker example.
//!
//! All outbound HTTP requests from this worker are routed transparently through the
//! supervisor's `NetPolicy::Tunnel(Arc<dyn NetworkTunnel>)` — raw OS sockets are disabled.

use std::env;
use wasi::http::outgoing_handler;
use wasi::http::types::{Fields, Method, OutgoingBody, OutgoingRequest, Scheme};

fn main() {
    let endpoint = env::args()
        .nth(1)
        .unwrap_or_else(|| "http://vault.internal.mesh/v1/relay".to_string());
    let payload = env::args()
        .nth(2)
        .unwrap_or_else(|| r#"{"event":"heartbeat","tenant":"sandbox-01"}"#.to_string());

    println!("[tunnel] POST {endpoint} ({} bytes)", payload.len());
    match post_tunneled(&endpoint, payload.as_bytes()) {
        Ok((status, body)) => {
            println!("[tunnel] response HTTP {status}");
            println!("[tunnel] body: {body}");
        }
        Err(e) => {
            eprintln!("[tunnel] blocked/failed: {e}");
            std::process::exit(1);
        }
    }
}

fn post_tunneled(url: &str, body_bytes: &[u8]) -> Result<(u16, String), String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or("unsupported url")?;
    let scheme = if url.starts_with("https://") {
        Scheme::Https
    } else {
        Scheme::Http
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };

    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[b"application/json".to_vec()]);
    let _ = headers.set(&"x-solid-tunnel".to_string(), &[b"egress-metered".to_vec()]);

    let req = OutgoingRequest::new(headers);
    req.set_method(&Method::Post).map_err(|_| "set_method")?;
    req.set_scheme(Some(&scheme)).map_err(|_| "set_scheme")?;
    req.set_authority(Some(authority)).map_err(|_| "set_authority")?;
    req.set_path_with_query(Some(path)).map_err(|_| "set_path")?;

    let out_body = req.body().map_err(|_| "req.body")?;
    {
        let stream = out_body.write().map_err(|_| "out_body.write")?;
        stream
            .blocking_write_and_flush(body_bytes)
            .map_err(|e| format!("write error: {e:?}"))?;
        drop(stream);
    }
    OutgoingBody::finish(out_body, None).map_err(|_| "finish body")?;

    let fut = outgoing_handler::handle(req, None).map_err(|e| format!("handle: {e:?}"))?;
    fut.subscribe().block();

    let incoming = fut
        .get()
        .ok_or("pending")?
        .map_err(|_| "consumed")?
        .map_err(|e| format!("tunnel error: {e:?}"))?;
    let status = incoming.status();
    let inc_body = incoming.consume().map_err(|_| "consume")?;
    let stream = inc_body.stream().map_err(|_| "stream")?;
    let mut out = Vec::new();
    while let Ok(chunk) = stream.blocking_read(32 * 1024) {
        if chunk.is_empty() {
            break;
        }
        out.extend_from_slice(&chunk);
    }
    drop(stream);
    let _ = wasi::http::types::IncomingBody::finish(inc_body);
    Ok((status, String::from_utf8_lossy(&out).into_owned()))
}
