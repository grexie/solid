//! WASI Preview 2 HTTP Client example using `wasi:http/outgoing-handler`.
//! Works seamlessly under `NetPolicy::InheritRaw`, `NetPolicy::AllowList`, or `NetPolicy::Tunnel`.

use std::env;
use wasi::http::outgoing_handler;
use wasi::http::types::{Fields, Method, OutgoingRequest, Scheme};

fn main() {
    let url = env::args()
        .nth(1)
        .unwrap_or_else(|| "http://api.solid.internal/v1/status".to_string());

    println!("[client] GET {url}");
    match fetch(&url) {
        Ok((status, body)) => {
            println!("[client] HTTP {status}");
            println!("{body}");
        }
        Err(e) => {
            eprintln!("[client] request failed: {e}");
            std::process::exit(1);
        }
    }
}

fn fetch(url: &str) -> Result<(u16, String), String> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("http://") {
        (Scheme::Http, r)
    } else if let Some(r) = url.strip_prefix("https://") {
        (Scheme::Https, r)
    } else {
        return Err(format!("unsupported scheme in '{url}'"));
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    let headers = Fields::new();
    let _ = headers.set(&"user-agent".to_string(), &[b"solid-client/0.1".to_vec()]);
    let req = OutgoingRequest::new(headers);
    req.set_method(&Method::Get).map_err(|_| "set_method")?;
    req.set_scheme(Some(&scheme)).map_err(|_| "set_scheme")?;
    req.set_authority(Some(authority)).map_err(|_| "set_authority")?;
    req.set_path_with_query(Some(path)).map_err(|_| "set_path")?;

    let future = outgoing_handler::handle(req, None)
        .map_err(|e| format!("outgoing_handler::handle: {e:?}"))?;
    future.subscribe().block();

    let incoming = future
        .get()
        .ok_or("not ready")?
        .map_err(|_| "already consumed")?
        .map_err(|e| format!("http error: {e:?}"))?;

    let status = incoming.status();
    let body = incoming.consume().map_err(|_| "consume")?;
    let stream = body.stream().map_err(|_| "stream")?;
    let mut bytes = Vec::new();
    loop {
        match stream.blocking_read(32 * 1024) {
            Ok(chunk) if chunk.is_empty() => break,
            Ok(chunk) => bytes.extend_from_slice(&chunk),
            Err(_) => break,
        }
    }
    drop(stream);
    let _ = wasi::http::types::IncomingBody::finish(body);
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}
