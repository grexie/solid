//! Real `wasm32-wasip2` test guest exercising:
//! - Host & Virtual filesystem (`std::fs`)
//! - Outbound HTTP (`wasi:http/outgoing-handler`)
//! - Fuel / infinite loop workloads
//! - Embedded asset reading for `solid pkg` verification

use std::env;
use std::fs;
use std::io::Write;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("hello");

    match mode {
        "hello" => {
            println!("solid-guest:ok");
        }
        "fs-read" => {
            let path = args.get(2).expect("missing path");
            match fs::read_to_string(path) {
                Ok(content) => print!("{content}"),
                Err(e) => {
                    eprintln!("fs-read-error:{e}");
                    std::process::exit(1);
                }
            }
        }
        "fs-write-read" => {
            let path = args.get(2).expect("missing path");
            let data = args.get(3).expect("missing data");
            fs::write(path, data).expect("write failed");
            let back = fs::read_to_string(path).expect("read failed");
            print!("{back}");
        }
        "fs-list" => {
            let path = args.get(2).expect("missing path");
            let mut names: Vec<String> = fs::read_dir(path)
                .expect("read_dir failed")
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            print!("{}", names.join(","));
        }
        "fs-isolated-worker" => {
            // Write own secret, verify reading sibling secret fails, list own dir.
            let own_file = args.get(2).expect("missing own file");
            let own_data = args.get(3).expect("missing own data");
            let other_file = args.get(4).expect("missing other file");
            fs::write(own_file, own_data).expect("write own file failed");
            let read_own = fs::read_to_string(own_file).expect("read own failed");
            let other_exists = fs::read_to_string(other_file).is_ok();
            let mut entries: Vec<String> = fs::read_dir("/data")
                .expect("read_dir /data failed")
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            entries.sort();
            println!("own={read_own}|other_visible={other_exists}|list={}", entries.join(","));
        }
        "http-get" => {
            let url = args.get(2).expect("missing url");
            match do_wasi_http_get(url) {
                Ok((status, body)) => {
                    print!("status={status}|body={body}");
                }
                Err(e) => {
                    eprintln!("http-error:{e}");
                    std::process::exit(1);
                }
            }
        }
        "embedded-check" => {
            let pub_text = fs::read_to_string("/public/hello.txt").expect("read /public/hello.txt");
            let cfg_text = fs::read_to_string("/etc/app.json").expect("read /etc/app.json");
            print!("public={}|config={}", pub_text.trim(), cfg_text.trim());
        }
        "burn-loop" => {
            let mut acc: u64 = 0;
            loop {
                acc = acc.wrapping_add(1);
                std::hint::black_box(acc);
            }
        }
        "tick" => {
            let mut stdout = std::io::stdout();
            let _ = writeln!(stdout, "tick-ok");
        }
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    }
}

fn do_wasi_http_get(url: &str) -> Result<(u16, String), String> {
    use wasi::http::outgoing_handler;
    use wasi::http::types::{Fields, Method, OutgoingRequest, Scheme};

    let (scheme, rest) = if let Some(r) = url.strip_prefix("http://") {
        (Scheme::Http, r)
    } else if let Some(r) = url.strip_prefix("https://") {
        (Scheme::Https, r)
    } else {
        return Err(format!("unsupported url scheme: {url}"));
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    let headers = Fields::new();
    let req = OutgoingRequest::new(headers);
    req.set_method(&Method::Get)
        .map_err(|_| "set_method failed".to_string())?;
    req.set_scheme(Some(&scheme))
        .map_err(|_| "set_scheme failed".to_string())?;
    req.set_authority(Some(authority))
        .map_err(|_| "set_authority failed".to_string())?;
    req.set_path_with_query(Some(path))
        .map_err(|_| "set_path_with_query failed".to_string())?;

    let future_resp = outgoing_handler::handle(req, None)
        .map_err(|e| format!("outgoing_handler::handle failed: {e:?}"))?;

    let pollable = future_resp.subscribe();
    pollable.block();

    let incoming = future_resp
        .get()
        .ok_or_else(|| "response not ready".to_string())?
        .map_err(|_| "response already taken".to_string())?
        .map_err(|e| format!("http request failed: {e:?}"))?;

    let status = incoming.status();
    let body = incoming
        .consume()
        .map_err(|_| "consume body failed".to_string())?;
    let stream = body
        .stream()
        .map_err(|_| "body stream failed".to_string())?;

    let mut out = Vec::new();
    loop {
        match stream.blocking_read(64 * 1024) {
            Ok(chunk) if chunk.is_empty() => break,
            Ok(chunk) => out.extend_from_slice(&chunk),
            Err(_) => break,
        }
    }
    drop(stream);
    let _ = wasi::http::types::IncomingBody::finish(body);

    let text = String::from_utf8_lossy(&out).into_owned();
    Ok((status, text))
}
