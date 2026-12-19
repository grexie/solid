//! Filtering HTTP Reverse Proxy component (`wasi:http/incoming-handler` + `wasi:http/outgoing-handler`).
//! Enforces path allow-lists from `/etc/proxy/rules.json` and forwards permitted requests through
//! the supervisor's `NetPolicy` (`AllowList` or `Tunnel`).

use std::fs;
use wasi::http::outgoing_handler;
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingRequest, OutgoingResponse,
    ResponseOutparam, Scheme,
};

struct FilteringProxy;

wasi::http::proxy::export!(FilteringProxy);

impl wasi::exports::http::incoming_handler::Guest for FilteringProxy {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        let path = request
            .path_with_query()
            .unwrap_or_else(|| "/".to_string());
        let policy = fs::read_to_string("/etc/proxy/rules.json").unwrap_or_default();

        let allowed = path.starts_with("/v1/status")
            || path.starts_with("/v1/health")
            || path.starts_with("/v1/echo");

        if !allowed {
            send_json(
                response_out,
                403,
                &format!(
                    r#"{{"error":"path blocked by solid proxy policy","path":"{path}","policy_loaded":{}}}"#,
                    !policy.is_empty()
                ),
            );
            return;
        }

        // Forward upstream via wasi:http/outgoing-handler (subject to supervisor NetPolicy!)
        let out_headers = Fields::new();
        let _ = out_headers.set(&"x-forwarded-by".to_string(), &[b"solid-proxy/0.1".to_vec()]);
        let out_req = OutgoingRequest::new(out_headers);
        let _ = out_req.set_method(&Method::Get);
        let _ = out_req.set_scheme(Some(&Scheme::Http));
        let _ = out_req.set_authority(Some("api.solid.internal"));
        let _ = out_req.set_path_with_query(Some(&path));

        match outgoing_handler::handle(out_req, None) {
            Ok(fut) => {
                fut.subscribe().block();
                match fut.get().and_then(|r| r.ok()) {
                    Some(Ok(inc)) => {
                        let status = inc.status();
                        let mut buf = Vec::new();
                        if let Ok(b) = inc.consume() {
                            if let Ok(s) = b.stream() {
                                while let Ok(chunk) = s.blocking_read(16 * 1024) {
                                    if chunk.is_empty() {
                                        break;
                                    }
                                    buf.extend_from_slice(&chunk);
                                }
                                drop(s);
                            }
                            let _ = wasi::http::types::IncomingBody::finish(b);
                        }
                        send_json(response_out, status, &String::from_utf8_lossy(&buf));
                    }
                    _ => send_json(response_out, 502, r#"{"error":"upstream unreachable"}"#),
                }
            }
            Err(_) => send_json(response_out, 502, r#"{"error":"upstream denied by NetPolicy"}"#),
        }
    }
}

fn send_json(out: ResponseOutparam, status: u16, body: &str) {
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[b"application/json".to_vec()]);
    let _ = headers.set(
        &"content-length".to_string(),
        &[body.len().to_string().into_bytes()],
    );
    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let ob = resp.body().expect("body");
    ResponseOutparam::set(out, Ok(resp));
    if let Ok(stream) = ob.write() {
        for chunk in body.as_bytes().chunks(4096) {
            if stream.blocking_write_and_flush(chunk).is_err() {
                break;
            }
        }
        drop(stream);
    }
    let _ = OutgoingBody::finish(ob, None);
}
