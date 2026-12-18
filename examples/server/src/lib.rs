//! WASI Preview 2 Incoming HTTP API Server (`wasi:http/incoming-handler`).
//! Package into a single executable with `solid pkg examples/server/solid.toml -o dist/solid-server`.

use std::fs;
use wasi::http::types::{
    Fields, IncomingRequest, OutgoingBody, OutgoingResponse, ResponseOutparam,
};

struct ApiServer;

wasi::http::proxy::export!(ApiServer);

impl wasi::exports::http::incoming_handler::Guest for ApiServer {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        let path = request
            .path_with_query()
            .unwrap_or_else(|| "/".to_string());

        let (status, content_type, body) = match path.split('?').next().unwrap_or("/") {
            "/healthz" => (200u16, "application/json", r#"{"status":"ok"}"#.to_string()),
            "/api/info" | "/" => {
                let info = fs::read_to_string("/data/info.json")
                    .unwrap_or_else(|_| r#"{"service":"solid-api-server","mode":"direct"}"#.to_string());
                (200u16, "application/json", info)
            }
            other => (
                404u16,
                "application/json",
                format!(r#"{{"error":"not found","path":"{other}"}}"#),
            ),
        };

        let headers = Fields::new();
        let _ = headers.set(&"content-type".to_string(), &[content_type.as_bytes().to_vec()]);
        let _ = headers.set(
            &"content-length".to_string(),
            &[body.len().to_string().into_bytes()],
        );
        let _ = headers.set(&"x-powered-by".to_string(), &[b"solid-wasip2".to_vec()]);

        let resp = OutgoingResponse::new(headers);
        let _ = resp.set_status_code(status);
        let out_body = resp.body().expect("response body");
        ResponseOutparam::set(response_out, Ok(resp));

        if let Ok(stream) = out_body.write() {
            for chunk in body.as_bytes().chunks(4096) {
                if stream.blocking_write_and_flush(chunk).is_err() {
                    break;
                }
            }
            drop(stream);
        }
        let _ = OutgoingBody::finish(out_body, None);
    }
}
