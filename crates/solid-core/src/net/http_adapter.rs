use crate::net::{NetPolicy, TunnelHttpRequest};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use wasmtime_wasi_http::{Error as HttpError, RequestOptions, WasiBody, WasiHttpHooks};

/// `WasiHttpHooks` implementation that enforces `NetPolicy` and meters egress bytes.
pub struct SolidHttpHooks {
    pub policy: NetPolicy,
    pub egress_bytes: Arc<AtomicU64>,
}

impl SolidHttpHooks {
    pub fn new(policy: NetPolicy, egress_bytes: Arc<AtomicU64>) -> Self {
        Self {
            policy,
            egress_bytes,
        }
    }
}

impl WasiHttpHooks for SolidHttpHooks {
    fn send_request(
        &mut self,
        request: http::Request<WasiBody>,
        options: Option<RequestOptions>,
        _fut: Box<dyn Future<Output = Result<(), HttpError>> + Send>,
    ) -> Box<
        dyn Future<
                Output = wasmtime_wasi_http::Result<(
                    http::Response<WasiBody>,
                    Box<dyn Future<Output = Result<(), HttpError>> + Send>,
                )>,
            > + Send,
    > {
        let policy = self.policy.clone();
        let egress = self.egress_bytes.clone();

        Box::new(async move {
            match policy {
                NetPolicy::Deny => {
                    Err(HttpError::HttpRequestDenied.into())
                }
                NetPolicy::AllowList(rules) => {
                    let host = request
                        .uri()
                        .host()
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let default_port = match request.uri().scheme_str() {
                        Some("http") => 80,
                        _ => 443,
                    };
                    let port = request.uri().port_u16().unwrap_or(default_port);
                    if !rules.iter().any(|r| r.matches_host_port(&host, port)) {
                        return Err(HttpError::HttpRequestDenied.into());
                    }
                    let (parts, body) = request.into_parts();
                    let collected = body.collect().await?.to_bytes();
                    egress.fetch_add(collected.len() as u64, Ordering::Relaxed);
                    let rebuilt = http::Request::from_parts(
                        parts,
                        Full::new(collected)
                            .map_err(|never| match never {})
                            .boxed_unsync(),
                    );
                    let (res, io) = wasmtime_wasi_http::default_send_request(rebuilt, options).await?;
                    Ok((
                        res.map(BodyExt::boxed_unsync),
                        Box::new(io) as Box<dyn Future<Output = Result<(), HttpError>> + Send>,
                    ))
                }
                NetPolicy::Tunnel(tunnel) => {
                    let method = request.method().to_string();
                    let uri = request.uri().to_string();
                    let headers = request
                        .headers()
                        .iter()
                        .filter_map(|(k, v)| {
                            v.to_str()
                                .ok()
                                .map(|val| (k.as_str().to_string(), val.to_string()))
                        })
                        .collect::<Vec<_>>();
                    let body_bytes = request.into_body().collect().await?.to_bytes();

                    egress.fetch_add(body_bytes.len() as u64, Ordering::Relaxed);

                    let tunnel_req = TunnelHttpRequest {
                        method,
                        uri,
                        headers,
                        body: body_bytes,
                    };
                    let tunnel_res = tunnel
                        .send_http(tunnel_req)
                        .await
                        .map_err(|_| HttpError::ConnectionRefused)?;

                    let mut builder = http::Response::builder().status(tunnel_res.status);
                    for (k, v) in tunnel_res.headers {
                        builder = builder.header(k, v);
                    }
                    let resp_body: WasiBody = Full::new(Bytes::from(tunnel_res.body))
                        .map_err(|never| match never {})
                        .boxed_unsync();
                    let resp = builder
                        .body(resp_body)
                        .map_err(|_| HttpError::InternalError(None))?;

                    Ok((
                        resp,
                        Box::new(async { Ok(()) })
                            as Box<dyn Future<Output = Result<(), HttpError>> + Send>,
                    ))
                }
                NetPolicy::InheritRaw => {
                    let (res, io) =
                        wasmtime_wasi_http::default_send_request(request, options).await?;
                    Ok((
                        res.map(BodyExt::boxed_unsync),
                        Box::new(io) as Box<dyn Future<Output = Result<(), HttpError>> + Send>,
                    ))
                }
            }
        })
    }
}
