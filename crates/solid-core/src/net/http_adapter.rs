use crate::net::{is_blocked_ssrf_ip, normalize_host, NetPolicy, NetRule, TunnelHttpRequest};
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use wasmtime_wasi_http::{Error as HttpError, RequestOptions, WasiBody, WasiHttpHooks};

/// Default maximum HTTP request/response body size (16 MiB) to prevent host OOM.
pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

/// `WasiHttpHooks` implementation that enforces `NetPolicy`, SSRF/DNS protections,
/// request/response body caps, and meters egress bytes.
pub struct SolidHttpHooks {
    pub policy: NetPolicy,
    pub egress_bytes: Arc<AtomicU64>,
    pub max_body_bytes: usize,
}

impl SolidHttpHooks {
    pub fn new(policy: NetPolicy, egress_bytes: Arc<AtomicU64>) -> Self {
        Self {
            policy,
            egress_bytes,
            max_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
        }
    }

    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }
}

/// Incrementally collects an HTTP body while strictly enforcing `max_bytes` before allocation.
async fn collect_limited_body(mut body: WasiBody, max_bytes: usize) -> Result<Bytes, HttpError> {
    let mut out = BytesMut::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res?;
        if let Ok(data) = frame.into_data() {
            let new_len = out
                .len()
                .checked_add(data.len())
                .ok_or(HttpError::HttpRequestBodySize(Some(max_bytes as u64)))?;
            if new_len > max_bytes {
                return Err(HttpError::HttpRequestBodySize(Some(max_bytes as u64)));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out.freeze())
}

/// Streaming response body wrapper that enforces a strict cumulative byte limit.
struct LimitedResponseBody<B> {
    inner: B,
    remaining: usize,
    limit: usize,
}

impl<B> LimitedResponseBody<B> {
    fn new(inner: B, limit: usize) -> Self {
        Self {
            inner,
            remaining: limit,
            limit,
        }
    }
}

impl<B> Body for LimitedResponseBody<B>
where
    B: Body<Data = Bytes, Error = HttpError> + Unpin,
{
    type Data = Bytes;
    type Error = HttpError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if data.len() > self.remaining {
                        return Poll::Ready(Some(Err(HttpError::HttpResponseBodySize(Some(
                            self.limit as u64,
                        )))));
                    }
                    self.remaining -= data.len();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

/// Resolves `host:port` once and validates every returned IP against SSRF blocklists.
///
/// Private/loopback/link-local/IMDS/CGNAT/ULA/IPv4-mapped-IPv6 addresses are rejected unless
/// explicitly matched by an explicit IP literal rule in `rules`.
pub(crate) async fn resolve_and_validate_allowlist(
    host: &str,
    port: u16,
    rules: &[NetRule],
) -> Result<SocketAddr, HttpError> {
    let norm_host = normalize_host(host);
    if norm_host.is_empty() || !rules.iter().any(|r| r.matches_host_port(&norm_host, port)) {
        return Err(HttpError::HttpRequestDenied);
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((norm_host.as_str(), port))
        .await
        .map_err(|_| HttpError::DnsError {
            rcode: None,
            info_code: None,
        })?
        .collect();

    if addrs.is_empty() {
        return Err(HttpError::HttpRequestDenied);
    }

    for addr in &addrs {
        if is_blocked_ssrf_ip(addr.ip()) {
            let explicitly_allowed = rules
                .iter()
                .any(|r| r.is_explicit_ip() && r.matches_ip_port(addr.ip(), port));
            if !explicitly_allowed {
                return Err(HttpError::HttpRequestDenied);
            }
        }
    }

    Ok(addrs[0])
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
        let max_body_bytes = self.max_body_bytes;

        Box::new(async move {
            match policy {
                NetPolicy::Deny => Err(HttpError::HttpRequestDenied.into()),
                NetPolicy::AllowList(rules) => {
                    let host = request
                        .uri()
                        .host()
                        .unwrap_or_default()
                        .to_string();
                    let is_http = request.uri().scheme_str() == Some("http");
                    let default_port = if is_http { 80 } else { 443 };
                    let port = request.uri().port_u16().unwrap_or(default_port);

                    // Resolve DNS once and validate all resolved IPs against SSRF blocklist.
                    let pinned_addr = resolve_and_validate_allowlist(&host, port, &rules).await?;

                    let (mut parts, body) = request.into_parts();
                    let collected = collect_limited_body(body, max_body_bytes).await?;
                    egress.fetch_add(collected.len() as u64, Ordering::Relaxed);

                    // For plain HTTP, pin the validated resolved IP directly in the URI authority
                    // while preserving the original Host header to prevent DNS rebinding TOCTOU.
                    if is_http {
                        if !parts.headers.contains_key(http::header::HOST) {
                            let host_header_val = if parts.uri.port_u16().is_some() {
                                format!("{host}:{port}")
                            } else {
                                host.clone()
                            };
                            if let Ok(hv) = http::HeaderValue::from_str(&host_header_val) {
                                parts.headers.insert(http::header::HOST, hv);
                            }
                        }
                        let path_and_query = parts
                            .uri
                            .path_and_query()
                            .map(|pq| pq.as_str())
                            .unwrap_or("/");
                        let pinned_authority = match pinned_addr {
                            SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
                            SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
                        };
                        if let Ok(pinned_uri) = http::Uri::builder()
                            .scheme("http")
                            .authority(pinned_authority)
                            .path_and_query(path_and_query)
                            .build()
                        {
                            parts.uri = pinned_uri;
                        }
                    }

                    let rebuilt = http::Request::from_parts(
                        parts,
                        Full::new(collected)
                            .map_err(|never| match never {})
                            .boxed_unsync(),
                    );
                    let (res, io) = wasmtime_wasi_http::default_send_request(rebuilt, options).await?;
                    let limited_res = res.map(|b| {
                        LimitedResponseBody::new(b.boxed_unsync(), max_body_bytes).boxed_unsync()
                    });
                    Ok((
                        limited_res,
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
                    let body_bytes = collect_limited_body(request.into_body(), max_body_bytes).await?;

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

                    if tunnel_res.body.len() > max_body_bytes {
                        return Err(HttpError::HttpResponseBodySize(Some(max_body_bytes as u64)).into());
                    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_ssrf_loopback_and_imds_unless_explicit_ip() {
        // Wildcard allowlist must NOT allow loopback or IMDS
        let wildcard_rules = vec![NetRule::new("*", None)];
        assert!(resolve_and_validate_allowlist("127.0.0.1", 80, &wildcard_rules)
            .await
            .is_err());
        assert!(resolve_and_validate_allowlist("[::1]", 80, &wildcard_rules)
            .await
            .is_err());
        assert!(resolve_and_validate_allowlist("169.254.169.254", 80, &wildcard_rules)
            .await
            .is_err());
        assert!(resolve_and_validate_allowlist("[::ffff:127.0.0.1]", 80, &wildcard_rules)
            .await
            .is_err());

        // Explicit IP rule permits that specific loopback IP/port
        let explicit_rules = vec![NetRule::new("127.0.0.1", Some(8080))];
        assert!(resolve_and_validate_allowlist("127.0.0.1", 8080, &explicit_rules)
            .await
            .is_ok());
        assert!(resolve_and_validate_allowlist("127.0.0.1", 8081, &explicit_rules)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn collect_limited_body_rejects_oversize() {
        let big = Full::new(Bytes::from(vec![0u8; 2048]))
            .map_err(|never| match never {})
            .boxed_unsync();
        assert!(collect_limited_body(big, 1024).await.is_err());

        let small = Full::new(Bytes::from(vec![0u8; 512]))
            .map_err(|never| match never {})
            .boxed_unsync();
        assert_eq!(collect_limited_body(small, 1024).await.unwrap().len(), 512);
    }
}
