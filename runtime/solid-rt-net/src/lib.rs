//! Shared TCP, DNS, SSRF protection, rustls/ring TLS, and WASI HTTP base state (`net-tcp-tls` piece).
//!
//! Linked at most ONCE into a packaged executable whenever `outbound-http`, `inbound-http`,
//! or `s3` is required. Never linked into basic CLI executables.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use solid_rt_core::{
    run_cli_component, CliRunContext, RuntimeWorkerState, SolidRuntimeHooks, CAP_NET_TCP_TLS,
};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;
use wasmtime_wasi_http::io::TokioIo;
use wasmtime_wasi_http::{
    Error as HttpError, RequestOptions, WasiBody, WasiHttpCtx, WasiHttpCtxView, WasiHttpHooks,
    WasiHttpView,
};

pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRule {
    pub host: String,
    pub port: Option<u16>,
}

impl NetRule {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some((h, p)) = s.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                return Some(Self {
                    host: normalize_host(h),
                    port: Some(port),
                });
            }
        }
        Some(Self {
            host: normalize_host(s),
            port: None,
        })
    }

    pub fn is_explicit_ip(&self) -> bool {
        normalize_host(&self.host).parse::<IpAddr>().is_ok()
    }

    pub fn matches_host(&self, host: &str) -> bool {
        let rh = normalize_host(&self.host);
        let nh = normalize_host(host);
        if rh.is_empty() || nh.is_empty() {
            return false;
        }
        if rh == "*" {
            return true;
        }
        if let Some(suf) = rh.strip_prefix("*.") {
            return !suf.is_empty() && nh.len() > suf.len() + 1 && nh.ends_with(&format!(".{suf}"));
        }
        if let (Ok(a), Ok(b)) = (rh.parse::<IpAddr>(), nh.parse::<IpAddr>()) {
            return canonicalize_ip(a) == canonicalize_ip(b);
        }
        rh == nh
    }

    pub fn matches_host_port(&self, host: &str, port: u16) -> bool {
        self.port.map(|p| p == port).unwrap_or(true) && self.matches_host(host)
    }

    pub fn matches_ip_port(&self, ip: IpAddr, port: u16) -> bool {
        if self.port.map(|p| p != port).unwrap_or(false) {
            return false;
        }
        self.host
            .parse::<IpAddr>()
            .map(|r| canonicalize_ip(r) == canonicalize_ip(ip))
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone)]
pub enum NetPolicy {
    Deny,
    AllowList(Vec<NetRule>),
    InheritRaw,
}

impl NetPolicy {
    pub fn from_env(sandbox: bool) -> Self {
        if sandbox
            || matches!(
                std::env::var("SOLID_NET_DENY").ok().as_deref(),
                Some("1" | "true" | "yes")
            )
        {
            return Self::Deny;
        }
        if let Ok(raw) = std::env::var("SOLID_NET_ALLOW") {
            let rules: Vec<NetRule> = raw
                .split(',')
                .filter_map(NetRule::parse)
                .collect();
            if !rules.is_empty() {
                return Self::AllowList(rules);
            }
        }
        Self::InheritRaw
    }
}

pub fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}

pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

pub fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_unspecified()
        || a == 0
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || (a == 100 && (b & 0xc0) == 64)
        || v4.is_broadcast()
        || v4.is_multicast()
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let segs = v6.segments();
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] || segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return true;
    }
    if segs[0] == 0x2002 || segs[0] == 0x2001 && segs[1] == 0 {
        return true;
    }
    v6.is_unspecified()
        || v6.is_loopback()
        || v6.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
}

pub fn shared_tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    static TLS_CFG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    TLS_CFG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Arc::new(cfg))
        })
        .clone()
}

pub async fn resolve_and_validate_host(
    host: &str,
    port: u16,
    policy: &NetPolicy,
) -> Result<SocketAddr, String> {
    match policy {
        NetPolicy::Deny => Err("network access denied by NetPolicy::Deny".to_string()),
        NetPolicy::InheritRaw => {
            let norm = normalize_host(host);
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((norm.as_str(), port))
                .await
                .map_err(|e| format!("DNS resolution failed for '{norm}': {e}"))?
                .collect();
            addrs
                .into_iter()
                .next()
                .ok_or_else(|| format!("DNS returned no addresses for '{norm}'"))
        }
        NetPolicy::AllowList(rules) => {
            let norm = normalize_host(host);
            if norm.is_empty() || !rules.iter().any(|r| r.matches_host_port(&norm, port)) {
                return Err(format!("host '{norm}:{port}' denied by NetPolicy::AllowList"));
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((norm.as_str(), port))
                .await
                .map_err(|e| format!("DNS resolution failed for '{norm}': {e}"))?
                .collect();
            for addr in addrs {
                let ip = addr.ip();
                if is_blocked_ssrf_ip(ip) {
                    if rules.iter().any(|r| r.is_explicit_ip() && r.matches_ip_port(ip, port)) {
                        return Ok(addr);
                    }
                    continue;
                }
                return Ok(addr);
            }
            Err(format!("all resolved IPs for '{norm}:{port}' blocked by SSRF policy"))
        }
    }
}

/// Hooks implementing `WasiHttpHooks` on top of `NetPolicy` + `rustls`/`ring`.
pub struct RuntimeHttpHooks {
    pub policy: NetPolicy,
    pub egress_bytes: Arc<AtomicU64>,
    pub max_body_bytes: usize,
}

impl RuntimeHttpHooks {
    pub fn new(policy: NetPolicy, egress_bytes: Arc<AtomicU64>) -> Self {
        Self {
            policy,
            egress_bytes,
            max_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
        }
    }
}

impl WasiHttpHooks for RuntimeHttpHooks {
    fn send_request(
        &mut self,
        request: http::Request<WasiBody>,
        config: Option<RequestOptions>,
        fut: Box<dyn Future<Output = Result<(), HttpError>> + Send>,
    ) -> Box<
        dyn Future<
                Output = Result<
                    (
                        http::Response<WasiBody>,
                        Box<dyn Future<Output = Result<(), HttpError>> + Send>,
                    ),
                    HttpError,
                >,
            > + Send,
    > {
        let policy = self.policy.clone();
        let egress = self.egress_bytes.clone();
        let max_body = self.max_body_bytes;
        let connect_timeout = config
            .as_ref()
            .and_then(|c| c.connect_timeout)
            .unwrap_or(DEFAULT_CONNECT_TIMEOUT);

        Box::new(Box::pin(async move {
            let _io_task = tokio::spawn(async move {
                let _ = Pin::from(fut).await;
            });
            let uri = request.uri().clone();
            let scheme = uri.scheme_str().unwrap_or("http");
            let use_tls = scheme.eq_ignore_ascii_case("https");
            if !use_tls && !scheme.eq_ignore_ascii_case("http") {
                return Err(HttpError::HttpProtocolError);
            }
            let host = uri
                .host()
                .ok_or(HttpError::HttpRequestUriInvalid)?
                .to_string();
            let port = uri.port_u16().unwrap_or(if use_tls { 443 } else { 80 });

            let target_addr = resolve_and_validate_host(&host, port, &policy)
                .await
                .map_err(|_| HttpError::HttpRequestDenied)?;

            let (parts, mut body) = request.into_parts();
            let mut body_bytes = Vec::new();
            while let Some(frame_res) = body.frame().await {
                let frame = frame_res?;
                if let Ok(data) = frame.into_data() {
                    if body_bytes.len().saturating_add(data.len()) > max_body {
                        return Err(HttpError::HttpRequestBodySize(Some(max_body as u64)));
                    }
                    body_bytes.extend_from_slice(&data);
                }
            }
            egress.fetch_add(body_bytes.len() as u64, Ordering::Relaxed);

            let path_and_query = parts
                .uri
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/");
            let mut req_builder = http::Request::builder()
                .method(parts.method)
                .uri(path_and_query);
            let mut has_host = false;
            for (k, v) in &parts.headers {
                if k.as_str().eq_ignore_ascii_case("host") {
                    has_host = true;
                }
                req_builder = req_builder.header(k, v);
            }
            if !has_host {
                let host_hdr = if (use_tls && port == 443) || (!use_tls && port == 80) {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                };
                req_builder = req_builder.header("host", host_hdr);
            }
            let out_req = req_builder
                .body(Full::new(Bytes::from(body_bytes)))
                .map_err(|_| HttpError::HttpProtocolError)?;

            let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect(target_addr))
                .await
                .map_err(|_| HttpError::ConnectionTimeout)?
                .map_err(|_| HttpError::ConnectionRefused)?;

            let resp = if use_tls {
                let tls_cfg = shared_tls_config().map_err(|_| HttpError::TlsProtocolError)?;
                let connector = tokio_rustls::TlsConnector::from(tls_cfg);
                let server_name = rustls::pki_types::ServerName::try_from(normalize_host(&host))
                    .map_err(|_| HttpError::TlsProtocolError)?;
                let tls_stream = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|_| HttpError::TlsProtocolError)?;
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .map_err(|_| HttpError::HttpProtocolError)?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender
                    .send_request(out_req)
                    .await
                    .map_err(|_| HttpError::HttpProtocolError)?
            } else {
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                    .await
                    .map_err(|_| HttpError::HttpProtocolError)?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender
                    .send_request(out_req)
                    .await
                    .map_err(|_| HttpError::HttpProtocolError)?
            };

            let (resp_parts, resp_body) = resp.into_parts();
            let collected = resp_body
                .collect()
                .await
                .map_err(|_| HttpError::HttpProtocolError)?
                .to_bytes();
            if collected.len() > max_body {
                return Err(HttpError::HttpResponseBodySize(Some(max_body as u64)));
            }
            let mapped = Full::new(collected).map_err(|never| match never {});
            let done_fut: Box<dyn Future<Output = Result<(), HttpError>> + Send> =
                Box::new(Box::pin(async { Ok(()) }));
            Ok((
                http::Response::from_parts(resp_parts, WasiBody::new(mapped)),
                done_fut,
            ))
        }))
    }
}

/// Extension stored inside `RuntimeWorkerState` when `net-tcp-tls` is linked.
pub struct NetWorkerExt {
    pub policy: NetPolicy,
    pub http_ctx: WasiHttpCtx,
    pub http_hooks: RuntimeHttpHooks,
}

impl NetWorkerExt {
    pub fn new(sandbox: bool, egress_bytes: Arc<AtomicU64>) -> Self {
        let policy = NetPolicy::from_env(sandbox);
        Self {
            http_ctx: WasiHttpCtx::new(),
            http_hooks: RuntimeHttpHooks::new(policy.clone(), egress_bytes),
            policy,
        }
    }
}

pub struct NetHttpView<'a>(pub &'a mut RuntimeWorkerState);

impl WasiHttpView for NetHttpView<'_> {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        // Ensure NetWorkerExt is initialized on the worker state.
        if self.0.get_extension::<NetWorkerExt>().is_none() {
            let ext = NetWorkerExt::new(self.0.sandbox, self.0.egress_bytes.clone());
            self.0.insert_extension(ext);
        }
        // SAFETY: `table` and `extensions` are disjoint fields on `RuntimeWorkerState`.
        // We access `table` and `NetWorkerExt` via raw pointers to satisfy split borrows cleanly.
        let state_ptr = self.0 as *mut RuntimeWorkerState;
        unsafe {
            let table = &mut (*state_ptr).table;
            let ext = (*state_ptr)
                .get_extension_mut::<NetWorkerExt>()
                .expect("NetWorkerExt just initialized");
            WasiHttpCtxView {
                ctx: &mut ext.http_ctx,
                table,
                hooks: &mut ext.http_hooks,
            }
        }
    }
}

/// Wrapper implementing `WasiHttpView` directly on `RuntimeWorkerState` via a HasData marker.
pub struct RuntimeHttpHasData;

impl wasmtime::component::HasData for RuntimeHttpHasData {
    type Data<'a> = WasiHttpCtxView<'a>;
}

pub fn worker_http_view(state: &mut RuntimeWorkerState) -> WasiHttpCtxView<'_> {
    if state.get_extension::<NetWorkerExt>().is_none() {
        let ext = NetWorkerExt::new(state.sandbox, state.egress_bytes.clone());
        state.insert_extension(ext);
    }
    let state_ptr = state as *mut RuntimeWorkerState;
    unsafe {
        let table = &mut (*state_ptr).table;
        let ext = (*state_ptr)
            .get_extension_mut::<NetWorkerExt>()
            .expect("NetWorkerExt initialized");
        WasiHttpCtxView {
            ctx: &mut ext.http_ctx,
            table,
            hooks: &mut ext.http_hooks,
        }
    }
}

/// Registers `wasi:http/types@0.2.*` once per Linker (shared by outbound-http and inbound-http).
pub fn ensure_wasi_http_types_registered(
    linker: &mut wasmtime::component::Linker<RuntimeWorkerState>,
    hooks: &mut SolidRuntimeHooks,
) -> anyhow::Result<()> {
    if !hooks.http_types_registered {
        let opts = wasmtime_wasi_http::p2::bindings::http::types::LinkOptions::default();
        wasmtime_wasi_http::p2::bindings::http::types::add_to_linker::<
            RuntimeWorkerState,
            RuntimeHttpHasData,
        >(linker, &opts, worker_http_view)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
        hooks.http_types_registered = true;
    }
    Ok(())
}

extern "C" fn run_cli_with_net_impl(ctx: *const CliRunContext) -> i32 {
    unsafe {
        let Some(c) = ctx.as_ref() else {
            return -1;
        };
        let Some(state) = (*c.state).take() else {
            if let Some(out) = c.error_out.as_mut() {
                *out = Some("missing RuntimeWorkerState for CLI execution".to_string());
            }
            return -2;
        };
        let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(r) => r,
            Err(e) => {
                if let Some(out) = c.error_out.as_mut() {
                    *out = Some(format!("failed to start Tokio networking runtime: {e}"));
                }
                return -3;
            }
        };
        let engine = &*c.engine;
        let linker = &*c.linker;
        let component = &*c.component;
        match rt.block_on(run_cli_component(engine, linker, component, state)) {
            Ok(code) => {
                if let Some(out) = c.exit_code_out.as_mut() {
                    *out = code;
                }
                0
            }
            Err(e) => {
                if let Some(out) = c.error_out.as_mut() {
                    *out = Some(format!("{e:#}"));
                }
                1
            }
        }
    }
}

extern "C" fn init_net_state_impl(state: *mut RuntimeWorkerState) {
    unsafe {
        if let Some(s) = state.as_mut() {
            if s.get_extension::<NetWorkerExt>().is_none() {
                let ext = NetWorkerExt::new(s.sandbox, s.egress_bytes.clone());
                s.insert_extension(ext);
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn solid_rt_register_net_tcp_tls(hooks: *mut SolidRuntimeHooks) {
    unsafe {
        if let Some(h) = hooks.as_mut() {
            h.capability_mask |= CAP_NET_TCP_TLS;
            h.run_cli_with_net = Some(run_cli_with_net_impl);
            h.init_net_state = Some(init_net_state_impl);
        }
    }
}
