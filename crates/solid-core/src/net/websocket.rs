//! Pure-Rust RFC 6455 WebSocket support for `solid-core`:
//! 1. Outbound WebSocket client (`solid:net/websocket@0.1.0`) respecting `NetPolicy`
//!    (`Deny` blocks all connections — including in the website playground — `AllowList`
//!    validates DNS/SSRF, `Tunnel` routes over `NetworkTunnel::connect_tcp`, `InheritRaw`
//!    connects directly over TCP/TLS).
//! 2. Local Inbound Lambda-model WebSocket upgrade handler for `Supervisor::serve_http`,
//!    matching `solid-hosted`'s `$connect` / `$message` / `$disconnect` + `X-Solid-WS-*`
//!    control header contract identically across local `solid run`, Docker, and cloud!

use crate::net::http_adapter::{resolve_and_validate_allowlist, shared_tls_config};
use crate::net::{normalize_host, NetPolicy, TunnelStream};
use crate::supervisor::{Supervisor, WorkerSpec, WorkerState};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::upgrade::Upgraded;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

struct HyperUpgradedIo(Upgraded);

impl AsyncRead for HyperUpgradedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let filled_before = buf.filled().len();
        let mut hyper_buf = hyper::rt::ReadBuf::new(buf.initialize_unfilled());
        match hyper::rt::Read::poll_read(Pin::new(&mut self.0), cx, hyper_buf.unfilled()) {
            Poll::Ready(Ok(())) => {
                let n = hyper_buf.filled().len();
                buf.set_filled(filled_before + n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for HyperUpgradedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        hyper::rt::Write::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use wasmtime::component::Linker;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB cap
const MAX_CONCURRENT_OUTBOUND_WS: usize = 16;
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub mod ws_bindings {
    wasmtime::component::bindgen!({
        path: "../../wit/websocket.wit",
        world: "ws-client",
        imports: { default: async },
    });
}

// ============================================================================
// Pure-Rust SHA-1 & Base64 (RFC 6455 Sec-WebSocket-Accept — zero extra crates)
// ============================================================================

fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut data = input.to_vec();
    data.push(0x80);
    while (data.len() % 64) != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in data.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn compute_ws_accept(sec_websocket_key: &str) -> String {
    let mut buf = Vec::with_capacity(sec_websocket_key.len() + WS_GUID.len());
    buf.extend_from_slice(sec_websocket_key.trim().as_bytes());
    buf.extend_from_slice(WS_GUID.as_bytes());
    base64_encode(&sha1_digest(&buf))
}

// ============================================================================
// Pure-Rust RFC 6455 Frame Reader & Writer
// ============================================================================

#[derive(Debug, Clone)]
pub struct WsFrame {
    pub opcode: u8,
    pub payload: Vec<u8>,
}

async fn read_ws_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    expect_masked: bool,
) -> std::io::Result<Option<WsFrame>> {
    let mut hdr = [0u8; 2];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    if expect_masked && !masked {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "client WebSocket frame must be masked",
        ));
    }
    let len_byte = hdr[1] & 0x7F;
    let payload_len: usize = if len_byte < 126 {
        len_byte as usize
    } else if len_byte == 126 {
        let mut ext = [0u8; 2];
        reader.read_exact(&mut ext).await?;
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0u8; 8];
        reader.read_exact(&mut ext).await?;
        let raw = u64::from_be_bytes(ext);
        usize::try_from(raw).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "frame length overflow")
        })?
    };
    if payload_len > MAX_WS_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "WebSocket frame exceeds 1 MiB cap",
        ));
    }
    let mask_key = if masked {
        let mut m = [0u8; 4];
        reader.read_exact(&mut m).await?;
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    if let Some(m) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Ok(Some(WsFrame { opcode, payload }))
}

async fn write_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
    mask_client: bool,
) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x80 | (opcode & 0x0F));
    let mask_bit = if mask_client { 0x80u8 } else { 0u8 };
    if payload.len() < 126 {
        frame.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        frame.push(mask_bit | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(mask_bit | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if mask_client {
        let mut mask = [0u8; 4];
        let _ = getrandom::getrandom(&mut mask);
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
    } else {
        frame.extend_from_slice(payload);
    }
    writer.write_all(&frame).await?;
    writer.flush().await
}

// ============================================================================
// Outbound WebSocket Host (`solid:net/websocket@0.1.0`)
// ============================================================================

struct OutboundWsConn {
    stream: Box<dyn TunnelStream>,
    buffered: Vec<u8>,
}

impl OutboundWsConn {
    async fn read_frame(&mut self) -> std::io::Result<Option<WsFrame>> {
        if !self.buffered.is_empty() {
            let prefix = std::mem::take(&mut self.buffered);
            let mut cursor = std::io::Cursor::new(prefix);
            let mut chained = AsyncReadExt::chain(&mut cursor, &mut self.stream);
            let frame = read_ws_frame(&mut chained, false).await?;
            let pos = cursor.position() as usize;
            let inner = cursor.into_inner();
            if pos < inner.len() {
                self.buffered = inner[pos..].to_vec();
            }
            return Ok(frame);
        }
        read_ws_frame(&mut self.stream, false).await
    }
}

/// Per-worker outbound WebSocket connection table enforced by `NetPolicy`.
pub struct WsClientState {
    policy: NetPolicy,
    egress_bytes: Arc<AtomicU64>,
    next_handle: u32,
    conns: HashMap<u32, OutboundWsConn>,
}

impl WsClientState {
    pub fn new(policy: NetPolicy, egress_bytes: Arc<AtomicU64>) -> Self {
        Self {
            policy,
            egress_bytes,
            next_handle: 1,
            conns: HashMap::new(),
        }
    }

    async fn open_transport(
        policy: NetPolicy,
        is_tls: bool,
        host: &str,
        port: u16,
    ) -> anyhow::Result<Box<dyn TunnelStream>> {
        let raw_stream: Box<dyn TunnelStream> = match &policy {
            NetPolicy::Deny => anyhow::bail!("outbound WebSocket denied by NetPolicy::Deny"),
            NetPolicy::AllowList(rules) => {
                let pinned = resolve_and_validate_allowlist(host, port, rules)
                    .await
                    .map_err(|e| anyhow::anyhow!("outbound WebSocket blocked: {e:?}"))?;
                let tcp = tokio::time::timeout(WS_CONNECT_TIMEOUT, TcpStream::connect(pinned))
                    .await
                    .map_err(|_| anyhow::anyhow!("WebSocket connect timeout"))??;
                Box::new(tcp)
            }
            NetPolicy::Tunnel(tunnel) => {
                tokio::time::timeout(WS_CONNECT_TIMEOUT, tunnel.connect_tcp(host, port))
                    .await
                    .map_err(|_| anyhow::anyhow!("WebSocket tunnel connect timeout"))??
            }
            NetPolicy::InheritRaw => {
                let tcp = tokio::time::timeout(WS_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
                    .await
                    .map_err(|_| anyhow::anyhow!("WebSocket connect timeout"))??;
                Box::new(tcp)
            }
        };

        if !is_tls {
            return Ok(raw_stream);
        }

        let tls_cfg = shared_tls_config()
            .map_err(|e| anyhow::anyhow!("TLS config error: {e:?}"))?;
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let sni_host = normalize_host(host);
        let server_name = rustls::pki_types::ServerName::try_from(sni_host)
            .map_err(|_| anyhow::anyhow!("invalid WebSocket TLS SNI hostname"))?;
        let tls = tokio::time::timeout(WS_CONNECT_TIMEOUT, connector.connect(server_name, raw_stream))
            .await
            .map_err(|_| anyhow::anyhow!("WebSocket TLS handshake timeout"))??;
        Ok(Box::new(tls))
    }

    async fn connect_ws(&mut self, url: &str, headers: &[(String, String)]) -> Option<u32> {
        if self.conns.len() >= MAX_CONCURRENT_OUTBOUND_WS {
            return None;
        }
        let uri: http::Uri = url.parse().ok()?;
        let scheme = uri.scheme_str()?.to_ascii_lowercase();
        let is_tls = match scheme.as_str() {
            "wss" | "https" => true,
            "ws" | "http" => false,
            _ => return None,
        };
        let host = uri.host()?.to_string();
        let default_port = if is_tls { 443 } else { 80 };
        let port = uri.port_u16().unwrap_or(default_port);
        let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");

        let mut stream = Self::open_transport(self.policy.clone(), is_tls, &host, port)
            .await
            .ok()?;

        let mut key_raw = [0u8; 16];
        let _ = getrandom::getrandom(&mut key_raw);
        let ws_key = base64_encode(&key_raw);
        let expected_accept = compute_ws_accept(&ws_key);

        let host_hdr = if port != default_port {
            format!("{host}:{port}")
        } else {
            host.clone()
        };
        let mut req = format!(
            "GET {pq} HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n"
        );
        for (k, v) in headers {
            let clean_k = k.trim();
            let clean_v = v.trim();
            if clean_k.is_empty()
                || clean_k.contains('\r')
                || clean_k.contains('\n')
                || clean_v.contains('\r')
                || clean_v.contains('\n')
            {
                continue;
            }
            if clean_k.eq_ignore_ascii_case("host")
                || clean_k.eq_ignore_ascii_case("upgrade")
                || clean_k.eq_ignore_ascii_case("connection")
                || clean_k.eq_ignore_ascii_case("sec-websocket-key")
                || clean_k.eq_ignore_ascii_case("sec-websocket-version")
            {
                continue;
            }
            req.push_str(clean_k);
            req.push_str(": ");
            req.push_str(clean_v);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");

        self.egress_bytes
            .fetch_add(req.len() as u64, Ordering::Relaxed);
        tokio::time::timeout(WS_CONNECT_TIMEOUT, stream.write_all(req.as_bytes()))
            .await
            .ok()?
            .ok()?;
        stream.flush().await.ok()?;

        // Read HTTP/1.1 101 response headers (up to 16 KiB)
        let mut resp_buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = tokio::time::timeout(WS_CONNECT_TIMEOUT, stream.read(&mut tmp))
                .await
                .ok()?
                .ok()?;
            if n == 0 {
                return None;
            }
            resp_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if resp_buf.len() > 16 * 1024 {
                return None;
            }
        };

        let hdr_str = std::str::from_utf8(&resp_buf[..header_end - 4]).ok()?;
        let mut lines = hdr_str.lines();
        let status_line = lines.next()?;
        if !status_line.contains(" 101") {
            return None;
        }
        let mut accept_ok = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("sec-websocket-accept")
                    && v.trim() == expected_accept
                {
                    accept_ok = true;
                }
            }
        }
        if !accept_ok {
            return None;
        }

        let leftover = resp_buf[header_end..].to_vec();
        let handle = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        self.conns.insert(
            handle,
            OutboundWsConn {
                stream,
                buffered: leftover,
            },
        );
        Some(handle)
    }
}

impl ws_bindings::solid::net::websocket::Host for WorkerState {
    async fn connect(&mut self, url: String, headers: Vec<(String, String)>) -> u32 {
        self.ws_client.connect_ws(&url, &headers).await.unwrap_or(0)
    }

    async fn send(&mut self, handle: u32, message: String, is_binary: bool) -> bool {
        let Some(conn) = self.ws_client.conns.get_mut(&handle) else {
            return false;
        };
        let bytes = message.as_bytes();
        if bytes.len() > MAX_WS_FRAME_BYTES {
            return false;
        }
        self.ws_client
            .egress_bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        let op = if is_binary { 0x2 } else { 0x1 };
        write_ws_frame(&mut conn.stream, op, bytes, true)
            .await
            .is_ok()
    }

    async fn recv(&mut self, handle: u32, timeout_ms: u32) -> Option<String> {
        let wait = Duration::from_millis((timeout_ms.clamp(50, 30_000)) as u64);
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return None;
            }
            let conn = self.ws_client.conns.get_mut(&handle)?;
            let frame_res = tokio::time::timeout(rem, conn.read_frame()).await;
            let frame = match frame_res {
                Ok(Ok(Some(f))) => f,
                Ok(Ok(None)) | Ok(Err(_)) => {
                    self.ws_client.conns.remove(&handle);
                    return None;
                }
                Err(_) => return None,
            };
            match frame.opcode {
                0x1 | 0x2 => {
                    return Some(String::from_utf8_lossy(&frame.payload).into_owned());
                }
                0x8 => {
                    let _ = write_ws_frame(&mut conn.stream, 0x8, &[], true).await;
                    self.ws_client.conns.remove(&handle);
                    return None;
                }
                0x9 => {
                    // Auto-reply Pong to server Ping
                    let _ = write_ws_frame(&mut conn.stream, 0xA, &frame.payload, true).await;
                }
                0xA => {}
                _ => {}
            }
        }
    }

    async fn close(&mut self, handle: u32) {
        if let Some(mut conn) = self.ws_client.conns.remove(&handle) {
            let _ = write_ws_frame(&mut conn.stream, 0x8, &[], true).await;
        }
    }
}

pub fn add_websocket_to_linker(linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
    ws_bindings::solid::net::websocket::add_to_linker::<_, wasmtime::component::HasSelf<_>>(
        linker,
        |state| state,
    )
    .map_err(|e| anyhow::anyhow!(e))
}

// ============================================================================
// Local Inbound Lambda-Model WebSocket Hub for `Supervisor::serve_http`
// ============================================================================

struct LocalWsEntry {
    tx: mpsc::UnboundedSender<(u8, Vec<u8>)>,
    key: Option<String>,
}

#[derive(Clone, Default)]
pub struct LocalWsHub {
    conns: Arc<RwLock<HashMap<String, LocalWsEntry>>>,
    seq: Arc<AtomicU64>,
}

impl LocalWsHub {
    pub fn new() -> Self {
        Self::default()
    }

    fn next_conn_id(&self) -> String {
        let id = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("ws_{id}")
    }

    fn register(&self, conn_id: String, tx: mpsc::UnboundedSender<(u8, Vec<u8>)>) {
        self.conns
            .write()
            .unwrap()
            .insert(conn_id, LocalWsEntry { tx, key: None });
    }

    fn set_key(&self, conn_id: &str, key: String) {
        if let Some(e) = self.conns.write().unwrap().get_mut(conn_id) {
            e.key = Some(key);
        }
    }

    fn get_key(&self, conn_id: &str) -> Option<String> {
        self.conns
            .read()
            .unwrap()
            .get(conn_id)
            .and_then(|e| e.key.clone())
    }

    fn remove(&self, conn_id: &str) {
        self.conns.write().unwrap().remove(conn_id);
    }

    fn send_to_conn(&self, conn_id: &str, opcode: u8, payload: Vec<u8>) {
        if let Some(e) = self.conns.read().unwrap().get(conn_id) {
            let _ = e.tx.send((opcode, payload));
        }
    }

    fn send_to_key(&self, key: &str, opcode: u8, payload: Vec<u8>) {
        let map = self.conns.read().unwrap();
        for e in map.values() {
            if e.key.as_deref() == Some(key) {
                let _ = e.tx.send((opcode, payload.clone()));
            }
        }
    }

    fn broadcast(&self, opcode: u8, payload: Vec<u8>) {
        let map = self.conns.read().unwrap();
        for e in map.values() {
            let _ = e.tx.send((opcode, payload.clone()));
        }
    }
}

pub fn is_websocket_upgrade_request(headers: &hyper::HeaderMap) -> bool {
    let has_upgrade = headers
        .get(hyper::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    has_upgrade && headers.contains_key("sec-websocket-key")
}

fn percent_encode_qp(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn extract_ws_header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub async fn handle_local_websocket_upgrade(
    supervisor: Supervisor,
    spec: WorkerSpec,
    hub: LocalWsHub,
    req: hyper::Request<Incoming>,
) -> hyper::Response<Full<Bytes>> {
    let Some(ws_key) = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
    else {
        return hyper::Response::builder()
            .status(400)
            .body(Full::new(Bytes::from_static(b"missing Sec-WebSocket-Key")))
            .unwrap();
    };

    let accept = compute_ws_accept(&ws_key);
    let conn_id = hub.next_conn_id();
    let orig_path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let req_headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_string(), val.to_string()))
        })
        .collect();

    let on_upgrade = hyper::upgrade::on(req);
    let conn_id_bg = conn_id.clone();

    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        run_local_ws_session(
            supervisor,
            spec,
            hub,
            conn_id_bg,
            orig_path,
            req_headers,
            upgraded,
        )
        .await;
    });

    hyper::Response::builder()
        .status(101)
        .header(hyper::header::UPGRADE, "websocket")
        .header(hyper::header::CONNECTION, "Upgrade")
        .header("sec-websocket-accept", accept)
        .header("x-solid-ws-connection-id", conn_id)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn dispatch_local_ws_response(
    hub: &LocalWsHub,
    conn_id: &str,
    resp: crate::supervisor::HttpInvokeOutput,
    allow_self_reply: bool,
) {
    if let Some(k) = extract_ws_header(&resp.headers, "x-solid-ws-key") {
        hub.set_key(conn_id, k);
    }
    if resp.body.is_empty() {
        return;
    }
    let out_op = match extract_ws_header(&resp.headers, "x-solid-ws-opcode").as_deref() {
        Some("binary") => 0x2,
        _ => 0x1,
    };
    let broadcast = extract_ws_header(&resp.headers, "x-solid-ws-broadcast")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false);
    if broadcast {
        hub.broadcast(out_op, resp.body);
    } else if let Some(tk) = extract_ws_header(&resp.headers, "x-solid-ws-target-key") {
        hub.send_to_key(&tk, out_op, resp.body);
    } else if let Some(tc) = extract_ws_header(&resp.headers, "x-solid-ws-target-conn")
        .or_else(|| extract_ws_header(&resp.headers, "x-solid-ws-target"))
    {
        hub.send_to_conn(&tc, out_op, resp.body);
    } else if allow_self_reply {
        hub.send_to_conn(conn_id, out_op, resp.body);
    }
}

async fn run_local_ws_session(
    supervisor: Supervisor,
    spec: WorkerSpec,
    hub: LocalWsHub,
    conn_id: String,
    orig_path: String,
    req_headers: Vec<(String, String)>,
    upgraded: Upgraded,
) {
    let io = HyperUpgradedIo(upgraded);
    let (mut reader, mut writer) = tokio::io::split(io);
    let (tx, mut rx) = mpsc::unbounded_channel::<(u8, Vec<u8>)>();
    hub.register(conn_id.clone(), tx);

    let writer_task = tokio::spawn(async move {
        while let Some((op, payload)) = rx.recv().await {
            if write_ws_frame(&mut writer, op, &payload, false).await.is_err() {
                break;
            }
            if op == 0x8 {
                break;
            }
        }
    });

    // 1. $connect lifecycle event
    let connect_pq = format!(
        "/_solid/ws/connect?connection_id={}&path={}",
        percent_encode_qp(&conn_id),
        percent_encode_qp(&orig_path)
    );
    let mut connect_headers = req_headers;
    connect_headers.retain(|(k, _)| !k.to_ascii_lowercase().starts_with("x-solid-ws-"));
    connect_headers.push(("x-solid-ws-event".into(), "connect".into()));
    connect_headers.push(("x-solid-ws-connection-id".into(), conn_id.clone()));
    connect_headers.push(("x-solid-ws-path".into(), orig_path.clone()));
    if let Ok(resp) = supervisor
        .invoke_http_request(
            &spec,
            "POST",
            &connect_pq,
            &connect_headers,
            &[],
            MAX_WS_FRAME_BYTES,
        )
        .await
    {
        if resp.status >= 400 {
            hub.send_to_conn(&conn_id, 0x8, vec![]);
            hub.remove(&conn_id);
            let _ = writer_task.await;
            return;
        }
        dispatch_local_ws_response(&hub, &conn_id, resp, true);
    }

    // 2. $message loop
    loop {
        let frame = match read_ws_frame(&mut reader, true).await {
            Ok(Some(f)) => f,
            _ => break,
        };
        match frame.opcode {
            0x1 | 0x2 => {
                let op_str = if frame.opcode == 0x2 { "binary" } else { "text" };
                let current_key = hub.get_key(&conn_id);
                let pq = match &current_key {
                    Some(k) => format!(
                        "/_solid/ws/message?connection_id={}&opcode={op_str}&key={}",
                        percent_encode_qp(&conn_id),
                        percent_encode_qp(k)
                    ),
                    None => format!(
                        "/_solid/ws/message?connection_id={}&opcode={op_str}",
                        percent_encode_qp(&conn_id)
                    ),
                };
                let mut msg_headers = vec![
                    ("x-solid-ws-event".into(), "message".into()),
                    ("x-solid-ws-connection-id".into(), conn_id.clone()),
                    ("x-solid-ws-path".into(), orig_path.clone()),
                    ("x-solid-ws-opcode".into(), op_str.into()),
                ];
                if let Some(k) = current_key {
                    msg_headers.push(("x-solid-ws-key".into(), k));
                }
                if let Ok(resp) = supervisor
                    .invoke_http_request(
                        &spec,
                        "POST",
                        &pq,
                        &msg_headers,
                        &frame.payload,
                        MAX_WS_FRAME_BYTES,
                    )
                    .await
                {
                    dispatch_local_ws_response(&hub, &conn_id, resp, true);
                }
            }
            0x8 => {
                hub.send_to_conn(&conn_id, 0x8, vec![]);
                break;
            }
            0x9 => {
                hub.send_to_conn(&conn_id, 0xA, frame.payload);
            }
            _ => {}
        }
    }

    // 3. $disconnect lifecycle event
    let current_key = hub.get_key(&conn_id);
    let disc_pq = match &current_key {
        Some(k) => format!(
            "/_solid/ws/disconnect?connection_id={}&key={}",
            percent_encode_qp(&conn_id),
            percent_encode_qp(k)
        ),
        None => format!(
            "/_solid/ws/disconnect?connection_id={}",
            percent_encode_qp(&conn_id)
        ),
    };
    let mut disc_headers = vec![
        ("x-solid-ws-event".into(), "disconnect".into()),
        ("x-solid-ws-connection-id".into(), conn_id.clone()),
        ("x-solid-ws-path".into(), orig_path.clone()),
    ];
    if let Some(k) = current_key {
        disc_headers.push(("x-solid-ws-key".into(), k));
    }
    hub.remove(&conn_id);
    if let Ok(resp) = supervisor
        .invoke_http_request(
            &spec,
            "POST",
            &disc_pq,
            &disc_headers,
            &[],
            MAX_WS_FRAME_BYTES,
        )
        .await
    {
        dispatch_local_ws_response(&hub, &conn_id, resp, false);
    }
    let _ = writer_task.await;
}

/// Helper converting a `Full<Bytes>` response into `HyperOutgoingBody`-compatible boxed body.
pub fn full_to_wasi_http_body(
    resp: hyper::Response<Full<Bytes>>,
) -> hyper::Response<wasmtime_wasi_http::p2::body::HyperOutgoingBody> {
    resp.map(|full| {
        full.map_err(|never| match never {})
            .boxed_unsync()
    })
}
