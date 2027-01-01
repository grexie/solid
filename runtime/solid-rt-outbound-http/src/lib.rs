//! Outbound HTTP (`wasi:http/outgoing-handler`) + Outbound RFC 6455 WebSocket client
//! (`solid:net/websocket@0.1.0`) capability piece (`outbound-http`).

use solid_rt_core::{RuntimeWorkerState, SolidRuntimeHooks, CAP_OUTBOUND_HTTP};
use solid_rt_net::{
    ensure_wasi_http_types_registered, normalize_host, resolve_and_validate_host,
    shared_tls_config, worker_http_view, NetPolicy, NetWorkerExt, RuntimeHttpHasData,
};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use wasmtime::component::{HasSelf, Linker};

const MAX_WS_FRAME_BYTES: usize = 1024 * 1024;
const MAX_CONCURRENT_WS: usize = 16;
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

mod ws_bindings {
    wasmtime::component::bindgen!({
        path: "../../wit/websocket.wit",
        world: "ws-client",
        imports: { default: async },
    });
}

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

struct OutboundWsConn {
    stream: Box<dyn AsyncReadWrite>,
    buffered: Vec<u8>,
}

#[derive(Default)]
struct OutboundWsState {
    next_id: u32,
    conns: HashMap<u32, OutboundWsConn>,
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

async fn write_masked_frame(
    stream: &mut (dyn AsyncReadWrite + '_),
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut mask = [0u8; 4];
    let _ = getrandom::getrandom(&mut mask);
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x80 | (opcode & 0x0F));
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    stream.write_all(&frame).await?;
    stream.flush().await
}

async fn read_exact_buffered(
    conn: &mut OutboundWsConn,
    out: &mut [u8],
) -> std::io::Result<()> {
    let mut filled = 0;
    if !conn.buffered.is_empty() {
        let take = conn.buffered.len().min(out.len());
        out[..take].copy_from_slice(&conn.buffered[..take]);
        conn.buffered.drain(..take);
        filled = take;
    }
    if filled < out.len() {
        conn.stream.read_exact(&mut out[filled..]).await?;
    }
    Ok(())
}

async fn read_server_frame(conn: &mut OutboundWsConn) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    if read_exact_buffered(conn, &mut hdr).await.is_err() {
        return Ok(None);
    }
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let len0 = (hdr[1] & 0x7F) as usize;
    let len: usize = if len0 < 126 {
        len0
    } else if len0 == 126 {
        let mut ext = [0u8; 2];
        read_exact_buffered(conn, &mut ext).await?;
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0u8; 8];
        read_exact_buffered(conn, &mut ext).await?;
        usize::try_from(u64::from_be_bytes(ext)).unwrap_or(MAX_WS_FRAME_BYTES + 1)
    };
    if len > MAX_WS_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "websocket frame exceeds 1 MiB limit",
        ));
    }
    let mut mask = [0u8; 4];
    if masked {
        read_exact_buffered(conn, &mut mask).await?;
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        read_exact_buffered(conn, &mut payload).await?;
    }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Ok(Some((opcode, payload)))
}

impl ws_bindings::solid::net::websocket::Host for RuntimeWorkerState {
    async fn connect(&mut self, url: String, headers: Vec<(String, String)>) -> u32 {
        let policy = self
            .get_extension::<NetWorkerExt>()
            .map(|e| e.policy.clone())
            .unwrap_or_else(|| NetPolicy::from_env(self.sandbox));

        let (use_tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("ws://") {
            (false, r)
        } else {
            return 0;
        };
        let (authority, path_q) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            if let Ok(port_num) = p.parse::<u16>() {
                (h.to_string(), port_num)
            } else {
                (authority.to_string(), if use_tls { 443 } else { 80 })
            }
        } else {
            (authority.to_string(), if use_tls { 443 } else { 80 })
        };

        let Ok(target_addr) = resolve_and_validate_host(&host, port, &policy).await else {
            return 0;
        };

        let Ok(Ok(tcp)) =
            tokio::time::timeout(WS_CONNECT_TIMEOUT, TcpStream::connect(target_addr)).await
        else {
            return 0;
        };

        let mut stream: Box<dyn AsyncReadWrite> = if use_tls {
            let Ok(tls_cfg) = shared_tls_config() else {
                return 0;
            };
            let connector = tokio_rustls::TlsConnector::from(tls_cfg);
            let Ok(sn) = rustls::pki_types::ServerName::try_from(normalize_host(&host)) else {
                return 0;
            };
            let Ok(tls) = connector.connect(sn, tcp).await else {
                return 0;
            };
            Box::new(tls)
        } else {
            Box::new(tcp)
        };

        let mut key_raw = [0u8; 16];
        let _ = getrandom::getrandom(&mut key_raw);
        let ws_key = base64_encode(&key_raw);
        let mut req = format!(
            "GET {path_q} HTTP/1.1\r\nHost: {authority}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n"
        );
        for (k, v) in headers {
            if !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']) {
                req.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        req.push_str("\r\n");
        if stream.write_all(req.as_bytes()).await.is_err() || stream.flush().await.is_err() {
            return 0;
        }

        let mut raw = Vec::new();
        let mut tmp = [0u8; 1024];
        let hdr_end = loop {
            let Ok(Ok(n)) = tokio::time::timeout(WS_CONNECT_TIMEOUT, stream.read(&mut tmp)).await
            else {
                return 0;
            };
            if n == 0 {
                return 0;
            }
            raw.extend_from_slice(&tmp[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if raw.len() > 16 * 1024 {
                return 0;
            }
        };
        let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
        if !hdr_str.starts_with("HTTP/1.1 101") {
            return 0;
        }
        let buffered = raw[hdr_end..].to_vec();

        if self.get_extension::<OutboundWsState>().is_none() {
            self.insert_extension(OutboundWsState::default());
        }
        let ws = self.get_extension_mut::<OutboundWsState>().unwrap();
        if ws.conns.len() >= MAX_CONCURRENT_WS {
            return 0;
        }
        ws.next_id = ws.next_id.wrapping_add(1).max(1);
        let id = ws.next_id;
        ws.conns.insert(id, OutboundWsConn { stream, buffered });
        id
    }

    async fn send(&mut self, handle: u32, message: String, is_binary: bool) -> bool {
        let egress = self.egress_bytes.clone();
        let Some(ws) = self.get_extension_mut::<OutboundWsState>() else {
            return false;
        };
        let Some(conn) = ws.conns.get_mut(&handle) else {
            return false;
        };
        let opcode = if is_binary { 0x2 } else { 0x1 };
        let payload = message.as_bytes();
        egress.fetch_add(payload.len() as u64, Ordering::Relaxed);
        write_masked_frame(&mut *conn.stream, opcode, payload)
            .await
            .is_ok()
    }

    async fn recv(&mut self, handle: u32, timeout_ms: u32) -> Option<String> {
        let ws = self.get_extension_mut::<OutboundWsState>()?;
        let conn = ws.conns.get_mut(&handle)?;
        let wait = Duration::from_millis((timeout_ms.max(10)) as u64);
        let res = tokio::time::timeout(wait, read_server_frame(conn)).await;
        match res {
            Ok(Ok(Some((opcode, payload)))) => match opcode {
                0x1 | 0x2 => Some(String::from_utf8_lossy(&payload).into_owned()),
                0x8 => None,
                0x9 => {
                    let _ = write_masked_frame(&mut *conn.stream, 0xA, &payload).await;
                    None
                }
                _ => None,
            },
            _ => None,
        }
    }

    async fn close(&mut self, handle: u32) {
        if let Some(ws) = self.get_extension_mut::<OutboundWsState>() {
            if let Some(mut conn) = ws.conns.remove(&handle) {
                let _ = write_masked_frame(&mut *conn.stream, 0x8, &[]).await;
            }
        }
    }
}

extern "C" fn register_outbound_http_impl(
    linker: *mut Linker<RuntimeWorkerState>,
    hooks: *mut SolidRuntimeHooks,
) -> i32 {
    unsafe {
        let (Some(l), Some(h)) = (linker.as_mut(), hooks.as_mut()) else {
            return -1;
        };
        if ensure_wasi_http_types_registered(l, h).is_err() {
            return -2;
        }
        if wasmtime_wasi_http::p2::bindings::http::outgoing_handler::add_to_linker::<
            RuntimeWorkerState,
            RuntimeHttpHasData,
        >(l, worker_http_view)
        .is_err()
        {
            return -3;
        }
        if ws_bindings::solid::net::websocket::add_to_linker::<
            RuntimeWorkerState,
            HasSelf<RuntimeWorkerState>,
        >(l, |s| s)
        .is_err()
        {
            return -4;
        }
        0
    }
}

#[no_mangle]
pub extern "C" fn solid_rt_register_outbound_http(hooks: *mut SolidRuntimeHooks) {
    unsafe {
        if let Some(h) = hooks.as_mut() {
            h.capability_mask |= CAP_OUTBOUND_HTTP;
            h.register_outbound_http = Some(register_outbound_http_impl);
        }
    }
}
