//! Inbound HTTP (`wasi:http/incoming-handler`) Hyper HTTP/1.1 server + Inbound Lambda-model
//! RFC 6455 WebSockets (`$connect`, `$message`, `$disconnect`, `X-Solid-WS-*` `wsSendTo`,
//! `wsBroadcast`, cross-client routing) capability piece (`inbound-http`).

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use solid_rt_core::{
    build_configured_store, global_services, InboundServeContext, RuntimeBundle, RuntimeEngine,
    RuntimeWorkerState, SolidRuntimeHooks, CAP_INBOUND_HTTP,
};
use solid_rt_net::{ensure_wasi_http_types_registered, NetHttpView};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use wasmtime::component::{Component, Linker};
use wasmtime_wasi_http::io::TokioIo;
use wasmtime_wasi_http::p2::bindings::http::types::Scheme;
use wasmtime_wasi_http::p2::bindings::ProxyPre;
use wasmtime_wasi_http::{WasiBody, WasiHttpView};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_FRAME_BYTES: usize = 1024 * 1024;
const MAX_HTTP_REQ_BODY_BYTES: usize = 16 * 1024 * 1024;

struct HyperUpgradedIo(Upgraded);

impl AsyncRead for HyperUpgradedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let filled_before = buf.filled().len();
        let mut hbuf = hyper::rt::ReadBuf::new(buf.initialize_unfilled());
        match hyper::rt::Read::poll_read(Pin::new(&mut self.0), cx, hbuf.unfilled()) {
            Poll::Ready(Ok(())) => {
                let n = hbuf.filled().len();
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
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        hyper::rt::Write::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}

#[derive(Clone)]
enum OutboundFrame {
    Text(Vec<u8>),
    Binary(Vec<u8>),
    Close,
}

#[derive(Default)]
struct WsHub {
    next_id: AtomicU64,
    conns: RwLock<HashMap<String, (mpsc::Sender<OutboundFrame>, Option<String>)>>,
}

impl WsHub {
    fn register(&self) -> (String, mpsc::Receiver<OutboundFrame>) {
        let n = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let id = format!("ws-{n:08x}");
        let (tx, rx) = mpsc::channel(64);
        self.conns.write().unwrap().insert(id.clone(), (tx, None));
        (id, rx)
    }

    fn set_key(&self, id: &str, key: String) {
        if let Some(entry) = self.conns.write().unwrap().get_mut(id) {
            entry.1 = Some(key);
        }
    }

    fn get_key(&self, id: &str) -> Option<String> {
        self.conns.read().unwrap().get(id).and_then(|e| e.1.clone())
    }

    fn unregister(&self, id: &str) {
        self.conns.write().unwrap().remove(id);
    }

    fn send_to(&self, id: &str, frame: OutboundFrame) {
        if let Some((tx, _)) = self.conns.read().unwrap().get(id).cloned() {
            let _ = tx.try_send(frame);
        }
    }

    fn send_to_key(&self, key: &str, frame: OutboundFrame) {
        let targets: Vec<mpsc::Sender<OutboundFrame>> = self
            .conns
            .read()
            .unwrap()
            .values()
            .filter(|(_, k)| k.as_deref() == Some(key))
            .map(|(tx, _)| tx.clone())
            .collect();
        for tx in targets {
            let _ = tx.try_send(frame.clone());
        }
    }

    fn broadcast(&self, exclude: Option<&str>, frame: OutboundFrame) {
        let targets: Vec<(String, mpsc::Sender<OutboundFrame>)> = self
            .conns
            .read()
            .unwrap()
            .iter()
            .map(|(k, (v, _))| (k.clone(), v.clone()))
            .collect();
        for (id, tx) in targets {
            if exclude == Some(id.as_str()) {
                continue;
            }
            let _ = tx.try_send(frame.clone());
        }
    }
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

fn encode_server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(0x80 | (opcode & 0x0F));
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

async fn read_client_frame<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    if r.read_exact(&mut hdr).await.is_err() {
        return Ok(None);
    }
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let len0 = (hdr[1] & 0x7F) as usize;
    let len: usize = if len0 < 126 {
        len0
    } else if len0 == 126 {
        let mut ext = [0u8; 2];
        r.read_exact(&mut ext).await?;
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0u8; 8];
        r.read_exact(&mut ext).await?;
        usize::try_from(u64::from_be_bytes(ext)).unwrap_or(MAX_WS_FRAME_BYTES + 1)
    };
    if len > MAX_WS_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "client websocket frame too large",
        ));
    }
    let mut mask = [0u8; 4];
    if masked {
        r.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Ok(Some((opcode, payload)))
}

struct ServerState {
    engine: RuntimeEngine,
    proxy_pre: ProxyPre<RuntimeWorkerState>,
    app_name: String,
    env_vars: Vec<(String, String)>,
    max_memory_bytes: Option<usize>,
    sandbox: bool,
    init_net: Option<extern "C" fn(*mut RuntimeWorkerState)>,
    init_vfs: Option<extern "C" fn(*mut RuntimeWorkerState, *const solid_rt_core::GlobalServices)>,
    ws_hub: Arc<WsHub>,
}

impl ServerState {
    async fn invoke_wasi_http(
        &self,
        req: http::Request<WasiBody>,
    ) -> Result<(u16, Vec<(String, String)>, Bytes)> {
        let mut state = RuntimeWorkerState::new(
            std::slice::from_ref(&self.app_name),
            &self.env_vars,
            self.max_memory_bytes,
            self.sandbox,
        );
        if let Some(init_net) = self.init_net {
            init_net(&mut state as *mut _);
        }
        if let (Some(init_vfs), Some(svcs)) = (self.init_vfs, global_services()) {
            init_vfs(&mut state as *mut _, svcs as *const _);
        }

        let mut store = build_configured_store(&self.engine, state)?;
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let wasi_req = NetHttpView(store.data_mut())
            .http()
            .new_incoming_request(Scheme::Http, req)
            .map_err(|e| anyhow::anyhow!("{e:#}"))?;
        let wasi_out = NetHttpView(store.data_mut())
            .http()
            .new_response_outparam(sender)
            .map_err(|e| anyhow::anyhow!("{e:#}"))?;

        let proxy = self
            .proxy_pre
            .instantiate_async(&mut store)
            .await
            .map_err(|e| anyhow::anyhow!("{e:#}"))?;
        let task = tokio::spawn(async move {
            let _ = proxy
                .wasi_http_incoming_handler()
                .call_handle(&mut store, wasi_req, wasi_out)
                .await;
        });

        let resp = receiver
            .await
            .context("guest did not send HTTP response")?
            .map_err(|e| anyhow::anyhow!("guest HTTP response error: {e:?}"))?;
        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
            .collect();
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| anyhow::anyhow!("failed collecting guest HTTP body: {e:?}"))?
            .to_bytes();
        let _ = task.await;
        Ok((status, headers, body))
    }

    async fn dispatch_ws_event(
        &self,
        event: &str,
        conn_id: &str,
        path: &str,
        opcode_str: Option<&str>,
        body: Vec<u8>,
    ) -> u16 {
        let current_key = self.ws_hub.get_key(conn_id);
        let uri = match event {
            "connect" => format!(
                "/_solid/ws/connect?connection_id={}&path={}",
                percent_encode_qp(conn_id),
                percent_encode_qp(path)
            ),
            "message" => {
                let op = opcode_str.unwrap_or("text");
                match &current_key {
                    Some(k) => format!(
                        "/_solid/ws/message?connection_id={}&opcode={op}&key={}",
                        percent_encode_qp(conn_id),
                        percent_encode_qp(k)
                    ),
                    None => format!(
                        "/_solid/ws/message?connection_id={}&opcode={op}",
                        percent_encode_qp(conn_id)
                    ),
                }
            }
            "disconnect" => format!(
                "/_solid/ws/disconnect?connection_id={}&path={}",
                percent_encode_qp(conn_id),
                percent_encode_qp(path)
            ),
            _ => return 200,
        };
        let mut req_builder = http::Request::builder()
            .method("POST")
            .uri(&uri)
            .header("host", "localhost")
            .header("x-solid-ws-event", event)
            .header("x-solid-ws-connection-id", conn_id)
            .header("x-solid-ws-path", path);
        if let Some(op) = opcode_str {
            req_builder = req_builder.header("x-solid-ws-opcode", op);
        }
        if let Some(ref k) = current_key {
            req_builder = req_builder.header("x-solid-ws-key", k);
        }
        let Ok(req) = req_builder.body(WasiBody::new(
            Full::new(Bytes::from(body)).map_err(|n| match n {}),
        )) else {
            return 500;
        };

        let Ok((status, headers, resp_body)) = self.invoke_wasi_http(req).await else {
            return 500;
        };

        if let Some(k) = extract_ws_header(&headers, "x-solid-ws-key") {
            self.ws_hub.set_key(conn_id, k);
        }

        let is_binary = extract_ws_header(&headers, "x-solid-ws-opcode")
            .map(|v| v.eq_ignore_ascii_case("binary"))
            .unwrap_or(false);
        let mk_frame = |b: Vec<u8>| {
            if is_binary {
                OutboundFrame::Binary(b)
            } else {
                OutboundFrame::Text(b)
            }
        };

        let allow_self_reply = event != "disconnect";
        let broadcast = extract_ws_header(&headers, "x-solid-ws-broadcast")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);
        let close_self = extract_ws_header(&headers, "x-solid-ws-close")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        if !resp_body.is_empty() {
            if broadcast {
                self.ws_hub.broadcast(None, mk_frame(resp_body.to_vec()));
            } else if let Some(tk) = extract_ws_header(&headers, "x-solid-ws-target-key") {
                self.ws_hub.send_to_key(&tk, mk_frame(resp_body.to_vec()));
            } else if let Some(tc) = extract_ws_header(&headers, "x-solid-ws-target-conn")
                .or_else(|| extract_ws_header(&headers, "x-solid-ws-target"))
                .or_else(|| extract_ws_header(&headers, "x-solid-ws-send-to"))
            {
                self.ws_hub.send_to(&tc, mk_frame(resp_body.to_vec()));
            } else if allow_self_reply {
                self.ws_hub.send_to(conn_id, mk_frame(resp_body.to_vec()));
            }
        }

        if close_self {
            self.ws_hub.send_to(conn_id, OutboundFrame::Close);
        }
        status
    }
}

fn is_ws_upgrade(req: &http::Request<Incoming>) -> bool {
    let has_upgrade = req
        .headers()
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let has_key = req.headers().contains_key("sec-websocket-key");
    has_upgrade && has_key
}

async fn handle_incoming(
    srv: Arc<ServerState>,
    req: http::Request<Incoming>,
) -> http::Response<Full<Bytes>> {
    if is_ws_upgrade(&req) {
        let path = req.uri().path().to_string();
        let ws_key = req
            .headers()
            .get("sec-websocket-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim()
            .to_string();
        let accept = base64_encode(&sha1_digest(format!("{ws_key}{WS_GUID}").as_bytes()));
        let (conn_id, mut rx) = srv.ws_hub.register();
        let conn_id_resp = conn_id.clone();
        let srv_ws = srv.clone();
        let on_upgrade = hyper::upgrade::on(req);

        tokio::spawn(async move {
            let Ok(upgraded) = on_upgrade.await else {
                srv_ws.ws_hub.unregister(&conn_id);
                return;
            };
            let io = HyperUpgradedIo(upgraded);
            let (mut reader, mut writer) = tokio::io::split(io);

            let writer_task = tokio::spawn(async move {
                while let Some(frame) = rx.recv().await {
                    match frame {
                        OutboundFrame::Text(b) => {
                            if writer.write_all(&encode_server_frame(0x1, &b)).await.is_err() {
                                break;
                            }
                            let _ = writer.flush().await;
                        }
                        OutboundFrame::Binary(b) => {
                            if writer.write_all(&encode_server_frame(0x2, &b)).await.is_err() {
                                break;
                            }
                            let _ = writer.flush().await;
                        }
                        OutboundFrame::Close => {
                            let _ = writer.write_all(&encode_server_frame(0x8, &[])).await;
                            let _ = writer.flush().await;
                            break;
                        }
                    }
                }
            });

            let connect_status = srv_ws
                .dispatch_ws_event("connect", &conn_id, &path, None, Vec::new())
                .await;
            if connect_status >= 400 {
                srv_ws.ws_hub.send_to(&conn_id, OutboundFrame::Close);
                srv_ws.ws_hub.unregister(&conn_id);
                let _ = writer_task.await;
                return;
            }

            while let Ok(Some((opcode, payload))) = read_client_frame(&mut reader).await {
                match opcode {
                    0x1 | 0x2 => {
                        let op_str = if opcode == 0x2 { "binary" } else { "text" };
                        srv_ws
                            .dispatch_ws_event("message", &conn_id, &path, Some(op_str), payload)
                            .await;
                    }
                    0x8 => break,
                    0x9 => {
                        srv_ws.ws_hub.send_to(&conn_id, OutboundFrame::Binary(payload));
                    }
                    _ => {}
                }
            }

            let _ = srv_ws
                .dispatch_ws_event("disconnect", &conn_id, &path, None, Vec::new())
                .await;
            srv_ws.ws_hub.unregister(&conn_id);
            writer_task.abort();
        });

        return http::Response::builder()
            .status(101)
            .header("upgrade", "websocket")
            .header("connection", "Upgrade")
            .header("sec-websocket-accept", accept)
            .header("x-solid-ws-connection-id", conn_id_resp)
            .body(Full::new(Bytes::new()))
            .unwrap();
    }

    let (parts, incoming) = req.into_parts();
    let collected = match incoming.collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return http::Response::builder()
                .status(400)
                .body(Full::new(Bytes::from_static(b"invalid request body")))
                .unwrap();
        }
    };
    if collected.len() > MAX_HTTP_REQ_BODY_BYTES {
        return http::Response::builder()
            .status(413)
            .body(Full::new(Bytes::from_static(b"request body too large")))
            .unwrap();
    }
    let wasi_req = http::Request::from_parts(
        parts,
        WasiBody::new(Full::new(collected).map_err(|n| match n {})),
    );
    match srv.invoke_wasi_http(wasi_req).await {
        Ok((status, headers, body)) => {
            let mut builder = http::Response::builder().status(status);
            for (k, v) in headers {
                builder = builder.header(k, v);
            }
            builder
                .body(Full::new(body))
                .unwrap_or_else(|_| http::Response::new(Full::new(Bytes::new())))
        }
        Err(e) => http::Response::builder()
            .status(500)
            .body(Full::new(Bytes::from(format!("solid worker error: {e:#}"))))
            .unwrap(),
    }
}

async fn run_http_server(
    engine: RuntimeEngine,
    component: &Component,
    linker: &Linker<RuntimeWorkerState>,
    bundle: &RuntimeBundle,
    hooks: &SolidRuntimeHooks,
    sandbox: bool,
) -> Result<()> {
    let instance_pre = linker
        .instantiate_pre(component)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    let proxy_pre = ProxyPre::new(instance_pre).map_err(|e| anyhow::anyhow!("{e:#}"))?;

    let bind_str = std::env::var("SOLID_HTTP_BIND")
        .or_else(|_| std::env::var("SOLID_BIND"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let port = std::env::var("PORT").ok()?;
            let host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
            Some(format!("{host}:{port}"))
        })
        .or_else(|| bundle.manifest.app.http_bind.clone())
        .unwrap_or_else(|| "0.0.0.0:8080".to_string());

    let addr: SocketAddr = bind_str
        .parse()
        .with_context(|| format!("invalid HTTP bind address '{bind_str}'"))?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind HTTP server on {addr}"))?;
    let local_addr = listener.local_addr()?;

    let env_vars: Vec<(String, String)> = if sandbox {
        Vec::new()
    } else {
        std::env::vars().collect()
    };
    let srv = Arc::new(ServerState {
        max_memory_bytes: engine.metering().max_memory_bytes,
        engine,
        proxy_pre,
        app_name: bundle.manifest.app.name.clone(),
        env_vars,
        sandbox,
        init_net: hooks.init_net_state,
        init_vfs: hooks.init_vfs_state,
        ws_hub: Arc::new(WsHub::default()),
    });

    eprintln!(
        "solid: '{}' serving HTTP on http://{} (precompiled .cwasm)",
        bundle.manifest.app.name, local_addr
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else { continue };
                let srv_c = srv.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| {
                        let s = srv_c.clone();
                        async move { Ok::<_, std::convert::Infallible>(handle_incoming(s, req).await) }
                    });
                    let _ = http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(io, svc)
                        .with_upgrades()
                        .await;
                });
            }
        }
    }
    Ok(())
}

extern "C" fn register_inbound_http_impl(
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
        0
    }
}

extern "C" fn serve_inbound_http_impl(ctx: *const InboundServeContext) -> i32 {
    unsafe {
        let Some(c) = ctx.as_ref() else {
            return -1;
        };
        let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(r) => r,
            Err(e) => {
                if let Some(out) = c.error_out.as_mut() {
                    *out = Some(format!("failed to start Tokio inbound HTTP runtime: {e}"));
                }
                return -2;
            }
        };
        let engine = (*c.engine).clone();
        let component = &*c.component;
        let linker = &*c.linker;
        let bundle = &*c.bundle;
        let hooks = &*c.hooks;

        match rt.block_on(run_http_server(
            engine, component, linker, bundle, hooks, c.sandbox,
        )) {
            Ok(()) => 0,
            Err(e) => {
                if let Some(out) = c.error_out.as_mut() {
                    *out = Some(format!("{e:#}"));
                }
                1
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn solid_rt_register_inbound_http(hooks: *mut SolidRuntimeHooks) {
    unsafe {
        if let Some(h) = hooks.as_mut() {
            h.capability_mask |= CAP_INBOUND_HTTP;
            h.register_inbound_http = Some(register_inbound_http_impl);
            h.serve_inbound_http = Some(serve_inbound_http_impl);
        }
    }
}
