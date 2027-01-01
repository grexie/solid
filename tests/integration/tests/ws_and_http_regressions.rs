//! Regression tests for Section 2.1 (TypeScript & multi-language `wsSendTo`, `wsBroadcast`,
//! cross-client WS messaging) and Section 2.2 (unsolicited WS frames when lifecycle handlers
//! are omitted across all direct-HTTP languages), under both `solid run` and packaged executables.

use solid_compiler::{
    compile_ir_to_wasm, compile_snippet_to_component, encode_wasip2_component, get_frontend,
    link_ir_programs, BuildRequest, Language,
};
use solid_core::{MeteringConfig, NetPolicy, SolidEngine, Supervisor, WorkerSpec};
use solid_pkg::SolidArtifact;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("solid-ws-reg-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn solid_bin_path() -> PathBuf {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/solid");
    assert!(
        p.is_file(),
        "expected debug solid binary at {} (build with `cargo build -p solid-cli --bin solid`)",
        p.display()
    );
    p
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_http_ready(child: &mut Child, port: u16) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            let mut out = String::new();
            let mut err = String::new();
            if let Some(mut s) = child.stdout.take() {
                use std::io::Read;
                let _ = s.read_to_string(&mut out);
            }
            if let Some(mut s) = child.stderr.take() {
                use std::io::Read;
                let _ = s.read_to_string(&mut err);
            }
            panic!(
                "HTTP server process exited early ({status}) before listening on 127.0.0.1:{port}\nstdout:\n{out}\nstderr:\n{err}"
            );
        }
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)).await {
            let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
            if s.write_all(req.as_bytes()).await.is_ok() {
                let mut buf = Vec::new();
                if s.read_to_end(&mut buf).await.is_ok() && !buf.is_empty() {
                    return String::from_utf8_lossy(&buf).into_owned();
                }
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after 90s waiting for HTTP server on 127.0.0.1:{port}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

struct TestWsClient {
    stream: TcpStream,
    buffered: Vec<u8>,
    pub conn_id: String,
}

impl TestWsClient {
    async fn connect(port: u16, path: &str) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect tcp for ws");
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut raw = Vec::new();
        let mut tmp = [0u8; 1024];
        let hdr_end;
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
                .await
                .expect("ws handshake timeout")
                .expect("ws handshake read");
            assert!(n > 0, "EOF during WS handshake");
            raw.extend_from_slice(&tmp[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                hdr_end = pos + 4;
                break;
            }
        }
        let headers_str = String::from_utf8_lossy(&raw[..hdr_end]).into_owned();
        assert!(
            headers_str.starts_with("HTTP/1.1 101"),
            "expected 101 Switching Protocols, got:\n{headers_str}"
        );
        let conn_id = headers_str
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("x-solid-ws-connection-id") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        let buffered = raw[hdr_end..].to_vec();
        Self {
            stream,
            buffered,
            conn_id,
        }
    }

    async fn read_exact_buf(&mut self, out: &mut [u8]) -> std::io::Result<()> {
        let mut filled = 0;
        if !self.buffered.is_empty() {
            let take = self.buffered.len().min(out.len());
            out[..take].copy_from_slice(&self.buffered[..take]);
            self.buffered.drain(..take);
            filled = take;
        }
        if filled < out.len() {
            self.stream.read_exact(&mut out[filled..]).await?;
        }
        Ok(())
    }

    async fn recv_text_timeout(&mut self, wait: Duration) -> Option<String> {
        let fut = async {
            let mut hdr = [0u8; 2];
            self.read_exact_buf(&mut hdr).await.ok()?;
            let opcode = hdr[0] & 0x0F;
            let len_byte = hdr[1] & 0x7F;
            let len: usize = if len_byte < 126 {
                len_byte as usize
            } else if len_byte == 126 {
                let mut ext = [0u8; 2];
                self.read_exact_buf(&mut ext).await.ok()?;
                u16::from_be_bytes(ext) as usize
            } else {
                let mut ext = [0u8; 8];
                self.read_exact_buf(&mut ext).await.ok()?;
                u64::from_be_bytes(ext) as usize
            };
            let mut payload = vec![0u8; len];
            if len > 0 {
                self.read_exact_buf(&mut payload).await.ok()?;
            }
            if opcode == 0x8 {
                return None;
            }
            Some(String::from_utf8_lossy(&payload).into_owned())
        };
        tokio::time::timeout(wait, fut).await.ok().flatten()
    }

    async fn send_text(&mut self, text: &str) {
        let payload = text.as_bytes();
        let mask = [0x37u8, 0xFA, 0x21, 0x3D];
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x81);
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        self.stream.write_all(&frame).await.unwrap();
        self.stream.flush().await.unwrap();
    }

    async fn close(mut self) {
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let _ = self.stream.write_all(&[0x88, 0x80, mask[0], mask[1], mask[2], mask[3]]).await;
        let _ = self.stream.shutdown().await;
    }
}

fn compile_to_solid_file(lang: Language, src: &str, name: &str, out: &Path) {
    let comp = compile_snippet_to_component(lang, src, name)
        .unwrap_or_else(|e| panic!("failed to compile {lang:?} snippet: {e:#}"));
    let art = SolidArtifact::build_from_bytes(&comp, name, None, None).unwrap();
    std::fs::write(out, art.to_bytes().unwrap()).unwrap();
}

fn package_solid_to_exe(solid_file: &Path, exe_out: &Path) {
    let bin = solid_bin_path();
    let out = Command::new(&bin)
        .args(["pkg"])
        .arg(solid_file)
        .args(["--stub"])
        .arg(&bin)
        .args(["-o"])
        .arg(exe_out)
        .output()
        .expect("invoke solid pkg");
    assert!(
        out.status.success(),
        "solid pkg failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn spawn_solid_run(solid_file: &Path, port: u16) -> ChildGuard {
    let bin = solid_bin_path();
    let child = Command::new(&bin)
        .args(["run"])
        .arg(solid_file)
        .args(["--bind", &format!("127.0.0.1:{port}")])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn solid run");
    ChildGuard(child)
}

fn spawn_packaged_exe(exe_path: &Path, port: u16) -> ChildGuard {
    let child = Command::new(exe_path)
        .env("PORT", port.to_string())
        .env("HOST", "127.0.0.1")
        .env("SOLID_HTTP_BIND", format!("127.0.0.1:{port}"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn packaged exe");
    ChildGuard(child)
}

async fn verify_ts_ws_send_to_repro_on_port(proc_guard: &mut ChildGuard, port: u16, label: &str) {
    let http_resp = wait_http_ready(&mut proc_guard.0, port).await;
    assert!(
        http_resp.contains("200") && http_resp.contains("http-ok"),
        "[{label}] expected HTTP 200 http-ok, got:\n{http_resp}"
    );

    let mut c = TestWsClient::connect(port, "/").await;
    let welcome = c
        .recv_text_timeout(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| panic!("[{label}] expected 'connected' frame on connect"));
    assert_eq!(welcome, "connected", "[{label}] welcome frame mismatch");
    // Must receive `connected` exactly once!
    assert_eq!(
        c.recv_text_timeout(Duration::from_millis(250)).await,
        None,
        "[{label}] expected exactly one frame on connect"
    );

    c.send_text("hello-ws").await;
    let echo = c
        .recv_text_timeout(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| panic!("[{label}] expected 'echo:hello-ws' frame"));
    assert_eq!(echo, "echo:hello-ws", "[{label}] echo frame mismatch");
    // Must receive `echo:hello-ws` exactly once!
    assert_eq!(
        c.recv_text_timeout(Duration::from_millis(250)).await,
        None,
        "[{label}] expected exactly one frame per message"
    );

    c.close().await;
}

async fn verify_multi_client_ws_routing_on_port(proc_guard: &mut ChildGuard, port: u16, label: &str) {
    let http_resp = wait_http_ready(&mut proc_guard.0, port).await;
    assert!(http_resp.contains("200"), "[{label}] http failed:\n{http_resp}");

    let mut c1 = TestWsClient::connect(port, "/chat").await;
    let id1 = c1
        .recv_text_timeout(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| panic!("[{label}] client 1 missing welcome connId"));
    assert!(!id1.is_empty(), "[{label}] client 1 received empty connId");
    assert_eq!(id1, c1.conn_id, "[{label}] client 1 connId header mismatch");

    let mut c2 = TestWsClient::connect(port, "/chat").await;
    let id2 = c2
        .recv_text_timeout(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| panic!("[{label}] client 2 missing welcome connId"));
    assert_ne!(id1, id2, "[{label}] distinct clients must get distinct connIds");

    // 1. Cross-client direct send (`wsSendTo(otherConnId, payload)`): ONLY client 2 receives it!
    c1.send_text(&format!("to:{id2}|secret-for-c2")).await;
    let c2_got = c2
        .recv_text_timeout(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| panic!("[{label}] client 2 did not receive cross-client wsSendTo"));
    assert_eq!(c2_got, "dm:secret-for-c2", "[{label}] cross-client payload mismatch");
    assert_eq!(
        c1.recv_text_timeout(Duration::from_millis(250)).await,
        None,
        "[{label}] sender client 1 must not receive cross-client dm meant for client 2"
    );

    // 2. Broadcast (`wsBroadcast(payload)`): BOTH client 1 and client 2 receive it!
    c1.send_text("all:hello-everyone").await;
    let b1 = c1
        .recv_text_timeout(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| panic!("[{label}] client 1 missed wsBroadcast"));
    let b2 = c2
        .recv_text_timeout(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| panic!("[{label}] client 2 missed wsBroadcast"));
    assert_eq!(b1, "bcast:hello-everyone", "[{label}] c1 broadcast mismatch");
    assert_eq!(b2, "bcast:hello-everyone", "[{label}] c2 broadcast mismatch");

    c1.close().await;
    c2.close().await;
}

async fn verify_multi_client_ws_routing_json_on_port(proc_guard: &mut ChildGuard, port: u16, label: &str) {
    let http_resp = wait_http_ready(&mut proc_guard.0, port).await;
    assert!(http_resp.contains("200"), "[{label}] http failed:\n{http_resp}");

    let mut c1 = TestWsClient::connect(port, "/chat").await;
    let id1 = c1
        .recv_text_timeout(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| panic!("[{label}] client 1 missing welcome connId"));
    assert_eq!(id1, c1.conn_id);

    let mut c2 = TestWsClient::connect(port, "/chat").await;
    let id2 = c2
        .recv_text_timeout(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| panic!("[{label}] client 2 missing welcome connId"));
    assert_ne!(id1, id2);

    c1.send_text(&format!(r#"{{"kind":"to","target":"{id2}","body":"secret-for-c2"}}"#)).await;
    let c2_got = c2
        .recv_text_timeout(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| panic!("[{label}] client 2 did not receive cross-client ws_send_to"));
    assert_eq!(c2_got, "dm:secret-for-c2");
    assert_eq!(c1.recv_text_timeout(Duration::from_millis(250)).await, None);

    c1.send_text(r#"{"kind":"all","body":"hello-everyone"}"#).await;
    assert_eq!(
        c1.recv_text_timeout(Duration::from_secs(3)).await.as_deref(),
        Some("bcast:hello-everyone")
    );
    assert_eq!(
        c2.recv_text_timeout(Duration::from_secs(3)).await.as_deref(),
        Some("bcast:hello-everyone")
    );

    c1.close().await;
    c2.close().await;
}

/// Section 2.1: Exact TypeScript `wsSendTo` repro + `wsBroadcast` + cross-client send,
/// verified under BOTH `solid run` AND packaged executables, plus Python equivalent.
#[tokio::test]
async fn section_2_1_ws_send_to_broadcast_and_cross_client_ts_and_python() {
    let dir = temp_dir("sec21");

    // 1. Exact TypeScript repro from Section 2.1
    let ts_repro = r#"
export async function onWsConnect(connId: string): Promise<void> {
  wsSendTo(connId, "connected");
}
export async function onWsMessage(connId: string, msg: string): Promise<void> {
  wsSendTo(connId, "echo:" + msg);
}
export async function handleRequest(req: Request): Promise<string> {
  return "http-ok";
}
"#;
    let ts_repro_solid = dir.join("ts-repro.solid");
    let ts_repro_exe = dir.join("ts-repro-exe");
    compile_to_solid_file(Language::TypeScript, ts_repro, "ts-repro", &ts_repro_solid);
    package_solid_to_exe(&ts_repro_solid, &ts_repro_exe);

    {
        let port = free_port();
        let mut proc = spawn_solid_run(&ts_repro_solid, port);
        verify_ts_ws_send_to_repro_on_port(&mut proc, port, "ts-repro solid run").await;
    }
    {
        let port = free_port();
        let mut proc = spawn_packaged_exe(&ts_repro_exe, port);
        verify_ts_ws_send_to_repro_on_port(&mut proc, port, "ts-repro packaged exe").await;
    }

    // 2. TypeScript multi-client cross-client wsSendTo + wsBroadcast
    let ts_multi = r#"
export async function onWsConnect(connId: string): Promise<void> {
  wsSendTo(connId, connId);
}
export async function onWsMessage(connId: string, msg: string): Promise<void> {
  if (msg.startsWith("all:")) {
    wsBroadcast("bcast:" + msg.slice(4));
    return;
  }
  if (msg.startsWith("to:")) {
    const sep = msg.indexOf("|");
    const target = msg.slice(3, sep);
    const body = msg.slice(sep + 1);
    wsSendTo(target, "dm:" + body);
    return;
  }
  wsSendTo(connId, "echo:" + msg);
}
export async function handleRequest(req: Request): Promise<string> {
  return "http-ok";
}
"#;
    let ts_multi_solid = dir.join("ts-multi.solid");
    let ts_multi_exe = dir.join("ts-multi-exe");
    compile_to_solid_file(Language::TypeScript, ts_multi, "ts-multi", &ts_multi_solid);
    package_solid_to_exe(&ts_multi_solid, &ts_multi_exe);

    {
        let port = free_port();
        let mut proc = spawn_solid_run(&ts_multi_solid, port);
        verify_multi_client_ws_routing_on_port(&mut proc, port, "ts-multi solid run").await;
    }
    {
        let port = free_port();
        let mut proc = spawn_packaged_exe(&ts_multi_exe, port);
        verify_multi_client_ws_routing_on_port(&mut proc, port, "ts-multi packaged exe").await;
    }

    // 3. Python equivalent (`ws_send_to`, `ws_broadcast`, cross-client send)
    let py_multi = r#"
async def on_ws_connect(conn_id: str) -> None:
    ws_send_to(conn_id, conn_id)

async def on_ws_message(conn_id: str, msg: str) -> None:
    kind = json_get(msg, "kind")
    if kind == "all":
        ws_broadcast("bcast:" + json_get(msg, "body"))
        return
    if kind == "to":
        ws_send_to(json_get(msg, "target"), "dm:" + json_get(msg, "body"))
        return
    ws_send_to(conn_id, "echo:" + msg)

async def handle_request() -> str:
    return "http-ok"
"#;
    let py_multi_solid = dir.join("py-multi.solid");
    let py_multi_exe = dir.join("py-multi-exe");
    compile_to_solid_file(Language::Python, py_multi, "py-multi", &py_multi_solid);
    package_solid_to_exe(&py_multi_solid, &py_multi_exe);

    {
        let port = free_port();
        let mut proc = spawn_solid_run(&py_multi_solid, port);
        verify_multi_client_ws_routing_json_on_port(&mut proc, port, "py-multi solid run").await;
    }
    {
        let port = free_port();
        let mut proc = spawn_packaged_exe(&py_multi_exe, port);
        verify_multi_client_ws_routing_json_on_port(&mut proc, port, "py-multi packaged exe").await;
    }

    let _ = std::fs::remove_dir_all(&dir);
}
async fn verify_py_no_unsolicited_connect_frame_on_port(proc_guard: &mut ChildGuard, port: u16, label: &str) {
    let http_resp = wait_http_ready(&mut proc_guard.0, port).await;
    assert!(
        http_resp.contains("200") && http_resp.contains("http-ok"),
        "[{label}] expected HTTP 200 http-ok, got:\n{http_resp}"
    );

    let mut c = TestWsClient::connect(port, "/").await;
    // Must receive NO frame on connect when `on_ws_connect` is omitted!
    let unsolicited = c.recv_text_timeout(Duration::from_millis(350)).await;
    assert_eq!(
        unsolicited, None,
        "[{label}] received unsolicited frame on connect: {unsolicited:?}"
    );

    // Sending `hello-ws` still returns `py-got:hello-ws`
    c.send_text("hello-ws").await;
    let reply = c
        .recv_text_timeout(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| panic!("[{label}] expected 'py-got:hello-ws'"));
    assert_eq!(reply, "py-got:hello-ws", "[{label}] message reply mismatch");

    c.close().await;

    // Normal HTTP GET still returns `http-ok` after disconnect
    let http_after = wait_http_ready(&mut proc_guard.0, port).await;
    assert!(
        http_after.contains("200") && http_after.contains("http-ok"),
        "[{label}] expected HTTP 200 http-ok after ws disconnect, got:\n{http_after}"
    );
}

/// Section 2.2: Exact Python repro under `solid run` & packaged exe, PLUS missing WS lifecycle
/// handler checks across ALL direct-HTTP languages supported by `solid-compiler`.
#[tokio::test]
async fn section_2_2_missing_ws_lifecycle_handlers_never_fall_through_to_http() {
    let dir = temp_dir("sec22");

    // 1. Exact Python repro under BOTH `solid run` and packaged exe
    let py_src = r#"
async def on_ws_message(conn_id: str, msg: str) -> str:
    return "py-got:" + msg

async def handle_request() -> str:
    return "http-ok"
"#;
    let py_solid = dir.join("py-no-connect.solid");
    let py_exe = dir.join("py-no-connect-exe");
    compile_to_solid_file(Language::Python, py_src, "py-no-connect", &py_solid);
    package_solid_to_exe(&py_solid, &py_exe);

    {
        let port = free_port();
        let mut proc = spawn_solid_run(&py_solid, port);
        verify_py_no_unsolicited_connect_frame_on_port(&mut proc, port, "py solid run").await;
    }
    {
        let port = free_port();
        let mut proc = spawn_packaged_exe(&py_exe, port);
        verify_py_no_unsolicited_connect_frame_on_port(&mut proc, port, "py packaged exe").await;
    }

    // 2. Verify across ALL 20 direct-HTTP languages in `solid-compiler` that:
    //    - GET / returns the HTTP handler response ("http-ok")
    //    - POST /_solid/ws/connect, /_solid/ws/message, /_solid/ws/disconnect return 200 with
    //      EMPTY body when those WS lifecycle handlers are not defined (never falling through!).
    let direct_http_cases: &[(Language, &str)] = &[
        (
            Language::TypeScript,
            r#"export function handleRequest(): string { return "http-ok"; }"#,
        ),
        (
            Language::Python,
            "def handle_request() -> str:\n    return \"http-ok\"\n",
        ),
        (
            Language::Rust,
            r#"fn handle_request() -> String { "http-ok".to_string() }"#,
        ),
        (
            Language::Go,
            "package main\nfunc handleRequest() string { return \"http-ok\" }\n",
        ),
        (
            Language::C,
            "const char* handle_request() { return \"http-ok\"; }\n",
        ),
        (
            Language::Cpp,
            "std::string handle_request() { return \"http-ok\"; }\n",
        ),
        (
            Language::Java,
            "class Main { static String handleRequest() { return \"http-ok\"; } }\n",
        ),
        (
            Language::Kotlin,
            "fun handleRequest(): String { return \"http-ok\" }\n",
        ),
        (
            Language::Swift,
            "func handleRequest() -> String { return \"http-ok\" }\n",
        ),
        (
            Language::CSharp,
            "class Program { static string HandleRequest() { return \"http-ok\"; } }\n",
        ),
        (
            Language::VisualBasic,
            "Module Program\n  Function HandleRequest() As String\n    Return \"http-ok\"\n  End Function\nEnd Module\n",
        ),
        (
            Language::Ruby,
            "def handle_request\n  \"http-ok\"\nend\n",
        ),
        (
            Language::Lua,
            "function handle_request()\n  return \"http-ok\"\nend\n",
        ),
        (
            Language::Zig,
            "pub fn handleRequest() []const u8 { return \"http-ok\"; }\n",
        ),
        (
            Language::Pascal,
            "program Main;\nfunction handle_request: string;\nbegin\n  handle_request := 'http-ok';\nend;\nbegin\nend.\n",
        ),
        (
            Language::Ada,
            "function Handle_Request return String is\nbegin\n  return \"http-ok\";\nend Handle_Request;\n",
        ),
        (
            Language::Fortran,
            "function handle_request() result(res)\n  character(len=7) :: res\n  res = 'http-ok'\nend function handle_request\n",
        ),
        (
            Language::Haskell,
            "module Main where\nhandleRequest :: String -> String\nhandleRequest _ = \"http-ok\"\nmain :: IO ()\nmain = putStrLn (handleRequest \"/\")\n",
        ),
        (
            Language::Erlang,
            "-module(main).\n-export([handle_request/0]).\nhandle_request() -> \"http-ok\".\n",
        ),
        (
            Language::Cobol,
            "       IDENTIFICATION DIVISION.\n       PROGRAM-ID. SOLID-TEST.\n       PROCEDURE DIVISION.\n       MAIN-ENTRY.\n           PERFORM HANDLE-REQUEST.\n           STOP RUN.\n       HANDLE-REQUEST.\n           DISPLAY \"http-ok\".\n",
        ),
    ];

    let engine = SolidEngine::new(MeteringConfig {
        fuel: Some(50_000_000),
        epoch_interval: Some(Duration::from_millis(10)),
        max_memory_bytes: Some(32 * 1024 * 1024),
    })
    .unwrap();
    let sup = Supervisor::new_root(engine.clone());

    for &(lang, src) in direct_http_cases {
        let comp_bytes = compile_snippet_to_component(lang, src, "ws-fallback-check")
            .unwrap_or_else(|e| panic!("failed to compile {lang:?}: {e:#}"));
        let comp = engine
            .compile_component(&comp_bytes)
            .unwrap_or_else(|e| panic!("failed to load component for {lang:?}: {e:#}"));
        let spec = WorkerSpec::from_component(comp)
            .with_net_policy(NetPolicy::Deny)
            .with_fuel(50_000_000)
            .with_timeout(Duration::from_secs(5));

        let http_resp = sup
            .invoke_http_request(&spec, "GET", "/", &[], &[], 64 * 1024)
            .await
            .unwrap_or_else(|e| panic!("[{lang:?}] GET / failed: {e:#}"));
        assert_eq!(http_resp.status, 200, "[{lang:?}] GET / status");
        assert_eq!(
            String::from_utf8_lossy(&http_resp.body).trim(),
            "http-ok",
            "[{lang:?}] GET / body"
        );

        for ws_path in [
            "/_solid/ws/connect?connection_id=c1&path=%2F",
            "/_solid/ws/message?connection_id=c1&opcode=text",
            "/_solid/ws/disconnect?connection_id=c1",
        ] {
            let ws_resp = sup
                .invoke_http_request(&spec, "POST", ws_path, &[], b"hello", 64 * 1024)
                .await
                .unwrap_or_else(|e| panic!("[{lang:?}] POST {ws_path} failed: {e:#}"));
            assert_eq!(ws_resp.status, 200, "[{lang:?}] POST {ws_path} status");
            assert!(
                ws_resp.body.is_empty(),
                "[{lang:?}] POST {ws_path} must return empty body when lifecycle handler is missing, got {:?}",
                String::from_utf8_lossy(&ws_resp.body)
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Sections 2.3 & 2.4: Verify ALL 22 language quickstart templates in `examples/quickstart/`
/// decode `?name=Tim%20B` -> `Tim B`, read `X-Test-Header`, read & report POST body,
/// preserve default `Hello from Solid!\n` and `GREETING` precedence with exact trailing `\n`.
#[tokio::test]
async fn section_2_3_and_2_4_all_22_quickstart_templates_query_header_body_and_greeting() {
    let qs_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/quickstart");

    // (slug, language, optional_link: Option<(Language, rel_file)>, expected_suffix)
    let templates: &[(&str, Language, Option<(Language, &str)>, &str)] = &[
        ("typescript", Language::TypeScript, None, ""),
        ("rust", Language::Rust, None, ""),
        ("go", Language::Go, None, ""),
        ("c", Language::C, None, ""),
        ("cpp", Language::Cpp, None, ""),
        ("java", Language::Java, None, ""),
        ("python", Language::Python, None, ""),
        ("fortran", Language::Fortran, None, ""),
        ("haskell", Language::Haskell, None, ""),
        ("ruby", Language::Ruby, None, ""),
        ("swift", Language::Swift, None, ""),
        ("cs", Language::CSharp, None, ""),
        ("vb", Language::VisualBasic, None, ""),
        ("apl", Language::TypeScript, Some((Language::Apl, "calc.apl")), " (APL +/⍳10 = 55)"),
        ("cobol", Language::Cobol, None, ""),
        ("kotlin", Language::Kotlin, None, ""),
        ("zig", Language::Zig, None, ""),
        ("erlang", Language::Erlang, None, ""),
        ("lua", Language::Lua, None, ""),
        ("pascal", Language::Pascal, None, ""),
        ("ada", Language::Ada, None, ""),
        ("prolog", Language::TypeScript, Some((Language::Prolog, "rules.pl")), " (Prolog fib(10) = 55)"),
    ];
    assert_eq!(templates.len(), 22);

    let engine = SolidEngine::new(MeteringConfig {
        fuel: Some(50_000_000),
        epoch_interval: Some(Duration::from_millis(10)),
        max_memory_bytes: Some(32 * 1024 * 1024),
    })
    .unwrap();
    let sup = Supervisor::new_root(engine.clone());

    let mut failures: Vec<String> = Vec::new();
    for &(slug, lang, link_spec, suffix) in templates {
        let proj = qs_root.join(slug);
        let entry_input = if link_spec.is_some() {
            proj.join("server.ts")
        } else {
            proj.clone()
        };
        let fe = get_frontend(lang).unwrap();
        let pkg_name = format!("solid-quickstart-{slug}");
        let primary_res = fe.compile(&BuildRequest {
            input: &entry_input,
            name_override: Some(&pkg_name),
        });
        let primary_ir = match primary_res {
            Ok(r) => r.ir,
            Err(e) => {
                failures.push(format!("[{slug}] primary compile failed: {e:#}"));
                continue;
            }
        };
        let final_ir = if let Some((link_lang, link_rel)) = link_spec {
            let link_fe = get_frontend(link_lang).unwrap();
            let link_path = proj.join(link_rel);
            match link_fe.compile(&BuildRequest {
                input: &link_path,
                name_override: None,
            }) {
                Ok(lr) => link_ir_programs(vec![primary_ir, lr.ir]),
                Err(e) => {
                    failures.push(format!("[{slug}] link frontend compile failed: {e:#}"));
                    continue;
                }
            }
        } else {
            primary_ir
        };

        let core_wasm = match compile_ir_to_wasm(&final_ir) {
            Ok(w) => w,
            Err(e) => {
                failures.push(format!("[{slug}] codegen failed: {e:#}"));
                continue;
            }
        };
        let comp_bytes = match encode_wasip2_component(core_wasm, &final_ir.wasi_usage, &final_ir.exports) {
            Ok(c) => c,
            Err(e) => {
                failures.push(format!("[{slug}] component encode failed: {e:#}"));
                continue;
            }
        };
        let comp = match engine.compile_component(&comp_bytes) {
            Ok(c) => c,
            Err(e) => {
                failures.push(format!("[{slug}] wasmtime compile failed: {e:#}"));
                continue;
            }
        };

        for custom_greeting in [None, Some("Hello again from Solid")] {
            let mut spec = WorkerSpec::from_component(comp.clone())
                .with_net_policy(NetPolicy::Deny)
                .with_fuel(50_000_000)
                .with_timeout(Duration::from_secs(5));
            if let Some(g) = custom_greeting {
                spec = spec.with_env(vec![("GREETING".to_string(), g.to_string())]);
            }

            let base_default = match custom_greeting {
                Some(g) => format!("{g}{suffix}\n"),
                None => format!("Hello from Solid!{suffix}\n"),
            };
            let base_named = match custom_greeting {
                Some(g) => format!("{g}{suffix}\n"),
                None => format!("Hello, Tim B!{suffix}\n"),
            };

            // 1. GET /
            let r1 = sup.invoke_http_request(&spec, "GET", "/", &[], &[], 64 * 1024).await;
            match r1 {
                Ok(out) => {
                    let body = String::from_utf8_lossy(&out.body);
                    if out.status != 200 || body != base_default {
                        failures.push(format!(
                            "[{slug}] GET / (GREETING={custom_greeting:?}) expected status=200 body={base_default:?}, got status={} body={body:?}",
                            out.status
                        ));
                    }
                }
                Err(e) => failures.push(format!("[{slug}] GET / error: {e:#}")),
            }

            // 2. GET /?name=Tim%20B&x=1 with X-Test-Header: solid-header-42
            let expected_r2 = format!("{base_named}X-Test-Header: solid-header-42\n");
            let r2 = sup
                .invoke_http_request(
                    &spec,
                    "GET",
                    "/?name=Tim%20B&x=1",
                    &[("x-test-header".into(), "solid-header-42".into())],
                    &[],
                    64 * 1024,
                )
                .await;
            match r2 {
                Ok(out) => {
                    let body = String::from_utf8_lossy(&out.body);
                    if out.status != 200 || body != expected_r2 {
                        failures.push(format!(
                            "[{slug}] GET /?name=Tim%20B&x=1 (GREETING={custom_greeting:?}) expected {expected_r2:?}, got status={} body={body:?}",
                            out.status
                        ));
                    }
                }
                Err(e) => failures.push(format!("[{slug}] GET /?name error: {e:#}")),
            }

            // 3. POST /echo with body `posted-body-123`
            let expected_r3 = format!("{base_default}Body: posted-body-123\n");
            let r3 = sup
                .invoke_http_request(
                    &spec,
                    "POST",
                    "/echo",
                    &[("content-type".into(), "text/plain".into())],
                    b"posted-body-123",
                    64 * 1024,
                )
                .await;
            match r3 {
                Ok(out) => {
                    let body = String::from_utf8_lossy(&out.body);
                    if out.status != 200 || body != expected_r3 {
                        failures.push(format!(
                            "[{slug}] POST /echo (GREETING={custom_greeting:?}) expected {expected_r3:?}, got status={} body={body:?}",
                            out.status
                        ));
                    }
                }
                Err(e) => failures.push(format!("[{slug}] POST /echo error: {e:#}")),
            }
        }
    }

    assert!(
        failures.is_empty(),
        "Quickstart 22-language verification had {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Sections 2.6 & 2.8:
/// - Portable `.solid` logs `(jit)` under `solid run`, reports `portable-jit` in `solid inspect`
/// - `--precompile` `.solid` logs `(precompiled .cwasm)` under `solid run`, reports `precompiled` in `solid inspect`
/// - `solid pkg --sign-key-file` logs `(precompiled .cwasm)` and verifies `SOLID_TRUSTED_KEY`
/// - `solid keygen --out <file>` writes mode 0600 key without printing private seed to stdout
/// - `solid pkg --help` documents both `.solid` and `solid.toml`
#[tokio::test]
async fn section_2_6_and_2_8_jit_vs_precompile_inspect_and_safe_keygen() {
    let bin = solid_bin_path();
    let dir = temp_dir("sec26");

    // 2.8: `solid pkg --help` mentions both `.solid` and `solid.toml`
    let help_out = Command::new(&bin).args(["pkg", "--help"]).output().unwrap();
    assert!(help_out.status.success());
    let help_str = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        help_str.contains(".solid") && help_str.contains("solid.toml"),
        "solid pkg --help must mention both .solid and solid.toml:\n{help_str}"
    );

    // 2.8: `solid keygen --out .solid-signing.key` creates mode-0600 key without leaking seed to stdout
    let key_file = dir.join(".solid-signing.key");
    let kg_out = Command::new(&bin)
        .args(["keygen", "--out"])
        .arg(&key_file)
        .output()
        .unwrap();
    assert!(
        kg_out.status.success(),
        "solid keygen --out failed: {}",
        String::from_utf8_lossy(&kg_out.stderr)
    );
    let kg_stdout = String::from_utf8_lossy(&kg_out.stdout);
    assert!(kg_stdout.contains("public_key = \"ed25519:"));
    assert!(
        !kg_stdout.contains("signing_key_hex"),
        "solid keygen --out must not print private seed to stdout:\n{kg_stdout}"
    );
    let pub_key = kg_stdout
        .lines()
        .find_map(|l| l.strip_prefix("public_key = \"")?.strip_suffix('"'))
        .expect("extract public_key")
        .to_string();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "signing key file must have 0600 permissions");
    }

    // Build portable and precompiled `.solid` files
    let src = r#"export async function handleRequest(): Promise<string> { return "jit-aot-ok\n"; }"#;
    let src_file = dir.join("main.ts");
    std::fs::write(&src_file, src).unwrap();
    let portable_solid = dir.join("portable.solid");
    let precompiled_solid = dir.join("precompiled.solid");
    let comp = compile_snippet_to_component(Language::TypeScript, src, "jit-aot").unwrap();
    let art_portable = SolidArtifact::build_from_bytes(&comp, "jit-aot", None, None).unwrap();
    std::fs::write(&portable_solid, art_portable.to_bytes().unwrap()).unwrap();

    // `solid build <portable.solid> --precompile` embeds `.cwasm`
    let build_pre = Command::new(&bin)
        .args(["build"])
        .arg(&portable_solid)
        .args(["--precompile", "-o"])
        .arg(&precompiled_solid)
        .output()
        .unwrap();
    assert!(
        build_pre.status.success(),
        "solid build --precompile failed: {}",
        String::from_utf8_lossy(&build_pre.stderr)
    );

    // 2.6: `solid inspect` shows AOT status for portable vs precompiled `.solid` (human + JSON)
    let ins_p = Command::new(&bin).args(["inspect"]).arg(&portable_solid).output().unwrap();
    assert!(ins_p.status.success());
    let ins_p_str = String::from_utf8_lossy(&ins_p.stdout);
    assert!(ins_p_str.contains("Precompiled (.cwasm): false"), "{ins_p_str}");
    assert!(ins_p_str.contains("AOT Status: portable Wasm"), "{ins_p_str}");

    let ins_p_json: serde_json::Value = serde_json::from_slice(
        &Command::new(&bin)
            .args(["inspect", "--json"])
            .arg(&portable_solid)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(ins_p_json["precompiled_cwasm"], false);
    assert_eq!(ins_p_json["aot_status"], "portable-jit");

    let ins_a = Command::new(&bin).args(["inspect"]).arg(&precompiled_solid).output().unwrap();
    assert!(ins_a.status.success());
    let ins_a_str = String::from_utf8_lossy(&ins_a.stdout);
    assert!(ins_a_str.contains("Precompiled (.cwasm): true"), "{ins_a_str}");
    assert!(ins_a_str.contains("AOT Status: precompiled (.cwasm"), "{ins_a_str}");

    let ins_a_json: serde_json::Value = serde_json::from_slice(
        &Command::new(&bin)
            .args(["inspect", "--json"])
            .arg(&precompiled_solid)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(ins_a_json["precompiled_cwasm"], true);
    assert_eq!(ins_a_json["aot_status"], "precompiled");

    // Helper to capture stderr startup line while verifying HTTP 200
    async fn run_and_capture_startup(child: Child, port: u16) -> String {
        let mut guard = ChildGuard(child);
        let resp = wait_http_ready(&mut guard.0, port).await;
        assert!(resp.contains("200") && resp.contains("jit-aot-ok"), "{resp}");
        let _ = guard.0.kill();
        let _ = guard.0.wait();
        let mut out = String::new();
        let mut err = String::new();
        if let Some(mut s) = guard.0.stdout.take() {
            use std::io::Read;
            let _ = s.read_to_string(&mut out);
        }
        if let Some(mut s) = guard.0.stderr.take() {
            use std::io::Read;
            let _ = s.read_to_string(&mut err);
        }
        format!("{out}\n{err}")
    }

    // Portable `.solid` -> `solid run` logs `(jit)`
    {
        let port = free_port();
        let child = Command::new(&bin)
            .args(["run"])
            .arg(&portable_solid)
            .args(["--bind", &format!("127.0.0.1:{port}")])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let logs = run_and_capture_startup(child, port).await;
        assert!(logs.contains("(jit)"), "expected (jit) for portable .solid, got:\n{logs}");
    }

    // Precompiled `.solid` -> `solid run` logs `(precompiled .cwasm)`
    {
        let port = free_port();
        let child = Command::new(&bin)
            .args(["run"])
            .arg(&precompiled_solid)
            .args(["--bind", &format!("127.0.0.1:{port}")])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let logs = run_and_capture_startup(child, port).await;
        assert!(
            logs.contains("(precompiled .cwasm)"),
            "expected (precompiled .cwasm) for --precompile .solid, got:\n{logs}"
        );
    }

    // Packaged exe via `--sign-key-file` -> logs `(precompiled .cwasm)` with `SOLID_TRUSTED_KEY`
    let pkg_exe = dir.join("jit-aot-exe");
    let pkg_out = Command::new(&bin)
        .args(["pkg"])
        .arg(&portable_solid)
        .args(["--stub"])
        .arg(&bin)
        .args(["-o"])
        .arg(&pkg_exe)
        .args(["--sign-key-file"])
        .arg(&key_file)
        .output()
        .unwrap();
    assert!(
        pkg_out.status.success(),
        "solid pkg --sign-key-file failed: {}",
        String::from_utf8_lossy(&pkg_out.stderr)
    );
    {
        let port = free_port();
        let child = Command::new(&pkg_exe)
            .env("PORT", port.to_string())
            .env("HOST", "127.0.0.1")
            .env("SOLID_HTTP_BIND", format!("127.0.0.1:{port}"))
            .env("SOLID_TRUSTED_KEY", &pub_key)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let logs = run_and_capture_startup(child, port).await;
        assert!(
            logs.contains("(precompiled .cwasm)"),
            "expected (precompiled .cwasm) for packaged exe, got:\n{logs}"
        );
    }

    // 2.8: Quickstart `.gitignore` covers `.solid-signing.key`
    let ts_gitignore = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/quickstart/typescript/.gitignore");
    let gi_text = std::fs::read_to_string(&ts_gitignore).expect("quickstart .gitignore missing");
    assert!(gi_text.contains(".solid-signing.key"));

    let _ = std::fs::remove_dir_all(&dir);
}
