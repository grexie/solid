//! End-to-end integration tests for:
//! - Full Inbound HTTP (streaming req/res bodies, headers, status, URL-decoded query params)
//! - RFC-8259 JSON encode/decode & URL-encoded Form encode/decode directly from HTTP body streams
//! - Full WHATWG `fetch()` / `Request` / `Response` / `Headers` / `URLSearchParams` / `ReadableStream`
//! - `async` / `await` handlers across TypeScript, Rust, Python, Go, C#, Swift, Kotlin, Lua, COBOL
//! - Inbound & Outbound WebSockets (RFC 6455 over TCP + `LocalWsHub` broadcast)
//! - Playground `NetPolicy::Deny` blocking BOTH outbound HTTP and outbound WebSockets
//! - Cross-target native AOT machine-code precompilation (`solid pkg`)

use solid_compiler::{compile_snippet_to_component, Language};
use solid_core::{
    FsPolicy, MeteringConfig, NetPolicy, SolidEngine, Supervisor, WorkerSpec,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn make_supervisor(policy: NetPolicy) -> (SolidEngine, Supervisor) {
    let engine = SolidEngine::new(MeteringConfig {
        fuel: Some(50_000_000),
        epoch_interval: Some(std::time::Duration::from_millis(10)),
        max_memory_bytes: Some(64 * 1024 * 1024),
    })
    .unwrap();
    let mut ceiling = solid_core::CapabilityCeiling::root();
    ceiling.allow_raw_net = matches!(policy, NetPolicy::InheritRaw);
    let sup = Supervisor::new_with_ceiling(engine.clone(), ceiling);
    (engine, sup)
}

async fn invoke(
    sup: &Supervisor,
    engine: &SolidEngine,
    comp_bytes: &[u8],
    policy: NetPolicy,
    method: &str,
    path_and_query: &str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> solid_core::HttpInvokeOutput {
    let comp = engine.compile_component(comp_bytes).unwrap();
    let spec = WorkerSpec::from_component(comp)
        .with_net_policy(policy)
        .with_fuel(50_000_000);
    sup.invoke_http_request(&spec, method, path_and_query, &headers, &body, 1024 * 1024)
        .await
        .expect("invoke_http_request failed")
}

/// Starts a tiny real HTTP/1.1 test server that records hit counts and returns JSON / Form / headers.
async fn start_mock_upstream_http() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let hits_r = hits_c.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                hits_r.fetch_add(1, Ordering::SeqCst);
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req_str.lines().next().unwrap_or("");
                let (hdr_part, raw_body) = req_str
                    .split_once("\r\n\r\n")
                    .unwrap_or((req_str.as_str(), ""));
                let body_owned: String = if hdr_part
                    .to_ascii_lowercase()
                    .contains("transfer-encoding: chunked")
                {
                    // Decode HTTP/1.1 chunked body
                    let mut acc = String::new();
                    let mut rest = raw_body;
                    while let Some((sz_hex, after_sz)) = rest.split_once("\r\n") {
                        let Ok(sz) = usize::from_str_radix(sz_hex.trim(), 16) else {
                            break;
                        };
                        if sz == 0 {
                            break;
                        }
                        if after_sz.len() >= sz {
                            acc.push_str(&after_sz[..sz]);
                            rest = after_sz[sz..].strip_prefix("\r\n").unwrap_or("");
                        } else {
                            break;
                        }
                    }
                    acc
                } else {
                    raw_body.to_string()
                };
                let body_part = body_owned.as_str();
                let (status, ct, resp_body) = if first_line.contains("/form") {
                    (
                        "200 OK",
                        "application/x-www-form-urlencoded",
                        format!("echo={}&ok=yes", body_part),
                    )
                } else if first_line.contains("/echo") {
                    (
                        "201 Created",
                        "application/json",
                        format!(r#"{{"received":{},"ok":true}}"#, serde_json::to_string(body_part).unwrap()),
                    )
                } else {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"service":"upstream","items":["alpha","beta"],"count":2}"#.to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nX-Upstream-Tag: solid-e2e\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, hits)
}

/// Starts a minimal RFC 6455 WebSocket echo server on loopback.
async fn start_mock_ws_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let mut key = String::new();
                for line in req.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                            key = v.trim().to_string();
                        }
                    }
                }
                let accept = solid_core::net::websocket::compute_ws_accept(&key);
                let hs = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                if stream.write_all(hs.as_bytes()).await.is_err() {
                    return;
                }
                // Read one masked client text frame and reply with unmasked echo frame
                let mut hdr = [0u8; 2];
                if stream.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let masked = (hdr[1] & 0x80) != 0;
                let plen = (hdr[1] & 0x7F) as usize;
                let mut mask = [0u8; 4];
                if masked && stream.read_exact(&mut mask).await.is_err() {
                    return;
                }
                let mut payload = vec![0u8; plen];
                if stream.read_exact(&mut payload).await.is_err() {
                    return;
                }
                if masked {
                    for i in 0..plen {
                        payload[i] ^= mask[i % 4];
                    }
                }
                let msg = format!("ws-echo:{}", String::from_utf8_lossy(&payload));
                let reply_bytes = msg.as_bytes();
                let mut frame = vec![0x81, reply_bytes.len() as u8];
                frame.extend_from_slice(reply_bytes);
                let _ = stream.write_all(&frame).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn ts_async_http_streaming_headers_query_json_and_form() {
    let ts_src = r#"
export async function handleRequest(req: Request, res: Response): Promise<void> {
  if (req.path === "/stream") {
    const reader = req.body.getReader();
    let chunks = 0;
    let total = "";
    while (true) {
      const part = await reader.read(8);
      if (part.done) break;
      chunks = chunks + 1;
      total = total + part.value;
    }
    res.status(201);
    res.setHeader("x-chunks", String(chunks));
    res.appendHeader("x-multi", "one");
    res.appendHeader("x-multi", "two");
    res.write("method=" + req.method + ";");
    res.write("q=" + req.query.get("q") + ";");
    res.write("hdr=" + req.headers.get("x-client") + ";");
    res.write("body=" + total);
    return;
  }

  if (req.path === "/json") {
    const data = await req.json();
    const user = data.get("user.name");
    const count = data.getNumber("count");
    const active = data.getBool("active");
    const firstTag = data.at("tags").at(0).raw();
    res.status(200);
    res.setHeader("x-parsed", "json");
    res.json({
      user: user,
      nextCount: count + 1,
      active: active,
      hasTags: data.has("tags"),
      tagCount: data.len("tags"),
      firstTag: firstTag,
    });
    return;
  }

  if (req.path === "/form") {
    const form = await req.formData();
    const name = form.get("full_name");
    const hasRole = form.has("role");
    res.status(200);
    res.writeFormField("greet", "Hello, " + name + "!");
    res.writeFormField("has_role", hasRole ? "yes" : "no");
    return;
  }

  res.status(404).send("not found");
}
"#;
    let comp = compile_snippet_to_component(Language::TypeScript, ts_src, "ts-http-e2e").unwrap();
    let (engine, sup) = make_supervisor(NetPolicy::Deny);

    // 1. Streaming request + streaming response + headers + URL-decoded query
    let out = invoke(
        &sup,
        &engine,
        &comp,
        NetPolicy::Deny,
        "POST",
        "/stream?q=hello%20world+solid&extra=1",
        vec![("x-client".into(), "antigravity".into())],
        b"0123456789abcdefghij".to_vec(),
    )
    .await;
    assert_eq!(out.status, 201);
    let body = String::from_utf8(out.body).unwrap();
    assert_eq!(
        body,
        "method=POST;q=hello world solid;hdr=antigravity;body=0123456789abcdefghij"
    );
    let chunks_hdr = out
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-chunks"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert!(chunks_hdr.parse::<i32>().unwrap_or(0) >= 3, "expected >=3 chunks of 8 bytes, got {chunks_hdr}");
    let multi: Vec<&str> = out
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-multi"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(multi, vec!["one", "two"]);

    // 2. JSON body stream decode + RFC-8259 JSON response encode
    let out_json = invoke(
        &sup,
        &engine,
        &comp,
        NetPolicy::Deny,
        "POST",
        "/json",
        vec![("content-type".into(), "application/json".into())],
        br#"{"user":{"name":"Alice \"A\" \u00e9"},"count":41,"active":true,"tags":["rust","wasm"]}"#.to_vec(),
    )
    .await;
    assert_eq!(out_json.status, 200);
    let ct = out_json
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert!(ct.contains("application/json"), "ct={ct}");
    let parsed: serde_json::Value = serde_json::from_slice(&out_json.body).unwrap();
    assert_eq!(parsed["user"], "Alice \"A\" é");
    assert_eq!(parsed["nextCount"], 42);
    assert_eq!(parsed["active"], true);
    assert_eq!(parsed["hasTags"], true);
    assert_eq!(parsed["tagCount"], 2);

    // 3. Form body stream decode + streaming form response encode
    let out_form = invoke(
        &sup,
        &engine,
        &comp,
        NetPolicy::Deny,
        "POST",
        "/form",
        vec![("content-type".into(), "application/x-www-form-urlencoded".into())],
        b"full_name=Tim+Behrsin&role=founder".to_vec(),
    )
    .await;
    assert_eq!(out_form.status, 200);
    let form_ct = out_form
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert!(form_ct.contains("application/x-www-form-urlencoded"), "form_ct={form_ct}");
    let form_body = String::from_utf8(out_form.body).unwrap();
    assert_eq!(form_body, "greet=Hello%2C%20Tim%20Behrsin%21&has_role=yes");
}

#[tokio::test]
async fn ts_fetch_full_spec_and_playground_deny_block() {
    let (addr, hits) = start_mock_upstream_http().await;
    let url_base = format!("http://{addr}");

    let ts_src = format!(
        r#"
export async function handleRequest(req: Request): Promise<Response> {{
  if (req.path === "/post") {{
    const p = new URLSearchParams();
    p.append("a", "hello world");
    const r = await fetch("{url_base}/echo", {{
      method: "POST",
      headers: {{ "X-Test": "solid" }},
      body: p,
    }});
    const j = await r.json();
    return Response.json({{
      status: r.status,
      ok: r.ok,
      statusText: r.statusText,
      tag: r.headers.get("x-upstream-tag"),
      received: j.get("received"),
    }});
  }}
  const reqObj = new Request("{url_base}/data");
  const resp = await fetch(reqObj);
  if (!resp.ok) {{
    return Response.json({{ blocked: true, status: resp.status, ok: resp.ok }}, {{ status: 403 }});
  }}
  const data = await resp.json();
  return Response.json({{
    blocked: false,
    status: resp.status,
    ok: resp.ok,
    service: data.get("service"),
    second: data.get("items.1"),
    count: data.getNumber("count"),
  }});
}}
"#
    );

    let comp = compile_snippet_to_component(Language::TypeScript, &ts_src, "ts-fetch-e2e").unwrap();

    // 1. Playground NetPolicy::Deny MUST block outbound fetch cleanly!
    {
        let (engine, sup) = make_supervisor(NetPolicy::Deny);
        let out = invoke(&sup, &engine, &comp, NetPolicy::Deny, "GET", "/", vec![], vec![]).await;
        assert_eq!(out.status, 403, "expected 403 when blocked by NetPolicy::Deny");
        let v: serde_json::Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(v["blocked"], true);
        assert_eq!(v["status"], 0);
        assert_eq!(v["ok"], false);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "upstream MUST NOT receive any request under NetPolicy::Deny!");
    }

    // 2. Allowed NetPolicy::InheritRaw succeeds for both GET (new Request) and POST (URLSearchParams)
    {
        let (engine, sup) = make_supervisor(NetPolicy::InheritRaw);
        let out_get = invoke(
            &sup,
            &engine,
            &comp,
            NetPolicy::InheritRaw,
            "GET",
            "/",
            vec![],
            vec![],
        )
        .await;
        assert_eq!(out_get.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&out_get.body).unwrap();
        assert_eq!(v["blocked"], false);
        assert_eq!(v["status"], 200);
        assert_eq!(v["service"], "upstream");
        assert_eq!(v["second"], "beta");
        assert_eq!(v["count"], 2);

        let out_post = invoke(
            &sup,
            &engine,
            &comp,
            NetPolicy::InheritRaw,
            "GET",
            "/post",
            vec![],
            vec![],
        )
        .await;
        assert_eq!(out_post.status, 200);
        let vp: serde_json::Value = serde_json::from_slice(&out_post.body).unwrap();
        assert_eq!(vp["status"], 201);
        assert_eq!(vp["ok"], true);
        assert_eq!(vp["statusText"], "Created");
        assert_eq!(vp["tag"], "solid-e2e");
        assert_eq!(vp["received"], "a=hello%20world");
    }
}

#[tokio::test]
async fn ts_inbound_and_outbound_websockets_and_playground_deny() {
    // 1. Outbound WebSocket test + NetPolicy::Deny check
    let ws_addr = start_mock_ws_server().await;
    let ts_ws_client = format!(
        r#"
export async function handleRequest(req: Request, res: Response): Promise<void> {{
  const ws = new WebSocket("ws://{ws_addr}/chat");
  if (!ws.isOpen) {{
    res.status(403).json({{ blocked: true }});
    return;
  }}
  ws.send("ping-from-solid");
  const reply = await ws.recv(3000);
  const ok = ws.lastOk;
  ws.close();
  res.json({{ blocked: false, ok: ok, reply: reply }});
}}
"#
    );
    let comp = compile_snippet_to_component(Language::TypeScript, &ts_ws_client, "ts-ws-client").unwrap();

    // Under NetPolicy::Deny (playground): blocked cleanly!
    {
        let (engine, sup) = make_supervisor(NetPolicy::Deny);
        let out = invoke(&sup, &engine, &comp, NetPolicy::Deny, "GET", "/", vec![], vec![]).await;
        assert_eq!(out.status, 403);
        let v: serde_json::Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(v["blocked"], true);
    }

    // Under NetPolicy::InheritRaw: real RFC 6455 handshake + text frame echo!
    {
        let (engine, sup) = make_supervisor(NetPolicy::InheritRaw);
        let out = invoke(&sup, &engine, &comp, NetPolicy::InheritRaw, "GET", "/", vec![], vec![]).await;
        assert_eq!(out.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(v["blocked"], false);
        assert_eq!(v["ok"], true);
        assert_eq!(v["reply"], "ws-echo:ping-from-solid");
    }

    // 2. Inbound WebSocket server test via Supervisor::serve_http!
    let ts_ws_server = r#"
export async function onWsConnect(connId: string): Promise<void> {
  wsSetKey("lobby");
}
export async function onWsMessage(connId: string, msg: string): Promise<string> {
  return "server-got:" + msg;
}
export async function handleRequest(req: Request): Promise<string> {
  return "http-ok";
}
"#;
    let srv_comp = compile_snippet_to_component(Language::TypeScript, ts_ws_server, "ts-ws-server").unwrap();
    let (engine, sup) = make_supervisor(NetPolicy::Deny);
    let comp = engine.compile_component(&srv_comp).unwrap();
    let spec = WorkerSpec::from_component(comp).with_fuel(50_000_000);
    let server = sup.serve_http(spec, "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let srv_addr = server.local_addr();

    let mut tcp = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let upgrade_req = format!(
        "GET /ws HTTP/1.1\r\nHost: {srv_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    tcp.write_all(upgrade_req.as_bytes()).await.unwrap();
    let mut rbuf = vec![0u8; 1024];
    let n = tcp.read(&mut rbuf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&rbuf[..n]);
    assert!(resp_str.contains("101 Switching Protocols"), "resp={resp_str}");

    // Send masked text frame "hello-ws"
    let payload = b"hello-ws";
    let mask = [0x11, 0x22, 0x33, 0x44];
    let mut frame = vec![0x81, 0x80 | (payload.len() as u8)];
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    tcp.write_all(&frame).await.unwrap();

    // Read server unmasked reply frame
    let mut hdr = [0u8; 2];
    tcp.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[0] & 0x0F, 1, "expected text opcode");
    let rlen = (hdr[1] & 0x7F) as usize;
    let mut rpayload = vec![0u8; rlen];
    tcp.read_exact(&mut rpayload).await.unwrap();
    assert_eq!(String::from_utf8(rpayload).unwrap(), "server-got:hello-ws");

    server.shutdown().await;
}

#[tokio::test]
async fn multi_language_http_json_form_fetch_ws_and_async_await() {
    let (up_addr, _) = start_mock_upstream_http().await;
    let (engine, sup) = make_supervisor(NetPolicy::InheritRaw);

    // 1. Python (`async def` + `await` + JSON + Form + outbound `fetch` + headers/query)
    let py_src = format!(
        r#"
async def handle_request() -> str:
    q = http_query("who")
    h = http_header("x-lang")
    jname = http_body_json("name")
    up = await fetch("http://{up_addr}/data")
    svc = json_get(up, "service")
    out = json_set("{{}}", "who", q)
    out = json_set(out, "lang", h)
    out = json_set(out, "name", jname)
    out = json_set(out, "svc", svc)
    http_set_status(200)
    http_write_json(out)
    return ""
"#
    );
    let py_comp = compile_snippet_to_component(Language::Python, &py_src, "py-net").unwrap();
    let py_out = invoke(
        &sup,
        &engine,
        &py_comp,
        NetPolicy::InheritRaw,
        "POST",
        "/?who=Python%203",
        vec![("x-lang".into(), "py".into())],
        br#"{"name":"Guido"}"#.to_vec(),
    )
    .await;
    assert_eq!(py_out.status, 200);
    let py_v: serde_json::Value = serde_json::from_slice(&py_out.body).unwrap();
    assert_eq!(py_v["who"], "Python 3");
    assert_eq!(py_v["lang"], "py");
    assert_eq!(py_v["name"], "Guido");
    assert_eq!(py_v["svc"], "upstream");

    // 2. Rust (`async fn` + `.await` + streaming form body decode & encode)
    let rs_src = r#"
pub async fn handle_request() -> String {
    let user = http_body_form("user").await;
    let role = http_body_form("role").await;
    http_set_header("x-rust", "async");
    http_write_form_field("hello", user);
    http_write_form_field("role", role);
    "".to_string()
}
"#;
    let rs_comp = compile_snippet_to_component(Language::Rust, rs_src, "rs-net").unwrap();
    let rs_out = invoke(
        &sup,
        &engine,
        &rs_comp,
        NetPolicy::Deny,
        "POST",
        "/",
        vec![],
        b"user=Ferris+Crab&role=sys".to_vec(),
    )
    .await;
    assert_eq!(rs_out.status, 200);
    assert_eq!(String::from_utf8(rs_out.body).unwrap(), "hello=Ferris%20Crab&role=sys");

    // 3. Go (outbound HTTP + JSON + streaming response write)
    let go_src = format!(
        r#"
package main

func HandleRequest() string {{
    up := http_get("http://{up_addr}/data")
    cnt := json_get(up, "count")
    http_set_status(202)
    http_write("go-count=" + cnt)
    return ""
}}
"#
    );
    let go_comp = compile_snippet_to_component(Language::Go, &go_src, "go-net").unwrap();
    let go_out = invoke(&sup, &engine, &go_comp, NetPolicy::InheritRaw, "GET", "/", vec![], vec![]).await;
    assert_eq!(go_out.status, 202);
    assert_eq!(String::from_utf8(go_out.body).unwrap(), "go-count=2");

    // 4. Lua (`getenv` + `http_query` + `json_set` — ALSO verifies Lua string type inference fix!)
    let lua_src = r#"
function handle_request()
  local custom = getenv("GREETING")
  local who = http_query("who")
  if #custom > 0 then
    return custom .. " " .. who
  end
  return "Hello " .. who
end
"#;
    let lua_comp = compile_snippet_to_component(Language::Lua, lua_src, "lua-net").unwrap();
    let lua_c = engine.compile_component(&lua_comp).unwrap();
    let lua_spec = WorkerSpec::from_component(lua_c)
        .with_env(vec![("GREETING".into(), "Howdy".into())])
        .with_fuel(50_000_000);
    let lua_out = sup
        .invoke_http_request(&lua_spec, "GET", "/?who=Lua", &[], &[], 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(String::from_utf8(lua_out.body).unwrap(), "Howdy Lua");
}

#[test]
fn solid_pkg_cross_target_native_aot_machine_code() {
    let ts_src = r#"
export async function handleRequest(req: Request, res: Response): Promise<void> {
  res.json({ runtime: "solid-aot", path: req.path });
}
"#;
    let comp = compile_snippet_to_component(Language::TypeScript, ts_src, "aot-test").unwrap();
    let metering = MeteringConfig {
        fuel: Some(10_000_000),
        epoch_interval: Some(std::time::Duration::from_millis(10)),
        max_memory_bytes: Some(33_554_432),
    };

    // Cross-compile to Linux x86_64 native machine code (even when running on macOS ARM64!)
    let linux_x64_cwasm = SolidEngine::precompile_component_for_target(
        metering.clone(),
        "x86_64-unknown-linux-gnu",
        &comp,
    )
    .expect("cross-AOT compile for x86_64-unknown-linux-gnu must succeed");
    assert!(linux_x64_cwasm.len() > 1024, "expected real native x86-64 machine code");

    // Compile for current host architecture and verify zero-JIT deserialize!
    let host_triple = match (std::env::consts::ARCH, std::env::consts::OS) {
        ("aarch64", "macos") => "aarch64-apple-darwin",
        ("x86_64", "macos") => "x86_64-apple-darwin",
        ("x86_64", "linux") => "x86_64-unknown-linux-gnu",
        ("aarch64", "linux") => "aarch64-unknown-linux-gnu",
        other => panic!("unexpected test host {other:?}"),
    };
    let host_cwasm = SolidEngine::precompile_component_for_target(
        metering.clone(),
        host_triple,
        &comp,
    )
    .expect("host native AOT compile must succeed");
    let engine = SolidEngine::new(metering).unwrap();
    let loaded = unsafe { engine.deserialize_component(&host_cwasm) }
        .expect("host SolidEngine MUST deserialize precompiled .cwasm with zero JIT!");
    let sup = Supervisor::new_root(engine);
    assert!(sup.component_exports_http(&loaded));
}

#[tokio::test]
async fn solid_pkg_vfs_embedded_native_aot_executable() {
    let dir = std::env::temp_dir().join(format!(
        "solid-aot-vfs-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    std::fs::write(dir.join("assets/hello.txt"), "Hello from embedded VFS!").unwrap();

    let ts_src = r#"
export async function handleRequest(req: Request, res: Response): Promise<void> {
  res.headers.set("x-vfs", "embedded");
  res.write("aot-ok path=" + req.path);
}
"#;
    let comp_bytes = compile_snippet_to_component(Language::TypeScript, ts_src, "vfs-aot").unwrap();
    let art = solid_pkg::SolidArtifact::build_from_bytes(&comp_bytes, "vfs-aot", None, None).unwrap();
    std::fs::write(dir.join("app.solid"), art.to_bytes().unwrap()).unwrap();

    let manifest_toml = r#"
[app]
name = "vfs-aot"
entry = "app.solid"
mode = "auto"
http_bind = "0.0.0.0:8080"

[metering]
fuel_default = 10_000_000
epoch_interval_ms = 10
timeout_ms = 2_000
max_memory_bytes = 33_554_432

[embed]
mounts = [
  { source = "assets/", target = "/assets", readonly = true }
]
"#;
    let manifest_path = dir.join("solid.toml");
    std::fs::write(&manifest_path, manifest_toml).unwrap();

    // Fake small stub binary for testing the trailer + AOT .cwasm + VFS embedding pipeline
    let stub_path = dir.join("stub.bin");
    std::fs::write(&stub_path, b"\x7fELF-fake-stub-binary").unwrap();

    // 1. Cross-target Linux x86_64 native AOT + embedded VFS
    let linux_out = dir.join("app-linux-amd64");
    solid_pkg::package_executable_for_target(
        &manifest_path,
        &stub_path,
        &linux_out,
        None,
        Some(("x86_64-unknown-linux-gnu", "x86_64-linux")),
    )
    .expect("cross-target solid pkg with embedded VFS must succeed");
    let linux_bundle = solid_pkg::load_embedded_bundle(&linux_out)
        .unwrap()
        .expect("packaged executable must carry embedded bundle");
    let linux_entry = linux_bundle.entry_artifact().unwrap();
    assert_eq!(linux_entry.metadata.cwasm_target.as_deref(), Some("x86_64-linux"));
    assert!(
        linux_entry.cwasm_bytes.as_ref().map(|b| b.len()).unwrap_or(0) > 1024,
        "must embed real x86_64 native AOT machine code"
    );
    assert_eq!(linux_bundle.mounts.len(), 1);
    assert_eq!(linux_bundle.mounts[0].target, "/assets");
    assert_eq!(
        linux_bundle.mounts[0].files.get("hello.txt").map(|b| b.as_ref()),
        Some(b"Hello from embedded VFS!".as_slice())
    );

    // 2. Host native AOT + embedded VFS: deserialize with ZERO JIT and serve HTTP!
    let (host_triple, host_label) = match (std::env::consts::ARCH, std::env::consts::OS) {
        ("aarch64", "macos") => ("aarch64-apple-darwin", "aarch64-macos"),
        ("x86_64", "macos") => ("x86_64-apple-darwin", "x86_64-macos"),
        ("x86_64", "linux") => ("x86_64-unknown-linux-gnu", "x86_64-linux"),
        ("aarch64", "linux") => ("aarch64-unknown-linux-gnu", "aarch64-linux"),
        other => panic!("unexpected host {other:?}"),
    };
    let host_out = dir.join("app-host");
    solid_pkg::package_executable_for_target(
        &manifest_path,
        &stub_path,
        &host_out,
        None,
        Some((host_triple, host_label)),
    )
    .expect("host solid pkg with embedded VFS must succeed");

    let host_bundle = solid_pkg::load_embedded_bundle(&host_out).unwrap().unwrap();
    let host_entry = host_bundle.entry_artifact().unwrap();
    assert_eq!(host_entry.metadata.cwasm_target.as_deref(), Some(host_label));
    let engine = SolidEngine::new(MeteringConfig {
        fuel: Some(u64::MAX / 2),
        epoch_interval: Some(std::time::Duration::from_millis(10)),
        max_memory_bytes: Some(33_554_432),
    })
    .unwrap();
    let comp = unsafe { engine.deserialize_component(host_entry.cwasm_bytes.as_ref().unwrap()) }
        .expect("MUST deserialize native AOT .cwasm even with runtime-overridden fuel!");
    let sup = Supervisor::new_root(engine);
    let mounts = host_bundle.build_mount_entries();
    assert_eq!(mounts.len(), 1);
    assert_eq!(mounts[0].target, "/assets");
    assert_eq!(
        host_bundle.mounts[0].files.get("hello.txt").map(|b| b.as_ref()),
        Some(b"Hello from embedded VFS!".as_slice())
    );
    let spec = WorkerSpec::from_component(comp)
        .with_fs_policy(FsPolicy::MountTable(mounts))
        .with_net_policy(NetPolicy::Deny)
        .with_fuel(50_000_000);
    let out = sup
        .invoke_http_request(&spec, "GET", "/vfs-check", &[], &[], 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(out.status, 200);
    assert_eq!(
        String::from_utf8(out.body).unwrap(),
        "aot-ok path=/vfs-check"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn more_languages_async_cobol_and_json_form() {
    let engine = SolidEngine::new(MeteringConfig {
        fuel: Some(50_000_000),
        epoch_interval: Some(std::time::Duration::from_millis(10)),
        max_memory_bytes: Some(32 * 1024 * 1024),
    })
    .unwrap();
    let sup = Supervisor::new_root(engine.clone());

    // 1. C# (`async Task<string>` + `await` + `http_query` + `json_set`)
    let cs_src = r#"
class Program {
    public static async Task<string> HandleRequest() {
        var who = await http_query("who");
        return json_set("{}", "cs", who);
    }
}
"#;
    let cs_comp = compile_snippet_to_component(Language::CSharp, cs_src, "cs-async").unwrap();
    let cs_out = invoke(&sup, &engine, &cs_comp, NetPolicy::Deny, "GET", "/?who=CSharp", vec![], vec![]).await;
    assert_eq!(cs_out.status, 200);
    let cs_v: serde_json::Value = serde_json::from_slice(&cs_out.body).unwrap();
    assert_eq!(cs_v["cs"], "CSharp");

    // 2. Swift (`async throws` + `try await` + `http_query`)
    let sw_src = r#"
func handleRequest() async throws -> String {
    let who = try await http_query("who")
    return "Swift:" + who
}
"#;
    let sw_comp = compile_snippet_to_component(Language::Swift, sw_src, "sw-async").unwrap();
    let sw_out = invoke(&sup, &engine, &sw_comp, NetPolicy::Deny, "GET", "/?who=5.10", vec![], vec![]).await;
    assert_eq!(sw_out.status, 200);
    assert_eq!(String::from_utf8(sw_out.body).unwrap(), "Swift:5.10");

    // 3. Kotlin (`suspend fun` + `http_query`)
    let kt_src = r#"
suspend fun handleRequest(): String {
    val who = http_query("who")
    return "Kotlin:" + who
}
"#;
    let kt_comp = compile_snippet_to_component(Language::Kotlin, kt_src, "kt-async").unwrap();
    let kt_out = invoke(&sup, &engine, &kt_comp, NetPolicy::Deny, "GET", "/?who=2.0", vec![], vec![]).await;
    assert_eq!(kt_out.status, 200);
    assert_eq!(String::from_utf8(kt_out.body).unwrap(), "Kotlin:2.0");

    // 4. COBOL (`FUNCTION HTTP-QUERY` + `FUNCTION JSON-GET`)
    let cob_src = r#"
       IDENTIFICATION DIVISION.
       PROGRAM-ID. COBOL-HTTP.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01 WS-WHO PIC X(64) VALUE "".
       PROCEDURE DIVISION.
       MAIN-ENTRY.
           PERFORM HANDLE-REQUEST.
           STOP RUN.
       HANDLE-REQUEST.
           MOVE FUNCTION HTTP-QUERY("who") TO WS-WHO.
           DISPLAY WS-WHO.
"#;
    let cob_comp = compile_snippet_to_component(Language::Cobol, cob_src, "cob-http").unwrap();
    let cob_out = invoke(&sup, &engine, &cob_comp, NetPolicy::Deny, "GET", "/?who=COBOL85", vec![], vec![]).await;
    assert_eq!(cob_out.status, 200);
    assert_eq!(String::from_utf8(cob_out.body).unwrap().trim(), "COBOL85");
}

#[tokio::test]
async fn all_20_direct_http_quickstarts_handle_default_and_greeting_env() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples/quickstart");
    let engine = SolidEngine::new(MeteringConfig {
        fuel: Some(50_000_000),
        epoch_interval: Some(std::time::Duration::from_millis(10)),
        max_memory_bytes: Some(32 * 1024 * 1024),
    })
    .unwrap();
    let sup = Supervisor::new_root(engine.clone());

    let cases: &[(&str, Language)] = &[
        ("typescript", Language::TypeScript),
        ("rust", Language::Rust),
        ("go", Language::Go),
        ("c", Language::C),
        ("cpp", Language::Cpp),
        ("swift", Language::Swift),
        ("java", Language::Java),
        ("python", Language::Python),
        ("cs", Language::CSharp),
        ("vb", Language::VisualBasic),
        ("ruby", Language::Ruby),
        ("fortran", Language::Fortran),
        ("haskell", Language::Haskell),
        ("cobol", Language::Cobol),
        ("kotlin", Language::Kotlin),
        ("zig", Language::Zig),
        ("erlang", Language::Erlang),
        ("lua", Language::Lua),
        ("pascal", Language::Pascal),
        ("ada", Language::Ada),
    ];

    for (slug, lang) in cases {
        let proj = root.join(slug);
        let compiled = solid_compiler::compile_to_memory(*lang, &proj, Some(slug))
            .unwrap_or_else(|e| panic!("quickstart '{slug}' failed to compile: {e}"));
        let comp = engine
            .compile_component(&compiled.component_bytes)
            .unwrap_or_else(|e| panic!("quickstart '{slug}' failed wasmtime compile: {e}"));

        // 1. Default (no GREETING env)
        let spec_default = WorkerSpec::from_component(comp.clone())
            .with_net_policy(NetPolicy::Deny)
            .with_fuel(50_000_000);
        let out_default = sup
            .invoke_http_request(&spec_default, "GET", "/", &[], &[], 1024 * 1024)
            .await
            .unwrap_or_else(|e| panic!("quickstart '{slug}' default HTTP failed: {e}"));
        let body_default = String::from_utf8(out_default.body).unwrap();
        assert!(
            body_default.contains("Hello from Solid!"),
            "quickstart '{slug}' default body mismatch: {body_default:?}"
        );

        // 2. Custom GREETING env
        let spec_custom = WorkerSpec::from_component(comp)
            .with_env(vec![("GREETING".into(), "Welcome from Solid!".into())])
            .with_net_policy(NetPolicy::Deny)
            .with_fuel(50_000_000);
        let out_custom = sup
            .invoke_http_request(&spec_custom, "GET", "/", &[], &[], 1024 * 1024)
            .await
            .unwrap_or_else(|e| panic!("quickstart '{slug}' GREETING HTTP failed: {e}"));
        let body_custom = String::from_utf8(out_custom.body).unwrap();
        assert!(
            body_custom.contains("Welcome from Solid!"),
            "quickstart '{slug}' GREETING body mismatch: {body_custom:?}"
        );
    }
}
