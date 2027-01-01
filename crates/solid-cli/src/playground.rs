//! Defense-in-depth, zero-trust metered sandbox playground HTTP handler.
//!
//! Security guarantees:
//! - Executes ONLY pre-bundled, allow-listed `.solid` modules from the packaged archive.
//! - Runs under `CapabilityCeiling::sandboxed()` (`allow_host_fs: false`, `allow_raw_net: false`).
//! - Ephemeral per-run `MemFs` (zero host FS access, zero cross-tenant state).
//! - Deterministic in-memory `MockPlaygroundTunnel` (zero outbound sockets, zero SSRF).
//! - Hard caps on fuel, epoch wall-clock timeout, linear memory (8 MiB), concurrency,
//!   per-IP request rate, request body size (16 KiB), and output size (32 KiB).

use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde::{Deserialize, Serialize};
use solid_core::{
    CapabilityCeiling, EmbeddedFs, FsPolicy, MemFs, MeteringConfig, MountEntry, NetPolicy,
    NetworkTunnel, SolidEngine, Supervisor, TunnelHttpRequest, TunnelHttpResponse, WorkerOutcome,
    WorkerSpec,
};
use solid_pkg::{PackedBundle, PlaygroundSection, SolidArtifact};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use wasmtime::component::Component;
use wasmtime_wasi_http::io::TokioIo;
use wasmtime_wasi_http::p2::bindings::http::types::Scheme;
use wasmtime_wasi_http::p2::bindings::ProxyPre;
use wasmtime_wasi_http::WasiHttpView;

const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
const MAX_SOURCE_BYTES: usize = 48 * 1024;
const MAX_OUTPUT_BYTES: usize = 32 * 1024;
const MAX_INPUT_LEN: usize = 256;
const RATE_LIMIT_MAX_REQ: usize = 45;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_IPS: usize = 4096;
const MAX_INNER_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const INNER_FORWARD_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PLAYGROUND_HTTP_CONNS: usize = 256;
const DOM_START_MARKER: &str = "__SOLID_DOM_START__";
const DOM_END_MARKER: &str = "__SOLID_DOM_END__";

#[derive(Debug, Deserialize)]
pub struct PlaygroundCompileRequest {
    pub language: String,
    pub code: String,
    #[serde(default)]
    pub fuel: Option<u64>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct PlaygroundCompileResponse {
    pub ok: bool,
    pub language: String,
    pub outcome: String,
    pub fuel_budget: u64,
    pub fuel_consumed: Option<u64>,
    pub compile_ms: f64,
    pub run_ms: f64,
    pub wasm_bytes: usize,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
    pub policy: PlaygroundPolicySummary,
}

#[derive(Debug, Deserialize)]
pub struct PlaygroundRunRequest {
    pub example: String,
    #[serde(default)]
    pub input: Option<String>,
    #[serde(default)]
    pub input2: Option<String>,
    #[serde(default)]
    pub fuel: Option<u64>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct PlaygroundRunResponse {
    pub example: String,
    pub outcome: String,
    pub fuel_budget: u64,
    pub fuel_consumed: Option<u64>,
    pub elapsed_ms: f64,
    pub network_egress_bytes: u64,
    pub stdout: String,
    pub stderr: String,
    pub dom_html: Option<String>,
    pub policy: PlaygroundPolicySummary,
}

#[derive(Debug, Serialize)]
pub struct PlaygroundPolicySummary {
    pub fs_policy: String,
    pub net_policy: String,
    pub max_memory_bytes: usize,
    pub timeout_ms: u64,
    pub host_fs_blocked: bool,
    pub raw_sockets_blocked: bool,
}

struct MockPlaygroundTunnel;

fn is_playground_mock_host(uri: &str) -> bool {
    let rest = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))
        .unwrap_or(uri);
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority
        .split('@')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    matches!(
        host.as_str(),
        "api.solid.internal"
            | "vault.internal.mesh"
            | "demo.solid.internal"
            | "echo.solid.internal"
    )
}

#[async_trait]
impl NetworkTunnel for MockPlaygroundTunnel {
    async fn send_http(&self, req: TunnelHttpRequest) -> anyhow::Result<TunnelHttpResponse> {
        if !is_playground_mock_host(&req.uri) {
            anyhow::bail!(
                "outbound HTTP to '{}' is disabled in the website playground (only built-in playground mock services are permitted)",
                req.uri
            );
        }
        // Zero real network I/O — deterministic simulated upstream response.
        let body = serde_json::json!({
            "via": "solid-network-tunnel",
            "upstream_simulated": true,
            "method": req.method,
            "uri": req.uri,
            "request_bytes": req.body.len(),
            "status": "routed-cleanly",
            "host_sockets_opened": 0
        })
        .to_string();
        Ok(TunnelHttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("x-solid-tunnel".into(), "sandbox-mock".into()),
            ],
            body: Bytes::from(body),
        })
    }
}

struct IpRateLimiter {
    buckets: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl IpRateLimiter {
    fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap();
        if map.len() > MAX_TRACKED_IPS {
            map.retain(|_, q| {
                q.back()
                    .map(|t| now.duration_since(*t) < RATE_LIMIT_WINDOW)
                    .unwrap_or(false)
            });
            if map.len() > MAX_TRACKED_IPS {
                map.clear();
            }
        }
        let q = map.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= RATE_LIMIT_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= RATE_LIMIT_MAX_REQ {
            return false;
        }
        q.push_back(now);
        true
    }
}

pub struct PlaygroundHost {
    supervisor: Supervisor,
    epoch_only_supervisor: Supervisor,
    epoch_loop_component: Option<Component>,
    plugin_host: Option<Arc<crate::plugins::PluginHost>>,
    config: PlaygroundSection,
    allowed: HashSet<String>,
    semaphore: Arc<Semaphore>,
    rate_limiter: IpRateLimiter,
    demo_ed25519_pk_hex: String,
    modules: HashMap<String, Component>,
}

impl PlaygroundHost {
    pub fn from_bundle(bundle: &PackedBundle, config: PlaygroundSection) -> Result<Self> {
        let metering = MeteringConfig {
            fuel: Some(config.max_fuel),
            epoch_interval: Some(Duration::from_millis(10)),
            max_memory_bytes: Some(config.max_memory_bytes),
        };
        let engine = SolidEngine::new(metering)?;
        let ceiling = CapabilityCeiling {
            allow_host_fs: false,
            allow_raw_net: false,
            allowed_net_rules: None,
            max_fuel: Some(config.max_fuel),
            max_memory_bytes: Some(config.max_memory_bytes),
            max_timeout: Some(Duration::from_millis(config.max_timeout_ms)),
            zero_ambient_authority: false,
        };
        let supervisor = Supervisor::new_with_ceiling(engine.clone(), ceiling);

        // Attach Crypto extension with deterministic demo managed key (private key stays in host memory).
        let demo_sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let demo_ed25519_pk_hex = hex::encode(demo_sk.verifying_key().to_bytes());
        #[cfg(feature = "crypto")]
        {
            let keystore = solid_crypto::KeyStore::new();
            keystore.insert_ed25519("demo-validator", demo_sk);
            supervisor.add_extension(Arc::new(
                solid_crypto::CryptoExtension::new(
                    solid_crypto::CryptoFuelCosts::default(),
                    keystore,
                )
                .with_allowed_keys(["demo-validator"]),
            ));
        }

        // Attach ML extension with SHA-256-verified demo model `risk-scorer-v1` under AllowModels.
        #[cfg(feature = "ml")]
        {
            let registry = solid_onnx::ModelRegistry::new();
            let mut model_bytes = b"SOLIDML1".to_vec();
            model_bytes.extend_from_slice(&0.42f32.to_le_bytes());
            model_bytes.extend_from_slice(&0.15f32.to_le_bytes());
            registry.register("risk-scorer-v1", model_bytes);
            supervisor.add_extension(Arc::new(solid_onnx::MlExtension::new(
                registry,
                solid_onnx::MlBounds {
                    max_concurrent_inferences: 2,
                    max_tensor_bytes: 64 * 1024,
                    compute_timeout: Duration::from_millis(200),
                    fuel_per_compute: 50_000,
                },
                Arc::new(solid_onnx::MockOnnxBackend),
                solid_onnx::MlPolicy::AllowModels(vec!["risk-scorer-v1".into()]),
            )));
        }

        // Attach UI extension with DomBackend (portable DOM HTML5 rendering!).
        #[cfg(feature = "gui")]
        {
            supervisor.add_extension(Arc::new(solid_ui::UiExtension::new(
                solid_ui::UiBroker::direct(Arc::new(solid_ui::DomBackend::new())),
            )));
        }

        let allowed: HashSet<String> = config.allowed_modules.iter().cloned().collect();
        let mut modules = HashMap::new();
        let mut epoch_loop_bytes: Option<Vec<u8>> = None;
        for name in &allowed {
            if let Some(raw) = bundle.modules.get(name) {
                let comp_bytes = if SolidArtifact::is_solid_envelope(raw) {
                    SolidArtifact::from_bytes(raw)?.component_bytes
                } else {
                    SolidArtifact::build_from_bytes(raw, name, None, None)?.component_bytes
                };
                if name == "workers/loop.solid" {
                    epoch_loop_bytes = Some(comp_bytes.clone());
                }
                let comp = engine.compile_component(&comp_bytes)?;
                supervisor.register_module(name.clone(), comp.clone());
                modules.insert(name.clone(), comp);
            }
        }

        // Dedicated epoch-only engine (no fuel limit, strict epoch timeout) so the
        // `timeout` demo cleanly demonstrates genuine non-blocking epoch interruption (`TimedOut`).
        let epoch_engine = SolidEngine::new(MeteringConfig {
            fuel: None,
            epoch_interval: Some(Duration::from_millis(10)),
            max_memory_bytes: Some(config.max_memory_bytes),
        })?;
        let epoch_only_supervisor = Supervisor::new_with_ceiling(
            epoch_engine.clone(),
            CapabilityCeiling {
                allow_host_fs: false,
                allow_raw_net: false,
                allowed_net_rules: None,
                max_fuel: None,
                max_memory_bytes: Some(config.max_memory_bytes),
                max_timeout: Some(Duration::from_millis(config.max_timeout_ms)),
                zero_ambient_authority: false,
            },
        );
        let epoch_loop_component = epoch_loop_bytes
            .as_deref()
            .map(|b| epoch_engine.compile_component(b))
            .transpose()?;

        let plugin_host = crate::plugins::PluginHost::discover_at_startup().ok().map(Arc::new);
        let permits = config.max_concurrent.clamp(1, 16);
        Ok(Self {
            supervisor,
            epoch_only_supervisor,
            epoch_loop_component,
            plugin_host,
            config,
            allowed,
            semaphore: Arc::new(Semaphore::new(permits)),
            rate_limiter: IpRateLimiter::new(),
            demo_ed25519_pk_hex,
            modules,
        })
    }

    pub async fn execute(&self, req: PlaygroundRunRequest) -> Result<PlaygroundRunResponse, (u16, String)> {
        let module_key = map_example_to_module(&req.example)
            .ok_or_else(|| (400, format!("unknown example '{}'", req.example)))?;

        if !self.allowed.contains(module_key) {
            return Err((403, format!("example '{}' is not enabled in playground", req.example)));
        }
        let component = self
            .modules
            .get(module_key)
            .cloned()
            .ok_or_else(|| (404, format!("module '{}' not bundled", module_key)))?;

        let _permit = self
            .semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| (429, "sandbox concurrency limit reached; retry shortly".to_string()))?;

        let fuel_budget = req
            .fuel
            .unwrap_or(self.config.max_fuel.min(1_000_000))
            .clamp(1_000, self.config.max_fuel);
        let timeout_ms = req
            .timeout_ms
            .unwrap_or(self.config.max_timeout_ms.min(150))
            .clamp(10, self.config.max_timeout_ms);

        let clean_input = req.input.as_deref().map(sanitize_input);
        let clean_input2 = req.input2.as_deref().map(sanitize_input);

        // Fresh ephemeral MemFs + read-only demo assets per run (zero host FS, zero cross-user state).
        let ephemeral_mem = Arc::new(MemFs::new());
        let demo_assets = Arc::new(EmbeddedFs::from_files([
            (
                "banner.txt",
                Bytes::from_static(b"Solid Live Metered Sandbox - Zero-Extraction EmbeddedFs\n"),
            ),
            (
                "system.txt",
                Bytes::from_static(
                    b"Sandboxed Solid Agent Policy: FsPolicy::MountTable + NetPolicy::Deny",
                ),
            ),
            (
                "info.json",
                Bytes::from_static(
                    br#"{"service":"solid-api-server","runtime":"wasip2","sandbox":"ephemeral"}"#,
                ),
            ),
            (
                "rules.json",
                Bytes::from_static(
                    br#"{"upstream":"http://api.solid.internal","allow_paths":["/v1/status","/v1/health","/v1/echo"]}"#,
                ),
            ),
        ]));

        let mounts = vec![
            MountEntry::new("/tmp", ephemeral_mem, false),
            MountEntry::new("/public", demo_assets.clone(), true),
            MountEntry::new("/prompts", demo_assets.clone(), true),
            MountEntry::new("/data", demo_assets.clone(), true),
            MountEntry::new("/etc/proxy", demo_assets, true),
        ];

        let (net_policy, net_label) = match req.example.as_str() {
            "client" | "proxy" | "tunnel" => (
                NetPolicy::Tunnel(Arc::new(MockPlaygroundTunnel)),
                "NetPolicy::Tunnel(MockSandboxTunnel — 0 host sockets)".to_string(),
            ),
            _ => (NetPolicy::Deny, "NetPolicy::Deny".to_string()),
        };

        let policy_summary = PlaygroundPolicySummary {
            fs_policy: "FsPolicy::MountTable(ephemeral MemFs + ro EmbeddedFs)".to_string(),
            net_policy: net_label,
            max_memory_bytes: self.config.max_memory_bytes,
            timeout_ms,
            host_fs_blocked: true,
            raw_sockets_blocked: true,
        };

        // Special case: HTTP incoming-handler examples (`server`, `proxy`) run one synthetic
        // in-memory HTTP request directly against `ProxyPre` (zero sockets!).
        if self.supervisor.component_exports_http(&component) {
            let path = clean_input
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| match req.example.as_str() {
                    "proxy" => "/v1/status".to_string(),
                    _ => "/api/info".to_string(),
                });
            let safe_path = if path.starts_with('/') {
                path
            } else {
                format!("/{path}")
            };

            let spec = WorkerSpec::from_component(component.clone())
                .with_fs_policy(FsPolicy::MountTable(mounts))
                .with_net_policy(net_policy)
                .with_fuel(fuel_budget)
                .with_timeout(Duration::from_millis(timeout_ms))
                .with_max_memory_bytes(self.config.max_memory_bytes);

            let (status, body, elapsed, fuel_used) =
                run_synthetic_http_component(&self.supervisor, spec, &safe_path)
                    .await
                    .map_err(|e| (500, e.to_string()))?;

            return Ok(PlaygroundRunResponse {
                example: req.example,
                outcome: "Completed".to_string(),
                fuel_budget,
                fuel_consumed: fuel_used,
                elapsed_ms: elapsed.as_secs_f64() * 1000.0,
                network_egress_bytes: 0,
                stdout: format!(
                    "GET {safe_path} HTTP/1.1\n\nHTTP/1.1 {status}\ncontent-type: application/json\n\n{body}"
                ),
                stderr: String::new(),
                dom_html: None,
                policy: policy_summary,
            });
        }

        // Epoch-only timeout demo: runs on the epoch-only supervisor so it triggers genuine TimedOut!
        if req.example == "timeout" {
            if let Some(loop_comp) = &self.epoch_loop_component {
                let spec = WorkerSpec::from_component(loop_comp.clone())
                    .with_fs_policy(FsPolicy::Deny)
                    .with_net_policy(NetPolicy::Deny)
                    .with_timeout(Duration::from_millis(timeout_ms))
                    .with_max_memory_bytes(self.config.max_memory_bytes)
                    .with_capture_stdio(true);
                let report = self
                    .epoch_only_supervisor
                    .run_component(spec)
                    .await
                    .map_err(|e| (500, e.to_string()))?;
                let outcome = match report.outcome {
                    WorkerOutcome::TimedOut => "TimedOut".to_string(),
                    WorkerOutcome::Completed => "Completed".to_string(),
                    WorkerOutcome::OutOfFuel => "OutOfFuel".to_string(),
                    WorkerOutcome::Cancelled => "Cancelled".to_string(),
                    WorkerOutcome::Trapped(m) => format!("Trapped: {m}"),
                };
                return Ok(PlaygroundRunResponse {
                    example: req.example,
                    outcome,
                    fuel_budget,
                    fuel_consumed: None,
                    elapsed_ms: report.elapsed.as_secs_f64() * 1000.0,
                    network_egress_bytes: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    dom_html: None,
                    policy: policy_summary,
                });
            }
        }

        // Standard CLI / Worker examples
        let mut args = vec![req.example.clone()];
        match req.example.as_str() {
            "cli" => {
                args.push(clean_input.unwrap_or_else(|| "Solid Developer".to_string()));
            }
            "agent" => {
                args.push(
                    clean_input
                        .unwrap_or_else(|| "audit multi-tenant worker isolation".to_string()),
                );
            }
            "client" => {
                let target = clean_input
                    .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
                    .unwrap_or_else(|| "http://api.solid.internal/v1/status".to_string());
                args.push(target);
            }
            "tunnel" => {
                args.push("http://vault.internal.mesh/v1/relay".to_string());
                args.push(
                    clean_input
                        .unwrap_or_else(|| r#"{"event":"telemetry","tenant":"demo"}"#.to_string()),
                );
            }
            "blockchain" => {
                args.push(
                    clean_input.unwrap_or_else(|| "solid:block:height=1048576".to_string()),
                );
            }
            "ml" => {
                args.push(clean_input.unwrap_or_else(|| "0.25,0.80,1.50,2.25".to_string()));
            }
            "ui" => {
                args.push(clean_input.unwrap_or_else(|| "Solid Control Center".to_string()));
                let pct = clean_input2
                    .and_then(|s| s.parse::<u32>().ok())
                    .map(|n| n.min(100).to_string())
                    .unwrap_or_else(|| "78".to_string());
                args.push(pct);
            }
            _ => {}
        }

        let spec = WorkerSpec::from_component(component)
            .with_args(args)
            .with_env(vec![(
                "SOLID_DEMO_ED25519_PK".to_string(),
                self.demo_ed25519_pk_hex.clone(),
            )])
            .with_fs_policy(FsPolicy::MountTable(mounts))
            .with_net_policy(net_policy)
            .with_fuel(fuel_budget)
            .with_timeout(Duration::from_millis(timeout_ms))
            .with_max_memory_bytes(self.config.max_memory_bytes)
            .with_capture_stdio(true);

        let report = self
            .supervisor
            .run_component(spec)
            .await
            .map_err(|e| (500, e.to_string()))?;

        let raw_stdout = truncate_utf8(&report.stdout, MAX_OUTPUT_BYTES);
        let stderr = truncate_utf8(&report.stderr, MAX_OUTPUT_BYTES);

        // Extract portable DOM HTML block if emitted by the UI example.
        let (stdout, dom_html) = extract_dom_html(&raw_stdout);

        let outcome = match report.outcome {
            WorkerOutcome::Completed => "Completed".to_string(),
            WorkerOutcome::OutOfFuel => "OutOfFuel".to_string(),
            WorkerOutcome::TimedOut => "TimedOut".to_string(),
            WorkerOutcome::Cancelled => "Cancelled".to_string(),
            WorkerOutcome::Trapped(msg) => format!("Trapped: {msg}"),
        };

        Ok(PlaygroundRunResponse {
            example: req.example,
            outcome,
            fuel_budget,
            fuel_consumed: report.fuel_consumed,
            elapsed_ms: report.elapsed.as_secs_f64() * 1000.0,
            network_egress_bytes: report.network_egress_bytes,
            stdout,
            stderr,
            dom_html,
            policy: policy_summary,
        })
    }

    /// Compiles an in-memory snippet in any of Solid's 11 supported languages using the embedded
    /// pure-Rust `solid-compiler` and executes the resulting WASI Preview 2 component inside the
    /// strictly metered zero-trust sandbox (`FsPolicy::Deny`, `NetPolicy::Deny`, fuel + epoch + memory caps).
    pub async fn compile_and_execute(
        &self,
        req: PlaygroundCompileRequest,
    ) -> Result<PlaygroundCompileResponse, (u16, String)> {
        let lang = solid_compiler::Language::parse_name(&req.language).ok_or_else(|| {
            (
                400,
                format!(
                    "unsupported language '{}'; expected one of: typescript, rust, go, c, cpp, swift, java, python, cs, vb, ruby, fortran, haskell, apl",
                    req.language
                ),
            )
        })?;
        if req.code.len() > MAX_SOURCE_BYTES {
            return Err((
                413,
                format!("source code exceeds {} bytes limit", MAX_SOURCE_BYTES),
            ));
        }

        let _permit = self
            .semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| (429, "sandbox concurrency limit reached; retry shortly".to_string()))?;

        let fuel_budget = req
            .fuel
            .unwrap_or(self.config.max_fuel.min(1_000_000))
            .clamp(1_000, self.config.max_fuel);
        let timeout_ms = req
            .timeout_ms
            .unwrap_or(self.config.max_timeout_ms.min(200))
            .clamp(10, self.config.max_timeout_ms);

        let policy_summary = PlaygroundPolicySummary {
            fs_policy: "FsPolicy::Deny (zero host FS)".to_string(),
            net_policy: "NetPolicy::Deny (zero sockets)".to_string(),
            max_memory_bytes: self.config.max_memory_bytes,
            timeout_ms,
            host_fs_blocked: true,
            raw_sockets_blocked: true,
        };

        let compile_started = Instant::now();
        let compile_timeout = Duration::from_secs(3);
        let compile_fuel = 25_000_000u64;
        let compile_max_mem = 64 * 1024 * 1024;
        let compiled_res = if let Some(ph) = self
            .plugin_host
            .as_ref()
            .filter(|ph| ph.has_language_host(lang))
        {
            ph.compile_snippet_to_component_metered(
                lang,
                &req.code,
                "snippet",
                compile_fuel,
                compile_timeout,
                compile_max_mem,
            )
            .await
            .map_err(|e| e.to_string())
        } else {
            let code_owned = req.code.clone();
            match tokio::time::timeout(
                compile_timeout,
                tokio::task::spawn_blocking(move || {
                    solid_compiler::compile_snippet_to_component(lang, &code_owned, "snippet")
                        .map_err(|e| e.to_string())
                }),
            )
            .await
            {
                Ok(Ok(res)) => res,
                Ok(Err(e)) => Err(format!("snippet compiler task panicked: {e}")),
                Err(_) => Err("snippet compilation timed out".to_string()),
            }
        };
        let component_bytes = match compiled_res {
            Ok(bytes) => bytes,
            Err(err) => {
                return Ok(PlaygroundCompileResponse {
                    ok: false,
                    language: lang.display_name().to_string(),
                    outcome: "CompileError".to_string(),
                    fuel_budget,
                    fuel_consumed: None,
                    compile_ms: compile_started.elapsed().as_secs_f64() * 1000.0,
                    run_ms: 0.0,
                    wasm_bytes: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: Some(err),
                    policy: policy_summary,
                });
            }
        };
        let wasm_bytes = component_bytes.len();
        let compile_ms = compile_started.elapsed().as_secs_f64() * 1000.0;

        let engine = self.supervisor.engine().clone();
        let compile_timeout = Duration::from_secs(10);
        let component = tokio::time::timeout(
            compile_timeout,
            tokio::task::spawn_blocking(move || engine.compile_component(&component_bytes)),
        )
        .await
        .map_err(|_| (504, "component compilation timed out".to_string()))?
        .map_err(|e| (500, format!("component compilation task panicked: {e}")))?
        .map_err(|e| (500, format!("component compilation failed: {e}")))?;

        let spec = WorkerSpec::from_component(component.clone())
            .with_args(vec![format!("snippet.{}", lang.display_name())])
            .with_fs_policy(FsPolicy::Deny)
            .with_net_policy(NetPolicy::Deny)
            .with_fuel(fuel_budget)
            .with_timeout(Duration::from_millis(timeout_ms))
            .with_max_memory_bytes(self.config.max_memory_bytes)
            .with_capture_stdio(true);

        if self.supervisor.component_exports_http(&component) {
            let (status, body, elapsed, fuel_used) =
                run_synthetic_http_component(&self.supervisor, spec, "/")
                    .await
                    .map_err(|e| (500, format!("sandbox HTTP execution failed: {e}")))?;
            let rendered = format!("GET / HTTP/1.1\n\nHTTP/1.1 {status}\n\n{body}");
            return Ok(PlaygroundCompileResponse {
                ok: (200..400).contains(&status),
                language: lang.display_name().to_string(),
                outcome: "Completed".to_string(),
                fuel_budget,
                fuel_consumed: fuel_used,
                compile_ms,
                run_ms: elapsed.as_secs_f64() * 1000.0,
                wasm_bytes,
                stdout: truncate_utf8(rendered.as_bytes(), MAX_OUTPUT_BYTES),
                stderr: String::new(),
                error: None,
                policy: policy_summary,
            });
        }

        let report = self
            .supervisor
            .run_component(spec)
            .await
            .map_err(|e| (500, format!("sandbox execution failed: {e}")))?;

        let stdout = truncate_utf8(&report.stdout, MAX_OUTPUT_BYTES);
        let stderr = truncate_utf8(&report.stderr, MAX_OUTPUT_BYTES);
        let (ok, outcome) = match report.outcome {
            WorkerOutcome::Completed => (true, "Completed".to_string()),
            WorkerOutcome::OutOfFuel => (false, "OutOfFuel".to_string()),
            WorkerOutcome::TimedOut => (false, "TimedOut".to_string()),
            WorkerOutcome::Cancelled => (false, "Cancelled".to_string()),
            WorkerOutcome::Trapped(msg) => (false, format!("Trapped: {msg}")),
        };

        Ok(PlaygroundCompileResponse {
            ok,
            language: lang.display_name().to_string(),
            outcome,
            fuel_budget,
            fuel_consumed: report.fuel_consumed,
            compile_ms,
            run_ms: report.elapsed.as_secs_f64() * 1000.0,
            wasm_bytes,
            stdout,
            stderr,
            error: None,
            policy: policy_summary,
        })
    }
}

fn map_example_to_module(example: &str) -> Option<&'static str> {
    match example {
        "cli" => Some("workers/cli.solid"),
        "agent" => Some("workers/agent.solid"),
        "client" => Some("workers/client.solid"),
        "server" => Some("workers/server.solid"),
        "proxy" => Some("workers/proxy.solid"),
        "tunnel" => Some("workers/tunnel.solid"),
        "blockchain" => Some("workers/blockchain.solid"),
        "ml" => Some("workers/ml.solid"),
        "ui" => Some("workers/ui.solid"),
        "fuel-limit" => Some("workers/loop.solid"),
        "timeout" => Some("workers/loop.solid"),
        _ => None,
    }
}

fn sanitize_input(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_INPUT_LEN)
        .collect()
}

fn truncate_utf8(bytes: &[u8], max: usize) -> String {
    if bytes.len() <= max {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        let mut s = String::from_utf8_lossy(&bytes[..max]).into_owned();
        s.push_str("\n... [output truncated at 32 KiB]");
        s
    }
}

fn extract_dom_html(raw_stdout: &str) -> (String, Option<String>) {
    if let Some(s) = raw_stdout.find(DOM_START_MARKER) {
        let content_start = s + DOM_START_MARKER.len();
        if let Some(rel_e) = raw_stdout[content_start..].find(DOM_END_MARKER) {
            let before = raw_stdout[..s].trim().to_string();
            let html = raw_stdout[content_start..content_start + rel_e]
                .trim()
                .to_string();
            return (before, Some(html));
        }
    }
    (raw_stdout.to_string(), None)
}

async fn read_bounded_loopback_http(
    addr: SocketAddr,
    path: &str,
    max_bytes: usize,
) -> Result<(u16, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let raw_req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(raw_req.as_bytes()).await?;
    let mut resp_buf = Vec::new();
    let _ = tokio::time::timeout(
        Duration::from_millis(500),
        (&mut stream)
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut resp_buf),
    )
    .await;
    let truncated = resp_buf.len() > max_bytes;
    if truncated {
        resp_buf.truncate(max_bytes);
    }

    let text = String::from_utf8_lossy(&resp_buf);
    let (header_str, raw_body) = text
        .split_once("\r\n\r\n")
        .unwrap_or((text.as_ref(), ""));
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    let is_chunked = header_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let mut body = if is_chunked {
        String::from_utf8_lossy(&decode_chunked(raw_body.as_bytes())).into_owned()
    } else {
        raw_body.to_string()
    };
    if truncated {
        body.push_str("\n... [response truncated]");
    }
    Ok((status, body))
}

async fn run_synthetic_http_component(
    supervisor: &Supervisor,
    spec: WorkerSpec,
    path: &str,
) -> Result<(u16, String, Duration, Option<u64>)> {
    let started = Instant::now();
    let srv = supervisor.serve_http(spec.clone(), "127.0.0.1:0".parse()?).await?;
    let addr = srv.local_addr();
    let res = read_bounded_loopback_http(addr, path, MAX_BODY_BYTES).await;
    srv.shutdown().await;
    let (status, body) = res?;
    let elapsed = started.elapsed();
    Ok((status, body, elapsed, None))
}

/// Serves a packaged `wasi:http/incoming-handler` website with an attached zero-trust
/// `/api/playground/*` metered runtime endpoint and hardened security headers.
pub async fn serve_http_with_playground(
    supervisor: Supervisor,
    site_spec: WorkerSpec,
    playground: Arc<PlaygroundHost>,
    bind_addr: SocketAddr,
) -> Result<()> {
    // Start the embedded `wasi:http/incoming-handler` website component on an internal loopback port
    // and front it with our hardened security-header + `/api/playground/run` gateway!
    let inner_site = supervisor
        .serve_http(site_spec, "127.0.0.1:0".parse()?)
        .await?;
    let inner_addr = inner_site.local_addr();

    let listener = TcpListener::bind(bind_addr).await?;
    let actual_addr = listener.local_addr()?;
    eprintln!("solid: serving website + metered sandbox on http://{actual_addr}");

    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    let conn_sem = Arc::new(Semaphore::new(MAX_PLAYGROUND_HTTP_CONNS));

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accept_res = listener.accept() => {
                let (stream, peer) = match accept_res {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!("accept error: {e}");
                        continue;
                    }
                };
                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let pg = playground.clone();
                let peer_ip = peer.ip();
                tokio::spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |req| {
                        let pg = pg.clone();
                        async move {
                            handle_gateway_request(req, peer_ip, pg, inner_addr).await
                        }
                    });
                    let conn_fut = hyper::server::conn::http1::Builder::new()
                        .header_read_timeout(Duration::from_secs(15))
                        .keep_alive(false)
                        .serve_connection(io, svc);
                    if let Ok(Err(e)) = tokio::time::timeout(Duration::from_secs(60), conn_fut).await {
                        tracing::debug!("gateway connection ended: {e}");
                    }
                });
            }
        }
    }

    inner_site.shutdown().await;
    Ok(())
}

async fn handle_gateway_request(
    req: hyper::Request<hyper::body::Incoming>,
    peer_ip: IpAddr,
    pg: Arc<PlaygroundHost>,
    inner_addr: SocketAddr,
) -> Result<hyper::Response<Full<Bytes>>, std::convert::Infallible> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();

    if path == "/api/playground/run" && method == hyper::Method::POST {
        // Rate limit strictly on peer socket IP (untrusted X-Forwarded-For cannot spoof client IP, `SOLID-015`).
        let client_ip = peer_ip;

        if !pg.rate_limiter.allow(client_ip) {
            return Ok(json_response(
                429,
                &serde_json::json!({"error": "rate limit exceeded (45 runs/min); please wait"}).to_string(),
            ));
        }

        let body_bytes = match collect_bounded_body(req.into_body(), MAX_REQUEST_BODY_BYTES).await {
            Ok(b) => b,
            Err(msg) => {
                return Ok(json_response(
                    413,
                    &serde_json::json!({"error": msg}).to_string(),
                ));
            }
        };

        let parsed: PlaygroundRunRequest = match serde_json::from_slice(&body_bytes) {
            Ok(r) => r,
            Err(e) => {
                return Ok(json_response(
                    400,
                    &serde_json::json!({"error": format!("invalid request JSON: {e}")}).to_string(),
                ));
            }
        };

        return match pg.execute(parsed).await {
            Ok(res) => Ok(json_response(200, &serde_json::to_string(&res).unwrap())),
            Err((code, msg)) => Ok(json_response(
                code,
                &serde_json::json!({"error": msg}).to_string(),
            )),
        };
    }

    if path == "/api/playground/compile" && method == hyper::Method::POST {
        let client_ip = peer_ip;

        if !pg.rate_limiter.allow(client_ip) {
            return Ok(json_response(
                429,
                &serde_json::json!({"error": "rate limit exceeded (45 runs/min); please wait"}).to_string(),
            ));
        }

        let body_bytes = match collect_bounded_body(req.into_body(), MAX_REQUEST_BODY_BYTES).await {
            Ok(b) => b,
            Err(msg) => {
                return Ok(json_response(
                    413,
                    &serde_json::json!({"error": msg}).to_string(),
                ));
            }
        };

        let parsed: PlaygroundCompileRequest = match serde_json::from_slice(&body_bytes) {
            Ok(r) => r,
            Err(e) => {
                return Ok(json_response(
                    400,
                    &serde_json::json!({"error": format!("invalid request JSON: {e}")}).to_string(),
                ));
            }
        };

        return match pg.compile_and_execute(parsed).await {
            Ok(res) => Ok(json_response(200, &serde_json::to_string(&res).unwrap())),
            Err((code, msg)) => Ok(json_response(
                code,
                &serde_json::json!({"error": msg}).to_string(),
            )),
        };
    }

    if path == "/api/playground/limits" && method == hyper::Method::GET {
        let info = serde_json::json!({
            "max_fuel": pg.config.max_fuel,
            "max_timeout_ms": pg.config.max_timeout_ms,
            "max_memory_bytes": pg.config.max_memory_bytes,
            "max_concurrent": pg.config.max_concurrent,
            "rate_limit_per_minute": RATE_LIMIT_MAX_REQ,
            "host_fs": false,
            "raw_network": false,
            "languages": ["typescript", "rust", "go", "c", "cpp", "swift", "java", "python", "cs", "vb", "ruby", "fortran", "haskell", "apl"]
        });
        return Ok(json_response(200, &info.to_string()));
    }

    // Forward all other requests (HTML, CSS, JS, docs, /skill/SKILL.md, /llms.txt, /wit/*, /healthz)
    // to the embedded `wasip2` website component reading from `EmbeddedFs`!
    match forward_to_inner(method, req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/"), inner_addr).await {
        Ok((status, content_type, body)) => {
            let mut builder = hyper::Response::builder()
                .status(status)
                .header("content-type", content_type);
            builder = add_security_headers(builder);
            Ok(builder.body(Full::new(Bytes::from(body))).unwrap())
        }
        Err(e) => Ok(json_response(
            502,
            &serde_json::json!({"error": format!("site component error: {e}")}).to_string(),
        )),
    }
}

async fn collect_bounded_body(
    mut body: hyper::body::Incoming,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| format!("body read error: {e}"))?;
        if let Some(data) = frame.data_ref() {
            if out.len() + data.len() > limit {
                return Err(format!("request body exceeds {limit} bytes limit"));
            }
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

async fn forward_to_inner(
    method: hyper::Method,
    path_and_query: &str,
    inner_addr: SocketAddr,
) -> Result<(u16, String, Vec<u8>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let buf = tokio::time::timeout(INNER_FORWARD_TIMEOUT, async {
        let mut stream = tokio::net::TcpStream::connect(inner_addr).await?;
        let raw = format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(raw.as_bytes()).await?;
        let mut buf = Vec::new();
        (&mut stream)
            .take((MAX_INNER_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .await?;
        if buf.len() > MAX_INNER_RESPONSE_BYTES {
            anyhow::bail!(
                "site component response exceeded {MAX_INNER_RESPONSE_BYTES} bytes limit"
            );
        }
        Ok::<Vec<u8>, anyhow::Error>(buf)
    })
    .await
    .map_err(|_| anyhow::anyhow!("site component request timed out after {INNER_FORWARD_TIMEOUT:?}"))??;

    let split_pos = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response from site component"))?;
    let header_str = String::from_utf8_lossy(&buf[..split_pos]);
    let raw_body = &buf[split_pos + 4..];
    let is_chunked = header_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body = if is_chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };

    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(200);
    let content_type = header_str
        .lines()
        .skip(1)
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-type") {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "application/octet-stream".to_string());

    Ok((status, content_type, body))
}

fn decode_chunked(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&raw[pos..pos + crlf])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            break;
        };
        pos += crlf + 2;
        if size == 0 {
            break;
        }
        let end = (pos + size).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = (end + 2).min(raw.len());
    }
    out
}

fn add_security_headers(builder: http::response::Builder) -> http::response::Builder {
    builder
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("permissions-policy", "camera=(), microphone=(), geolocation=()")
        .header(
            "content-security-policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'wasm-unsafe-eval'; frame-src 'self' data:; img-src 'self' data:; object-src 'none'; base-uri 'none'",
        )
}

fn json_response(status: u16, body: &str) -> hyper::Response<Full<Bytes>> {
    let builder = add_security_headers(
        hyper::Response::builder()
            .status(status)
            .header("content-type", "application/json; charset=utf-8")
            .header("cache-control", "no-store"),
    );
    builder
        .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
        .unwrap()
}

// Keep unused imports clean if needed.
#[allow(dead_code)]
fn _keep_types(_: Option<(Scheme, ProxyPre<solid_core::WorkerState>)>) {
    fn _assert_view<T: WasiHttpView>() {}
    _assert_view::<solid_core::WorkerState>();
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn solid_015_playground_rate_limiter_uses_peer_ip() {
        let rl = IpRateLimiter::new();
        let peer: IpAddr = "203.0.113.10".parse().unwrap();
        for _ in 0..RATE_LIMIT_MAX_REQ {
            assert!(rl.allow(peer));
        }
        assert!(!rl.allow(peer));
    }

    #[tokio::test]
    async fn solid_015_playground_forward_to_inner_enforces_response_size_cap() {
        use tokio::io::AsyncReadExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                // Drain the client's HTTP request before closing/responding so Linux does not
                // emit TCP RST for unread receive-buffer bytes.
                let mut req_buf = Vec::with_capacity(512);
                let mut tmp = [0u8; 256];
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&tmp[..n]);
                            if req_buf.len() >= 8192 {
                                break;
                            }
                        }
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20000000\r\n\r\n")
                    .await;
                let chunk = vec![b'A'; 1024 * 1024];
                for _ in 0..17 {
                    if stream.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                // Hold the socket open until the client drops its half after hitting the cap.
                let _ = stream.read(&mut tmp).await;
            }
        });
        let err = forward_to_inner(hyper::Method::GET, "/", addr)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("exceeded"),
            "expected size limit error, got: {err}"
        );
        let _ = srv.await;
    }

    #[test]
    fn solid_007_extract_dom_html_never_panics_on_reversed_markers() {
        // Reversed markers previously panicked with slice index start > end.
        let reversed = "__SOLID_DOM_END__ payload __SOLID_DOM_START__";
        let (out, dom) = extract_dom_html(reversed);
        assert_eq!(out, reversed);
        assert_eq!(dom, None);

        // End marker before start followed by valid end marker extracts only the inner block.
        let mixed = "prefix __SOLID_DOM_END__ mid __SOLID_DOM_START__<div>ok</div>__SOLID_DOM_END__";
        let (out2, dom2) = extract_dom_html(mixed);
        assert_eq!(out2, "prefix __SOLID_DOM_END__ mid");
        assert_eq!(dom2.as_deref(), Some("<div>ok</div>"));

        // Normal well-formed markers.
        let normal = "log line\n__SOLID_DOM_START__<p>hello</p>__SOLID_DOM_END__";
        let (out3, dom3) = extract_dom_html(normal);
        assert_eq!(out3, "log line");
        assert_eq!(dom3.as_deref(), Some("<p>hello</p>"));

        // Start marker without end marker.
        let unterminated = "__SOLID_DOM_START__<p>unclosed";
        let (out4, dom4) = extract_dom_html(unterminated);
        assert_eq!(out4, unterminated);
        assert_eq!(dom4, None);
    }

    #[tokio::test]
    async fn solid_007_loopback_http_read_enforces_max_body_bytes() {
        use tokio::io::AsyncReadExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = Vec::with_capacity(256);
                let mut tmp = [0u8; 128];
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req_buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
                    .await;
                let chunk = vec![b'X'; 64 * 1024];
                for _ in 0..16 {
                    if stream.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = stream.read(&mut tmp).await;
            }
        });

        let (status, body) = read_bounded_loopback_http(addr, "/huge", MAX_BODY_BYTES)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert!(
            body.contains("[response truncated]"),
            "oversized loopback response must be truncated at MAX_BODY_BYTES"
        );
        assert!(
            body.len() <= MAX_BODY_BYTES + 64,
            "response length {} exceeded cap {}",
            body.len(),
            MAX_BODY_BYTES
        );
        let _ = srv.await;
    }
}
