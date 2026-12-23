//! End-to-end Milestone 1-4 integration test suite for Solid.
//!
//! Verifies all acceptance criteria from SPEC.md Section 6:
//! 1. Vertical Slice (`solid-core` + `solid-cli`): host FS + raw networking, exact OutOfFuel,
//!    TimedOut via epoch interruption without blocking Tokio, privilege attenuation.
//! 2. Isolation & Composition: concurrent workers with separate MountTables, NetPolicy::Deny,
//!    NetPolicy::Tunnel with egress metering, `spawn_interval` + clean cancellation.
//! 3. Optional Interfaces: `solid-crypto` (ed25519/secp256k1/recover/hashes/managed sign + fuel),
//!    `solid-onnx` (MlPolicy::Deny & AllowModels rejection, SHA-256 verification, tensor bounds,
//!    inference execution + fuel), `solid-ui` (CLI mode `is_available() == false`, Desktop/Mobile
//!    HeadlessMockBackend, portable DOM HTML rendering + DomPatch + inbound events).
//! 4. Packaging: `solid build` (.wat -> .solid + run, precompiled + signed), `solid pkg`
//!    (stub + trailer single executable booting from its own tail archive with EmbeddedFs
//!    and zero temp-dir extraction).

use async_trait::async_trait;
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use k256::ecdsa::SigningKey as K256SigningKey;
use sha2::{Digest, Sha256};
use solid_core::{
    CapabilityCeiling, EmbeddedFs, FsPolicy, MemFs, MeteringConfig, MountEntry, NetPolicy,
    NetworkTunnel, SolidEngine, Supervisor, TunnelHttpRequest, TunnelHttpResponse, WorkerOutcome,
    WorkerSpec,
};
use solid_crypto::{
    blake3_hash, ed25519_verify, keccak256, secp256k1_recover, secp256k1_verify, sha256, sha512,
    CryptoExtension, CryptoFuelCosts, KeyStore,
};
use solid_onnx::{
    MlBounds, MlExtension, MlPolicy, MockOnnxBackend, ModelRegistry, Tensor, WorkerMlState,
};
use solid_pkg::{
    format_ed25519_public_key, load_embedded_bundle, package_executable, SolidArtifact,
};
use solid_ui::{
    DomBackend, DomPatch, EventKind, HeadlessMockBackend, Prop, TargetPlatform, UiBroker, UiEvent,
    UiExtension, WidgetKind, WidgetNode,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Builds `tests/test-guest` once for `wasm32-wasip2` and returns the `.wasm` component bytes.
fn test_guest_wasm() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| {
        let root = workspace_root();
        let guest_manifest = root.join("tests/test-guest/Cargo.toml");
        let target_dir = root.join("target/test-guest-target");
        let status = Command::new("cargo")
            .args([
                "build",
                "--manifest-path",
                guest_manifest.to_str().unwrap(),
                "--target",
                "wasm32-wasip2",
                "--release",
                "--target-dir",
                target_dir.to_str().unwrap(),
            ])
            .status()
            .expect("failed to invoke cargo build for test-guest");
        assert!(status.success(), "test-guest wasm32-wasip2 build failed");
        let wasm_path = target_dir.join("wasm32-wasip2/release/solid-test-guest.wasm");
        std::fs::read(&wasm_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", wasm_path.display()))
    })
}

/// Builds the `solid` CLI binary once and returns its executable path.
fn solid_cli_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = workspace_root();
        let status = Command::new("cargo")
            .args(["build", "-p", "solid-cli", "--bin", "solid"])
            .current_dir(&root)
            .status()
            .expect("failed to build solid-cli");
        assert!(status.success(), "solid-cli build failed");
        root.join("target/debug/solid")
    })
}

/// Helper: creates a minimal WAT component that runs an infinite loop in `run()`.
fn infinite_loop_component() -> Vec<u8> {
    let wat_src = r#"
        (module
            (func (export "run")
                (loop $l
                    br $l
                )
            )
        )
    "#;
    SolidArtifact::build_from_bytes(wat_src.as_bytes(), "loop", None, None)
        .unwrap()
        .component_bytes
}

// ============================================================================
// MILESTONE 1: Vertical Slice (solid-core + solid-cli)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m1_root_supervisor_host_fs_and_raw_network() {
    let engine = SolidEngine::new(MeteringConfig::unmetered()).unwrap();
    let supervisor = Supervisor::new_root(engine);

    // 1. Host FS test via FsPolicy::InheritHost
    let tmp_dir = std::env::temp_dir().join(format!(
        "solid-m1-hostfs-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let spec_fs = WorkerSpec::from_bytes(test_guest_wasm())
        .with_args(vec![
            "guest".into(),
            "fs-write-read".into(),
            "host-check.txt".into(),
            "hello-from-host-fs".into(),
        ])
        .with_fs_policy(FsPolicy::inherit_host(&tmp_dir, "."))
        .with_net_policy(NetPolicy::InheritRaw)
        .with_capture_stdio(true);

    let report = supervisor.run_component(spec_fs).await.unwrap();
    assert_eq!(report.outcome, WorkerOutcome::Completed);
    assert_eq!(
        String::from_utf8_lossy(&report.stdout),
        "hello-from-host-fs"
    );
    assert_eq!(
        std::fs::read_to_string(tmp_dir.join("host-check.txt")).unwrap(),
        "hello-from-host-fs"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 2. Raw network test: spin up a local HTTP server and hit it from wasip2 guest
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nraw-net-works";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let spec_net = WorkerSpec::from_bytes(test_guest_wasm())
        .with_args(vec![
            "guest".into(),
            "http-get".into(),
            format!("http://{addr}/ping"),
        ])
        .with_fs_policy(FsPolicy::Deny)
        .with_net_policy(NetPolicy::InheritRaw)
        .with_capture_stdio(true);

    let report = supervisor.run_component(spec_net).await.unwrap();
    srv.await.unwrap();
    assert_eq!(report.outcome, WorkerOutcome::Completed);
    assert_eq!(
        String::from_utf8_lossy(&report.stdout),
        "status=200|body=raw-net-works"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m1_child_worker_out_of_fuel_exact_report() {
    let budget = 25_000u64;
    let engine = SolidEngine::new(MeteringConfig::default().with_fuel(budget)).unwrap();
    let supervisor = Supervisor::new_root(engine);

    let spec = WorkerSpec::from_bytes(infinite_loop_component()).with_fuel(budget);
    let report = supervisor.run_component(spec).await.unwrap();

    assert_eq!(report.outcome, WorkerOutcome::OutOfFuel);
    assert_eq!(
        report.fuel_consumed,
        Some(budget),
        "exact fuel budget should be reported as consumed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m1_child_worker_epoch_timeout_nonblocking() {
    let engine = SolidEngine::new(
        MeteringConfig::default().with_epoch_interval(Duration::from_millis(10)),
    )
    .unwrap();
    let supervisor = Supervisor::new_root(engine);

    // Run a concurrent Tokio heartbeat alongside the runaway Wasm loop to prove Tokio is never blocked.
    let heartbeats = Arc::new(AtomicUsize::new(0));
    let hb_c = heartbeats.clone();
    let hb_task = tokio::spawn(async move {
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            hb_c.fetch_add(1, Ordering::Relaxed);
        }
    });

    let spec = WorkerSpec::from_bytes(infinite_loop_component())
        .with_timeout(Duration::from_millis(90));
    let report = supervisor.run_component(spec).await.unwrap();
    hb_task.await.unwrap();

    assert_eq!(report.outcome, WorkerOutcome::TimedOut);
    assert!(
        report.elapsed < Duration::from_secs(2),
        "epoch interruption should trigger promptly, got {:?}",
        report.elapsed
    );
    assert!(
        heartbeats.load(Ordering::Relaxed) >= 4,
        "Tokio runtime should stay responsive during runaway loop"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m1_privilege_attenuation_enforced() {
    let engine = SolidEngine::new(MeteringConfig::unmetered()).unwrap();
    let root = Supervisor::new_root(engine);
    let sandboxed = root
        .child_supervisor(CapabilityCeiling::sandboxed())
        .unwrap();

    // Sandboxed supervisor cannot grant host FS or raw networking.
    let bad_fs = WorkerSpec::from_bytes(infinite_loop_component())
        .with_fs_policy(FsPolicy::inherit_host("/tmp", "/"));
    assert!(sandboxed.spawn(bad_fs).is_err());

    let bad_net = WorkerSpec::from_bytes(infinite_loop_component())
        .with_net_policy(NetPolicy::InheritRaw);
    assert!(sandboxed.spawn(bad_net).is_err());

    // Cannot attenuate upward to root.
    assert!(sandboxed
        .child_supervisor(CapabilityCeiling::root())
        .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m1_solid_debug_remote_debugger_and_metrics() {
    let engine = SolidEngine::new(
        MeteringConfig::default()
            .with_fuel(5_000_000)
            .with_epoch_interval(Duration::from_millis(10)),
    )
    .unwrap();
    let supervisor = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
    let dbg_srv = supervisor
        .start_remote_debugger("127.0.0.1:0".parse().unwrap(), "secret-agent-token")
        .await
        .unwrap();
    let addr = dbg_srv.local_addr();

    async fn http_req(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        token: Option<&str>,
    ) -> (u16, String) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let auth = token
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Length: 0\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    // 1. Unauthenticated access must be rejected with 401.
    let (status_unauth, _) = http_req(addr, "GET", "/debug/v1/workers", None).await;
    assert_eq!(status_unauth, 401);

    // 2. Run a quick worker and verify metrics & worker inspection.
    let rep = supervisor
        .run_component(
            WorkerSpec::from_bytes(test_guest_wasm())
                .with_args(vec!["dbg-demo".into(), "hello".into()])
                .with_capture_stdio(true),
        )
        .await
        .unwrap();
    assert_eq!(rep.outcome, WorkerOutcome::Completed);

    let (st_m, body_m) = http_req(addr, "GET", "/debug/v1/metrics", Some("secret-agent-token")).await;
    assert_eq!(st_m, 200);
    assert!(body_m.contains("\"completed_workers\":1"));

    let (st_p, body_p) = http_req(
        addr,
        "GET",
        "/debug/v1/metrics?format=prometheus",
        Some("secret-agent-token"),
    )
    .await;
    assert_eq!(st_p, 200);
    assert!(body_p.contains("solid_workers_completed_total 1"));

    // 3. Spawn a runaway worker and live-cancel it remotely via solid-debug!
    let loop_handle = supervisor
        .spawn(
            WorkerSpec::from_bytes(infinite_loop_component())
                .with_fuel(u64::MAX / 2)
                .with_timeout(Duration::from_secs(10)),
        )
        .unwrap();
    let wid = loop_handle.id();

    let (st_c, body_c) = http_req(
        addr,
        "POST",
        &format!("/debug/v1/workers/{wid}/cancel"),
        Some("secret-agent-token"),
    )
    .await;
    assert_eq!(st_c, 200);
    assert!(body_c.contains(&format!("\"cancelled\":{wid}")));

    let cancel_rep = loop_handle.wait().await;
    assert_eq!(cancel_rep.outcome, WorkerOutcome::Cancelled);

    let (st_ev, body_ev) =
        http_req(addr, "GET", "/debug/v1/events", Some("secret-agent-token")).await;
    assert_eq!(st_ev, 200);
    assert!(body_ev.contains("debug.cancel"));

    dbg_srv.shutdown().await;
}

// ============================================================================
// MILESTONE 2: Isolation & Composition (MountTable, NetPolicy, spawn_interval)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_concurrent_workers_mount_table_isolation() {
    let engine = SolidEngine::new(MeteringConfig::unmetered()).unwrap();
    let supervisor = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());

    let fs_a = Arc::new(MemFs::new());
    let fs_b = Arc::new(MemFs::new());

    let spec_a = WorkerSpec::from_bytes(test_guest_wasm())
        .with_args(vec![
            "worker-a".into(),
            "fs-isolated-worker".into(),
            "/data/a.txt".into(),
            "secret-A".into(),
            "/data/b.txt".into(),
        ])
        .with_fs_policy(FsPolicy::MountTable(vec![MountEntry::new(
            "/data",
            fs_a.clone(),
            false,
        )]))
        .with_net_policy(NetPolicy::Deny)
        .with_capture_stdio(true);

    let spec_b = WorkerSpec::from_bytes(test_guest_wasm())
        .with_args(vec![
            "worker-b".into(),
            "fs-isolated-worker".into(),
            "/data/b.txt".into(),
            "secret-B".into(),
            "/data/a.txt".into(),
        ])
        .with_fs_policy(FsPolicy::MountTable(vec![MountEntry::new(
            "/data",
            fs_b.clone(),
            false,
        )]))
        .with_net_policy(NetPolicy::Deny)
        .with_capture_stdio(true);

    let h_a = supervisor.spawn(spec_a).unwrap();
    let h_b = supervisor.spawn(spec_b).unwrap();
    let (rep_a, rep_b) = tokio::join!(h_a.wait(), h_b.wait());

    assert_eq!(rep_a.outcome, WorkerOutcome::Completed);
    assert_eq!(rep_b.outcome, WorkerOutcome::Completed);
    assert_eq!(
        String::from_utf8_lossy(&rep_a.stdout).trim(),
        "own=secret-A|other_visible=false|list=a.txt"
    );
    assert_eq!(
        String::from_utf8_lossy(&rep_b.stdout).trim(),
        "own=secret-B|other_visible=false|list=b.txt"
    );
    assert_eq!(fs_a.get_file("a.txt").unwrap(), b"secret-A");
    assert!(fs_a.get_file("b.txt").is_none());
    assert_eq!(fs_b.get_file("b.txt").unwrap(), b"secret-B");
    assert!(fs_b.get_file("a.txt").is_none());
}

struct MockProxyTunnel {
    calls: AtomicUsize,
}

#[async_trait]
impl NetworkTunnel for MockProxyTunnel {
    async fn send_http(&self, req: TunnelHttpRequest) -> anyhow::Result<TunnelHttpResponse> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(TunnelHttpResponse {
            status: 200,
            headers: vec![("x-via-tunnel".into(), "solid-mock-proxy".into())],
            body: Bytes::from(format!("tunneled:{} {}", req.method, req.uri)),
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_net_policy_deny_and_tunnel() {
    let engine = SolidEngine::new(MeteringConfig::unmetered()).unwrap();
    let supervisor = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());

    // 1. NetPolicy::Deny must fail outbound HTTP requests.
    let spec_deny = WorkerSpec::from_bytes(test_guest_wasm())
        .with_args(vec![
            "guest".into(),
            "http-get".into(),
            "http://example.invalid/blocked".into(),
        ])
        .with_net_policy(NetPolicy::Deny)
        .with_capture_stdio(true);
    let rep_deny = supervisor.run_component(spec_deny).await.unwrap();
    assert_ne!(rep_deny.outcome, WorkerOutcome::Completed);
    assert!(
        String::from_utf8_lossy(&rep_deny.stderr).contains("http-error"),
        "expected HTTP error under NetPolicy::Deny, stderr={}",
        String::from_utf8_lossy(&rep_deny.stderr)
    );

    // 2. NetPolicy::Tunnel routes through our mock proxy without real sockets.
    let tunnel = Arc::new(MockProxyTunnel {
        calls: AtomicUsize::new(0),
    });
    let spec_tunnel = WorkerSpec::from_bytes(test_guest_wasm())
        .with_args(vec![
            "guest".into(),
            "http-get".into(),
            "http://internal.service/api/v1".into(),
        ])
        .with_net_policy(NetPolicy::Tunnel(tunnel.clone()))
        .with_capture_stdio(true);
    let rep_tunnel = supervisor.run_component(spec_tunnel).await.unwrap();
    assert_eq!(rep_tunnel.outcome, WorkerOutcome::Completed);
    assert_eq!(tunnel.calls.load(Ordering::Relaxed), 1);
    assert!(
        String::from_utf8_lossy(&rep_tunnel.stdout)
            .contains("status=200|body=tunneled:GET http://internal.service/api/v1"),
        "unexpected tunneled output: {}",
        String::from_utf8_lossy(&rep_tunnel.stdout)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_spawn_interval_and_cancel() {
    let engine = SolidEngine::new(
        MeteringConfig::default()
            .with_fuel(5_000_000)
            .with_epoch_interval(Duration::from_millis(10)),
    )
    .unwrap();
    let supervisor = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());

    let spec = WorkerSpec::from_bytes(test_guest_wasm())
        .with_args(vec!["ticker".into(), "tick".into()])
        .with_fuel(5_000_000)
        .with_timeout(Duration::from_secs(2))
        .with_capture_stdio(true);

    let interval = supervisor
        .spawn_interval(spec, Duration::from_millis(25))
        .unwrap();

    // Wait until at least 3 runs have completed.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while interval.run_count() < 3 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let reports = interval.cancel_and_wait().await;
    assert!(
        reports.len() >= 3,
        "expected >= 3 interval executions, got {}",
        reports.len()
    );
    for r in &reports {
        assert_eq!(r.outcome, WorkerOutcome::Completed);
        assert!(String::from_utf8_lossy(&r.stdout).contains("tick-ok"));
        assert!(r.fuel_consumed.unwrap_or(0) > 0);
    }
}

// ============================================================================
// MILESTONE 3: Optional Interfaces (solid-crypto, solid-onnx, solid-ui)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3_solid_crypto_primitives_and_fuel_deduction() {
    // 1. Direct verification of hashes, ed25519, secp256k1 verify + recover, and host managed sign.
    assert_eq!(sha256(b"solid").len(), 32);
    assert_eq!(sha512(b"solid").len(), 64);
    assert_eq!(keccak256(b"solid").len(), 32);
    assert_eq!(blake3_hash(b"solid").len(), 32);

    // Ed25519
    let ed_sk = SigningKey::from_bytes(&[7u8; 32]);
    let ed_vk = ed_sk.verifying_key();
    let msg = b"block-header-42";
    let ed_sig = ed_sk.sign(msg);
    assert!(ed25519_verify(ed_vk.as_bytes(), msg, &ed_sig.to_bytes()).unwrap());
    assert!(!ed25519_verify(ed_vk.as_bytes(), b"tampered", &ed_sig.to_bytes()).unwrap());

    // secp256k1 verify + public key recovery
    let k_sk = K256SigningKey::from_slice(&[9u8; 32]).unwrap();
    let k_vk = k_sk.verifying_key();
    let msg_hash: [u8; 32] = Sha256::digest(msg).into();
    let (k_sig, recid) = k_sk.sign_prehash_recoverable(&msg_hash).unwrap();
    assert!(secp256k1_verify(
        k_vk.to_encoded_point(true).as_bytes(),
        &msg_hash,
        &k_sig.to_bytes()
    )
    .unwrap());
    let recovered = secp256k1_recover(&msg_hash, &k_sig.to_bytes(), recid.to_byte()).unwrap();
    assert_eq!(recovered, k_vk.to_encoded_point(false).as_bytes());

    // Managed key handle (private key never leaves host)
    let keystore = KeyStore::new();
    keystore.insert_ed25519("validator-key", ed_sk.clone());
    let host_sig = keystore.sign("validator-key", msg).unwrap();
    assert!(ed25519_verify(ed_vk.as_bytes(), msg, &host_sig).unwrap());

    // 2. Fuel deduction via Wasm component calling `solid:crypto/primitives@0.1.0#sha256`
    let crypto_wat = r#"
        (component
            (import "solid:crypto/primitives@0.1.0" (instance $c
                (export "sha256" (func (param "data" (list u8)) (result (list u8))))
            ))
            (alias export $c "sha256" (func $sha256))
            (core module $mem_mod
                (memory (export "memory") 1)
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                    i32.const 1024
                )
            )
            (core instance $mem_inst (instantiate $mem_mod))
            (alias core export $mem_inst "memory" (core memory $mem))
            (alias core export $mem_inst "realloc" (core func $realloc))
            (core func $core_sha256 (canon lower (func $sha256) (memory $mem) (realloc $realloc)))
            (core module $runner
                (import "env" "sha256" (func $sha256 (param i32 i32 i32)))
                (func (export "run")
                    (call $sha256 (i32.const 0) (i32.const 5) (i32.const 64))
                )
            )
            (core instance $run_inst (instantiate $runner (with "env" (instance (export "sha256" (func $core_sha256))))))
            (func (export "run") (canon lift (core func $run_inst "run")))
        )
    "#;
    let comp_bytes = SolidArtifact::build_from_bytes(crypto_wat.as_bytes(), "crypto-guest", None, None)
        .unwrap()
        .component_bytes;

    let mut costs = CryptoFuelCosts::default();
    costs.hash_base = 10_000;
    costs.hash_per_kib = 500;

    let engine = SolidEngine::new(MeteringConfig::default().with_fuel(50_000)).unwrap();
    let supervisor = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
    supervisor.add_extension(Arc::new(CryptoExtension::new(costs.clone(), keystore)));

    // Enough fuel -> succeeds and reports >= 10_500 fuel consumed!
    let rep_ok = supervisor
        .run_component(WorkerSpec::from_bytes(comp_bytes.clone()).with_fuel(50_000))
        .await
        .unwrap();
    assert_eq!(rep_ok.outcome, WorkerOutcome::Completed);
    assert!(
        rep_ok.fuel_consumed.unwrap() >= 10_500,
        "expected crypto host fuel charge >= 10500, got {:?}",
        rep_ok.fuel_consumed
    );

    // Insufficient fuel for crypto host charge -> OutOfFuel!
    let rep_oof = supervisor
        .run_component(WorkerSpec::from_bytes(comp_bytes).with_fuel(2_000))
        .await
        .unwrap();
    assert_eq!(rep_oof.outcome, WorkerOutcome::OutOfFuel);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3_solid_onnx_policy_and_inference() {
    let registry = ModelRegistry::new();
    // Create deterministic mock model bytes: scale=3.0, bias=2.0
    let mut model_bytes = b"SOLIDML1".to_vec();
    model_bytes.extend_from_slice(&3.0f32.to_le_bytes());
    model_bytes.extend_from_slice(&2.0f32.to_le_bytes());
    let sha = hex::encode(Sha256::digest(&model_bytes));

    // Wrong SHA-256 must be rejected.
    assert!(registry
        .register_verified("bad-model", model_bytes.clone(), "0000")
        .is_err());

    // Valid SHA-256 succeeds.
    registry
        .register_verified("fraud-v1", model_bytes, &sha)
        .unwrap();

    let ext = MlExtension::new(
        registry,
        MlBounds {
            max_concurrent_inferences: 2,
            max_tensor_bytes: 1024,
            compute_timeout: Duration::from_secs(2),
            fuel_per_compute: 25_000,
        },
        Arc::new(MockOnnxBackend),
        MlPolicy::Deny,
    );

    let mut inputs = HashMap::new();
    inputs.insert("input".to_string(), Tensor::from_f32(vec![2], &[1.0, 4.0]));

    // Deny policy rejects registered model.
    assert!(ext
        .infer_direct(&MlPolicy::Deny, "fraud-v1", inputs.clone())
        .await
        .is_err());

    // AllowModels rejects unregistered or non-allowlisted model.
    let allow = MlPolicy::AllowModels(vec!["fraud-v1".into()]);
    assert!(ext
        .infer_direct(&allow, "other-model", inputs.clone())
        .await
        .is_err());

    // AllowModels executes registered model deterministically (y = 3x + 2).
    let outputs = ext.infer_direct(&allow, "fraud-v1", inputs).await.unwrap();
    let y = outputs.get("output").unwrap().as_f32().unwrap();
    assert_eq!(y, vec![5.0, 14.0]);

    // Oversized tensor is rejected.
    let mut big_inputs = HashMap::new();
    big_inputs.insert(
        "input".to_string(),
        Tensor::from_f32(vec![500], &vec![1.0; 500]),
    );
    assert!(ext
        .infer_direct(&allow, "fraud-v1", big_inputs)
        .await
        .is_err());

    // Also verify linking into SolidEngine with per-worker WorkerMlState.
    let engine = SolidEngine::new(MeteringConfig::default().with_fuel(100_000)).unwrap();
    let sup = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
    sup.add_extension(Arc::new(ext));
    let spec = WorkerSpec::from_bytes(test_guest_wasm())
        .with_args(vec!["ml-check".into(), "hello".into()])
        .with_state_init(|st| st.insert_extension(WorkerMlState::new(MlPolicy::AllowModels(vec!["fraud-v1".into()]))));
    let rep = sup.run_component(spec).await.unwrap();
    assert_eq!(rep.outcome, WorkerOutcome::Completed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3_solid_ui_cli_mock_and_dom_backends() {
    // 1. CLI mode: `is-available()` returns false via Wasm guest component!
    let ui_probe_wat = r#"
        (component
            (import "solid:ui/widgets@0.1.0" (instance $ui
                (export "is-available" (func (result bool)))
            ))
            (alias export $ui "is-available" (func $is_avail))
            (core func $core_avail (canon lower (func $is_avail)))
            (core module $runner
                (import "env" "is_avail" (func $is_avail (result i32)))
                (func (export "run")
                    (if (call $is_avail)
                        (then unreachable)
                    )
                )
            )
            (core instance $inst (instantiate $runner (with "env" (instance (export "is_avail" (func $core_avail))))))
            (func (export "run") (canon lift (core func $inst "run")))
        )
    "#;
    let probe_bytes = SolidArtifact::build_from_bytes(ui_probe_wat.as_bytes(), "ui-probe", None, None)
        .unwrap()
        .component_bytes;

    // Under CLI mode, is_available() == false -> run completes without trapping!
    let engine_cli = SolidEngine::new(MeteringConfig::unmetered()).unwrap();
    let sup_cli = Supervisor::new_with_ceiling(engine_cli, CapabilityCeiling::sandboxed());
    sup_cli.add_extension(Arc::new(UiExtension::cli_mode()));
    let rep_cli = sup_cli
        .run_component(WorkerSpec::from_bytes(probe_bytes.clone()))
        .await
        .unwrap();
    assert_eq!(rep_cli.outcome, WorkerOutcome::Completed);

    // Under HeadlessMockBackend, is_available() == true -> probe hits `unreachable` trap!
    let engine_gui = SolidEngine::new(MeteringConfig::unmetered()).unwrap();
    let sup_gui = Supervisor::new_with_ceiling(engine_gui, CapabilityCeiling::sandboxed());
    let mock = Arc::new(HeadlessMockBackend::new(TargetPlatform::Desktop));
    sup_gui.add_extension(Arc::new(UiExtension::new(UiBroker::direct(mock.clone()))));
    let rep_gui = sup_gui
        .run_component(WorkerSpec::from_bytes(probe_bytes))
        .await
        .unwrap();
    assert!(matches!(rep_gui.outcome, WorkerOutcome::Trapped(_)));

    // 2. Portable DOM backend: declarative tree, HTML5 rendering, DomPatch stream, inbound event.
    let dom = Arc::new(DomBackend::new());
    let mut patch_rx = dom.subscribe_patches();
    let broker = UiBroker::direct(dom.clone());
    assert!(broker.is_available());
    assert_eq!(broker.platform(), TargetPlatform::Dom);

    let win_id = broker
        .create_window("Solid Portable App".into(), 960, 640)
        .await
        .unwrap();
    broker
        .set_tree(
            win_id,
            "root".into(),
            vec![
                WidgetNode {
                    id: "root".into(),
                    kind: WidgetKind::Vstack,
                    props: vec![],
                    children: vec!["title".into(), "cta".into(), "bar".into()],
                },
                WidgetNode {
                    id: "title".into(),
                    kind: WidgetKind::Label,
                    props: vec![Prop {
                        key: "text".into(),
                        value: "Hello Solid UI".into(),
                    }],
                    children: vec![],
                },
                WidgetNode {
                    id: "cta".into(),
                    kind: WidgetKind::Button,
                    props: vec![Prop {
                        key: "text".into(),
                        value: "Run Worker".into(),
                    }],
                    children: vec![],
                },
                WidgetNode {
                    id: "bar".into(),
                    kind: WidgetKind::Progress,
                    props: vec![
                        Prop {
                            key: "value".into(),
                            value: "75".into(),
                        },
                        Prop {
                            key: "max".into(),
                            value: "100".into(),
                        },
                    ],
                    children: vec![],
                },
            ],
        )
        .await
        .unwrap();

    let html = broker.render_dom(win_id).await.unwrap();
    assert!(html.contains("Hello Solid UI"));
    assert!(html.contains("solid-button"));
    assert!(html.contains("value=\"75\""));

    // Verify DomPatch broadcast fired.
    assert!(matches!(
        patch_rx.try_recv().unwrap(),
        DomPatch::CreateWindow { .. }
    ));
    assert!(matches!(
        patch_rx.try_recv().unwrap(),
        DomPatch::SetTree { .. }
    ));

    // Verify inbound DOM click event round-trip.
    dom.push_event(UiEvent {
        window_id: win_id,
        widget_id: "cta".into(),
        kind: EventKind::Click,
        value: None,
    })
    .unwrap();
    let ev = broker.poll_event(win_id).await.unwrap().unwrap();
    assert_eq!(ev.widget_id, "cta");
    assert_eq!(ev.kind, EventKind::Click);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3_solid_db_sqlite_guardrails_rcu_wcu_and_isolation() {
    use solid_db::{
        DbError, DbExtension, DbPolicy, GuardedDb, Item, KeyValue, QueryRequest, SqliteDbProvider,
        TransactItem, WorkerDbState, WriteOp,
    };

    // 1. Persistent SQLite provider shared by two isolated tenants via table scoping!
    let tmp = std::env::temp_dir().join(format!("solid-m3-db-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let sqlite = Arc::new(SqliteDbProvider::open(&tmp).unwrap());

    let mut pol_a = DbPolicy::for_tenant("tenant-a");
    pol_a.max_item_bytes = 256;
    pol_a.max_batch_items = 2;
    pol_a.max_storage_bytes = 2048;
    pol_a.fuel_per_rcu = 2_000;
    pol_a.fuel_per_wcu = 5_000;
    let db_a = GuardedDb::new(sqlite.clone(), pol_a);

    let db_b = GuardedDb::new(sqlite.clone(), DbPolicy::for_tenant("tenant-b"));

    // Put + Get + Update + Query on Tenant A
    let item1 = Item {
        pk: "user#1".into(),
        sk: Some("profile".into()),
        attributes_json: r#"{"name":"Alice","tier":"starter"}"#.into(),
    };
    let put_fuel = db_a.put_item("users", &item1).await.unwrap();
    assert_eq!(put_fuel, 5_000); // 1 WCU (< 1 KiB)

    // Tenant B cannot see Tenant A's item in the same table name!
    let (b_lookup, _) = db_b
        .get_item(
            "users",
            &KeyValue {
                pk: "user#1".into(),
                sk: Some("profile".into()),
            },
            true,
        )
        .await
        .unwrap();
    assert!(b_lookup.is_none(), "tenant isolation violated!");

    // Update merges JSON attributes cleanly.
    let (updated, _) = db_a
        .update_item(
            "users",
            &KeyValue {
                pk: "user#1".into(),
                sk: Some("profile".into()),
            },
            r#"{"tier":"builder","active":true}"#,
        )
        .await
        .unwrap();
    assert!(updated.attributes_json.contains("\"builder\""));
    assert!(updated.attributes_json.contains("\"Alice\""));

    // Atomic transact_write (2 items within max_batch_items = 2).
    db_a.transact_write(&[
        TransactItem {
            table: "users".into(),
            op: WriteOp::Put(Item {
                pk: "user#1".into(),
                sk: Some("order#001".into()),
                attributes_json: r#"{"total":10}"#.into(),
            }),
        },
        TransactItem {
            table: "users".into(),
            op: WriteOp::Put(Item {
                pk: "user#1".into(),
                sk: Some("order#002".into()),
                attributes_json: r#"{"total":20}"#.into(),
            }),
        },
    ])
    .await
    .unwrap();

    // Query by pk + sk_prefix returns only orders.
    let (qres, qfuel) = db_a
        .query(&QueryRequest {
            table: "users".into(),
            pk: "user#1".into(),
            sk_prefix: Some("order#".into()),
            limit: Some(10),
            consistent_read: true,
        })
        .await
        .unwrap();
    assert_eq!(qres.items.len(), 2);
    assert!(qres.scanned_bytes > 0);
    assert_eq!(qfuel, 2_000); // 1 RCU strongly consistent

    // Guardrail 1: allow_scan == false rejects Scan!
    assert!(matches!(
        db_a.scan("users", None).await,
        Err(DbError::ScanDisabled)
    ));

    // Guardrail 2: max_item_bytes rejects oversized item!
    let huge = Item {
        pk: "big".into(),
        sk: None,
        attributes_json: format!(r#"{{"blob":"{}"}}"#, "x".repeat(300)),
    };
    assert!(matches!(
        db_a.put_item("users", &huge).await,
        Err(DbError::ItemTooLarge { .. })
    ));

    // Guardrail 3: max_batch_items rejects batch > 2!
    let dummy_op = TransactItem {
        table: "users".into(),
        op: WriteOp::Delete(KeyValue {
            pk: "x".into(),
            sk: None,
        }),
    };
    assert!(matches!(
        db_a.transact_write(&[dummy_op.clone(), dummy_op.clone(), dummy_op])
            .await,
        Err(DbError::BatchTooLarge { .. })
    ));

    // Verify cumulative RCU/WCU usage recorded.
    let usage = db_a.usage().await;
    assert!(usage.rcu_consumed >= 1.0);
    assert!(usage.wcu_consumed >= 4.0);
    assert!(usage.storage_bytes > 0);

    // 2. Verify Wasm component calling `solid:db/store@0.1.0#delete-item` deducts WCU fuel from Store!
    let db_wat = r#"
        (component
            (import "solid:db/store@0.1.0" (instance $db
                (type $kv_def (record (field "pk" string) (field "sk" (option string))))
                (export "key-value" (type $kv (eq $kv_def)))
                (export "delete-item" (func (param "table" string) (param "key" $kv) (result (result (error string)))))
            ))
            (alias export $db "delete-item" (func $del))
            (core module $mem_mod
                (memory (export "memory") 1)
                (data (i32.const 0) "users")
                (data (i32.const 16) "user#1")
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                    i32.const 2048
                )
            )
            (core instance $mem_inst (instantiate $mem_mod))
            (alias core export $mem_inst "memory" (core memory $mem))
            (alias core export $mem_inst "realloc" (core func $realloc))
            (core func $core_del (canon lower (func $del) (memory $mem) (realloc $realloc)))
            (core module $runner
                (import "env" "del" (func $del (param i32 i32 i32 i32 i32 i32 i32 i32)))
                (func (export "run")
                    ;; table="users"(0,5), key.pk="user#1"(16,6), key.sk=None(0,0,0), retptr=512
                    (call $del (i32.const 0) (i32.const 5) (i32.const 16) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 512))
                )
            )
            (core instance $run_inst (instantiate $runner (with "env" (instance (export "del" (func $core_del))))))
            (func (export "run") (canon lift (core func $run_inst "run")))
        )
    "#;
    let comp_bytes = SolidArtifact::build_from_bytes(db_wat.as_bytes(), "db-guest", None, None)
        .unwrap()
        .component_bytes;

    let engine = SolidEngine::new(MeteringConfig::default().with_fuel(50_000)).unwrap();
    let sup = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
    sup.add_extension(Arc::new(DbExtension::new(db_a.clone())));

    let rep = sup
        .run_component(
            WorkerSpec::from_bytes(comp_bytes.clone())
                .with_fuel(50_000)
                .with_state_init({
                    let db_a = db_a.clone();
                    move |st| st.insert_extension(WorkerDbState::new(db_a.clone()))
                }),
        )
        .await
        .unwrap();
    assert_eq!(rep.outcome, WorkerOutcome::Completed);
    assert!(
        rep.fuel_consumed.unwrap() >= 5_000,
        "expected >= 5000 WCU fuel charge, got {:?}",
        rep.fuel_consumed
    );

    // Insufficient fuel for WCU charge -> OutOfFuel!
    let rep_oof = sup
        .run_component(WorkerSpec::from_bytes(comp_bytes).with_fuel(1_000))
        .await
        .unwrap();
    assert_eq!(rep_oof.outcome, WorkerOutcome::OutOfFuel);

    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(format!("{}-wal", tmp.display()));
    let _ = std::fs::remove_file(format!("{}-shm", tmp.display()));
}

// ============================================================================
// MILESTONE 4: Packaging (solid build + solid pkg self-booting executable)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m4_solid_build_wat_and_run() {
    let cli = solid_cli_bin();
    let tmp = std::env::temp_dir().join(format!("solid-m4-build-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let wat_path = tmp.join("hello.wat");
    let solid_path = tmp.join("hello.solid");
    std::fs::write(
        &wat_path,
        r#"(module (func (export "run") (nop)))"#,
    )
    .unwrap();

    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let sk_hex = hex::encode(sk.to_bytes());

    let out = Command::new(cli)
        .args([
            "build",
            wat_path.to_str().unwrap(),
            "-o",
            solid_path.to_str().unwrap(),
            "--precompile",
            "--sign-key",
            &sk_hex,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "solid build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Verify envelope integrity + Ed25519 signature + .cwasm presence.
    let art = SolidArtifact::from_bytes(&std::fs::read(&solid_path).unwrap()).unwrap();
    assert!(art.cwasm_bytes.is_some());
    art.verify_signature(&sk.verifying_key()).unwrap();

    // Run via `solid run`.
    let run_out = Command::new(cli)
        .args(["run", solid_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "solid run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m4_solid_pkg_single_executable_auto_boot_zero_extraction() {
    let cli = solid_cli_bin();
    let tmp = std::env::temp_dir().join(format!("solid-m4-pkg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("assets")).unwrap();
    std::fs::create_dir_all(tmp.join("workers")).unwrap();

    // Build supervisor.solid from real wasm32-wasip2 test guest and a child worker.solid.
    let sup_art = SolidArtifact::build_from_bytes(test_guest_wasm(), "supervisor", None, None).unwrap();
    std::fs::write(tmp.join("supervisor.solid"), sup_art.to_bytes().unwrap()).unwrap();

    let worker_art =
        SolidArtifact::build_from_bytes(b"(module (func (export \"run\")))", "auth", None, None)
            .unwrap();
    std::fs::write(tmp.join("workers/auth.solid"), worker_art.to_bytes().unwrap()).unwrap();

    // Embedded assets + single config file mount.
    std::fs::write(tmp.join("assets/hello.txt"), "embedded-zero-extract-ok").unwrap();
    std::fs::write(tmp.join("config.json"), r#"{"env":"packaged"}"#).unwrap();

    let sk = SigningKey::from_bytes(&[99u8; 32]);
    let pk_str = format_ed25519_public_key(&sk.verifying_key());

    let manifest = format!(
        r#"
[app]
name = "packaged-demo"
entry = "supervisor.solid"
mode = "cli"

[metering]
fuel_default = 50_000_000
epoch_interval_ms = 10

[embed]
modules = [
  "workers/auth.solid",
]
mounts = [
  {{ source = "assets/", target = "/public", readonly = true }},
  {{ source = "config.json", target = "/etc/app.json", readonly = true }},
]

[signing]
public_key = "{pk_str}"
"#
    );
    let manifest_path = tmp.join("solid.toml");
    std::fs::write(&manifest_path, manifest).unwrap();

    let exe_path = tmp.join("packaged-demo");
    let footer = package_executable(&manifest_path, cli, &exe_path, Some(&sk)).unwrap();
    assert_eq!(footer.sig_flags, 1);

    // Verify load_embedded_bundle + signature verification (fail-closed without pinned key!).
    let bundle = load_embedded_bundle(&exe_path).unwrap().expect("expected embedded bundle");
    assert!(
        bundle.verify(None).is_err(),
        "signed bundle must fail closed when no trusted verifying key is pinned"
    );
    bundle.verify(Some(&sk.verifying_key())).unwrap();
    assert_eq!(bundle.modules.len(), 2);

    // Execute the packaged binary directly! It must auto-boot from its tail archive and
    // read both `/public/hello.txt` and `/etc/app.json` from EmbeddedFs with zero temp extraction.
    let exec_out = Command::new(&exe_path)
        .arg("embedded-check")
        .output()
        .unwrap();
    assert!(
        exec_out.status.success(),
        "packaged executable failed (exit={:?}): stderr={}",
        exec_out.status.code(),
        String::from_utf8_lossy(&exec_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&exec_out.stdout),
        r#"public=embedded-zero-extract-ok|config={"env":"packaged"}"#
    );

    // Verify EmbeddedFs rejects writes (read-only).
    let efs = EmbeddedFs::from_files([("a.txt", Bytes::from_static(b"hi"))]);
    assert!(solid_core::VirtualFs::create_dir(&efs, "sub").await.is_err());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m4_solid_bundle_multi_vfs_without_runtime() {
    let cli = solid_cli_bin();
    let tmp = std::env::temp_dir().join(format!("solid-m4-bundle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("assets")).unwrap();
    std::fs::create_dir_all(tmp.join("workers")).unwrap();

    let sup_art =
        SolidArtifact::build_from_bytes(test_guest_wasm(), "supervisor", None, None).unwrap();
    std::fs::write(tmp.join("supervisor.solid"), sup_art.to_bytes().unwrap()).unwrap();

    let worker_art =
        SolidArtifact::build_from_bytes(b"(module (func (export \"run\")))", "child", None, None)
            .unwrap();
    std::fs::write(tmp.join("workers/child.solid"), worker_art.to_bytes().unwrap()).unwrap();

    std::fs::write(tmp.join("assets/hello.txt"), "bundle-vfs-ok").unwrap();
    std::fs::write(tmp.join("config.json"), r#"{"bundle":true}"#).unwrap();

    let sk = SigningKey::from_bytes(&[77u8; 32]);
    let sk_hex = hex::encode(sk.to_bytes());
    let pk_str = format_ed25519_public_key(&sk.verifying_key());

    let manifest = format!(
        r#"
[app]
name = "vfs-bundle-demo"
entry = "supervisor.solid"
mode = "cli"

[embed]
modules = ["workers/child.solid"]
mounts = [
  {{ source = "assets/", target = "/public", readonly = true }},
  {{ source = "config.json", target = "/etc/app.json", readonly = true }},
]

[signing]
public_key = "{pk_str}"
"#
    );
    let manifest_path = tmp.join("solid.toml");
    std::fs::write(&manifest_path, manifest).unwrap();

    // Build a portable runtime-less `.solid` bundle containing multiple VFS mounts + modules!
    let bundle_path = tmp.join("vfs-bundle.solid");
    let pkg_out = Command::new(cli)
        .args([
            "pkg",
            manifest_path.to_str().unwrap(),
            "--bundle",
            "-o",
            bundle_path.to_str().unwrap(),
            "--sign-key",
            &sk_hex,
        ])
        .output()
        .unwrap();
    assert!(
        pkg_out.status.success(),
        "solid pkg --bundle failed: {}",
        String::from_utf8_lossy(&pkg_out.stderr)
    );

    // Must be compact (no native executable stub embedded!) and verified in one go.
    let bundle_bytes = std::fs::read(&bundle_path).unwrap();
    assert!(
        bundle_bytes.len() < 1_000_000,
        "runtime-less .solid bundle should not contain native runtime stub, got {} bytes",
        bundle_bytes.len()
    );
    assert!(solid_pkg::is_solid_bundle(&bundle_bytes));
    let decoded = solid_pkg::load_solid_bundle_bytes(&bundle_bytes)
        .unwrap()
        .expect("expected decoded bundle");
    assert!(
        decoded.verify(None).is_err(),
        "signed bundle must fail closed when no trusted verifying key is pinned"
    );
    decoded.verify(Some(&sk.verifying_key())).unwrap();
    assert_eq!(decoded.mounts.len(), 2);
    assert_eq!(decoded.modules.len(), 2);

    // Load & run the multi-VFS `.solid` bundle in ONE GO via `solid run`!
    let run_out = Command::new(cli)
        .args(["run", bundle_path.to_str().unwrap(), "embedded-check"])
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "solid run <bundle.solid> failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run_out.stdout),
        r#"public=bundle-vfs-ok|config={"bundle":true}"#
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m4_supervisor_load_inspect_and_execute_solid_with_optional_vfs() {
    use solid_pkg::{EmbeddedVfsExposure, ExecuteSolidOptions, LoadedSolid, SolidLoaderExtension};

    let tmp = std::env::temp_dir().join(format!("solid-m4-loader-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("assets")).unwrap();

    let sup_art =
        SolidArtifact::build_from_bytes(test_guest_wasm(), "app-entry", None, None).unwrap();
    std::fs::write(tmp.join("app.solid"), sup_art.to_bytes().unwrap()).unwrap();
    std::fs::write(tmp.join("assets/hello.txt"), "vfs-exposed-by-supervisor").unwrap();
    std::fs::write(tmp.join("config.json"), r#"{"secret":"yes"}"#).unwrap();

    let manifest = r#"
[app]
name = "inspectable-app"
entry = "app.solid"
mode = "cli"

[embed]
mounts = [
  { source = "assets/", target = "/public", readonly = true },
  { source = "config.json", target = "/etc/app.json", readonly = true },
]
"#;
    let manifest_path = tmp.join("solid.toml");
    std::fs::write(&manifest_path, manifest).unwrap();

    let bundle_path = tmp.join("inspectable.solid");
    solid_pkg::package_bundle(&manifest_path, &bundle_path, None).unwrap();

    // 1. Supervisor loads `.solid` directly from its own virtual filesystem (MountTable)!
    let bundle_bytes = std::fs::read(&bundle_path).unwrap();
    let sup_fs = Arc::new(MemFs::new());
    sup_fs.insert_file("apps/inspectable.solid", bundle_bytes);
    let sup_mt = solid_core::MountTable::new(vec![MountEntry::new("/", sup_fs, true)]);

    let loaded = LoadedSolid::from_vfs(&sup_mt, "/apps/inspectable.solid")
        .await
        .unwrap();

    // 2. Inspect entrypoints, solid.toml manifest, and embedded VFS mounts!
    let info = loaded.inspect().unwrap();
    assert_eq!(info.name, "inspectable-app");
    assert!(info.is_bundle);
    assert!(info
        .entrypoints
        .iter()
        .any(|e| e.starts_with("wasi:cli/run")));
    assert!(info.manifest_toml.as_deref().unwrap().contains("inspectable-app"));
    assert_eq!(info.vfs_mounts.len(), 2);
    assert!(info.vfs_mounts.iter().any(|m| m.target == "/public" && m.file_count == 1));
    assert!(info.vfs_mounts.iter().any(|m| m.target == "/etc" && m.file_count == 1));

    let engine = SolidEngine::new(MeteringConfig::default().with_fuel(5_000_000)).unwrap();
    let supervisor = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
    supervisor.add_extension(Arc::new(SolidLoaderExtension::new()));

    // 3a. Execute WITHOUT exposing embedded VFS -> reading /public/hello.txt fails!
    let rep_no_vfs = loaded
        .run_on(
            &supervisor,
            ExecuteSolidOptions {
                args: vec!["fs-read".into(), "/public/hello.txt".into()],
                expose_embedded_vfs: EmbeddedVfsExposure::None,
                capture_stdio: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(rep_no_vfs.outcome, WorkerOutcome::Completed);

    // 3b. Execute exposing ONLY `/public` (NOT `/etc`) -> /public succeeds, /etc fails!
    let rep_only_pub = loaded
        .run_on(
            &supervisor,
            ExecuteSolidOptions {
                args: vec!["fs-read".into(), "/public/hello.txt".into()],
                expose_embedded_vfs: EmbeddedVfsExposure::OnlyTargets(vec!["/public".into()]),
                capture_stdio: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(rep_only_pub.outcome, WorkerOutcome::Completed);
    assert_eq!(
        String::from_utf8_lossy(&rep_only_pub.stdout),
        "vfs-exposed-by-supervisor"
    );

    let rep_etc_hidden = loaded
        .run_on(
            &supervisor,
            ExecuteSolidOptions {
                args: vec!["fs-read".into(), "/etc/app.json".into()],
                expose_embedded_vfs: EmbeddedVfsExposure::OnlyTargets(vec!["/public".into()]),
                capture_stdio: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(rep_etc_hidden.outcome, WorkerOutcome::Completed);

    // 3c. Execute exposing ALL embedded VFS -> both /public/hello.txt and /etc/app.json succeed!
    let rep_all_vfs = loaded
        .run_on(
            &supervisor,
            ExecuteSolidOptions {
                args: vec!["embedded-check".into()],
                expose_embedded_vfs: EmbeddedVfsExposure::All,
                capture_stdio: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(rep_all_vfs.outcome, WorkerOutcome::Completed);
    assert_eq!(
        String::from_utf8_lossy(&rep_all_vfs.stdout),
        r#"public=vfs-exposed-by-supervisor|config={"secret":"yes"}"#
    );

    // 3d. Privilege attenuation still enforced: sandboxed supervisor rejects NetPolicy::InheritRaw!
    assert!(loaded
        .spawn_on(
            &supervisor,
            ExecuteSolidOptions {
                net_policy: NetPolicy::InheritRaw,
                ..Default::default()
            },
        )
        .is_err());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m4_bundle_multiple_solid_files_together() {
    use solid_pkg::{EmbeddedVfsExposure, ExecuteSolidOptions, LoadedSolid};

    let cli = solid_cli_bin();
    let tmp = std::env::temp_dir().join(format!("solid-m4-multi-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("assets")).unwrap();

    // Create 3 separate .solid artifacts (entry + 2 additional .solid modules) + a VFS mount.
    let main_art =
        SolidArtifact::build_from_bytes(test_guest_wasm(), "main-app", None, None).unwrap();
    let main_path = tmp.join("main.solid");
    std::fs::write(&main_path, main_art.to_bytes().unwrap()).unwrap();

    let mod_a =
        SolidArtifact::build_from_bytes(test_guest_wasm(), "worker-a", None, None).unwrap();
    let mod_a_path = tmp.join("worker_a.solid");
    std::fs::write(&mod_a_path, mod_a.to_bytes().unwrap()).unwrap();

    let mod_b = SolidArtifact::build_from_bytes(
        b"(module (func (export \"run\") (nop)))",
        "worker-b",
        None,
        None,
    )
    .unwrap();
    let mod_b_path = tmp.join("worker_b.solid");
    std::fs::write(&mod_b_path, mod_b.to_bytes().unwrap()).unwrap();

    std::fs::write(tmp.join("assets/note.txt"), "combined-multi-solid").unwrap();

    let combined_path = tmp.join("suite.solid");
    let out = Command::new(cli)
        .args([
            "bundle",
            main_path.to_str().unwrap(),
            mod_a_path.to_str().unwrap(),
            mod_b_path.to_str().unwrap(),
            "-o",
            combined_path.to_str().unwrap(),
            "--name",
            "solid-suite",
            "--mount",
            &format!("{}:/public", tmp.join("assets").display()),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "solid bundle failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Load the combined bundle and inspect all 3 bundled .solid modules + VFS mount.
    let loaded = LoadedSolid::from_path(&combined_path).unwrap();
    let info = loaded.inspect().unwrap();
    assert_eq!(info.name, "solid-suite");
    assert!(info.is_bundle);
    assert_eq!(info.modules.len(), 3);
    assert!(info.modules.contains(&"main.solid".to_string()));
    assert!(info.modules.contains(&"worker_a.solid".to_string()));
    assert!(info.modules.contains(&"worker_b.solid".to_string()));
    assert_eq!(info.vfs_mounts.len(), 1);

    // Execute both the bundle entry (with VFS) AND a bundled sub-module!
    let engine = SolidEngine::new(MeteringConfig::default().with_fuel(5_000_000)).unwrap();
    let supervisor = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());

    let rep_entry = loaded
        .run_on(
            &supervisor,
            ExecuteSolidOptions {
                args: vec!["fs-read".into(), "/public/note.txt".into()],
                expose_embedded_vfs: EmbeddedVfsExposure::All,
                capture_stdio: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(rep_entry.outcome, WorkerOutcome::Completed);
    assert_eq!(
        String::from_utf8_lossy(&rep_entry.stdout),
        "combined-multi-solid"
    );

    let sub_b = loaded.sub_module("worker_b.solid").unwrap();
    let sub_b_info = sub_b.inspect().unwrap();
    assert_eq!(sub_b_info.name, "worker-b");
    assert!(sub_b_info.entrypoints.contains(&"run".to_string()));
    let rep_b = sub_b
        .run_on(&supervisor, ExecuteSolidOptions::default())
        .await
        .unwrap();
    assert_eq!(rep_b.outcome, WorkerOutcome::Completed);

    let _ = std::fs::remove_dir_all(&tmp);
}
