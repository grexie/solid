//! End-to-end integration tests for Solid Native DLL Host Plugins (`.dylib` / `.so` / `.dll`):
//! - `solid-gpu` (`solid:gpu/compute@0.1.0`) — WGSL compute, zero-copy registered weights, fuel metering
//! - `solid-onnx` (`solid:ml/inference@0.1.0`) — `MlPolicy`, registered SHA-256 models, `OutOfFuel`
//! - `solid-ui` (`solid:ui/widgets@0.1.0`) — DOM & CLI backends via native DLL
//! - `solid-db` (`solid:db/store@0.1.0`) — `GuardedDb` SQLite backend, `allow_scan=false`, WCU/RCU fuel
//! - Security: `NativePolicy::Deny`, SHA-256 pinning, and Ed25519 signature verification pre-`dlopen`

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use solid_core::{CapabilityCeiling, MeteringConfig, SolidEngine, Supervisor, WorkerOutcome, WorkerSpec};
use solid_native_abi::SolidValue;
use solid_native_host::{
    native_dylib_extension, write_sidecar_manifest, NativeAssetRegistry, NativePluginHost,
    NativePolicy, NativeVerificationPolicy, WorkerNativePolicy,
};
use solid_pkg::SolidArtifact;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn target_debug_dir() -> PathBuf {
    // Respect CARGO_TARGET_DIR if set; otherwise default to <workspace>/target/debug.
    if let Ok(dir) = std::env::var("CARGO_TARGET_DIR") {
        PathBuf::from(dir).join("debug")
    } else {
        workspace_root().join("target").join("debug")
    }
}

fn dylib_filename(crate_lib_name: &str) -> String {
    let ext = native_dylib_extension();
    #[cfg(target_os = "windows")]
    {
        format!("{crate_lib_name}.{ext}")
    }
    #[cfg(not(target_os = "windows"))]
    {
        format!("lib{crate_lib_name}.{ext}")
    }
}

/// Ensures the four native plugin `cdylib` artifacts are built in `target/debug` once per test run.
fn ensure_native_dlls_built() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let dir = target_debug_dir();
            let needed = [
                "solid_gpu",
                "solid_onnx",
                "solid_ui",
                "solid_db",
            ];
            let all_present = needed.iter().all(|n| dir.join(dylib_filename(n)).is_file());
            if !all_present {
                let status = std::process::Command::new("cargo")
                    .current_dir(workspace_root())
                    .args([
                        "build",
                        "-p",
                        "solid-gpu",
                        "-p",
                        "solid-onnx",
                        "-p",
                        "solid-ui",
                        "-p",
                        "solid-db",
                    ])
                    .status()
                    .expect("failed to invoke cargo build for native DLL plugins");
                assert!(
                    status.success(),
                    "failed to build native DLL plugins (status={status})"
                );
            }
            for n in needed {
                let p = dir.join(dylib_filename(n));
                assert!(p.is_file(), "expected native plugin DLL at {}", p.display());
            }
            dir
        })
        .clone()
}

fn dylib_path(crate_lib_name: &str) -> PathBuf {
    ensure_native_dlls_built().join(dylib_filename(crate_lib_name))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_dll_solid_gpu_executes_registered_weights_and_wgsl_from_wasm() {
    let assets = NativeAssetRegistry::new();
    // 2x3 weight matrix [[1, 2, 3], [4, 5, 6]] registered as a SHA-256-verified Pinot layer asset
    let weights: Vec<f32> = vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
    let weight_bytes: Vec<u8> = weights.iter().flat_map(|f| f.to_le_bytes()).collect();
    let expected_sha = hex::encode(Sha256::digest(&weight_bytes));
    assets
        .register_verified("pinot-moscato-l0", weight_bytes, &expected_sha)
        .unwrap();

    let host = NativePluginHost::new(assets, NativeVerificationPolicy::AllowUnsigned);
    let gpu_plugin = host
        .load_library(
            dylib_path("solid_gpu"),
            r#"{"backend":"mock","allow_custom_wgsl":true,"fuel_per_dispatch":5000,"fuel_per_kib_transfer":50}"#,
        )
        .unwrap();

    // Verify CLI command on the native GPU DLL works directly.
    let cli_info = gpu_plugin.run_cli(&["info".into()]).unwrap();
    assert!(cli_info.contains("Solid Reference Compute Device"));

    // Verify direct dynamic invocation of zero-copy registered weight buffer + matvec WGSL compute.
    let w_buf = match &gpu_plugin
        .invoke_raw(
            99,
            "solid:gpu/compute@0.1.0",
            "load-registered-buffer",
            &[SolidValue::String("pinot-moscato-l0".into())],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
        other => panic!("unexpected load-registered-buffer result: {other:?}"),
    };
    let x_buf = match &gpu_plugin
        .invoke_raw(
            99,
            "solid:gpu/compute@0.1.0",
            "create-buffer",
            &[SolidValue::U64(12), SolidValue::Enum("storage".into())],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
        other => panic!("unexpected create-buffer result: {other:?}"),
    };
    let y_buf = match &gpu_plugin
        .invoke_raw(
            99,
            "solid:gpu/compute@0.1.0",
            "create-buffer",
            &[SolidValue::U64(8), SolidValue::Enum("storage".into())],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
        other => panic!("unexpected create-buffer result: {other:?}"),
    };
    let x_bytes: Vec<u8> = [10.0_f32, 20.0, 30.0]
        .iter()
        .flat_map(|f| f.to_le_bytes())
        .collect();
    gpu_plugin
        .invoke_raw(
            99,
            "solid:gpu/compute@0.1.0",
            "write-buffer",
            &[
                SolidValue::U64(x_buf),
                SolidValue::U64(0),
                SolidValue::Bytes(x_bytes),
            ],
        )
        .unwrap();
    let shader = match &gpu_plugin
        .invoke_raw(
            99,
            "solid:gpu/compute@0.1.0",
            "create-shader-module",
            &[SolidValue::String(
                "@compute @workgroup_size(1) fn matvec() {}".into(),
            )],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
        other => panic!("unexpected shader result: {other:?}"),
    };
    let pipe = match &gpu_plugin
        .invoke_raw(
            99,
            "solid:gpu/compute@0.1.0",
            "create-compute-pipeline",
            &[SolidValue::U64(shader), SolidValue::String("matvec".into())],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
        other => panic!("unexpected pipeline result: {other:?}"),
    };
    gpu_plugin
        .invoke_raw(
            99,
            "solid:gpu/compute@0.1.0",
            "submit-batch",
            &[SolidValue::List(vec![SolidValue::Record(vec![
                ("pipeline-id".into(), SolidValue::U64(pipe)),
                (
                    "bindings".into(),
                    SolidValue::List(vec![
                        SolidValue::Record(vec![
                            ("binding".into(), SolidValue::U32(0)),
                            ("buffer-id".into(), SolidValue::U64(w_buf)),
                        ]),
                        SolidValue::Record(vec![
                            ("binding".into(), SolidValue::U32(1)),
                            ("buffer-id".into(), SolidValue::U64(x_buf)),
                        ]),
                        SolidValue::Record(vec![
                            ("binding".into(), SolidValue::U32(2)),
                            ("buffer-id".into(), SolidValue::U64(y_buf)),
                        ]),
                    ]),
                ),
                ("workgroups-x".into(), SolidValue::U32(2)),
                ("workgroups-y".into(), SolidValue::U32(1)),
                ("workgroups-z".into(), SolidValue::U32(1)),
            ])])],
        )
        .unwrap();
    let y_raw = match &gpu_plugin
        .invoke_raw(
            99,
            "solid:gpu/compute@0.1.0",
            "read-buffer",
            &[SolidValue::U64(y_buf), SolidValue::U64(0), SolidValue::U64(8)],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_bytes().unwrap(),
        other => panic!("unexpected read-buffer result: {other:?}"),
    };
    let y_vals: Vec<f32> = y_raw
        .chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    assert_eq!(y_vals, vec![140.0, 320.0]);
    // Worker drop frees worker 99's VRAM handles so further reads fail cleanly.
    gpu_plugin.on_worker_drop(99);
    let after_drop = &gpu_plugin
        .invoke_raw(
            99,
            "solid:gpu/compute@0.1.0",
            "read-buffer",
            &[SolidValue::U64(y_buf), SolidValue::U64(0), SolidValue::U64(8)],
        )
        .unwrap()[0];
    assert!(matches!(after_drop, SolidValue::Result(Err(_))));

    // Now test a real .solid Wasm Component invoking `solid:gpu/compute@0.1.0` through Wasmtime Linker!
    let gpu_wat = r#"
        (component
            (import "solid:gpu/compute@0.1.0" (instance $gpu
                (export "is-available" (func (result bool)))
                (export "load-registered-buffer" (func (param "asset-id" string) (result (result u64 (error string)))))
                (export "read-buffer" (func (param "buffer-id" u64) (param "offset" u64) (param "len" u64) (result (result (list u8) (error string)))))
            ))
            (alias export $gpu "is-available" (func $avail))
            (alias export $gpu "load-registered-buffer" (func $load_reg))
            (alias export $gpu "read-buffer" (func $read_buf))
            (core module $mem_mod
                (memory (export "memory") 1)
                (data (i32.const 0) "pinot-moscato-l0")
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                    i32.const 2048
                )
            )
            (core instance $mem_inst (instantiate $mem_mod))
            (alias core export $mem_inst "memory" (core memory $mem))
            (alias core export $mem_inst "realloc" (core func $realloc))
            (core func $c_avail (canon lower (func $avail)))
            (core func $c_load (canon lower (func $load_reg) (memory $mem) (realloc $realloc)))
            (core func $c_read (canon lower (func $read_buf) (memory $mem) (realloc $realloc)))
            (core module $runner
                (import "env" "memory" (memory 1))
                (import "env" "avail" (func $avail (result i32)))
                (import "env" "load" (func $load (param i32 i32 i32)))
                (import "env" "read" (func $read (param i64 i64 i64 i32)))
                (func (export "run")
                    (local $buf_id i64)
                    ;; Assert GPU is available
                    (if (i32.eqz (call $avail)) (then unreachable))
                    ;; load-registered-buffer("pinot-moscato-l0") -> retptr=256: [tag:u8, pad, val:u64 @ 264]
                    (call $load (i32.const 0) (i32.const 16) (i32.const 256))
                    (if (i32.ne (i32.load8_u (i32.const 256)) (i32.const 0)) (then unreachable))
                    (local.set $buf_id (i64.load (i32.const 264)))
                    ;; read-buffer(buf_id, 0, 24) -> retptr=512: [tag:u8, ptr:i32 @ 516, len:i32 @ 520]
                    (call $read (local.get $buf_id) (i64.const 0) (i64.const 24) (i32.const 512))
                    (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then unreachable))
                    ;; Verify length == 24 bytes (6 f32s)
                    (if (i32.ne (i32.load (i32.const 520)) (i32.const 24)) (then unreachable))
                    ;; Verify first f32 == 1.0 (0x3f800000) at returned ptr
                    (if (i32.ne (i32.load (i32.load (i32.const 516))) (i32.const 0x3f800000)) (then unreachable))
                )
            )
            (core instance $run_inst (instantiate $runner
                (with "env" (instance
                    (export "memory" (memory $mem))
                    (export "avail" (func $c_avail))
                    (export "load" (func $c_load))
                    (export "read" (func $c_read))
                ))
            ))
            (func (export "run") (canon lift (core func $run_inst "run")))
        )
    "#;
    let comp_bytes = SolidArtifact::build_from_bytes(gpu_wat.as_bytes(), "gpu-guest", None, None)
        .unwrap()
        .component_bytes;

    let engine = SolidEngine::new(MeteringConfig::default().with_fuel(50_000)).unwrap();
    let sup = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
    sup.add_extension(Arc::new(host.extension(
        NativePolicy::allow(["solid:gpu/compute@0.1.0"]),
        HashSet::new(),
    )));

    let rep = sup
        .run_component(WorkerSpec::from_bytes(comp_bytes.clone()).with_fuel(50_000))
        .await
        .unwrap();
    assert_eq!(rep.outcome, WorkerOutcome::Completed);
    assert!(
        rep.fuel_consumed.unwrap() >= 50,
        "expected GPU transfer fuel charge, got {:?}",
        rep.fuel_consumed
    );

    // Verify NativePolicy::Deny blocks the same component!
    let rep_denied = sup
        .run_component(
            WorkerSpec::from_bytes(comp_bytes)
                .with_fuel(50_000)
                .with_state_init(|st| {
                    st.insert_extension(WorkerNativePolicy::new(NativePolicy::Deny));
                }),
        )
        .await
        .unwrap();
    assert!(
        matches!(rep_denied.outcome, WorkerOutcome::Trapped(_)),
        "expected NativePolicy::Deny to trap on bool-returning is-available, got {:?}",
        rep_denied.outcome
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_dll_solid_onnx_runs_registered_model_and_enforces_policy_and_fuel() {
    let assets = NativeAssetRegistry::new();
    // Custom SOLIDML1 scale=3.0, bias=2.0 mock model bytes
    let mut model_bytes = b"SOLIDML1".to_vec();
    model_bytes.extend_from_slice(&3.0_f32.to_le_bytes());
    model_bytes.extend_from_slice(&2.0_f32.to_le_bytes());
    assets.register("pinot-router-v1", model_bytes);

    let host = NativePluginHost::new(assets, NativeVerificationPolicy::AllowUnsigned);
    let onnx = host
        .load_library(
            dylib_path("solid_onnx"),
            r#"{"allow_models":["pinot-router-v1"],"fuel_per_compute":20000}"#,
        )
        .unwrap();

    // Disallowed model must be rejected by MlPolicy.
    let denied = &onnx
        .invoke_raw(
            7,
            "solid:ml/inference@0.1.0",
            "load-model",
            &[SolidValue::String("untrusted-model".into())],
        )
        .unwrap()[0];
    assert!(matches!(denied, SolidValue::Result(Err(_))));

    // Allowed model executes y = 3*x + 2 via native DLL.
    let ctx_id = match &onnx
        .invoke_raw(
            7,
            "solid:ml/inference@0.1.0",
            "load-model",
            &[SolidValue::String("pinot-router-v1".into())],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
        other => panic!("unexpected load-model result: {other:?}"),
    };
    let in_bytes: Vec<u8> = [2.0_f32, 4.0].iter().flat_map(|f| f.to_le_bytes()).collect();
    onnx.invoke_raw(
        7,
        "solid:ml/inference@0.1.0",
        "set-input",
        &[
            SolidValue::U64(ctx_id),
            SolidValue::String("input".into()),
            SolidValue::Record(vec![
                ("shape".into(), SolidValue::List(vec![SolidValue::U32(2)])),
                ("dtype".into(), SolidValue::Enum("float32".into())),
                ("data".into(), SolidValue::Bytes(in_bytes)),
            ]),
        ],
    )
    .unwrap();
    onnx.invoke_raw(7, "solid:ml/inference@0.1.0", "compute", &[SolidValue::U64(ctx_id)])
        .unwrap();
    let out_tensor = match &onnx
        .invoke_raw(
            7,
            "solid:ml/inference@0.1.0",
            "get-output",
            &[SolidValue::U64(ctx_id), SolidValue::String("output".into())],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.clone(),
        other => panic!("unexpected get-output result: {other:?}"),
    };
    let out_bytes = out_tensor.record_field("data").unwrap().as_bytes().unwrap();
    let out_f32: Vec<f32> = out_bytes
        .chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    assert_eq!(out_f32, vec![8.0, 14.0]);

    // End-to-end Wasm component calling `solid:ml/inference@0.1.0` through dynamic Wasmtime Linker + fuel metering!
    let ml_wat = r#"
        (component
            (import "solid:ml/inference@0.1.0" (instance $ml
                (export "load-model" (func (param "model-id" string) (result (result u64 (error string)))))
                (export "compute" (func (param "ctx-id" u64) (result (result (error string)))))
            ))
            (alias export $ml "load-model" (func $load))
            (alias export $ml "compute" (func $compute))
            (core module $mem_mod
                (memory (export "memory") 1)
                (data (i32.const 0) "pinot-router-v1")
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                    i32.const 2048
                )
            )
            (core instance $mem_inst (instantiate $mem_mod))
            (alias core export $mem_inst "memory" (core memory $mem))
            (alias core export $mem_inst "realloc" (core func $realloc))
            (core func $c_load (canon lower (func $load) (memory $mem) (realloc $realloc)))
            (core func $c_compute (canon lower (func $compute) (memory $mem) (realloc $realloc)))
            (core module $runner
                (import "env" "memory" (memory 1))
                (import "env" "load" (func $load (param i32 i32 i32)))
                (import "env" "compute" (func $compute (param i64 i32)))
                (func (export "run")
                    (call $load (i32.const 0) (i32.const 15) (i32.const 256))
                    (if (i32.ne (i32.load8_u (i32.const 256)) (i32.const 0)) (then unreachable))
                    (call $compute (i64.load (i32.const 264)) (i32.const 512))
                    (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then unreachable))
                )
            )
            (core instance $run_inst (instantiate $runner
                (with "env" (instance
                    (export "memory" (memory $mem))
                    (export "load" (func $c_load))
                    (export "compute" (func $c_compute))
                ))
            ))
            (func (export "run") (canon lift (core func $run_inst "run")))
        )
    "#;
    let comp_bytes = SolidArtifact::build_from_bytes(ml_wat.as_bytes(), "ml-guest", None, None)
        .unwrap()
        .component_bytes;

    let engine = SolidEngine::new(MeteringConfig::default().with_fuel(50_000)).unwrap();
    let sup = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
    sup.add_extension(Arc::new(host.extension(
        NativePolicy::allow(["solid:ml/inference@0.1.0"]),
        HashSet::new(),
    )));

    let rep = sup
        .run_component(WorkerSpec::from_bytes(comp_bytes.clone()).with_fuel(50_000))
        .await
        .unwrap();
    assert_eq!(rep.outcome, WorkerOutcome::Completed);
    assert!(rep.fuel_consumed.unwrap() >= 20_000);

    // Insufficient fuel -> OutOfFuel trap!
    let rep_oof = sup
        .run_component(WorkerSpec::from_bytes(comp_bytes).with_fuel(5_000))
        .await
        .unwrap();
    assert_eq!(rep_oof.outcome, WorkerOutcome::OutOfFuel);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_dll_solid_ui_renders_dom_and_supports_cli_mode_from_wasm() {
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
                    (if (i32.eqz (call $is_avail))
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

    // 1. DOM mode DLL -> is-available() == true + render-dom outputs HTML5 markup!
    let host_dom = NativePluginHost::new(
        NativeAssetRegistry::new(),
        NativeVerificationPolicy::AllowUnsigned,
    );
    let ui_dom = host_dom
        .load_library(dylib_path("solid_ui"), r#"{"mode":"dom"}"#)
        .unwrap();

    let win_id = match &ui_dom
        .invoke_raw(
            3,
            "solid:ui/widgets@0.1.0",
            "create-window",
            &[
                SolidValue::String("Pinot Cellar".into()),
                SolidValue::U32(800),
                SolidValue::U32(600),
            ],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
        other => panic!("unexpected create-window result: {other:?}"),
    };
    ui_dom
        .invoke_raw(
            3,
            "solid:ui/widgets@0.1.0",
            "set-tree",
            &[
                SolidValue::U64(win_id),
                SolidValue::String("root".into()),
                SolidValue::List(vec![SolidValue::Record(vec![
                    ("id".into(), SolidValue::String("root".into())),
                    ("kind".into(), SolidValue::Enum("label".into())),
                    (
                        "props".into(),
                        SolidValue::List(vec![SolidValue::Record(vec![
                            ("key".into(), SolidValue::String("text".into())),
                            ("value".into(), SolidValue::String("Pinot Merlot".into())),
                        ])]),
                    ),
                    ("children".into(), SolidValue::List(vec![])),
                ])]),
            ],
        )
        .unwrap();
    let html = match &ui_dom
        .invoke_raw(3, "solid:ui/widgets@0.1.0", "render-dom", &[SolidValue::U64(win_id)])
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_str().unwrap().to_string(),
        other => panic!("unexpected render-dom result: {other:?}"),
    };
    assert!(html.contains("Pinot Merlot"));

    let engine = SolidEngine::new(MeteringConfig::unmetered()).unwrap();
    let sup_dom = Supervisor::new_with_ceiling(engine.clone(), CapabilityCeiling::sandboxed());
    sup_dom.add_extension(Arc::new(host_dom.extension(
        NativePolicy::allow(["solid:ui/widgets@0.1.0"]),
        HashSet::new(),
    )));
    let rep_dom = sup_dom
        .run_component(WorkerSpec::from_bytes(probe_bytes.clone()))
        .await
        .unwrap();
    assert_eq!(rep_dom.outcome, WorkerOutcome::Completed);

    // 2. CLI mode DLL -> is-available() == false -> probe traps!
    let host_cli = NativePluginHost::new(
        NativeAssetRegistry::new(),
        NativeVerificationPolicy::AllowUnsigned,
    );
    host_cli
        .load_library(dylib_path("solid_ui"), r#"{"mode":"cli"}"#)
        .unwrap();
    let sup_cli = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
    sup_cli.add_extension(Arc::new(host_cli.extension(
        NativePolicy::allow(["solid:ui/widgets@0.1.0"]),
        HashSet::new(),
    )));
    let rep_cli = sup_cli
        .run_component(WorkerSpec::from_bytes(probe_bytes))
        .await
        .unwrap();
    assert!(matches!(rep_cli.outcome, WorkerOutcome::Trapped(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_dll_solid_db_enforces_guardrails_and_wcu_fuel_from_wasm() {
    let host = NativePluginHost::new(
        NativeAssetRegistry::new(),
        NativeVerificationPolicy::AllowUnsigned,
    );
    let db = host
        .load_library(
            dylib_path("solid_db"),
            r#"{"tenant_prefix":"cellar","allow_scan":false,"fuel_per_wcu":5000}"#,
        )
        .unwrap();

    // Put, get, and verify scan is rejected when allow_scan == false.
    db.invoke_raw(
        1,
        "solid:db/store@0.1.0",
        "put-item",
        &[
            SolidValue::String("bottles".into()),
            SolidValue::Record(vec![
                ("pk".into(), SolidValue::String("merlot".into())),
                ("sk".into(), SolidValue::some(SolidValue::String("2026-q4".into()))),
                (
                    "attributes-json".into(),
                    SolidValue::String(r#"{"params":"1.5B"}"#.into()),
                ),
            ]),
        ],
    )
    .unwrap();
    let fetched = &db
        .invoke_raw(
            1,
            "solid:db/store@0.1.0",
            "get-item",
            &[
                SolidValue::String("bottles".into()),
                SolidValue::Record(vec![
                    ("pk".into(), SolidValue::String("merlot".into())),
                    ("sk".into(), SolidValue::some(SolidValue::String("2026-q4".into()))),
                ]),
                SolidValue::Bool(true),
            ],
        )
        .unwrap()[0];
    match fetched {
        SolidValue::Result(Ok(Some(opt))) => {
            let item = opt.as_option().unwrap().unwrap();
            assert_eq!(
                item.record_field("attributes-json").unwrap().as_str().unwrap(),
                r#"{"params":"1.5B"}"#
            );
        }
        other => panic!("unexpected get-item result: {other:?}"),
    }
    let scan_res = &db
        .invoke_raw(
            1,
            "solid:db/store@0.1.0",
            "scan",
            &[SolidValue::String("bottles".into()), SolidValue::none()],
        )
        .unwrap()[0];
    assert!(matches!(scan_res, SolidValue::Result(Err(_))));

    // Wasm guest invoking `solid:db/store@0.1.0#delete-item` via native DLL deducts >= 5000 WCU fuel!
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
                (data (i32.const 0) "bottles")
                (data (i32.const 16) "merlot")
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
                    (call $del (i32.const 0) (i32.const 7) (i32.const 16) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 512))
                )
            )
            (core instance $run_inst (instantiate $runner (with "env" (instance (export "del" (func $core_del))))))
            (func (export "run") (canon lift (core func $run_inst "run")))
        )
    "#;
    let comp_bytes = SolidArtifact::build_from_bytes(db_wat.as_bytes(), "db-native-guest", None, None)
        .unwrap()
        .component_bytes;

    let engine = SolidEngine::new(MeteringConfig::default().with_fuel(50_000)).unwrap();
    let sup = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
    sup.add_extension(Arc::new(host.extension(
        NativePolicy::allow(["solid:db/store@0.1.0"]),
        HashSet::new(),
    )));

    let rep = sup
        .run_component(WorkerSpec::from_bytes(comp_bytes.clone()).with_fuel(50_000))
        .await
        .unwrap();
    assert_eq!(rep.outcome, WorkerOutcome::Completed);
    assert!(
        rep.fuel_consumed.unwrap() >= 5_000,
        "expected >= 5000 WCU fuel charge from native DB DLL, got {:?}",
        rep.fuel_consumed
    );

    // Insufficient fuel -> OutOfFuel before write!
    let rep_oof = sup
        .run_component(WorkerSpec::from_bytes(comp_bytes).with_fuel(1_000))
        .await
        .unwrap();
    assert_eq!(rep_oof.outcome, WorkerOutcome::OutOfFuel);
}

#[test]
fn native_plugin_verification_sha256_ed25519_and_sidecar_discovery() {
    let gpu_src = dylib_path("solid_gpu");
    let raw_bytes = std::fs::read(&gpu_src).unwrap();
    let sha_hex = hex::encode(Sha256::digest(&raw_bytes));

    // 1. SHA-256 pinning: wrong hash rejected BEFORE dlopen; exact hash accepted.
    let mut bad_pins = HashMap::new();
    bad_pins.insert(
        gpu_src.file_name().unwrap().to_string_lossy().to_string(),
        "0".repeat(64),
    );
    let host_bad = NativePluginHost::new(
        NativeAssetRegistry::new(),
        NativeVerificationPolicy::RequireSha256(bad_pins),
    );
    assert!(host_bad.load_library(&gpu_src, "{}").is_err());

    let mut good_pins = HashMap::new();
    good_pins.insert(
        gpu_src.file_name().unwrap().to_string_lossy().to_string(),
        sha_hex,
    );
    let host_good = NativePluginHost::new(
        NativeAssetRegistry::new(),
        NativeVerificationPolicy::RequireSha256(good_pins),
    );
    let loaded = host_good.load_library(&gpu_src, "{}").unwrap();
    assert_eq!(loaded.descriptor.name, "solid-gpu");

    // 2. Ed25519 verification + sidecar manifest discovery in isolated temp directory.
    let tmp = std::env::temp_dir().join(format!(
        "solid-native-verify-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let copy_path = tmp.join(dylib_filename("solid_gpu"));
    std::fs::write(&copy_path, &raw_bytes).unwrap();
    write_sidecar_manifest(&copy_path, &loaded.descriptor.manifest).unwrap();

    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying_key = signing_key.verifying_key();

    // Missing .sig -> rejected!
    let host_ed = NativePluginHost::new(
        NativeAssetRegistry::new(),
        NativeVerificationPolicy::RequireEd25519(vec![verifying_key]),
    );
    assert!(host_ed.load_library(&copy_path, "{}").is_err());

    // Write valid Ed25519 signature -> succeeds!
    let sig = signing_key.sign(&raw_bytes);
    let sig_path = PathBuf::from(format!("{}.sig", copy_path.display()));
    std::fs::write(&sig_path, hex::encode(sig.to_bytes())).unwrap();
    assert!(host_ed.load_library(&copy_path, "{}").is_ok());

    // Tamper signature -> rejected!
    std::fs::write(&sig_path, "ff".repeat(64)).unwrap();
    assert!(host_ed.load_library(&copy_path, "{}").is_err());

    // Sidecar discovery finds plugin cleanly without calling init!
    let discovered_host = NativePluginHost::discover_in_dirs(
        vec![tmp.clone()],
        NativeAssetRegistry::new(),
        NativeVerificationPolicy::AllowUnsigned,
    )
    .unwrap();
    let list = discovered_host.list_discovered();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "solid-gpu");
    assert_eq!(list[0].manifest.interfaces, vec!["solid:gpu/compute@0.1.0"]);

    let _ = std::fs::remove_dir_all(&tmp);
    let _ = Path::new("");
}

#[test]
fn native_dll_solid_gpu_real_hardware_wgpu_wgsl_dispatch() {
    let host = NativePluginHost::new(
        NativeAssetRegistry::new(),
        NativeVerificationPolicy::AllowUnsigned,
    );
    let gpu = host
        .load_library(
            dylib_path("solid_gpu"),
            r#"{"backend":"auto","allow_custom_wgsl":true}"#,
        )
        .unwrap();

    let info = &gpu
        .invoke_raw(42, "solid:gpu/compute@0.1.0", "get-adapter-info", &[])
        .unwrap()[0];
    let backend = info.record_field("backend").unwrap().as_enum().unwrap();
    let name = info.record_field("name").unwrap().as_str().unwrap();
    eprintln!("native DLL solid-gpu active adapter: {name} ({backend})");

    let a_bytes: Vec<u8> = [1.5_f32, 2.5, 3.5, 4.5]
        .iter()
        .flat_map(|f| f.to_le_bytes())
        .collect();
    let b_bytes: Vec<u8> = [10.0_f32, 20.0, 30.0, 40.0]
        .iter()
        .flat_map(|f| f.to_le_bytes())
        .collect();

    let buf_a = match &gpu
        .invoke_raw(
            42,
            "solid:gpu/compute@0.1.0",
            "create-buffer",
            &[SolidValue::U64(16), SolidValue::Enum("storage".into())],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
        other => panic!("create-buffer a failed: {other:?}"),
    };
    let buf_b = match &gpu
        .invoke_raw(
            42,
            "solid:gpu/compute@0.1.0",
            "create-buffer",
            &[SolidValue::U64(16), SolidValue::Enum("storage".into())],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
        other => panic!("create-buffer b failed: {other:?}"),
    };
    let buf_out = match &gpu
        .invoke_raw(
            42,
            "solid:gpu/compute@0.1.0",
            "create-buffer",
            &[SolidValue::U64(16), SolidValue::Enum("storage".into())],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
        other => panic!("create-buffer out failed: {other:?}"),
    };

    gpu.invoke_raw(
        42,
        "solid:gpu/compute@0.1.0",
        "write-buffer",
        &[SolidValue::U64(buf_a), SolidValue::U64(0), SolidValue::Bytes(a_bytes)],
    )
    .unwrap();
    gpu.invoke_raw(
        42,
        "solid:gpu/compute@0.1.0",
        "write-buffer",
        &[SolidValue::U64(buf_b), SolidValue::U64(0), SolidValue::Bytes(b_bytes)],
    )
    .unwrap();

    let wgsl = r#"
        @group(0) @binding(0) var<storage, read> a: array<f32>;
        @group(0) @binding(1) var<storage, read> b: array<f32>;
        @group(0) @binding(2) var<storage, read_write> out: array<f32>;

        @compute @workgroup_size(4)
        fn vec_add(@builtin(global_invocation_id) id: vec3<u32>) {
            let i = id.x;
            out[i] = a[i] + b[i];
        }
    "#;
    let shader = match &gpu
        .invoke_raw(
            42,
            "solid:gpu/compute@0.1.0",
            "create-shader-module",
            &[SolidValue::String(wgsl.into())],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
        other => panic!("create-shader-module failed: {other:?}"),
    };
    let pipe = match &gpu
        .invoke_raw(
            42,
            "solid:gpu/compute@0.1.0",
            "create-compute-pipeline",
            &[SolidValue::U64(shader), SolidValue::String("vec_add".into())],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
        other => panic!("create-compute-pipeline failed: {other:?}"),
    };
    let batch_res = &gpu
        .invoke_raw(
            42,
            "solid:gpu/compute@0.1.0",
            "submit-batch",
            &[SolidValue::List(vec![SolidValue::Record(vec![
                ("pipeline-id".into(), SolidValue::U64(pipe)),
                (
                    "bindings".into(),
                    SolidValue::List(vec![
                        SolidValue::Record(vec![
                            ("binding".into(), SolidValue::U32(0)),
                            ("buffer-id".into(), SolidValue::U64(buf_a)),
                        ]),
                        SolidValue::Record(vec![
                            ("binding".into(), SolidValue::U32(1)),
                            ("buffer-id".into(), SolidValue::U64(buf_b)),
                        ]),
                        SolidValue::Record(vec![
                            ("binding".into(), SolidValue::U32(2)),
                            ("buffer-id".into(), SolidValue::U64(buf_out)),
                        ]),
                    ]),
                ),
                ("workgroups-x".into(), SolidValue::U32(1)),
                ("workgroups-y".into(), SolidValue::U32(1)),
                ("workgroups-z".into(), SolidValue::U32(1)),
            ])])],
        )
        .unwrap()[0];
    assert!(matches!(batch_res, SolidValue::Result(Ok(_))), "submit-batch failed: {batch_res:?}");

    let raw = match &gpu
        .invoke_raw(
            42,
            "solid:gpu/compute@0.1.0",
            "read-buffer",
            &[SolidValue::U64(buf_out), SolidValue::U64(0), SolidValue::U64(16)],
        )
        .unwrap()[0]
    {
        SolidValue::Result(Ok(Some(v))) => v.as_bytes().unwrap(),
        other => panic!("read-buffer failed: {other:?}"),
    };
    let out: Vec<f32> = raw
        .chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    assert_eq!(out, vec![11.5, 22.5, 33.5, 44.5]);
    gpu.on_worker_drop(42);
}

