//! Core packaged-executable runtime (`core` piece) for Solid.
//!
//! Contains ZERO networking crates, ZERO Tokio, ZERO Cranelift compiler, and ZERO filesystem code.
//! Optional capabilities (`net-tcp-tls`, `outbound-http`, `inbound-http`, `vfs`, `s3`,
//! `crypto`, `ml-onnx`, `ui`) register themselves through `solid_rt_link_manifest` when
//! linked into the final native executable by `solid pkg`.

pub mod bundle;
pub mod engine;
pub mod hooks;
pub mod wasi_cli;

pub use bundle::{
    parse_ed25519_public_key, parse_mldsa65_public_key, PackedMount, RuntimeArtifact,
    RuntimeBundle, RuntimeManifest, S3MountConfig,
};
pub use engine::{
    add_cli_only_wasi_to_linker, build_configured_store, component_exports_http, consume_host_fuel,
    run_cli_component, MeteringOptions, RuntimeEngine, RuntimeWorkerState,
};
pub use hooks::{
    CliRunContext, GlobalServices, InboundServeContext, SolidRuntimeHooks, CAP_CORE, CAP_CRYPTO,
    CAP_INBOUND_HTTP, CAP_ML_ONNX, CAP_NET_TCP_TLS, CAP_OUTBOUND_HTTP, CAP_S3, CAP_UI, CAP_VFS,
    SOLID_RT_ABI_VERSION,
};

use anyhow::{bail, Context, Result};
use std::time::Duration;
use wasmtime::component::Linker;

extern "C" {
    /// Synthesized at link time into `solid_app_glue.o` by `solid pkg`.
    /// Calls `solid_rt_register_<cap>(hooks)` ONLY for capabilities linked into this executable.
    fn solid_rt_link_manifest(hooks: *mut SolidRuntimeHooks);

    /// Link-time authenticated SHA-256 of the `SOLARC` payload archive (all-zeroes if unpinned).
    static SOLID_RT_EXPECTED_ARCHIVE_SHA256: [u8; 32];
}

pub fn run_packaged_main() -> i32 {
    match run_packaged_main_inner() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("solid runtime error: {err:#}");
            1
        }
    }
}

fn run_packaged_main_inner() -> Result<i32> {
    // 1. Populate C-ABI hooks from the linked capability pieces.
    let mut hooks = SolidRuntimeHooks::default();
    unsafe {
        solid_rt_link_manifest(&mut hooks as *mut SolidRuntimeHooks);
    }
    if hooks.abi_version != SOLID_RT_ABI_VERSION {
        bail!(
            "incompatible Solid runtime ABI version {} (expected {SOLID_RT_ABI_VERSION})",
            hooks.abi_version
        );
    }

    // 2. Load embedded SOLIDPKG bundle from our own executable (zero disk extraction).
    let exe_path = std::env::current_exe().context("failed to determine current executable path")?;
    let bundle = RuntimeBundle::load_from_executable(&exe_path)?;

    // 3. Authenticate archive hash (link-time .rodata) + Ed25519 / ML-DSA-65 signatures fail-closed.
    let expected_sha = unsafe { SOLID_RT_EXPECTED_ARCHIVE_SHA256 };
    let trusted_key = std::env::var("SOLID_TRUSTED_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| parse_ed25519_public_key(&s))
        .transpose()?;
    let trusted_pq = std::env::var("SOLID_TRUSTED_PQ_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| parse_mldsa65_public_key(&s))
        .transpose()?;
    let allow_self_signed = matches!(
        std::env::var("SOLID_ALLOW_SELF_SIGNED").ok().as_deref(),
        Some("1" | "true" | "yes")
    );
    let require_sig = matches!(
        std::env::var("SOLID_REQUIRE_SIGNATURE").ok().as_deref(),
        Some("1" | "true" | "yes")
    );
    bundle.verify_authenticity(
        &expected_sha,
        trusted_key.as_ref(),
        trusted_pq.as_deref(),
        allow_self_signed,
        require_sig,
    )?;

    // 4. Initialize Wasmtime runtime-only engine matching the manifest's metering flags.
    let fuel = std::env::var("SOLID_FUEL")
        .or_else(|_| std::env::var("SOLID_FUEL_DEFAULT"))
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .or(bundle.manifest.metering.fuel_default);
    let timeout_ms = std::env::var("SOLID_TIMEOUT_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .or(bundle.manifest.metering.timeout_ms);
    let epoch_ms = bundle
        .manifest
        .metering
        .epoch_interval_ms
        .or_else(|| timeout_ms.map(|_| 10));
    let max_memory_bytes = std::env::var("SOLID_MAX_MEMORY")
        .or_else(|_| std::env::var("SOLID_MAX_MEMORY_BYTES"))
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .or(bundle.manifest.metering.max_memory_bytes);

    let engine = RuntimeEngine::new(MeteringOptions {
        fuel,
        epoch_interval: epoch_ms.map(Duration::from_millis),
        timeout: timeout_ms.map(Duration::from_millis),
        max_memory_bytes,
    })?;

    // 5. Deserialize authenticated AOT `.cwasm` entry component (NEVER JIT!).
    let entry_art = bundle.entry_artifact()?;
    let Some(cwasm_bytes) = entry_art.cwasm_bytes.as_deref() else {
        bail!(
            "packaged executable entry '{}' does not contain precompiled .cwasm machine code",
            bundle.manifest.app.entry
        );
    };
    let component = unsafe { engine.deserialize_authenticated_cwasm(cwasm_bytes)? };

    // 6. Build Linker with CLI-only WASI + ONLY the capabilities linked into this executable.
    let sandbox = matches!(
        std::env::var("SOLID_SANDBOX").ok().as_deref(),
        Some("1" | "true" | "yes")
    );
    let mut services = GlobalServices::default();
    if let Some(init_vfs) = hooks.init_vfs_mounts {
        let rc = init_vfs(&bundle as *const RuntimeBundle, &mut services as *mut GlobalServices, sandbox);
        if rc != 0 {
            bail!("failed to initialize VFS mounts (rc={rc})");
        }
    }
    if let Some(mount_s3) = hooks.mount_s3_storage {
        let rc = mount_s3(&bundle as *const RuntimeBundle, &mut services as *mut GlobalServices);
        if rc != 0 {
            bail!("failed to initialize S3 storage mounts (rc={rc})");
        }
    }

    let mut linker = Linker::<RuntimeWorkerState>::new(engine.engine());
    add_cli_only_wasi_to_linker(&mut linker)?;

    if let Some(reg_vfs) = hooks.register_vfs {
        if reg_vfs(&mut linker as *mut _) != 0 {
            bail!("failed to register VFS capability on Wasmtime linker");
        }
    }
    if let Some(reg_out) = hooks.register_outbound_http {
        if reg_out(&mut linker as *mut _, &mut hooks as *mut _) != 0 {
            bail!("failed to register outbound-http capability on Wasmtime linker");
        }
    }
    if let Some(reg_in) = hooks.register_inbound_http {
        if reg_in(&mut linker as *mut _, &mut hooks as *mut _) != 0 {
            bail!("failed to register inbound-http capability on Wasmtime linker");
        }
    }
    if let Some(reg_crypto) = hooks.register_crypto {
        if reg_crypto(&mut linker as *mut _) != 0 {
            bail!("failed to register crypto capability on Wasmtime linker");
        }
    }
    if let Some(reg_ml) = hooks.register_ml_onnx {
        if reg_ml(&mut linker as *mut _) != 0 {
            bail!("failed to register ml-onnx capability on Wasmtime linker");
        }
    }
    if let Some(reg_ui) = hooks.register_ui {
        if reg_ui(&mut linker as *mut _) != 0 {
            bail!("failed to register ui capability on Wasmtime linker");
        }
    }

    // 7. Dispatch either `wasi:http/incoming-handler` server OR `wasi:cli/run`.
    if component_exports_http(&engine, &component) {
        let Some(serve_fn) = hooks.serve_inbound_http else {
            bail!(
                "component '{}' exports wasi:http/incoming-handler but inbound-http capability was not linked",
                bundle.manifest.app.name
            );
        };
        let mut err_out: Option<String> = None;
        let ctx = InboundServeContext {
            engine: &engine as *const _,
            component: &component as *const _,
            linker: &linker as *const _,
            bundle: &bundle as *const _,
            hooks: &hooks as *const _,
            sandbox,
            error_out: &mut err_out as *mut _,
        };
        set_global_services(services);
        let rc = serve_fn(&ctx as *const _);
        if rc != 0 {
            bail!(
                "{}",
                err_out.unwrap_or_else(|| format!("inbound HTTP server exited with code {rc}"))
            );
        }
        return Ok(0);
    }

    let mut guest_args = vec![bundle.manifest.app.name.clone()];
    guest_args.extend(std::env::args().skip(1));
    let env_vars: Vec<(String, String)> = if sandbox {
        Vec::new()
    } else {
        std::env::vars().collect()
    };
    let mut state = RuntimeWorkerState::new(&guest_args, &env_vars, max_memory_bytes, sandbox);
    if let Some(init_net) = hooks.init_net_state {
        init_net(&mut state as *mut _);
    }
    if let Some(init_vfs_st) = hooks.init_vfs_state {
        init_vfs_st(&mut state as *mut _, &services as *const _);
    }

    // Run on Tokio reactor ONLY if `net-tcp-tls` was linked; otherwise run with pure-std
    // zero-network `block_on_core` (zero Tokio, zero mio, zero sockets!).
    if let Some(run_with_net) = hooks.run_cli_with_net {
        let mut state_slot = Some(state);
        let mut exit_code: i32 = 0;
        let mut err_out: Option<String> = None;
        let ctx = CliRunContext {
            engine: &engine as *const _,
            linker: &linker as *const _,
            component: &component as *const _,
            state: &mut state_slot as *mut _,
            exit_code_out: &mut exit_code as *mut _,
            error_out: &mut err_out as *mut _,
        };
        let rc = run_with_net(&ctx as *const _);
        if rc != 0 {
            bail!(
                "{}",
                err_out.unwrap_or_else(|| format!("CLI execution failed with rc={rc}"))
            );
        }
        return Ok(exit_code);
    }

    wasi_cli::block_on_core(run_cli_component(&engine, &linker, &component, state))
}

static GLOBAL_SERVICES: std::sync::OnceLock<GlobalServices> = std::sync::OnceLock::new();

pub fn set_global_services(services: GlobalServices) {
    let _ = GLOBAL_SERVICES.set(services);
}

pub fn global_services() -> Option<&'static GlobalServices> {
    GLOBAL_SERVICES.get()
}
