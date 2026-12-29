//! Standalone WASI Preview 2 Platform Assembler Plugin (`pkg-<platform>.solid-plugin`).
//!
//! Zero-LLVM native optimizing compiler & platform executable assembler packaged as a sandboxed
//! `.solid-plugin` (`kind = "platform-assembler"`).
//!
//! Runs inside Solid's independent bootstrap WASI Preview 2 host and executes the 4 versioned
//! pipeline stages:
//! - Stage 1: Core Wasm extraction from `.solid` / WASI P2 component
//! - Stage 2 (`solid-opt/v1`): Cranelift SSA e-graph optimization
//! - Stage 3 (`solid-isel-regalloc/v1`): Native ISLE instruction selection & `regalloc2`
//! - Stage 4 (`solid-link/v1`): Pure-Rust relocation linking & ELF64 / Mach-O 64-bit / PE32+ emission

use serde::Serialize;
use solid_native_asm::{
    assemble_native_executable, inspect_standalone_compatibility, NativePlatform, StageVersionsV1,
};

#[derive(Serialize)]
struct InfoResponse {
    ok: bool,
    protocol: &'static str,
    platform: &'static str,
    slug: &'static str,
    arch: &'static str,
    format: &'static str,
    optimizer: &'static str,
    stages: StageVersionsV1,
    zero_llvm: bool,
}

#[derive(Serialize)]
struct CompatResponse {
    ok: bool,
    standalone: bool,
    unsupported_imports: Vec<String>,
}

#[derive(Serialize)]
struct AssembleResponse {
    ok: bool,
    platform: String,
    arch: String,
    format: String,
    optimizer: String,
    stages: StageVersionsV1,
    entry_vaddr: u64,
    text_bytes: usize,
    total_bytes: usize,
    functions_compiled: usize,
    sha256: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    ok: bool,
    error: String,
}

fn compiled_platform() -> Option<NativePlatform> {
    #[cfg(feature = "platform-darwin-arm64")]
    return Some(NativePlatform::DarwinArm64);
    #[cfg(feature = "platform-darwin-amd64")]
    return Some(NativePlatform::DarwinAmd64);
    #[cfg(feature = "platform-linux-arm64")]
    return Some(NativePlatform::LinuxArm64);
    #[cfg(feature = "platform-linux-amd64")]
    return Some(NativePlatform::LinuxAmd64);
    #[cfg(feature = "platform-windows-amd64")]
    return Some(NativePlatform::WindowsAmd64);
    #[cfg(feature = "platform-windows-arm64")]
    return Some(NativePlatform::WindowsArm64);
    #[allow(unreachable_code)]
    None
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    for i in 0..args.len() {
        if args[i] == name {
            return args.get(i + 1).cloned();
        }
    }
    None
}

fn emit_err(msg: &str) {
    println!(
        "{}",
        serde_json::to_string(&ErrorResponse {
            ok: false,
            error: msg.to_string(),
        })
        .unwrap()
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("info");

    let Some(platform) = compiled_platform() else {
        emit_err("no target platform feature compiled into this solid-pkg-plugin");
        return;
    };

    match cmd {
        "info" => {
            let resp = InfoResponse {
                ok: true,
                protocol: "solid-platform-assembler/1",
                platform: platform.label(),
                slug: platform.slug(),
                arch: platform.arch().name(),
                format: platform.format_name(),
                optimizer: "cranelift-egraph-speed",
                stages: StageVersionsV1::default(),
                zero_llvm: true,
            };
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        "check" => {
            let input_path = flag_val(&args, "--input").unwrap_or_else(|| "/in/app.solid".to_string());
            let bytes = match std::fs::read(&input_path) {
                Ok(b) => b,
                Err(e) => {
                    emit_err(&format!("failed to read '{input_path}': {e}"));
                    return;
                }
            };
            match inspect_standalone_compatibility(&bytes) {
                Ok(unsup) => {
                    let resp = CompatResponse {
                        ok: true,
                        standalone: unsup.is_empty(),
                        unsupported_imports: unsup,
                    };
                    println!("{}", serde_json::to_string(&resp).unwrap());
                }
                Err(e) => emit_err(&e.to_string()),
            }
        }
        "assemble" => {
            let input_path = flag_val(&args, "--input").unwrap_or_else(|| "/in/app.solid".to_string());
            let output_path = flag_val(&args, "--output").unwrap_or_else(|| "/out/app".to_string());
            let app_name = flag_val(&args, "--name").unwrap_or_else(|| "solid-app".to_string());

            let bytes = match std::fs::read(&input_path) {
                Ok(b) => b,
                Err(e) => {
                    emit_err(&format!("failed to read '{input_path}': {e}"));
                    return;
                }
            };
            let linked = match assemble_native_executable(&bytes, platform, &app_name) {
                Ok(l) => l,
                Err(e) => {
                    emit_err(&e.to_string());
                    return;
                }
            };
            if let Err(e) = std::fs::write(&output_path, &linked.bytes) {
                emit_err(&format!("failed to write '{output_path}': {e}"));
                return;
            }
            let resp = AssembleResponse {
                ok: true,
                platform: linked.platform,
                arch: linked.arch,
                format: linked.format,
                optimizer: linked.optimizer,
                stages: linked.stage_versions,
                entry_vaddr: linked.entry_vaddr,
                text_bytes: linked.text_bytes,
                total_bytes: linked.total_bytes,
                functions_compiled: linked.functions_compiled,
                sha256: linked.sha256,
            };
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        other => emit_err(&format!("unknown solid-pkg-plugin command '{other}'")),
    }
}
