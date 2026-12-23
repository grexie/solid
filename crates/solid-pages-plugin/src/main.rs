//! Standalone WASI Preview 2 Grexie Pages Plugin (`pages.solid-plugin`).
//!
//! Compiled once to `wasm32-wasip2` and packaged as `pages.solid-plugin` alongside the
//! `solid` runtime binary (next to the 11 `<lang>.solid-plugin` language host plugins).
//!
//! At runtime, `solid` discovers `pages.solid-plugin` via fast header-only enumeration
//! (zero Wasmtime cost on `solid --help` / `solid plugins`), compiles and caches it into
//! a `.csolid` file in `tmp` on demand when `solid build --pages` or `solid run --pages`
//! is invoked, and executes it inside a sandboxed Wasmtime instance (`NetPolicy::Deny`).

use serde::Serialize;
use solid_compiler::{compile_pages_tree, pages_runtime_stub_bytes, RUNTIME_STUB_VERSION};
use std::fs;
use std::path::Path;

/// Embedded Grexie Pages WASI Preview 2 HTTP runtime component (`wasi:http/incoming-handler`).
const PAGES_SERVER_WASM: &[u8] = include_bytes!("../../solid-compiler/assets/pages-server.wasm");

#[derive(Serialize)]
struct PagesPluginInfo {
    ok: bool,
    protocol: &'static str,
    kind: &'static str,
    name: &'static str,
    homepage: &'static str,
    version: &'static str,
    cli_flags: &'static [&'static str],
    extensions: &'static [&'static str],
    runtime_stub_version: &'static str,
    pages_server_wasm_bytes: usize,
}

#[derive(Serialize)]
struct PagesCompileResponse {
    ok: bool,
    artifact_name: String,
    project_root: String,
    page_count: usize,
    vfs_paths: Vec<String>,
    watched_files: Vec<String>,
    manifest_toml: Option<String>,
    runtime_stub_version: String,
    runtime_stub_hex: String,
}

#[derive(Serialize)]
struct PluginErrorResponse {
    ok: bool,
    error: String,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("info");

    match cmd {
        "info" => {
            let resp = PagesPluginInfo {
                ok: true,
                protocol: "solid-pages-host/1",
                kind: "pages-host",
                name: "solid-pages",
                homepage: "https://pages.grexie.com",
                version: env!("CARGO_PKG_VERSION"),
                cli_flags: &["--pages"],
                extensions: &["md", "css"],
                runtime_stub_version: RUNTIME_STUB_VERSION,
                pages_server_wasm_bytes: PAGES_SERVER_WASM.len(),
            };
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        "compile-pages" => {
            let input_arg = flag_val(&args, "--input").unwrap_or_else(|| "/workspace".to_string());
            let out_arg = flag_val(&args, "--out").unwrap_or_else(|| "/out".to_string());
            let name_override = flag_val(&args, "--name");

            let site = match compile_pages_tree(Path::new(&input_arg), name_override.as_deref()) {
                Ok(s) => s,
                Err(e) => {
                    emit_error(&e.to_string());
                    return;
                }
            };

            let out_root = Path::new(&out_arg);
            let public_out = out_root.join("public");
            let mut vfs_paths = Vec::with_capacity(site.vfs_files.len());
            for (rel, bytes) in &site.vfs_files {
                let dest = public_out.join(rel);
                if let Some(parent) = dest.parent() {
                    if let Err(e) = fs::create_dir_all(parent) {
                        emit_error(&format!("failed to create dir '{}': {e}", parent.display()));
                        return;
                    }
                }
                if let Err(e) = fs::write(&dest, bytes) {
                    emit_error(&format!("failed to write '{}': {e}", dest.display()));
                    return;
                }
                vfs_paths.push(rel.clone());
            }

            if let Err(e) = fs::write(out_root.join("pages-server.wasm"), PAGES_SERVER_WASM) {
                emit_error(&format!("failed to write pages-server.wasm: {e}"));
                return;
            }

            let manifest_toml = site.manifest.as_ref().and_then(|m| m.raw_toml.clone());
            let stub = pages_runtime_stub_bytes();
            let resp = PagesCompileResponse {
                ok: true,
                artifact_name: site.artifact_name,
                project_root: site.project_root.to_string_lossy().into_owned(),
                page_count: site.page_count,
                vfs_paths,
                watched_files: site
                    .watched_files
                    .into_iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect(),
                manifest_toml,
                runtime_stub_version: RUNTIME_STUB_VERSION.to_string(),
                runtime_stub_hex: to_hex(&stub),
            };
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        other => emit_error(&format!(
            "unknown pages plugin command '{other}' (expected 'info' or 'compile-pages')"
        )),
    }
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn emit_error(msg: &str) {
    let resp = PluginErrorResponse {
        ok: false,
        error: msg.to_string(),
    };
    println!("{}", serde_json::to_string(&resp).unwrap());
    std::process::exit(1);
}
