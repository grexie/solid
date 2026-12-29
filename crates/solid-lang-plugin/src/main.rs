//! Standalone WASI Preview 2 Language Host Plugin (`<lang>.solid-plugin`).
//!
//! Compiled once per language (`--target wasm32-wasip2 --features lang-<lang>`) and packaged
//! as `<lang>.solid-plugin` in the same directory as the `solid` runtime binary.
//!
//! At runtime, `solid` discovers `*.solid-plugin` files in its executable directory,
//! precompiles and caches each into a `.csolid` file in `tmp`, and invokes the language host
//! on demand during `solid build --<lang>`, `solid run --<lang>` (watch mode), and playground runs.

use serde::Serialize;
use solid_compiler::component::{is_wit_exportable_sig, to_wit_kebab};
use solid_compiler::ir::IrExport;
use solid_compiler::types::IrType;
use solid_compiler::{
    compile_ir_to_wasm, compile_source_snippet_to_ir, get_frontend, language_runtime_stub_bytes,
    BuildRequest, Language, WasiUsage, RUNTIME_STUB_VERSION,
};
use std::path::Path;

#[derive(Serialize)]
struct PluginInfoResponse {
    ok: bool,
    protocol: &'static str,
    language: &'static str,
    version: &'static str,
    extensions: &'static [&'static str],
    runtime_stub_version: &'static str,
}

#[derive(Serialize)]
struct WitExportDto {
    name: String,
    params: Vec<(String, String)>,
    ret: Option<String>,
}

#[derive(Serialize)]
struct PluginCompileResponse {
    ok: bool,
    language: String,
    artifact_name: String,
    project_root: String,
    manifest_json: Option<serde_json::Value>,
    manifest_toml: Option<String>,
    core_wasm_hex: String,
    wasi_usage: WasiUsage,
    wit_exports: Vec<WitExportDto>,
    watched_files: Vec<String>,
    runtime_stub_version: String,
    runtime_stub_hex: String,
}

#[derive(Serialize)]
struct PluginErrorResponse {
    ok: bool,
    error: String,
}

fn compiled_language() -> Option<Language> {
    #[cfg(feature = "lang-typescript")]
    return Some(Language::TypeScript);
    #[cfg(feature = "lang-rust")]
    return Some(Language::Rust);
    #[cfg(feature = "lang-go")]
    return Some(Language::Go);
    #[cfg(feature = "lang-c")]
    return Some(Language::C);
    #[cfg(feature = "lang-cpp")]
    return Some(Language::Cpp);
    #[cfg(feature = "lang-swift")]
    return Some(Language::Swift);
    #[cfg(feature = "lang-java")]
    return Some(Language::Java);
    #[cfg(feature = "lang-python")]
    return Some(Language::Python);
    #[cfg(feature = "lang-cs")]
    return Some(Language::CSharp);
    #[cfg(feature = "lang-vb")]
    return Some(Language::VisualBasic);
    #[cfg(feature = "lang-ruby")]
    return Some(Language::Ruby);
    #[cfg(feature = "lang-fortran")]
    return Some(Language::Fortran);
    #[cfg(feature = "lang-haskell")]
    return Some(Language::Haskell);
    #[cfg(feature = "lang-apl")]
    return Some(Language::Apl);
    #[cfg(feature = "lang-cobol")]
    return Some(Language::Cobol);
    #[cfg(feature = "lang-kotlin")]
    return Some(Language::Kotlin);
    #[cfg(feature = "lang-zig")]
    return Some(Language::Zig);
    #[cfg(feature = "lang-erlang")]
    return Some(Language::Erlang);
    #[cfg(feature = "lang-lua")]
    return Some(Language::Lua);
    #[cfg(feature = "lang-pascal")]
    return Some(Language::Pascal);
    #[cfg(feature = "lang-ada")]
    return Some(Language::Ada);
    #[cfg(feature = "lang-prolog")]
    return Some(Language::Prolog);
    #[allow(unreachable_code)]
    None
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("info");

    match cmd {
        "info" => {
            let Some(lang) = compiled_language() else {
                emit_error("no language feature compiled into this plugin");
                return;
            };
            let resp = PluginInfoResponse {
                ok: true,
                protocol: "solid-language-host/1",
                language: lang.display_name(),
                version: env!("CARGO_PKG_VERSION"),
                extensions: lang.extensions(),
                runtime_stub_version: RUNTIME_STUB_VERSION,
            };
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        "compile-project" => {
            let lang_arg = flag_val(&args, "--lang");
            let input_arg = flag_val(&args, "--input").unwrap_or_else(|| "/workspace".to_string());
            let name_override = flag_val(&args, "--name");

            let lang = lang_arg
                .as_deref()
                .and_then(Language::parse_name)
                .or_else(compiled_language);
            let Some(lang) = lang else {
                emit_error("missing or unsupported --lang");
                return;
            };

            let frontend = match get_frontend(lang) {
                Ok(f) => f,
                Err(e) => {
                    emit_error(&e.to_string());
                    return;
                }
            };
            let req = BuildRequest {
                input: Path::new(&input_arg),
                name_override: name_override.as_deref(),
            };
            let result = match frontend.compile(&req) {
                Ok(r) => r,
                Err(e) => {
                    emit_error(&e.to_string());
                    return;
                }
            };
            let core_wasm = match compile_ir_to_wasm(&result.ir) {
                Ok(w) => w,
                Err(e) => {
                    emit_error(&e.to_string());
                    return;
                }
            };
            let stub = language_runtime_stub_bytes(lang);
            let (manifest_json, manifest_toml) = match result.manifest {
                Some(m) => (m.raw_json, m.raw_toml),
                None => (None, None),
            };
            let resp = PluginCompileResponse {
                ok: true,
                language: lang.display_name().to_string(),
                artifact_name: result.artifact_name,
                project_root: result.project_root.to_string_lossy().into_owned(),
                manifest_json,
                manifest_toml,
                core_wasm_hex: to_hex(&core_wasm),
                wasi_usage: result.ir.wasi_usage,
                wit_exports: collect_wit_exports(&result.ir.exports),
                watched_files: result
                    .watched_files
                    .into_iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect(),
                runtime_stub_version: RUNTIME_STUB_VERSION.to_string(),
                runtime_stub_hex: to_hex(&stub),
            };
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        "compile-snippet" => {
            let lang_arg = flag_val(&args, "--lang");
            let name = flag_val(&args, "--name").unwrap_or_else(|| "snippet".to_string());
            let src_path = flag_val(&args, "--file").unwrap_or_else(|| "/src/snippet".to_string());

            let lang = lang_arg
                .as_deref()
                .and_then(Language::parse_name)
                .or_else(compiled_language);
            let Some(lang) = lang else {
                emit_error("missing or unsupported --lang");
                return;
            };
            let source = match std::fs::read_to_string(&src_path) {
                Ok(s) => s,
                Err(e) => {
                    emit_error(&format!("failed to read snippet '{src_path}': {e}"));
                    return;
                }
            };
            let ir = match compile_source_snippet_to_ir(lang, &source, &name) {
                Ok(ir) => ir,
                Err(e) => {
                    emit_error(&e.to_string());
                    return;
                }
            };
            let core_wasm = match compile_ir_to_wasm(&ir) {
                Ok(w) => w,
                Err(e) => {
                    emit_error(&e.to_string());
                    return;
                }
            };
            let stub = language_runtime_stub_bytes(lang);
            let resp = PluginCompileResponse {
                ok: true,
                language: lang.display_name().to_string(),
                artifact_name: name,
                project_root: "/src".to_string(),
                manifest_json: None,
                manifest_toml: None,
                core_wasm_hex: to_hex(&core_wasm),
                wasi_usage: ir.wasi_usage,
                wit_exports: collect_wit_exports(&ir.exports),
                watched_files: vec![src_path],
                runtime_stub_version: RUNTIME_STUB_VERSION.to_string(),
                runtime_stub_hex: to_hex(&stub),
            };
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        other => emit_error(&format!("unknown language host command '{other}'")),
    }
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn emit_error(msg: &str) {
    let resp = PluginErrorResponse {
        ok: false,
        error: msg.to_string(),
    };
    println!("{}", serde_json::to_string(&resp).unwrap());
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

fn wit_scalar_label(ty: &IrType) -> Option<&'static str> {
    match ty {
        IrType::Number | IrType::Literal(solid_compiler::types::LiteralType::Number(_)) => {
            Some("f64")
        }
        IrType::BigInt => Some("s64"),
        IrType::Int32 => Some("s32"),
        IrType::Boolean | IrType::Literal(solid_compiler::types::LiteralType::Boolean(_)) => {
            Some("bool")
        }
        _ => None,
    }
}

fn collect_wit_exports(exports: &[IrExport]) -> Vec<WitExportDto> {
    let mut out = Vec::new();
    for exp in exports {
        if !is_wit_exportable_sig(&exp.sig) {
            continue;
        }
        let Some(wit_name) = to_wit_kebab(&exp.name) else {
            continue;
        };
        let params = exp
            .sig
            .params
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                let pname = to_wit_kebab(&p.name).unwrap_or_else(|| format!("p{i}"));
                let pty = wit_scalar_label(&p.ty)?.to_string();
                Some((pname, pty))
            })
            .collect();
        let ret = wit_scalar_label(&exp.sig.ret).map(|s| s.to_string());
        out.push(WitExportDto {
            name: wit_name,
            params,
            ret,
        });
    }
    out
}
