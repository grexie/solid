#[cfg(feature = "native")]
use crate::error::{CompilerError, CompilerResult};
#[cfg(feature = "native")]
use crate::ir::{IrExport, WasiUsage};
use crate::types::{FnSig, IrType};
#[cfg(feature = "native")]
use wit_component::{ComponentEncoder, StringEncoding};
#[cfg(feature = "native")]
use wit_parser::{Resolve, UnresolvedPackageGroup};

/// Converts a camelCase / snake_case identifier into a valid WIT kebab-case identifier.
pub fn to_wit_kebab(name: &str) -> Option<String> {
    let mut out = String::new();
    let mut prev_lower = false;
    let mut prev_dash = true;
    for ch in name.chars() {
        if ch == '_' || ch == '-' {
            if !prev_dash {
                out.push('-');
                prev_dash = true;
            }
            prev_lower = false;
        } else if ch.is_ascii_uppercase() {
            if prev_lower && !prev_dash {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
            prev_lower = false;
            prev_dash = false;
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
            prev_dash = false;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty()
        || !trimmed.chars().next().unwrap().is_ascii_lowercase()
        || matches!(
            trimmed.as_str(),
            "run"
                | "func"
                | "type"
                | "record"
                | "variant"
                | "enum"
                | "flags"
                | "list"
                | "option"
                | "result"
                | "tuple"
                | "world"
                | "interface"
                | "import"
                | "export"
                | "package"
                | "use"
                | "as"
                | "from"
                | "with"
                | "resource"
                | "own"
                | "borrow"
                | "static"
                | "constructor"
                | "include"
        )
    {
        None
    } else {
        Some(trimmed)
    }
}

/// Checks whether a function signature can be cleanly exported as a Component Model WIT function
/// (direct scalar parameters and scalar/void return).
pub fn is_wit_exportable_sig(sig: &FnSig) -> bool {
    let param_ok = |t: &IrType| wit_scalar_type(t).is_some();
    let ret_ok = |t: &IrType| matches!(t, IrType::Void | IrType::Undefined) || wit_scalar_type(t).is_some();
    sig.params.iter().all(|p| param_ok(&p.ty)) && ret_ok(&sig.ret)
}

fn wit_scalar_type(ty: &IrType) -> Option<&'static str> {
    match ty {
        IrType::Number | IrType::Literal(crate::types::LiteralType::Number(_)) => Some("f64"),
        IrType::BigInt => Some("s64"),
        IrType::Int32 => Some("s32"),
        IrType::Boolean | IrType::Literal(crate::types::LiteralType::Boolean(_)) => Some("bool"),
        _ => None,
    }
}

#[cfg(feature = "native")]
const WASI_HTTP_IO_WIT: &str = include_str!("../wit/wasi-http/io.wit");
#[cfg(feature = "native")]
const WASI_HTTP_CLOCKS_WIT: &str = include_str!("../wit/wasi-http/clocks.wit");
#[cfg(feature = "native")]
const WASI_HTTP_TYPES_WIT: &str = include_str!("../wit/wasi-http/http.wit");

/// Embeds minimal WASI Preview 2 component metadata into `core_wasm` and encodes it into a
/// validated, compact WebAssembly Component using `wit-component`.
#[cfg(feature = "native")]
pub fn encode_wasip2_component(
    mut core_wasm: Vec<u8>,
    wasi: &WasiUsage,
    exports: &[IrExport],
) -> CompilerResult<Vec<u8>> {
    let mut resolve = Resolve::new();

    if wasi.http_handler {
        let io_grp = UnresolvedPackageGroup::parse("wasi-io.wit", WASI_HTTP_IO_WIT)
            .map_err(|e| CompilerError::Codegen(format!("internal wasi:io WIT error: {e}")))?;
        resolve
            .push_group(io_grp)
            .map_err(|e| CompilerError::Codegen(format!("internal wasi:io resolve error: {e}")))?;

        let clocks_grp = UnresolvedPackageGroup::parse("wasi-clocks.wit", WASI_HTTP_CLOCKS_WIT)
            .map_err(|e| CompilerError::Codegen(format!("internal wasi:clocks WIT error: {e}")))?;
        resolve
            .push_group(clocks_grp)
            .map_err(|e| CompilerError::Codegen(format!("internal wasi:clocks resolve error: {e}")))?;

        let http_grp = UnresolvedPackageGroup::parse("wasi-http.wit", WASI_HTTP_TYPES_WIT)
            .map_err(|e| CompilerError::Codegen(format!("internal wasi:http WIT error: {e}")))?;
        resolve
            .push_group(http_grp)
            .map_err(|e| CompilerError::Codegen(format!("internal wasi:http resolve error: {e}")))?;

        let needs_cli = wasi.stdout || wasi.stderr || wasi.exit || wasi.args || wasi.env;
        if needs_cli {
            let mut cli_wit = String::from("package wasi:cli@0.2.0;\n\n");
            if wasi.stdout {
                cli_wit.push_str(
                    "interface stdout {\n    use wasi:io/streams@0.2.0.{output-stream};\n    get-stdout: func() -> output-stream;\n}\n",
                );
            }
            if wasi.stderr {
                cli_wit.push_str(
                    "\ninterface stderr {\n    use wasi:io/streams@0.2.0.{output-stream};\n    get-stderr: func() -> output-stream;\n}\n",
                );
            }
            if wasi.exit {
                cli_wit.push_str("\ninterface exit {\n    exit: func(status: result);\n}\n");
            }
            if wasi.args || wasi.env {
                cli_wit.push_str("\ninterface environment {\n");
                if wasi.env {
                    cli_wit.push_str("    get-environment: func() -> list<tuple<string, string>>;\n");
                }
                if wasi.args {
                    cli_wit.push_str("    get-arguments: func() -> list<string>;\n");
                }
                cli_wit.push_str("}\n");
            }
            let cli_grp = UnresolvedPackageGroup::parse("wasi-cli.wit", &cli_wit)
                .map_err(|e| CompilerError::Codegen(format!("internal wasi:cli WIT error: {e}")))?;
            resolve
                .push_group(cli_grp)
                .map_err(|e| CompilerError::Codegen(format!("internal wasi:cli resolve error: {e}")))?;
        }

        let mut world_wit = String::from("package solid:app@0.1.0;\n\nworld app {\n");
        world_wit.push_str("    import wasi:io/error@0.2.0;\n");
        world_wit.push_str("    import wasi:io/poll@0.2.0;\n");
        world_wit.push_str("    import wasi:io/streams@0.2.0;\n");
        world_wit.push_str("    import wasi:clocks/monotonic-clock@0.2.0;\n");
        world_wit.push_str("    import wasi:http/types@0.2.0;\n");
        if wasi.stdout {
            world_wit.push_str("    import wasi:cli/stdout@0.2.0;\n");
        }
        if wasi.stderr {
            world_wit.push_str("    import wasi:cli/stderr@0.2.0;\n");
        }
        if wasi.exit {
            world_wit.push_str("    import wasi:cli/exit@0.2.0;\n");
        }
        if wasi.args || wasi.env {
            world_wit.push_str("    import wasi:cli/environment@0.2.0;\n");
        }
        world_wit.push_str("    export wasi:http/incoming-handler@0.2.0;\n");
        world_wit.push_str("}\n");

        let app_grp = UnresolvedPackageGroup::parse("solid-app.wit", &world_wit)
            .map_err(|e| CompilerError::Codegen(format!("internal solid:app WIT error: {e}\n{world_wit}")))?;
        let app_pkg = resolve
            .push_group(app_grp)
            .map_err(|e| CompilerError::Codegen(format!("internal solid:app resolve error: {e}")))?;
        let world_id = resolve
            .select_world(app_pkg, Some("app"))
            .map_err(|e| CompilerError::Codegen(format!("failed to select WIT world: {e}")))?;

        wit_component::embed_component_metadata(
            &mut core_wasm,
            &resolve,
            world_id,
            StringEncoding::UTF8,
        )
        .map_err(|e| CompilerError::Codegen(format!("embed_component_metadata failed: {e}")))?;

        let component = ComponentEncoder::default()
            .module(&core_wasm)
            .map_err(|e| CompilerError::Codegen(format!("ComponentEncoder module failed: {e}")))?
            .validate(true)
            .encode()
            .map_err(|e| CompilerError::Codegen(format!("ComponentEncoder encode failed: {e}")))?;

        return Ok(component);
    }

    // Register minimal WASI 0.2.0 packages only as needed.
    let needs_io = wasi.stdout || wasi.stderr;
    if needs_io {
        let io_wit = r#"
package wasi:io@0.2.0;

interface error {
    resource error {
        to-debug-string: func() -> string;
    }
}

interface streams {
    use error.{error};

    variant stream-error {
        last-operation-failed(error),
        closed,
    }

    resource output-stream {
        blocking-write-and-flush: func(contents: list<u8>) -> result<_, stream-error>;
    }
}
"#;
        let grp = UnresolvedPackageGroup::parse("wasi-io.wit", io_wit)
            .map_err(|e| CompilerError::Codegen(format!("internal wasi:io WIT error: {e}")))?;
        resolve
            .push_group(grp)
            .map_err(|e| CompilerError::Codegen(format!("internal wasi:io resolve error: {e}")))?;
    }

    let mut cli_wit = String::from("package wasi:cli@0.2.0;\n\n");
    cli_wit.push_str("interface run {\n    run: func() -> result;\n}\n");
    if wasi.stdout {
        cli_wit.push_str(
            "\ninterface stdout {\n    use wasi:io/streams@0.2.0.{output-stream};\n    get-stdout: func() -> output-stream;\n}\n",
        );
    }
    if wasi.stderr {
        cli_wit.push_str(
            "\ninterface stderr {\n    use wasi:io/streams@0.2.0.{output-stream};\n    get-stderr: func() -> output-stream;\n}\n",
        );
    }
    if wasi.exit {
        cli_wit.push_str("\ninterface exit {\n    exit: func(status: result);\n}\n");
    }
    if wasi.args || wasi.env {
        cli_wit.push_str("\ninterface environment {\n");
        if wasi.env {
            cli_wit.push_str("    get-environment: func() -> list<tuple<string, string>>;\n");
        }
        if wasi.args {
            cli_wit.push_str("    get-arguments: func() -> list<string>;\n");
        }
        cli_wit.push_str("}\n");
    }

    let cli_grp = UnresolvedPackageGroup::parse("wasi-cli.wit", &cli_wit)
        .map_err(|e| CompilerError::Codegen(format!("internal wasi:cli WIT error: {e}")))?;
    resolve
        .push_group(cli_grp)
        .map_err(|e| CompilerError::Codegen(format!("internal wasi:cli resolve error: {e}")))?;

    let mut world_wit = String::from("package solid:app@0.1.0;\n\nworld app {\n");
    if needs_io {
        world_wit.push_str("    import wasi:io/error@0.2.0;\n");
        world_wit.push_str("    import wasi:io/streams@0.2.0;\n");
    }
    if wasi.stdout {
        world_wit.push_str("    import wasi:cli/stdout@0.2.0;\n");
    }
    if wasi.stderr {
        world_wit.push_str("    import wasi:cli/stderr@0.2.0;\n");
    }
    if wasi.exit {
        world_wit.push_str("    import wasi:cli/exit@0.2.0;\n");
    }
    if wasi.args || wasi.env {
        world_wit.push_str("    import wasi:cli/environment@0.2.0;\n");
    }
    world_wit.push_str("    export wasi:cli/run@0.2.0;\n");

    let mut used_names = std::collections::HashSet::new();
    for exp in exports {
        if !is_wit_exportable_sig(&exp.sig) {
            continue;
        }
        let Some(wit_name) = to_wit_kebab(&exp.name) else {
            continue;
        };
        if !used_names.insert(wit_name.clone()) {
            continue;
        }
        let mut params = Vec::new();
        for (idx, p) in exp.sig.params.iter().enumerate() {
            let pname = to_wit_kebab(&p.name).unwrap_or_else(|| format!("p{idx}"));
            let pty = wit_scalar_type(&p.ty).unwrap();
            params.push(format!("{pname}: {pty}"));
        }
        let ret_part = match wit_scalar_type(&exp.sig.ret) {
            Some(r) => format!(" -> {r}"),
            None => String::new(),
        };
        world_wit.push_str(&format!(
            "    export {wit_name}: func({}){ret_part};\n",
            params.join(", ")
        ));
    }
    world_wit.push_str("}\n");

    let app_grp = UnresolvedPackageGroup::parse("solid-app.wit", &world_wit)
        .map_err(|e| CompilerError::Codegen(format!("internal solid:app WIT error: {e}\n{world_wit}")))?;
    let app_pkg = resolve
        .push_group(app_grp)
        .map_err(|e| CompilerError::Codegen(format!("internal solid:app resolve error: {e}")))?;
    let world_id = resolve
        .select_world(app_pkg, Some("app"))
        .map_err(|e| CompilerError::Codegen(format!("failed to select WIT world: {e}")))?;

    wit_component::embed_component_metadata(
        &mut core_wasm,
        &resolve,
        world_id,
        StringEncoding::UTF8,
    )
    .map_err(|e| CompilerError::Codegen(format!("embed_component_metadata failed: {e}")))?;

    let component = ComponentEncoder::default()
        .module(&core_wasm)
        .map_err(|e| CompilerError::Codegen(format!("ComponentEncoder module failed: {e}")))?
        .validate(true)
        .encode()
        .map_err(|e| CompilerError::Codegen(format!("ComponentEncoder encode failed: {e}")))?;

    Ok(component)
}
