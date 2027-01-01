use crate::codegen::compile_ir_to_wasm;
use crate::component::encode_wasip2_component;
use crate::error::{CompilerError, CompilerResult};
use crate::frontend::{BuildRequest, Language, LanguageFrontend};
use crate::frontends::get_frontend;
use crate::ir::{IrExpr, IrExprKind, IrProgram, IrStmt};
use crate::manifest::sanitize_artifact_name;
use crate::runtime_stub::{language_runtime_stub_bytes, RUNTIME_STUB_VERSION};
use crate::types::{FnSig, IrType, StructLayout};
use ed25519_dalek::SigningKey;
use solid_core::{MeteringConfig, SolidEngine};
use solid_pkg::{package_bundle_in_memory, SolidArtifact, SolidManifest};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Options controlling the shared compilation & `.solid` packaging pipeline.
#[derive(Debug, Clone)]
pub struct PipelineOptions {
    pub language: Language,
    pub input: PathBuf,
    pub output: Option<PathBuf>,
    pub name: Option<String>,
    pub precompile: bool,
    pub signing_key: Option<SigningKey>,
}

/// Summary returned after building a `.solid` artifact or portable `.solid` bundle to disk.
#[derive(Debug, Clone)]
pub struct BuildSummary {
    pub language: Language,
    pub output_path: PathBuf,
    pub artifact_name: String,
    pub bytes_written: usize,
    pub is_bundle: bool,
    pub sha256_prefix: String,
    pub entry: String,
    pub signed: bool,
    pub watched_files: Vec<PathBuf>,
}

/// In-memory compiled output used by `solid run --<lang>` watch-and-reload mode.
#[derive(Debug, Clone)]
pub struct CompiledMemoryArtifact {
    pub language: Language,
    pub artifact_name: String,
    pub project_root: PathBuf,
    pub manifest: Option<SolidManifest>,
    pub component_bytes: Vec<u8>,
    pub watched_files: Vec<PathBuf>,
}

/// Compiles a project in memory via the unified frontend + canonical IR + WASI P2 backend.
/// Ideal for `solid run --<lang> <path>` incremental watch-and-reload loops.
pub fn compile_to_memory(
    language: Language,
    input: &std::path::Path,
    name_override: Option<&str>,
) -> CompilerResult<CompiledMemoryArtifact> {
    let frontend = get_frontend(language)?;
    let req = BuildRequest {
        input,
        name_override,
    };
    let result = frontend.compile(&req)?;
    let core_wasm = compile_ir_to_wasm(&result.ir)?;
    let component_bytes =
        encode_wasip2_component(core_wasm, &result.ir.wasi_usage, &result.ir.exports)?;

    Ok(CompiledMemoryArtifact {
        language,
        artifact_name: result.artifact_name,
        project_root: result.project_root,
        manifest: result.manifest,
        component_bytes,
        watched_files: result.watched_files,
    })
}

/// Runs the unified Solid compilation pipeline for any of the 10 supported language frontends
/// and writes a compact `.solid` artifact or portable `.solid` bundle to disk.
pub fn build_with_pipeline(opts: &PipelineOptions) -> CompilerResult<BuildSummary> {
    let frontend = get_frontend(opts.language)?;
    build_with_frontend(frontend.as_ref(), opts)
}

pub fn build_with_frontend(
    frontend: &dyn LanguageFrontend,
    opts: &PipelineOptions,
) -> CompilerResult<BuildSummary> {
    let req = BuildRequest {
        input: &opts.input,
        name_override: opts.name.as_deref(),
    };
    let result = frontend.compile(&req)?;
    let core_wasm = compile_ir_to_wasm(&result.ir)?;
    let component_bytes =
        encode_wasip2_component(core_wasm, &result.ir.wasi_usage, &result.ir.exports)?;

    let engine = if opts.precompile {
        let metering = if let Some(ref m) = result.manifest {
            let epoch_ms = m
                .metering
                .epoch_interval_ms
                .or_else(|| m.metering.timeout_ms.map(|_| 10));
            MeteringConfig {
                fuel: m.metering.fuel_default,
                epoch_interval: epoch_ms.map(std::time::Duration::from_millis),
                max_memory_bytes: m.metering.max_memory_bytes,
            }
        } else {
            MeteringConfig {
                fuel: Some(10_000_000),
                epoch_interval: Some(std::time::Duration::from_millis(10)),
                max_memory_bytes: Some(33_554_432),
            }
        };
        Some(
            SolidEngine::new(metering)
                .map_err(|e| CompilerError::Codegen(format!("failed to init SolidEngine: {e}")))?,
        )
    } else {
        None
    };

    let stub_bytes = language_runtime_stub_bytes(opts.language);
    let artifact = SolidArtifact::build_from_bytes(
        &component_bytes,
        &result.artifact_name,
        engine.as_ref(),
        opts.signing_key.as_ref(),
    )
    .and_then(|a| {
        a.with_runtime_stub(
            opts.language.display_name(),
            RUNTIME_STUB_VERSION,
            stub_bytes,
            opts.signing_key.as_ref(),
        )
    })
    .map_err(|e| CompilerError::Codegen(format!("failed to build .solid artifact: {e}")))?;

    let output_path = opts.output.clone().unwrap_or_else(|| {
        PathBuf::from(format!(
            "{}.solid",
            sanitize_artifact_name(&result.artifact_name)
        ))
    });

    if let Some(manifest) = result.manifest {
        let entry_bytes = artifact
            .to_bytes()
            .map_err(|e| CompilerError::Codegen(e.to_string()))?;
        let mut modules = BTreeMap::new();
        modules.insert(manifest.app.entry.clone(), entry_bytes);

        let footer = package_bundle_in_memory(
            &manifest,
            &result.project_root,
            modules,
            &output_path,
            opts.signing_key.as_ref(),
        )
        .map_err(|e| CompilerError::Codegen(format!("failed to package .solid bundle: {e}")))?;

        let file_len = std::fs::metadata(&output_path)
            .map(|m| m.len() as usize)
            .unwrap_or(footer.archive_len as usize);

        Ok(BuildSummary {
            language: opts.language,
            output_path,
            artifact_name: manifest.app.name,
            bytes_written: file_len,
            is_bundle: true,
            sha256_prefix: hex::encode(footer.archive_sha256)[..12].to_string(),
            entry: artifact.metadata.entry,
            signed: footer.sig_flags == 1,
            watched_files: result.watched_files,
        })
    } else {
        let encoded = artifact
            .to_bytes()
            .map_err(|e| CompilerError::Codegen(e.to_string()))?;
        if let Some(parent) = output_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| CompilerError::Codegen(format!("failed to create dir: {e}")))?;
            }
        }
        std::fs::write(&output_path, &encoded).map_err(|e| {
            CompilerError::Codegen(format!("failed to write {}: {e}", output_path.display()))
        })?;
        Ok(BuildSummary {
            language: opts.language,
            output_path,
            artifact_name: result.artifact_name,
            bytes_written: encoded.len(),
            is_bundle: false,
            sha256_prefix: artifact.metadata.component_sha256[..12].to_string(),
            entry: artifact.metadata.entry,
            signed: artifact.signature.is_some(),
            watched_files: result.watched_files,
        })
    }
}

/// Links multiple canonical `IrProgram`s (potentially produced by different language frontends,
/// such as TypeScript + Rust + Python) into a single unified `IrProgram` with remapped IDs,
/// shared linear memory, and zero cross-runtime overhead!
pub fn link_ir_programs(programs: Vec<IrProgram>) -> IrProgram {
    let mut linked = IrProgram {
        globals: Vec::new(),
        classes: Vec::new(),
        functions: Vec::new(),
        init_stmts: Vec::new(),
        main_func: None,
        exports: Vec::new(),
        wasi_usage: Default::default(),
    };

    for mut prog in programs {
        let g_off = linked.globals.len();
        let c_off = linked.classes.len();
        let f_off = linked.functions.len();

        linked.wasi_usage.stdout |= prog.wasi_usage.stdout;
        linked.wasi_usage.stderr |= prog.wasi_usage.stderr;
        linked.wasi_usage.exit |= prog.wasi_usage.exit;
        linked.wasi_usage.args |= prog.wasi_usage.args;
        linked.wasi_usage.env |= prog.wasi_usage.env;
        linked.wasi_usage.http_handler |= prog.wasi_usage.http_handler;
        linked.wasi_usage.http_client |= prog.wasi_usage.http_client;
        linked.wasi_usage.ws_client |= prog.wasi_usage.ws_client;

        for mut g in prog.globals {
            g.id += g_off;
            remap_type(&mut g.ty, c_off);
            linked.globals.push(g);
        }
        for mut c in prog.classes {
            c.id += c_off;
            c.parent = c.parent.map(|p| p + c_off);
            for field in &mut c.fields {
                remap_type(&mut field.ty, c_off);
            }
            c.constructor = c.constructor.map(|f| f + f_off);
            for (_, m) in &mut c.methods {
                *m += f_off;
            }
            linked.classes.push(c);
        }
        for mut f in prog.functions {
            f.id += f_off;
            for (_, pty) in &mut f.params {
                remap_type(pty, c_off);
            }
            remap_type(&mut f.ret, c_off);
            for (_, lty) in &mut f.locals {
                remap_type(lty, c_off);
            }
            if let Some(ref mut layout) = f.env_layout {
                remap_layout(layout, c_off);
            }
            for stmt in &mut f.body {
                remap_stmt(stmt, g_off, c_off, f_off);
            }
            linked.functions.push(f);
        }
        for stmt in &mut prog.init_stmts {
            remap_stmt(stmt, g_off, c_off, f_off);
        }
        linked.init_stmts.extend(prog.init_stmts);
        if let Some(mf) = prog.main_func {
            linked.main_func = Some(mf + f_off);
        }
        for mut exp in prog.exports {
            exp.func_id += f_off;
            remap_fn_sig(&mut exp.sig, c_off);
            linked.exports.push(exp);
        }
    }

    // Resolve cross-language extern stubs (empty-body functions like TypeScript `declare function`)
    // to matching non-empty implementations defined by another linked language frontend (e.g. APL/Prolog).
    let mut impl_by_name: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for f in &linked.functions {
        if !f.body.is_empty() {
            impl_by_name.insert(f.name.clone(), f.id);
        }
    }
    let mut stub_remap: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    for f in &linked.functions {
        if f.body.is_empty() {
            if let Some(&target_id) = impl_by_name.get(&f.name) {
                if target_id != f.id {
                    stub_remap.insert(f.id, target_id);
                }
            }
        }
    }
    if !stub_remap.is_empty() {
        for f in &mut linked.functions {
            for stmt in &mut f.body {
                remap_func_ids_stmt(stmt, &stub_remap);
            }
        }
        for stmt in &mut linked.init_stmts {
            remap_func_ids_stmt(stmt, &stub_remap);
        }
    }

    if linked.find_http_handler().is_some() {
        linked.wasi_usage.http_handler = true;
    }

    linked
}

fn remap_func_ids_stmt(stmt: &mut IrStmt, map: &std::collections::HashMap<usize, usize>) {
    match stmt {
        IrStmt::Let { init, .. } | IrStmt::SetGlobal { value: init, .. } | IrStmt::Expr(init) => {
            remap_func_ids_expr(init, map);
        }
        IrStmt::Block(ss) => {
            for s in ss {
                remap_func_ids_stmt(s, map);
            }
        }
        IrStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            remap_func_ids_expr(cond, map);
            for s in then_body {
                remap_func_ids_stmt(s, map);
            }
            for s in else_body {
                remap_func_ids_stmt(s, map);
            }
        }
        IrStmt::While { cond, body, .. } | IrStmt::DoWhile { body, cond, .. } => {
            remap_func_ids_expr(cond, map);
            for s in body {
                remap_func_ids_stmt(s, map);
            }
        }
        IrStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                remap_func_ids_stmt(i, map);
            }
            if let Some(c) = cond {
                remap_func_ids_expr(c, map);
            }
            if let Some(u) = update {
                remap_func_ids_expr(u, map);
            }
            for s in body {
                remap_func_ids_stmt(s, map);
            }
        }
        IrStmt::Return(Some(e)) => remap_func_ids_expr(e, map),
        IrStmt::Return(None) | IrStmt::Break(_) | IrStmt::Continue(_) => {}
    }
}

fn remap_func_ids_expr(expr: &mut IrExpr, map: &std::collections::HashMap<usize, usize>) {
    match &mut expr.kind {
        IrExprKind::Call { func, args } => {
            if let Some(&target) = map.get(func) {
                *func = target;
            }
            for a in args {
                remap_func_ids_expr(a, map);
            }
        }
        IrExprKind::CallClosure { callee, args, .. } => {
            remap_func_ids_expr(callee, map);
            for a in args {
                remap_func_ids_expr(a, map);
            }
        }
        IrExprKind::MakeClosure { func, captures, .. } => {
            if let Some(&target) = map.get(func) {
                *func = target;
            }
            for (_, _, e) in captures {
                remap_func_ids_expr(e, map);
            }
        }
        IrExprKind::LocalSet(_, v)
        | IrExprKind::GlobalSet(_, v)
        | IrExprKind::Unary { expr: v, .. }
        | IrExprKind::CastNumber { expr: v, .. }
        | IrExprKind::FieldGet { object: v, .. }
        | IrExprKind::CoerceObject { expr: v, .. }
        | IrExprKind::ArrayLen(v)
        | IrExprKind::ArrayPop { array: v, .. }
        | IrExprKind::ArrayReverse { array: v, .. }
        | IrExprKind::StringLen(v)
        | IrExprKind::StringTransform { s: v, .. }
        | IrExprKind::StringFromCharCode(v)
        | IrExprKind::ToString(v)
        | IrExprKind::ParseFloat(v)
        | IrExprKind::IsNaN(v)
        | IrExprKind::IsFinite(v)
        | IrExprKind::IsInteger(v)
        | IrExprKind::Truthy(v)
        | IrExprKind::TypeOf(v)
        | IrExprKind::JsonStringify(v)
        | IrExprKind::UnionBox { expr: v, .. }
        | IrExprKind::UnionUnbox { expr: v, .. }
        | IrExprKind::UnionTag(v)
        | IrExprKind::UnionFieldGet { expr: v, .. }
        | IrExprKind::MathUnary(_, v)
        | IrExprKind::ProcessExit(v)
        | IrExprKind::ProcessEnvGet(v)
        | IrExprKind::HttpQueryGet(v)
        | IrExprKind::HttpReqHeader(v)
        | IrExprKind::HttpReqBodyRead(v)
        | IrExprKind::HttpRespSetStatus(v)
        | IrExprKind::HttpRespWrite(v)
        | IrExprKind::HttpFetchHeader(v)
        | IrExprKind::HttpFetchRead(v)
        | IrExprKind::WsClose(v)
        | IrExprKind::JsonEncode(v)
        | IrExprKind::UrlEncode(v)
        | IrExprKind::UrlDecode(v)
        | IrExprKind::HttpRespWriteJson { value: v, .. }
        | IrExprKind::HttpRespWriteForm(v) => remap_func_ids_expr(v, map),
        IrExprKind::HttpRespSetHeader {
            name: left,
            value: right,
            ..
        }
        | IrExprKind::WsConnect {
            url: left,
            headers: right,
        }
        | IrExprKind::WsSend {
            handle: left,
            message: right,
            ..
        }
        | IrExprKind::WsRecv {
            handle: left,
            timeout_ms: right,
        }
        | IrExprKind::JsonGet {
            json: left,
            path: right,
        }
        | IrExprKind::JsonHas {
            json: left,
            path: right,
        }
        | IrExprKind::JsonLen {
            json: left,
            path: right,
        }
        | IrExprKind::FormGet {
            form: left,
            key: right,
        }
        | IrExprKind::FormHas {
            form: left,
            key: right,
        }
        | IrExprKind::HttpRespWriteFormField {
            key: left,
            value: right,
        } => {
            remap_func_ids_expr(left, map);
            remap_func_ids_expr(right, map);
        }
        IrExprKind::JsonSet {
            obj, key, value, ..
        }
        | IrExprKind::FormAppend {
            form: obj,
            key,
            value,
        } => {
            remap_func_ids_expr(obj, map);
            remap_func_ids_expr(key, map);
            remap_func_ids_expr(value, map);
        }
        IrExprKind::HttpFetchOpen {
            method,
            url,
            headers,
            body,
        }
        | IrExprKind::HttpFetchAll {
            method,
            url,
            headers,
            body,
        } => {
            remap_func_ids_expr(method, map);
            remap_func_ids_expr(url, map);
            remap_func_ids_expr(headers, map);
            remap_func_ids_expr(body, map);
        }
        IrExprKind::Binary { left, right, .. }
        | IrExprKind::Logical { left, right, .. }
        | IrExprKind::FieldSet {
            object: left,
            value: right,
            ..
        }
        | IrExprKind::ArrayGet {
            array: left,
            index: right,
            ..
        }
        | IrExprKind::ArrayPush {
            array: left,
            value: right,
            ..
        }
        | IrExprKind::ArrayConcat { left, right, .. }
        | IrExprKind::ArrayJoin {
            array: left,
            sep: right,
            ..
        }
        | IrExprKind::ArrayIndexOf {
            array: left,
            needle: right,
            ..
        }
        | IrExprKind::ArrayMap {
            array: left,
            callback: right,
            ..
        }
        | IrExprKind::ArrayFilter {
            array: left,
            callback: right,
            ..
        }
        | IrExprKind::ArrayForEach {
            array: left,
            callback: right,
            ..
        }
        | IrExprKind::ArraySomeEvery {
            array: left,
            callback: right,
            ..
        }
        | IrExprKind::StringConcat(left, right)
        | IrExprKind::StringEq(left, right)
        | IrExprKind::StringCmp(left, right)
        | IrExprKind::StringIndexOf {
            s: left,
            needle: right,
        }
        | IrExprKind::StringStartsEndsWith {
            s: left,
            needle: right,
            ..
        }
        | IrExprKind::StringRepeat {
            s: left,
            count: right,
        }
        | IrExprKind::StringSplit {
            s: left,
            sep: right,
        }
        | IrExprKind::StringCharCodeAt {
            s: left,
            index: right,
        }
        | IrExprKind::StringCharAt {
            s: left,
            index: right,
        }
        | IrExprKind::NumberToFixed(left, right)
        | IrExprKind::MathBinary(_, left, right) => {
            remap_func_ids_expr(left, map);
            remap_func_ids_expr(right, map);
        }
        IrExprKind::Conditional {
            cond,
            then_expr,
            else_expr,
        }
        | IrExprKind::StringReplace {
            s: cond,
            from: then_expr,
            to: else_expr,
            ..
        } => {
            remap_func_ids_expr(cond, map);
            remap_func_ids_expr(then_expr, map);
            remap_func_ids_expr(else_expr, map);
        }
        IrExprKind::ArraySet {
            array,
            index,
            value,
            ..
        } => {
            remap_func_ids_expr(array, map);
            remap_func_ids_expr(index, map);
            remap_func_ids_expr(value, map);
        }
        IrExprKind::ArraySlice {
            array, start, end, ..
        } => {
            remap_func_ids_expr(array, map);
            remap_func_ids_expr(start, map);
            if let Some(e) = end {
                remap_func_ids_expr(e, map);
            }
        }
        IrExprKind::ArrayReduce {
            array,
            callback,
            init,
            ..
        } => {
            remap_func_ids_expr(array, map);
            remap_func_ids_expr(callback, map);
            remap_func_ids_expr(init, map);
        }
        IrExprKind::StringSlice { s, start, end } => {
            remap_func_ids_expr(s, map);
            remap_func_ids_expr(start, map);
            if let Some(e) = end {
                remap_func_ids_expr(e, map);
            }
        }
        IrExprKind::ParseInt(s, radix) => {
            remap_func_ids_expr(s, map);
            if let Some(r) = radix {
                remap_func_ids_expr(r, map);
            }
        }
        IrExprKind::Sequence(es)
        | IrExprKind::ArrayLit { elements: es, .. }
        | IrExprKind::NewClass { args: es, .. }
        | IrExprKind::ConsoleLog { args: es, .. } => {
            for e in es {
                remap_func_ids_expr(e, map);
            }
        }
        IrExprKind::ObjectLit { fields, .. } => {
            for (_, _, e) in fields {
                remap_func_ids_expr(e, map);
            }
        }
        _ => {}
    }
}

fn remap_type(ty: &mut IrType, c_off: usize) {
    if c_off == 0 {
        return;
    }
    match ty {
        IrType::Class(id) => *id += c_off,
        IrType::Array(inner) => remap_type(inner, c_off),
        IrType::Tuple(elems) => {
            for e in elems {
                remap_type(e, c_off);
            }
        }
        IrType::Object(obj) => {
            for f in obj.fields.values_mut() {
                remap_type(&mut f.ty, c_off);
            }
        }
        IrType::Function(sig) => remap_fn_sig(sig, c_off),
        IrType::Union(variants) => {
            for v in variants {
                remap_type(v, c_off);
            }
        }
        _ => {}
    }
}

fn remap_fn_sig(sig: &mut FnSig, c_off: usize) {
    for p in &mut sig.params {
        remap_type(&mut p.ty, c_off);
    }
    remap_type(&mut sig.ret, c_off);
}

fn remap_layout(layout: &mut StructLayout, c_off: usize) {
    for f in &mut layout.fields {
        remap_type(&mut f.ty, c_off);
    }
}

fn remap_stmt(stmt: &mut IrStmt, g_off: usize, c_off: usize, f_off: usize) {
    match stmt {
        IrStmt::Let { ty, init, .. } => {
            remap_type(ty, c_off);
            remap_expr(init, g_off, c_off, f_off);
        }
        IrStmt::SetGlobal {
            global, ty, value, ..
        } => {
            *global += g_off;
            remap_type(ty, c_off);
            remap_expr(value, g_off, c_off, f_off);
        }
        IrStmt::Expr(e) => remap_expr(e, g_off, c_off, f_off),
        IrStmt::Block(ss) => {
            for s in ss {
                remap_stmt(s, g_off, c_off, f_off);
            }
        }
        IrStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            remap_expr(cond, g_off, c_off, f_off);
            for s in then_body {
                remap_stmt(s, g_off, c_off, f_off);
            }
            for s in else_body {
                remap_stmt(s, g_off, c_off, f_off);
            }
        }
        IrStmt::While { cond, body, .. } | IrStmt::DoWhile { cond, body, .. } => {
            remap_expr(cond, g_off, c_off, f_off);
            for s in body {
                remap_stmt(s, g_off, c_off, f_off);
            }
        }
        IrStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                remap_stmt(i, g_off, c_off, f_off);
            }
            if let Some(c) = cond {
                remap_expr(c, g_off, c_off, f_off);
            }
            if let Some(u) = update {
                remap_expr(u, g_off, c_off, f_off);
            }
            for s in body {
                remap_stmt(s, g_off, c_off, f_off);
            }
        }
        IrStmt::Return(Some(e)) => remap_expr(e, g_off, c_off, f_off),
        IrStmt::Return(None) | IrStmt::Break(_) | IrStmt::Continue(_) => {}
    }
}

fn remap_expr(expr: &mut IrExpr, g_off: usize, c_off: usize, f_off: usize) {
    remap_type(&mut expr.ty, c_off);
    match &mut expr.kind {
        IrExprKind::GlobalGet(g) => *g += g_off,
        IrExprKind::GlobalSet(g, v) => {
            *g += g_off;
            remap_expr(v, g_off, c_off, f_off);
        }
        IrExprKind::CastNumber { expr: v, target } => {
            remap_type(target, c_off);
            remap_expr(v, g_off, c_off, f_off);
        }
        IrExprKind::CoerceObject {
            expr: v,
            src_layout,
            dst_layout,
        } => {
            remap_layout(src_layout, c_off);
            remap_layout(dst_layout, c_off);
            remap_expr(v, g_off, c_off, f_off);
        }
        IrExprKind::ArrayPop { array: v, elem_ty }
        | IrExprKind::ArrayReverse { array: v, elem_ty } => {
            remap_type(elem_ty, c_off);
            remap_expr(v, g_off, c_off, f_off);
        }
        IrExprKind::UnionUnbox { expr: v, target_ty } => {
            remap_type(target_ty, c_off);
            remap_expr(v, g_off, c_off, f_off);
        }
        IrExprKind::UnionFieldGet { expr: v, variants } => {
            for (_, _, vt) in variants {
                remap_type(vt, c_off);
            }
            remap_expr(v, g_off, c_off, f_off);
        }
        IrExprKind::LocalSet(_, v)
        | IrExprKind::Unary { expr: v, .. }
        | IrExprKind::FieldGet { object: v, .. }
        | IrExprKind::ArrayLen(v)
        | IrExprKind::StringLen(v)
        | IrExprKind::StringTransform { s: v, .. }
        | IrExprKind::StringFromCharCode(v)
        | IrExprKind::ToString(v)
        | IrExprKind::ParseFloat(v)
        | IrExprKind::IsNaN(v)
        | IrExprKind::IsFinite(v)
        | IrExprKind::IsInteger(v)
        | IrExprKind::Truthy(v)
        | IrExprKind::TypeOf(v)
        | IrExprKind::JsonStringify(v)
        | IrExprKind::UnionBox { expr: v, .. }
        | IrExprKind::UnionTag(v)
        | IrExprKind::MathUnary(_, v)
        | IrExprKind::ProcessExit(v)
        | IrExprKind::ProcessEnvGet(v)
        | IrExprKind::HttpQueryGet(v)
        | IrExprKind::HttpReqHeader(v)
        | IrExprKind::HttpReqBodyRead(v)
        | IrExprKind::HttpRespSetStatus(v)
        | IrExprKind::HttpRespWrite(v)
        | IrExprKind::HttpFetchHeader(v)
        | IrExprKind::HttpFetchRead(v)
        | IrExprKind::WsClose(v)
        | IrExprKind::JsonEncode(v)
        | IrExprKind::UrlEncode(v)
        | IrExprKind::UrlDecode(v)
        | IrExprKind::HttpRespWriteJson { value: v, .. }
        | IrExprKind::HttpRespWriteForm(v) => remap_expr(v, g_off, c_off, f_off),
        IrExprKind::HttpRespSetHeader {
            name: left,
            value: right,
            ..
        }
        | IrExprKind::WsConnect {
            url: left,
            headers: right,
        }
        | IrExprKind::WsSend {
            handle: left,
            message: right,
            ..
        }
        | IrExprKind::WsRecv {
            handle: left,
            timeout_ms: right,
        }
        | IrExprKind::JsonGet {
            json: left,
            path: right,
        }
        | IrExprKind::JsonHas {
            json: left,
            path: right,
        }
        | IrExprKind::JsonLen {
            json: left,
            path: right,
        }
        | IrExprKind::FormGet {
            form: left,
            key: right,
        }
        | IrExprKind::FormHas {
            form: left,
            key: right,
        }
        | IrExprKind::HttpRespWriteFormField {
            key: left,
            value: right,
        } => {
            remap_expr(left, g_off, c_off, f_off);
            remap_expr(right, g_off, c_off, f_off);
        }
        IrExprKind::JsonSet {
            obj, key, value, ..
        }
        | IrExprKind::FormAppend {
            form: obj,
            key,
            value,
        } => {
            remap_expr(obj, g_off, c_off, f_off);
            remap_expr(key, g_off, c_off, f_off);
            remap_expr(value, g_off, c_off, f_off);
        }
        IrExprKind::HttpFetchOpen {
            method,
            url,
            headers,
            body,
        }
        | IrExprKind::HttpFetchAll {
            method,
            url,
            headers,
            body,
        } => {
            remap_expr(method, g_off, c_off, f_off);
            remap_expr(url, g_off, c_off, f_off);
            remap_expr(headers, g_off, c_off, f_off);
            remap_expr(body, g_off, c_off, f_off);
        }
        IrExprKind::ArrayGet {
            array: left,
            index: right,
            elem_ty,
        }
        | IrExprKind::ArrayPush {
            array: left,
            value: right,
            elem_ty,
        }
        | IrExprKind::ArrayJoin {
            array: left,
            sep: right,
            elem_ty,
        }
        | IrExprKind::ArrayIndexOf {
            array: left,
            needle: right,
            elem_ty,
        }
        | IrExprKind::ArrayConcat {
            left,
            right,
            elem_ty,
        }
        | IrExprKind::ArrayFilter {
            array: left,
            callback: right,
            elem_ty,
        }
        | IrExprKind::ArrayForEach {
            array: left,
            callback: right,
            elem_ty,
        }
        | IrExprKind::ArraySomeEvery {
            array: left,
            callback: right,
            elem_ty,
            ..
        } => {
            remap_type(elem_ty, c_off);
            remap_expr(left, g_off, c_off, f_off);
            remap_expr(right, g_off, c_off, f_off);
        }
        IrExprKind::ArrayMap {
            array: left,
            callback: right,
            src_elem,
            dst_elem,
        } => {
            remap_type(src_elem, c_off);
            remap_type(dst_elem, c_off);
            remap_expr(left, g_off, c_off, f_off);
            remap_expr(right, g_off, c_off, f_off);
        }
        IrExprKind::Binary { left, right, .. }
        | IrExprKind::Logical { left, right, .. }
        | IrExprKind::FieldSet {
            object: left,
            value: right,
            ..
        }
        | IrExprKind::StringConcat(left, right)
        | IrExprKind::StringEq(left, right)
        | IrExprKind::StringCmp(left, right)
        | IrExprKind::StringIndexOf {
            s: left,
            needle: right,
        }
        | IrExprKind::StringStartsEndsWith {
            s: left,
            needle: right,
            ..
        }
        | IrExprKind::StringCharCodeAt {
            s: left,
            index: right,
        }
        | IrExprKind::StringCharAt {
            s: left,
            index: right,
        }
        | IrExprKind::StringRepeat {
            s: left,
            count: right,
        }
        | IrExprKind::StringSplit {
            s: left,
            sep: right,
        }
        | IrExprKind::NumberToFixed(left, right)
        | IrExprKind::MathBinary(_, left, right) => {
            remap_expr(left, g_off, c_off, f_off);
            remap_expr(right, g_off, c_off, f_off);
        }
        IrExprKind::ArraySet {
            array: cond,
            index: then_expr,
            value: else_expr,
            elem_ty,
        } => {
            remap_type(elem_ty, c_off);
            remap_expr(cond, g_off, c_off, f_off);
            remap_expr(then_expr, g_off, c_off, f_off);
            remap_expr(else_expr, g_off, c_off, f_off);
        }
        IrExprKind::ArrayReduce {
            array: cond,
            callback: then_expr,
            init: else_expr,
            elem_ty,
            acc_ty,
        } => {
            remap_type(elem_ty, c_off);
            remap_type(acc_ty, c_off);
            remap_expr(cond, g_off, c_off, f_off);
            remap_expr(then_expr, g_off, c_off, f_off);
            remap_expr(else_expr, g_off, c_off, f_off);
        }
        IrExprKind::Conditional {
            cond,
            then_expr,
            else_expr,
        }
        | IrExprKind::StringReplace {
            s: cond,
            from: then_expr,
            to: else_expr,
            ..
        } => {
            remap_expr(cond, g_off, c_off, f_off);
            remap_expr(then_expr, g_off, c_off, f_off);
            remap_expr(else_expr, g_off, c_off, f_off);
        }
        IrExprKind::ArraySlice {
            array: a,
            start: b,
            end: c,
            elem_ty,
        } => {
            remap_type(elem_ty, c_off);
            remap_expr(a, g_off, c_off, f_off);
            remap_expr(b, g_off, c_off, f_off);
            if let Some(e) = c {
                remap_expr(e, g_off, c_off, f_off);
            }
        }
        IrExprKind::StringSlice {
            s: a,
            start: b,
            end: c,
        } => {
            remap_expr(a, g_off, c_off, f_off);
            remap_expr(b, g_off, c_off, f_off);
            if let Some(e) = c {
                remap_expr(e, g_off, c_off, f_off);
            }
        }
        IrExprKind::ParseInt(s, r) => {
            remap_expr(s, g_off, c_off, f_off);
            if let Some(re) = r {
                remap_expr(re, g_off, c_off, f_off);
            }
        }
        IrExprKind::ArrayLit {
            elem_ty,
            elements: es,
        } => {
            remap_type(elem_ty, c_off);
            for e in es {
                remap_expr(e, g_off, c_off, f_off);
            }
        }
        IrExprKind::Sequence(es) | IrExprKind::ConsoleLog { args: es, .. } => {
            for e in es {
                remap_expr(e, g_off, c_off, f_off);
            }
        }
        IrExprKind::Call { func, args } => {
            *func += f_off;
            for a in args {
                remap_expr(a, g_off, c_off, f_off);
            }
        }
        IrExprKind::CallClosure { callee, args, sig } => {
            remap_fn_sig(sig, c_off);
            remap_expr(callee, g_off, c_off, f_off);
            for a in args {
                remap_expr(a, g_off, c_off, f_off);
            }
        }
        IrExprKind::MakeClosure { func, captures, .. } => {
            *func += f_off;
            for (_, cty, v) in captures {
                remap_type(cty, c_off);
                remap_expr(v, g_off, c_off, f_off);
            }
        }
        IrExprKind::ObjectLit { layout, fields } => {
            remap_layout(layout, c_off);
            for (_, fty, v) in fields {
                remap_type(fty, c_off);
                remap_expr(v, g_off, c_off, f_off);
            }
        }
        IrExprKind::NewClass { class_id, args } => {
            *class_id += c_off;
            for a in args {
                remap_expr(a, g_off, c_off, f_off);
            }
        }
        IrExprKind::InstanceOf {
            expr: inner,
            valid_class_ids,
        } => {
            remap_expr(inner, g_off, c_off, f_off);
            for id in valid_class_ids {
                *id += c_off as u32;
            }
        }
        IrExprKind::Trap(Some(m)) => remap_expr(m, g_off, c_off, f_off),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{IrClass, IrFunction, IrGlobal};
    use crate::types::FieldLayout;

    #[test]
    fn link_ir_programs_remaps_class_types_recursively() {
        let p1 = IrProgram {
            globals: vec![],
            classes: vec![IrClass {
                id: 0,
                name: "A".into(),
                parent: None,
                fields: vec![],
                total_size: 8,
                constructor: None,
                methods: vec![],
            }],
            functions: vec![],
            init_stmts: vec![],
            main_func: None,
            exports: vec![],
            wasi_usage: Default::default(),
        };
        let p2 = IrProgram {
            globals: vec![IrGlobal {
                id: 0,
                name: "g".into(),
                ty: IrType::Array(Box::new(IrType::Class(0))),
                mutable: false,
            }],
            classes: vec![IrClass {
                id: 0,
                name: "B".into(),
                parent: None,
                fields: vec![FieldLayout {
                    name: "self_ref".into(),
                    ty: IrType::Union(vec![IrType::Class(0), IrType::Null]),
                    offset: 4,
                    size: 4,
                }],
                total_size: 8,
                constructor: None,
                methods: vec![],
            }],
            functions: vec![IrFunction {
                id: 0,
                name: "f".into(),
                params: vec![("x".into(), IrType::Class(0))],
                ret: IrType::Tuple(vec![IrType::Class(0)]),
                locals: vec![("l".into(), IrType::Class(0))],
                body: vec![IrStmt::Let {
                    local: 1,
                    ty: IrType::Class(0),
                    init: IrExpr::new(
                        IrType::Class(0),
                        IrExprKind::NewClass {
                            class_id: 0,
                            args: vec![],
                        },
                    ),
                }],
                is_closure: false,
                env_layout: None,
            }],
            init_stmts: vec![],
            main_func: None,
            exports: vec![],
            wasi_usage: Default::default(),
        };

        let linked = link_ir_programs(vec![p1, p2]);
        assert_eq!(linked.classes.len(), 2);
        assert_eq!(linked.globals[0].ty, IrType::Array(Box::new(IrType::Class(1))));
        assert_eq!(
            linked.classes[1].fields[0].ty,
            IrType::Union(vec![IrType::Class(1), IrType::Null])
        );
        assert_eq!(linked.functions[0].params[0].1, IrType::Class(1));
        assert_eq!(linked.functions[0].ret, IrType::Tuple(vec![IrType::Class(1)]));
        assert_eq!(linked.functions[0].locals[0].1, IrType::Class(1));
        if let IrStmt::Let { ty, init, .. } = &linked.functions[0].body[0] {
            assert_eq!(*ty, IrType::Class(1));
            assert_eq!(init.ty, IrType::Class(1));
            assert!(matches!(init.kind, IrExprKind::NewClass { class_id: 1, .. }));
        } else {
            panic!("expected Let stmt");
        }
    }

    #[test]
    fn link_ir_resolves_cross_language_extern_stub_and_http_flag() {
        let wrapper = IrProgram {
            globals: vec![],
            classes: vec![],
            functions: vec![
                IrFunction {
                    id: 0,
                    name: "apl_sum".into(),
                    params: vec![("n".into(), IrType::Number)],
                    ret: IrType::Number,
                    locals: vec![("n".into(), IrType::Number)],
                    body: vec![],
                    is_closure: false,
                    env_layout: None,
                },
                IrFunction {
                    id: 1,
                    name: "handleRequest".into(),
                    params: vec![],
                    ret: IrType::String,
                    locals: vec![],
                    body: vec![IrStmt::Return(Some(IrExpr::new(
                        IrType::String,
                        IrExprKind::ToString(Box::new(IrExpr::new(
                            IrType::Number,
                            IrExprKind::Call {
                                func: 0,
                                args: vec![IrExpr::new(IrType::Number, IrExprKind::Number(10.0))],
                            },
                        ))),
                    )))],
                    is_closure: false,
                    env_layout: None,
                },
            ],
            init_stmts: vec![],
            main_func: None,
            exports: vec![],
            wasi_usage: Default::default(),
        };
        let apl_impl = IrProgram {
            globals: vec![],
            classes: vec![],
            functions: vec![IrFunction {
                id: 0,
                name: "apl_sum".into(),
                params: vec![("n".into(), IrType::Number)],
                ret: IrType::Number,
                locals: vec![("n".into(), IrType::Number)],
                body: vec![IrStmt::Return(Some(IrExpr::new(
                    IrType::Number,
                    IrExprKind::Number(55.0),
                )))],
                is_closure: false,
                env_layout: None,
            }],
            init_stmts: vec![],
            main_func: None,
            exports: vec![],
            wasi_usage: Default::default(),
        };

        let linked = link_ir_programs(vec![wrapper, apl_impl]);
        assert!(linked.wasi_usage.http_handler);
        assert!(linked.find_http_handler().is_some());
        // Call inside handleRequest (func 1) should now target the concrete apl_sum impl (func 2)
        if let IrStmt::Return(Some(expr)) = &linked.functions[1].body[0] {
            if let IrExprKind::ToString(inner) = &expr.kind {
                assert!(matches!(inner.kind, IrExprKind::Call { func: 2, .. }));
                return;
            }
        }
        panic!("expected remapped Call to func 2");
    }
}
