//! Stages 1–3 (`solid-opt/v1` + `solid-isel-regalloc/v1`):
//! Zero-LLVM WebAssembly → Cranelift SSA IR → E-Graph Optimization → Native ISLE Instruction
//! Selection & `regalloc2` Register Allocation (`aarch64` & `x86_64`).

use crate::pipeline::{
    CompiledFuncV1, DataSegmentV1, MachineCodeUnitV1, MachineRelocKindV1, MachineRelocV1,
    NativeArch, NativeOs, NativePlatform, OptConfigV1, OptReportV1, RelocSymbolV1,
    ISEL_REGALLOC_STAGE_VERSION, OPT_STAGE_VERSION,
};
use crate::syscalls::{
    VMCTX_GLOBALS_PTR_OFF, VMCTX_MEM_BASE_OFF, VMCTX_MEM_MAX_PAGES_OFF, VMCTX_MEM_PAGES_OFF,
    VMCTX_TABLE_LEN_OFF, VMCTX_TABLE_PTR_OFF,
};
use anyhow::{anyhow, bail, Context, Result};
use cranelift_codegen::binemit::Reloc;
use cranelift_codegen::control::ControlPlane;
use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::types;
use cranelift_codegen::ir::{
    AbiParam, Block, ExternalName, FuncRef, InstBuilder, MemFlagsData, Signature, TrapCode, Type,
    UserExternalName, Value,
};
use cranelift_codegen::isa::{self, CallConv};
use cranelift_codegen::RelocTarget;
use cranelift_codegen::settings::{self, Configurable};
use cranelift_codegen::Context as ClifContext;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use std::collections::HashMap;
use std::str::FromStr;
use target_lexicon::Triple;
use wasmparser::{
    BlockType, ConstExpr, ExternalKind, FuncType, Operator, Parser, Payload, ValType, Validator,
    WasmFeatures,
};

const USER_NS_FUNC: u32 = 0;
const USER_NS_SYSCALL: u32 = 1;
const SYSCALL_OS_WRITE: u32 = 0;
const SYSCALL_OS_EXIT: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasiShimKind {
    GetStdout,
    GetStderr,
    BlockingWriteAndFlush,
    DropStream,
    Exit,
    GetArguments,
    GetEnvironment,
    FdWrite,
    ProcExit,
    ArgsSizesGet,
    ArgsGet,
    EnvironSizesGet,
    EnvironGet,
}

#[derive(Debug, Clone)]
struct ParsedImport {
    module: String,
    name: String,
    type_idx: u32,
    shim: Option<WasiShimKind>,
}

#[derive(Debug, Clone)]
pub struct ParsedWasmModule {
    types: Vec<FuncType>,
    /// Canonical non-zero signature ID per Wasm type index (structural equivalence, `SOLID-006`).
    canonical_sig_ids: Vec<u64>,
    imports: Vec<ParsedImport>,
    func_type_indices: Vec<u32>,
    func_bodies: Vec<Vec<u8>>,
    pub exports: HashMap<String, (ExternalKind, u32)>,
    start_func: Option<u32>,
    initial_mem_pages: u32,
    max_mem_pages: u32,
    globals_init: Vec<(ValType, u64)>,
    data_segments: Vec<DataSegmentV1>,
    table_elements: Vec<(u32, u32)>,
    table_size: u32,
}

fn classify_wasi_import(module: &str, name: &str) -> Option<WasiShimKind> {
    if module.starts_with("wasi:cli/stdout") && name == "get-stdout" {
        return Some(WasiShimKind::GetStdout);
    }
    if module.starts_with("wasi:cli/stderr") && name == "get-stderr" {
        return Some(WasiShimKind::GetStderr);
    }
    if module.starts_with("wasi:io/streams") && name.contains("blocking-write-and-flush") {
        return Some(WasiShimKind::BlockingWriteAndFlush);
    }
    if module.starts_with("wasi:io/streams") && name.starts_with("[resource-drop]") {
        return Some(WasiShimKind::DropStream);
    }
    if module.starts_with("wasi:cli/exit") && name == "exit" {
        return Some(WasiShimKind::Exit);
    }
    if module.starts_with("wasi:cli/environment") && name == "get-arguments" {
        return Some(WasiShimKind::GetArguments);
    }
    if module.starts_with("wasi:cli/environment") && name == "get-environment" {
        return Some(WasiShimKind::GetEnvironment);
    }
    if module == "wasi_snapshot_preview1" {
        return match name {
            "fd_write" => Some(WasiShimKind::FdWrite),
            "proc_exit" => Some(WasiShimKind::ProcExit),
            "args_sizes_get" => Some(WasiShimKind::ArgsSizesGet),
            "args_get" => Some(WasiShimKind::ArgsGet),
            "environ_sizes_get" => Some(WasiShimKind::EnvironSizesGet),
            "environ_get" => Some(WasiShimKind::EnvironGet),
            _ => None,
        };
    }
    None
}

/// Parses and validates a core WebAssembly module (extracting all sections needed for native codegen).
pub fn parse_core_wasm(wasm: &[u8]) -> Result<ParsedWasmModule> {
    // Strictly validate Wasm bytecode BEFORE lowering to Cranelift IR (`SOLID-006`).
    let mut features = WasmFeatures::empty();
    features.insert(WasmFeatures::FLOATS);
    features.insert(WasmFeatures::MUTABLE_GLOBAL);
    features.insert(WasmFeatures::SATURATING_FLOAT_TO_INT);
    features.insert(WasmFeatures::SIGN_EXTENSION);
    features.insert(WasmFeatures::BULK_MEMORY);
    features.insert(WasmFeatures::MULTI_VALUE);
    features.insert(WasmFeatures::REFERENCE_TYPES);
    let mut validator = Validator::new_with_features(features);
    validator
        .validate_all(wasm)
        .context("invalid WebAssembly module rejected by wasmparser::Validator")?;

    let mut types = Vec::new();
    let mut imports = Vec::new();
    let mut func_type_indices = Vec::new();
    let mut func_bodies = Vec::new();
    let mut exports = HashMap::new();
    let mut start_func = None;
    let mut initial_mem_pages = 1u32;
    let mut max_mem_pages = 256u32;
    let mut globals_init = Vec::new();
    let mut data_segments = Vec::new();
    let mut table_elements = Vec::new();
    let mut table_size = 0u32;

    for payload in Parser::new(0).parse_all(wasm) {
        match payload? {
            Payload::TypeSection(reader) => {
                for rec_group in reader {
                    let rg = rec_group?;
                    for st in rg.into_types() {
                        match st.composite_type.inner {
                            wasmparser::CompositeInnerType::Func(ft) => types.push(ft),
                            _ => bail!("non-function composite types are unsupported in solid-native-asm"),
                        }
                    }
                }
            }
            Payload::ImportSection(reader) => {
                for imp in reader {
                    let imp = imp?;
                    match imp.ty {
                        wasmparser::TypeRef::Func(type_idx) => {
                            let shim = classify_wasi_import(imp.module, imp.name);
                            imports.push(ParsedImport {
                                module: imp.module.to_string(),
                                name: imp.name.to_string(),
                                type_idx,
                                shim,
                            });
                        }
                        other => {
                            bail!(
                                "non-function import '{}::{}' ({other:?}) is unsupported in solid-native-asm",
                                imp.module,
                                imp.name
                            );
                        }
                    }
                }
            }
            Payload::FunctionSection(reader) => {
                for f in reader {
                    func_type_indices.push(f?);
                }
            }
            Payload::MemorySection(reader) => {
                for m in reader {
                    let m = m?;
                    if m.initial > 512 {
                        bail!("initial linear memory {} pages exceeds 512-page native limit", m.initial);
                    }
                    initial_mem_pages = (m.initial as u32).max(1);
                    if let Some(mx) = m.maximum {
                        max_mem_pages = (mx as u32).clamp(initial_mem_pages, 512);
                    } else {
                        max_mem_pages = max_mem_pages.max(initial_mem_pages);
                    }
                }
            }
            Payload::TableSection(reader) => {
                for t in reader {
                    let t = t?;
                    if t.ty.initial > 65_536 {
                        bail!("table initial size {} exceeds 65536 native limit", t.ty.initial);
                    }
                    table_size = table_size.max(t.ty.initial as u32);
                }
            }
            Payload::GlobalSection(reader) => {
                for g in reader {
                    let g = g?;
                    let init_bits = eval_const_expr_bits(&g.init_expr)?;
                    globals_init.push((g.ty.content_type, init_bits));
                }
            }
            Payload::ExportSection(reader) => {
                for e in reader {
                    let e = e?;
                    exports.insert(e.name.to_string(), (e.kind, e.index));
                }
            }
            Payload::StartSection { func, .. } => {
                start_func = Some(func);
            }
            Payload::ElementSection(reader) => {
                for elem in reader {
                    let elem = elem?;
                    if let wasmparser::ElementKind::Active { offset_expr, .. } = elem.kind {
                        let base = eval_const_expr_bits(&offset_expr)? as u32;
                        if let wasmparser::ElementItems::Functions(funcs) = elem.items {
                            for (i, f) in funcs.into_iter().enumerate() {
                                let slot = base.checked_add(i as u32).ok_or_else(|| {
                                    anyhow!("element segment table slot overflow")
                                })?;
                                if slot >= 65_536 {
                                    bail!("element segment table slot {slot} exceeds 65536 limit");
                                }
                                let fidx = f?;
                                table_elements.push((slot, fidx));
                                table_size = table_size.max(slot + 1);
                            }
                        }
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                let r = body.range();
                func_bodies.push(wasm[r.start..r.end].to_vec());
            }
            Payload::DataSection(reader) => {
                for d in reader {
                    let d = d?;
                    if let wasmparser::DataKind::Active { offset_expr, .. } = d.kind {
                        let off = eval_const_expr_bits(&offset_expr)? as u32;
                        data_segments.push(DataSegmentV1 {
                            mem_offset: off,
                            bytes: d.data.to_vec(),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    // Validate all active data segments stay strictly within initial linear memory (`SOLID-006`).
    let init_mem_bytes = (initial_mem_pages as u64).saturating_mul(65_536);
    for seg in &data_segments {
        let end = (seg.mem_offset as u64)
            .checked_add(seg.bytes.len() as u64)
            .ok_or_else(|| anyhow!("active data segment address overflow"))?;
        if end > init_mem_bytes {
            bail!(
                "active data segment [{}..{}) exceeds initial linear memory ({} bytes)",
                seg.mem_offset,
                end,
                init_mem_bytes
            );
        }
    }

    // Assign canonical non-zero signature IDs (deduplicated by structural FuncType equality).
    let mut sig_map: HashMap<(Vec<ValType>, Vec<ValType>), u64> = HashMap::new();
    let mut next_sig_id: u64 = 1;
    let mut canonical_sig_ids = Vec::with_capacity(types.len());
    for ft in &types {
        let key = (ft.params().to_vec(), ft.results().to_vec());
        let id = *sig_map.entry(key).or_insert_with(|| {
            let assigned = next_sig_id;
            next_sig_id += 1;
            assigned
        });
        canonical_sig_ids.push(id);
    }

    Ok(ParsedWasmModule {
        types,
        canonical_sig_ids,
        imports,
        func_type_indices,
        func_bodies,
        exports,
        start_func,
        initial_mem_pages,
        max_mem_pages,
        globals_init,
        data_segments,
        table_elements,
        table_size,
    })
}

/// Returns the list of unsupported imports (empty if 100% standalone-assemblable!).
pub fn unsupported_imports(parsed: &ParsedWasmModule) -> Vec<String> {
    parsed
        .imports
        .iter()
        .filter(|i| i.shim.is_none())
        .map(|i| format!("{}::{}", i.module, i.name))
        .collect()
}

fn eval_const_expr_bits(expr: &ConstExpr<'_>) -> Result<u64> {
    let mut reader = expr.get_operators_reader();
    while !reader.eof() {
        match reader.read()? {
            Operator::I32Const { value } => return Ok((value as u32) as u64),
            Operator::I64Const { value } => return Ok(value as u64),
            Operator::F32Const { value } => return Ok(value.bits() as u64),
            Operator::F64Const { value } => return Ok(value.bits()),
            Operator::End => break,
            _ => {}
        }
    }
    Ok(0)
}

fn wasm_valtype_to_clif(vt: ValType) -> Result<Type> {
    match vt {
        ValType::I32 => Ok(types::I32),
        ValType::I64 => Ok(types::I64),
        ValType::F32 => Ok(types::F32),
        ValType::F64 => Ok(types::F64),
        other => bail!("unsupported Wasm value type in native assembler: {other:?}"),
    }
}

fn platform_call_conv(platform: NativePlatform) -> CallConv {
    match (platform.arch(), platform.os()) {
        (NativeArch::Aarch64, NativeOs::Darwin) => CallConv::AppleAarch64,
        (NativeArch::Aarch64, _) => CallConv::SystemV,
        (NativeArch::X86_64, NativeOs::Windows) => CallConv::WindowsFastcall,
        (NativeArch::X86_64, _) => CallConv::SystemV,
    }
}

fn make_clif_sig(ft: &FuncType, call_conv: CallConv) -> Result<Signature> {
    let mut sig = Signature::new(call_conv);
    // Param 0 is always vmctx: i64
    sig.params.push(AbiParam::new(types::I64));
    for &p in ft.params() {
        sig.params.push(AbiParam::new(wasm_valtype_to_clif(p)?));
    }
    for &r in ft.results() {
        sig.returns.push(AbiParam::new(wasm_valtype_to_clif(r)?));
    }
    Ok(sig)
}

/// Runs Stages 2 (`solid-opt/v1`) and 3 (`solid-isel-regalloc/v1`):
/// Translates every Wasm function + WASI syscall shim into Cranelift SSA IR, optimizes with
/// Cranelift e-graph (`opt_level`), selects native instructions via ISLE, allocates registers
/// via `regalloc2`, and emits `MachineCodeUnitV1`.
pub fn compile_wasm_to_machine_unit(
    parsed: &ParsedWasmModule,
    platform: NativePlatform,
    opt_cfg: &OptConfigV1,
) -> Result<MachineCodeUnitV1> {
    let unsup = unsupported_imports(parsed);
    if !unsup.is_empty() {
        bail!(
            "module imports host interfaces not available in standalone bare-metal mode: {}",
            unsup.join(", ")
        );
    }

    // Configure Cranelift TargetISA (100% pure Rust, zero LLVM!)
    let mut flag_builder = settings::builder();
    flag_builder
        .set("opt_level", &opt_cfg.opt_level)
        .map_err(|e| anyhow!("cranelift opt_level error: {e}"))?;
    flag_builder
        .set("is_pic", "true")
        .map_err(|e| anyhow!("cranelift is_pic error: {e}"))?;
    flag_builder
        .set("use_colocated_libcalls", "true")
        .map_err(|e| anyhow!("cranelift libcalls error: {e}"))?;
    flag_builder
        .set("enable_alias_analysis", if opt_cfg.enable_alias_analysis { "true" } else { "false" })
        .map_err(|e| anyhow!("cranelift alias_analysis error: {e}"))?;

    let triple = Triple::from_str(platform.cranelift_triple())
        .map_err(|e| anyhow!("invalid triple: {e}"))?;
    let mut isa_builder = isa::lookup(triple.clone())
        .map_err(|e| anyhow!("Cranelift ISA lookup failed for {}: {e}", platform.cranelift_triple()))?;

    // Enable universal x86-64-v2 baseline (SSE4.1 for roundsd floor/ceil/trunc/nearest, POPCNT)
    // so zero external libc math calls are emitted!
    if platform.arch() == NativeArch::X86_64 {
        let _ = isa_builder.enable("has_sse3");
        let _ = isa_builder.enable("has_ssse3");
        let _ = isa_builder.enable("has_sse41");
        let _ = isa_builder.enable("has_sse42");
        let _ = isa_builder.enable("has_popcnt");
    }

    let isa = isa_builder
        .finish(settings::Flags::new(flag_builder))
        .map_err(|e| anyhow!("Cranelift ISA finish failed: {e}"))?;

    let call_conv = platform_call_conv(platform);
    let num_imports = parsed.imports.len() as u32;

    // Resolve entry function
    let (entry_func_index, entry_returns_i32) = find_entry_function(parsed)?;

    let mut compiled_funcs = Vec::new();
    let mut fb_ctx = FunctionBuilderContext::new();
    let mut clif_ctx = ClifContext::new();
    let mut ctrl_plane = ControlPlane::default();

    // 1. Compile native WASI import shims (indices 0..num_imports)
    for (imp_idx, imp) in parsed.imports.iter().enumerate() {
        let shim = imp.shim.unwrap();
        let ft = &parsed.types[imp.type_idx as usize];
        clif_ctx.clear();
        clif_ctx.func.signature = make_clif_sig(ft, call_conv)?;
        let cf = compile_wasi_shim(
            imp_idx as u32,
            &format!("__wasi_shim_{}_{}", imp.module, imp.name),
            shim,
            call_conv,
            &mut clif_ctx,
            &mut fb_ctx,
            &*isa,
            &mut ctrl_plane,
        )?;
        compiled_funcs.push(cf);
    }

    // 2. Compile every defined Wasm function (indices num_imports..)
    let mut export_names_by_idx: HashMap<u32, String> = HashMap::new();
    for (ename, &(kind, idx)) in &parsed.exports {
        if kind == ExternalKind::Func {
            export_names_by_idx.insert(idx, ename.clone());
        }
    }

    for (def_i, &type_idx) in parsed.func_type_indices.iter().enumerate() {
        let func_index = num_imports + def_i as u32;
        let ft = &parsed.types[type_idx as usize];
        let name = export_names_by_idx
            .get(&func_index)
            .cloned()
            .unwrap_or_else(|| format!("wasm_fn_{func_index}"));

        clif_ctx.clear();
        clif_ctx.func.signature = make_clif_sig(ft, call_conv)?;

        let cf = compile_wasm_function(
            func_index,
            &name,
            ft,
            &parsed.func_bodies[def_i],
            parsed,
            call_conv,
            &mut clif_ctx,
            &mut fb_ctx,
            &*isa,
            &mut ctrl_plane,
        )
        .with_context(|| format!("failed to compile Wasm function #{func_index} '{name}'"))?;
        compiled_funcs.push(cf);
    }

    let opt_report = OptReportV1 {
        stage_version: OPT_STAGE_VERSION.to_string(),
        opt_level: opt_cfg.opt_level.clone(),
        functions_optimized: compiled_funcs.len(),
        passes: vec![
            "ssa-construction".to_string(),
            "egraph-gvn-cse-simplify".to_string(),
            "alias-analysis".to_string(),
            "isle-instruction-selection".to_string(),
            "regalloc2-fast-ssa".to_string(),
        ],
    };

    // Compute canonical signature ID for every indirect table element (`SOLID-006`).
    let table_element_sigs: Vec<u64> = parsed
        .table_elements
        .iter()
        .map(|&(_slot, fidx)| {
            let ty_idx = if fidx < num_imports {
                parsed.imports[fidx as usize].type_idx
            } else {
                parsed.func_type_indices[(fidx - num_imports) as usize]
            };
            parsed.canonical_sig_ids[ty_idx as usize]
        })
        .collect();

    Ok(MachineCodeUnitV1 {
        stage_version: ISEL_REGALLOC_STAGE_VERSION.to_string(),
        arch: platform.arch(),
        os: platform.os(),
        opt_report,
        functions: compiled_funcs,
        entry_func_index,
        entry_returns_i32,
        initial_mem_pages: parsed.initial_mem_pages,
        max_mem_pages: parsed.max_mem_pages,
        globals_init: parsed.globals_init.iter().map(|(_, bits)| *bits).collect(),
        data_segments: parsed.data_segments.clone(),
        table_elements: parsed.table_elements.clone(),
        table_element_sigs,
        table_size: parsed.table_size,
    })
}

fn find_entry_function(parsed: &ParsedWasmModule) -> Result<(u32, bool)> {
    let candidates = [
        "wasi:cli/run@0.2.0#run",
        "wasi:cli/run@0.2.1#run",
        "wasi:cli/run@0.2.2#run",
        "_start",
        "run",
        "main",
    ];
    let num_imports = parsed.imports.len() as u32;
    for cand in candidates {
        if let Some(&(ExternalKind::Func, idx)) = parsed.exports.get(cand) {
            let ty_idx = if idx < num_imports {
                parsed.imports[idx as usize].type_idx
            } else {
                parsed.func_type_indices[(idx - num_imports) as usize]
            };
            let ft = &parsed.types[ty_idx as usize];
            let returns_i32 = ft.results().first() == Some(&ValType::I32);
            return Ok((idx, returns_i32));
        }
    }
    if let Some(s) = parsed.start_func {
        return Ok((s, false));
    }
    bail!(
        "no runnable entry export found (expected 'wasi:cli/run@0.2.0#run', '_start', 'run', or 'main')"
    )
}

fn mf_trusted(_b: &mut FunctionBuilder<'_>) -> MemFlagsData {
    MemFlagsData::trusted()
}

fn mf_plain(_b: &mut FunctionBuilder<'_>) -> MemFlagsData {
    MemFlagsData::new()
}

#[allow(clippy::too_many_arguments)]
fn compile_wasi_shim(
    func_index: u32,
    name: &str,
    shim: WasiShimKind,
    call_conv: CallConv,
    clif_ctx: &mut ClifContext,
    fb_ctx: &mut FunctionBuilderContext,
    isa: &dyn isa::TargetIsa,
    ctrl_plane: &mut ControlPlane,
) -> Result<CompiledFuncV1> {
    let mut b = FunctionBuilder::new(&mut clif_ctx.func, fb_ctx);
    let entry = b.create_block();
    b.append_block_params_for_function_params(entry);
    b.switch_to_block(entry);
    b.seal_block(entry);

    let params: Vec<Value> = b.block_params(entry).to_vec();
    let vmctx = params[0];

    match shim {
        WasiShimKind::GetStdout => {
            let one = b.ins().iconst(types::I32, 1);
            b.ins().return_(&[one]);
        }
        WasiShimKind::GetStderr => {
            let two = b.ins().iconst(types::I32, 2);
            b.ins().return_(&[two]);
        }
        WasiShimKind::DropStream => {
            b.ins().return_(&[]);
        }
        WasiShimKind::BlockingWriteAndFlush => {
            // params: [vmctx, handle(fd), ptr, len, ret_ptr]
            let fd = b.ins().uextend(types::I64, params[1]);
            let ptr = b.ins().uextend(types::I64, params[2]);
            let len = b.ins().uextend(types::I64, params[3]);
            let ret_ptr = b.ins().uextend(types::I64, params[4]);

            // Bounds-check guest buffer AND canonical ABI return slot (`SOLID-006`).
            let buf_addr = emit_checked_range_addr(&mut b, vmctx, ptr, len);
            let eight = b.ins().iconst(types::I64, 8);
            let ret_addr = emit_checked_range_addr(&mut b, vmctx, ret_ptr, eight);
            let mfp = mf_plain(&mut b);

            // Allowlist fd == 1 (stdout) or fd == 2 (stderr) only (`SOLID-006`).
            let one = b.ins().iconst(types::I64, 1);
            let two = b.ins().iconst(types::I64, 2);
            let is_stdout = b.ins().icmp(IntCC::Equal, fd, one);
            let is_stderr = b.ins().icmp(IntCC::Equal, fd, two);
            let fd_ok = b.ins().bor(is_stdout, is_stderr);

            let ok_blk = b.create_block();
            let err_blk = b.create_block();
            b.ins().brif(fd_ok, ok_blk, &[], err_blk, &[]);

            b.switch_to_block(ok_blk);
            b.seal_block(ok_blk);
            let write_ref = declare_os_write(&mut b, call_conv);
            let _ = b.ins().call(write_ref, &[fd, buf_addr, len]);
            let zero8 = b.ins().iconst(types::I8, 0);
            b.ins().store(mfp, zero8, ret_addr, 0);
            b.ins().return_(&[]);

            b.switch_to_block(err_blk);
            b.seal_block(err_blk);
            // Canonical ABI result<_, stream-error>: byte 0 = 1 (Err(closed))
            let one8 = b.ins().iconst(types::I8, 1);
            b.ins().store(mfp, one8, ret_addr, 0);
            b.ins().return_(&[]);
        }
        WasiShimKind::Exit | WasiShimKind::ProcExit => {
            let code = b.ins().uextend(types::I64, params[1]);
            let exit_ref = declare_os_exit(&mut b, call_conv);
            b.ins().call(exit_ref, &[code]);
            b.ins().return_(&[]);
        }
        WasiShimKind::GetArguments | WasiShimKind::GetEnvironment => {
            // Canonical ABI list<...>: store (ptr=0, len=0) at ret_ptr after bounds check (`SOLID-006`)
            let ret_ptr = b.ins().uextend(types::I64, params[1]);
            let eight = b.ins().iconst(types::I64, 8);
            let ret_addr = emit_checked_range_addr(&mut b, vmctx, ret_ptr, eight);
            let mfp = mf_plain(&mut b);
            let zero64 = b.ins().iconst(types::I64, 0);
            b.ins().store(mfp, zero64, ret_addr, 0);
            b.ins().return_(&[]);
        }
        WasiShimKind::FdWrite => {
            // params: [vmctx, fd, iovs_ptr, iovs_len, nwritten_ptr] -> i32 (errno)
            let fd = b.ins().uextend(types::I64, params[1]);
            let iovs_ptr = b.ins().uextend(types::I64, params[2]);
            let iovs_len = b.ins().uextend(types::I64, params[3]);
            let nwritten_ptr = b.ins().uextend(types::I64, params[4]);

            // Allowlist fd == 1 (stdout) or fd == 2 (stderr) only; return EBADF (8) otherwise (`SOLID-006`).
            let one = b.ins().iconst(types::I64, 1);
            let two = b.ins().iconst(types::I64, 2);
            let is_stdout = b.ins().icmp(IntCC::Equal, fd, one);
            let is_stderr = b.ins().icmp(IntCC::Equal, fd, two);
            let fd_ok = b.ins().bor(is_stdout, is_stderr);

            let fd_ok_blk = b.create_block();
            let fd_bad_blk = b.create_block();
            b.ins().brif(fd_ok, fd_ok_blk, &[], fd_bad_blk, &[]);

            b.switch_to_block(fd_bad_blk);
            b.seal_block(fd_bad_blk);
            let ebadf = b.ins().iconst(types::I32, 8); // WASI EBADF
            b.ins().return_(&[ebadf]);

            b.switch_to_block(fd_ok_blk);
            b.seal_block(fd_ok_blk);

            // Bounds-check nwritten_ptr (4 bytes) and iovs array (iovs_len * 8 bytes).
            let four = b.ins().iconst(types::I64, 4);
            let nw_addr = emit_checked_range_addr(&mut b, vmctx, nwritten_ptr, four);
            let iovs_bytes = b.ins().ishl_imm_u(iovs_len, 3); // iovs_len <= u32::MAX, so << 3 fits in u64!
            let iovs_base = emit_checked_range_addr(&mut b, vmctx, iovs_ptr, iovs_bytes);

            let mfp = mf_plain(&mut b);
            let write_ref = declare_os_write(&mut b, call_conv);

            let loop_hdr = b.create_block();
            let loop_body = b.create_block();
            let loop_exit = b.create_block();
            b.append_block_param(loop_hdr, types::I64); // idx
            b.append_block_param(loop_hdr, types::I64); // total

            let zero64 = b.ins().iconst(types::I64, 0);
            b.ins().jump(loop_hdr, &[zero64.into(), zero64.into()]);

            b.switch_to_block(loop_hdr);
            let idx = b.block_params(loop_hdr)[0];
            let total = b.block_params(loop_hdr)[1];
            let cond = b.ins().icmp(IntCC::UnsignedLessThan, idx, iovs_len);
            b.ins().brif(cond, loop_body, &[], loop_exit, &[]);

            b.switch_to_block(loop_body);
            let iov_off = b.ins().ishl_imm_u(idx, 3);
            let iov_addr = b.ins().iadd(iovs_base, iov_off);
            let buf_off32 = b.ins().load(types::I32, mfp, iov_addr, 0);
            let buf_len32 = b.ins().load(types::I32, mfp, iov_addr, 4);
            let buf_off = b.ins().uextend(types::I64, buf_off32);
            let buf_len = b.ins().uextend(types::I64, buf_len32);
            // Bounds-check each individual iovec buffer BEFORE syscall (`SOLID-006`)!
            let buf_addr = emit_checked_range_addr(&mut b, vmctx, buf_off, buf_len);
            let call_inst = b.ins().call(write_ref, &[fd, buf_addr, buf_len]);
            let written = b.inst_results(call_inst)[0];
            let next_total = b.ins().iadd(total, written);
            let next_idx = b.ins().iadd_imm_u(idx, 1);
            b.ins().jump(loop_hdr, &[next_idx.into(), next_total.into()]);

            b.seal_block(loop_body);
            b.seal_block(loop_hdr);

            b.switch_to_block(loop_exit);
            b.seal_block(loop_exit);
            let total32 = b.ins().ireduce(types::I32, total);
            b.ins().store(mfp, total32, nw_addr, 0);
            let ok0 = b.ins().iconst(types::I32, 0);
            b.ins().return_(&[ok0]);
        }
        WasiShimKind::ArgsSizesGet | WasiShimKind::EnvironSizesGet => {
            let p1 = b.ins().uextend(types::I64, params[1]);
            let p2 = b.ins().uextend(types::I64, params[2]);
            let four = b.ins().iconst(types::I64, 4);
            let a1 = emit_checked_range_addr(&mut b, vmctx, p1, four);
            let a2 = emit_checked_range_addr(&mut b, vmctx, p2, four);
            let mfp = mf_plain(&mut b);
            let zero32 = b.ins().iconst(types::I32, 0);
            b.ins().store(mfp, zero32, a1, 0);
            b.ins().store(mfp, zero32, a2, 0);
            b.ins().return_(&[zero32]);
        }
        WasiShimKind::ArgsGet | WasiShimKind::EnvironGet => {
            let zero32 = b.ins().iconst(types::I32, 0);
            b.ins().return_(&[zero32]);
        }
    }

    b.finalize(isa.frontend_config());
    emit_compiled_func(func_index, name, clif_ctx, isa, ctrl_plane)
}

fn declare_os_write(b: &mut FunctionBuilder<'_>, call_conv: CallConv) -> FuncRef {
    let mut sig = Signature::new(call_conv);
    sig.params.push(AbiParam::new(types::I64));
    sig.params.push(AbiParam::new(types::I64));
    sig.params.push(AbiParam::new(types::I64));
    sig.returns.push(AbiParam::new(types::I64));
    let sig_ref = b.import_signature(sig);
    let uref = b.func.declare_imported_user_function(UserExternalName {
        namespace: USER_NS_SYSCALL,
        index: SYSCALL_OS_WRITE,
    });
    b.import_function(cranelift_codegen::ir::ExtFuncData {
        name: ExternalName::User(uref),
        signature: sig_ref,
        colocated: true,
        patchable: false,
    })
}

fn declare_os_exit(b: &mut FunctionBuilder<'_>, call_conv: CallConv) -> FuncRef {
    let mut sig = Signature::new(call_conv);
    sig.params.push(AbiParam::new(types::I64));
    let sig_ref = b.import_signature(sig);
    let uref = b.func.declare_imported_user_function(UserExternalName {
        namespace: USER_NS_SYSCALL,
        index: SYSCALL_OS_EXIT,
    });
    b.import_function(cranelift_codegen::ir::ExtFuncData {
        name: ExternalName::User(uref),
        signature: sig_ref,
        colocated: true,
        patchable: false,
    })
}

fn emit_compiled_func(
    func_index: u32,
    name: &str,
    clif_ctx: &mut ClifContext,
    isa: &dyn isa::TargetIsa,
    ctrl_plane: &mut ControlPlane,
) -> Result<CompiledFuncV1> {
    let (code, raw_relocs) = {
        let compiled = clif_ctx
            .compile(isa, ctrl_plane)
            .map_err(|e| anyhow!("Cranelift compile error in '{name}': {e:?}"))?;
        (
            compiled.buffer.data().to_vec(),
            compiled.buffer.relocs().to_vec(),
        )
    };
    let mut relocs = Vec::new();
    for r in &raw_relocs {
        let kind = match r.kind {
            Reloc::Arm64Call => MachineRelocKindV1::Aarch64Call26,
            Reloc::X86CallPCRel4 => MachineRelocKindV1::X86CallPCRel4,
            Reloc::X86PCRel4 => MachineRelocKindV1::X86PCRel4,
            Reloc::Abs8 => MachineRelocKindV1::Abs8,
            other => bail!("unsupported Cranelift relocation kind {other:?} in '{name}'"),
        };
        let target = match &r.target {
            RelocTarget::ExternalName(ExternalName::User(uref)) => {
                let u = &clif_ctx.func.params.user_named_funcs()[*uref];
                if u.namespace == USER_NS_FUNC {
                    RelocSymbolV1::Func(u.index)
                } else if u.namespace == USER_NS_SYSCALL && u.index == SYSCALL_OS_WRITE {
                    RelocSymbolV1::OsWrite
                } else if u.namespace == USER_NS_SYSCALL && u.index == SYSCALL_OS_EXIT {
                    RelocSymbolV1::OsExit
                } else {
                    bail!("unknown relocation user namespace {}:{}", u.namespace, u.index);
                }
            }
            other => bail!("unsupported relocation target {other:?} in '{name}'"),
        };
        relocs.push(MachineRelocV1 {
            offset: r.offset,
            kind,
            target,
            addend: r.addend,
        });
    }

    Ok(CompiledFuncV1 {
        func_index,
        name: name.to_string(),
        code,
        relocs,
        align: 16,
    })
}

// ============================================================================
// Core Wasm Function → Cranelift SSA IR Translator
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CtrlKind {
    Function,
    Block,
    Loop,
    If,
}

#[derive(Debug, Clone)]
struct CtrlFrame {
    kind: CtrlKind,
    /// Branch target for `br`: `header` for Loop, `merge` for Block/If/Function
    br_block: Block,
    /// Continuation block after `end`
    end_block: Block,
    /// Else block for `If` (None once `else` has been visited)
    else_block: Option<Block>,
    stack_height: usize,
    params: Vec<Type>,
    results: Vec<Type>,
    /// Whether the current path inside this frame is reachable
    reachable: bool,
    /// Whether the parent frame was reachable when entering this frame
    parent_reachable: bool,
}

#[allow(clippy::too_many_arguments)]
fn compile_wasm_function(
    func_index: u32,
    name: &str,
    ft: &FuncType,
    body_bytes: &[u8],
    parsed: &ParsedWasmModule,
    call_conv: CallConv,
    clif_ctx: &mut ClifContext,
    fb_ctx: &mut FunctionBuilderContext,
    isa: &dyn isa::TargetIsa,
    ctrl_plane: &mut ControlPlane,
) -> Result<CompiledFuncV1> {
    let body = wasmparser::FunctionBody::new(wasmparser::BinaryReader::new(body_bytes, 0));

    let mut b = FunctionBuilder::new(&mut clif_ctx.func, fb_ctx);
    let entry_block = b.create_block();
    b.append_block_params_for_function_params(entry_block);
    b.switch_to_block(entry_block);
    b.seal_block(entry_block);

    let entry_params: Vec<Value> = b.block_params(entry_block).to_vec();
    let vmctx = entry_params[0];

    // Declare Wasm parameters + locals as Cranelift SSA Variables (promoted to CPU registers!)
    let mut locals: Vec<Variable> = Vec::new();
    for (i, &pt) in ft.params().iter().enumerate() {
        let ty = wasm_valtype_to_clif(pt)?;
        let var = b.declare_var(ty);
        b.def_var(var, entry_params[i + 1]);
        locals.push(var);
    }
    let locals_reader = body.get_locals_reader()?;
    for item in locals_reader {
        let (count, vt) = item?;
        let ty = wasm_valtype_to_clif(vt)?;
        for _ in 0..count {
            let var = b.declare_var(ty);
            let z = zero_const(&mut b, ty);
            b.def_var(var, z);
            locals.push(var);
        }
    }

    let fn_results: Vec<Type> = ft
        .results()
        .iter()
        .map(|&r| wasm_valtype_to_clif(r))
        .collect::<Result<Vec<_>>>()?;

    let fn_exit_block = b.create_block();
    for &rt in &fn_results {
        b.append_block_param(fn_exit_block, rt);
    }

    let mut stack: Vec<Value> = Vec::new();
    let mut ctrl_stack: Vec<CtrlFrame> = vec![CtrlFrame {
        kind: CtrlKind::Function,
        br_block: fn_exit_block,
        end_block: fn_exit_block,
        else_block: None,
        stack_height: 0,
        params: Vec::new(),
        results: fn_results.clone(),
        reachable: true,
        parent_reachable: true,
    }];

    let mut func_refs: HashMap<u32, FuncRef> = HashMap::new();
    let mut sig_refs: HashMap<u32, cranelift_codegen::ir::SigRef> = HashMap::new();
    let num_imports = parsed.imports.len() as u32;

    let mut ops = body.get_operators_reader()?;
    while !ops.eof() {
        let op = ops.read()?;
        let cur_reachable = ctrl_stack.last().map(|f| f.reachable).unwrap_or(false);

        // Handle structural control flow even inside unreachable code!
        match op {
            Operator::Block { blockty } => {
                let (params, results) = resolve_block_type(blockty, &parsed.types)?;
                let merge = b.create_block();
                for &rt in &results {
                    b.append_block_param(merge, rt);
                }
                let stack_height = if cur_reachable {
                    stack.len().saturating_sub(params.len())
                } else {
                    stack.len()
                };
                ctrl_stack.push(CtrlFrame {
                    kind: CtrlKind::Block,
                    br_block: merge,
                    end_block: merge,
                    else_block: None,
                    stack_height,
                    params,
                    results,
                    reachable: cur_reachable,
                    parent_reachable: cur_reachable,
                });
                continue;
            }
            Operator::Loop { blockty } => {
                let (params, results) = resolve_block_type(blockty, &parsed.types)?;
                let header = b.create_block();
                for &pt in &params {
                    b.append_block_param(header, pt);
                }
                let after = b.create_block();
                for &rt in &results {
                    b.append_block_param(after, rt);
                }
                let stack_height = if cur_reachable {
                    let args = pop_n(&mut stack, params.len());
                    let h = stack.len();
                    let bargs: Vec<_> = args.into_iter().map(Into::into).collect();
                    b.ins().jump(header, &bargs);
                    b.switch_to_block(header);
                    for &v in b.block_params(header) {
                        stack.push(v);
                    }
                    h
                } else {
                    stack.len()
                };
                ctrl_stack.push(CtrlFrame {
                    kind: CtrlKind::Loop,
                    br_block: header,
                    end_block: after,
                    else_block: None,
                    stack_height,
                    params,
                    results,
                    reachable: cur_reachable,
                    parent_reachable: cur_reachable,
                });
                continue;
            }
            Operator::If { blockty } => {
                let (params, results) = resolve_block_type(blockty, &parsed.types)?;
                let then_blk = b.create_block();
                let else_blk = b.create_block();
                let merge_blk = b.create_block();
                for &pt in &params {
                    b.append_block_param(then_blk, pt);
                    b.append_block_param(else_blk, pt);
                }
                for &rt in &results {
                    b.append_block_param(merge_blk, rt);
                }
                let stack_height = if cur_reachable {
                    let cond = stack.pop().ok_or_else(|| anyhow!("stack underflow on if"))?;
                    let args = pop_n(&mut stack, params.len());
                    let h = stack.len();
                    let bargs: Vec<_> = args.into_iter().map(Into::into).collect();
                    b.ins().brif(cond, then_blk, &bargs, else_blk, &bargs);
                    b.seal_block(then_blk);
                    b.seal_block(else_blk);
                    b.switch_to_block(then_blk);
                    for &v in b.block_params(then_blk) {
                        stack.push(v);
                    }
                    h
                } else {
                    b.seal_block(then_blk);
                    b.seal_block(else_blk);
                    stack.len()
                };
                ctrl_stack.push(CtrlFrame {
                    kind: CtrlKind::If,
                    br_block: merge_blk,
                    end_block: merge_blk,
                    else_block: Some(else_blk),
                    stack_height,
                    params,
                    results,
                    reachable: cur_reachable,
                    parent_reachable: cur_reachable,
                });
                continue;
            }
            Operator::Else => {
                let frame = ctrl_stack.last_mut().ok_or_else(|| anyhow!("unexpected else"))?;
                if frame.reachable {
                    let res = pop_n(&mut stack, frame.results.len());
                    let bargs: Vec<_> = res.into_iter().map(Into::into).collect();
                    b.ins().jump(frame.end_block, &bargs);
                }
                stack.truncate(frame.stack_height);
                let else_blk = frame.else_block.take().ok_or_else(|| anyhow!("duplicate else"))?;
                if frame.parent_reachable {
                    b.switch_to_block(else_blk);
                    for &v in b.block_params(else_blk) {
                        stack.push(v);
                    }
                    frame.reachable = true;
                } else {
                    frame.reachable = false;
                }
                continue;
            }
            Operator::End => {
                let frame = ctrl_stack.pop().ok_or_else(|| anyhow!("control stack underflow"))?;
                if frame.kind == CtrlKind::Function {
                    if frame.reachable {
                        let res = pop_n(&mut stack, frame.results.len());
                        let bargs: Vec<_> = res.into_iter().map(Into::into).collect();
                        b.ins().jump(fn_exit_block, &bargs);
                    }
                    b.seal_block(fn_exit_block);
                    b.switch_to_block(fn_exit_block);
                    let ret_vals: Vec<Value> = b.block_params(fn_exit_block).to_vec();
                    b.ins().return_(&ret_vals);
                    break;
                }

                if frame.reachable {
                    let res = pop_n(&mut stack, frame.results.len());
                    let bargs: Vec<_> = res.into_iter().map(Into::into).collect();
                    b.ins().jump(frame.end_block, &bargs);
                }
                if let Some(else_blk) = frame.else_block {
                    if frame.parent_reachable {
                        b.switch_to_block(else_blk);
                        let pvals: Vec<_> = b.block_params(else_blk).iter().copied().map(Into::into).collect();
                        b.ins().jump(frame.end_block, &pvals);
                    }
                }
                if frame.kind == CtrlKind::Loop {
                    b.seal_block(frame.br_block);
                }
                b.seal_block(frame.end_block);
                stack.truncate(frame.stack_height);
                b.switch_to_block(frame.end_block);
                for &v in b.block_params(frame.end_block) {
                    stack.push(v);
                }
                if let Some(parent) = ctrl_stack.last_mut() {
                    // After end_block, reachable if any path reached end_block
                    parent.reachable = frame.parent_reachable;
                }
                continue;
            }
            _ => {}
        }

        if !cur_reachable {
            continue;
        }

        // Translate reachable Wasm instruction → Cranelift SSA IR!
        match op {
            Operator::Nop => {}
            Operator::Unreachable => {
                b.ins().trap(cranelift_codegen::ir::TrapCode::unwrap_user(1));
                ctrl_stack.last_mut().unwrap().reachable = false;
            }
            Operator::Drop => {
                stack.pop();
            }
            Operator::Select | Operator::TypedSelect { .. } => {
                let c = stack.pop().unwrap();
                let v2 = stack.pop().unwrap();
                let v1 = stack.pop().unwrap();
                let r = b.ins().select(c, v1, v2);
                stack.push(r);
            }
            Operator::Br { relative_depth } => {
                let idx = ctrl_stack.len() - 1 - (relative_depth as usize);
                let target_blk = ctrl_stack[idx].br_block;
                let arity = if ctrl_stack[idx].kind == CtrlKind::Loop {
                    ctrl_stack[idx].params.len()
                } else {
                    ctrl_stack[idx].results.len()
                };
                let args = pop_n(&mut stack, arity);
                let bargs: Vec<_> = args.into_iter().map(Into::into).collect();
                b.ins().jump(target_blk, &bargs);
                ctrl_stack.last_mut().unwrap().reachable = false;
            }
            Operator::BrIf { relative_depth } => {
                let cond = stack.pop().unwrap();
                let idx = ctrl_stack.len() - 1 - (relative_depth as usize);
                let target_blk = ctrl_stack[idx].br_block;
                let arity = if ctrl_stack[idx].kind == CtrlKind::Loop {
                    ctrl_stack[idx].params.len()
                } else {
                    ctrl_stack[idx].results.len()
                };
                let args: Vec<_> = stack[stack.len() - arity..].iter().copied().map(Into::into).collect();
                let cont_blk = b.create_block();
                b.ins().brif(cond, target_blk, &args, cont_blk, &[]);
                b.seal_block(cont_blk);
                b.switch_to_block(cont_blk);
            }
            Operator::BrTable { targets } => {
                let index = stack.pop().unwrap();
                let default_depth = targets.default();
                let def_idx = ctrl_stack.len() - 1 - (default_depth as usize);
                let arity = if ctrl_stack[def_idx].kind == CtrlKind::Loop {
                    ctrl_stack[def_idx].params.len()
                } else {
                    ctrl_stack[def_idx].results.len()
                };
                let args: Vec<_> = pop_n(&mut stack, arity).into_iter().map(Into::into).collect();

                let mut case_depths = Vec::new();
                for t in targets.targets() {
                    case_depths.push(t?);
                }
                for (i, depth) in case_depths.into_iter().enumerate() {
                    let cidx = ctrl_stack.len() - 1 - (depth as usize);
                    let tblk = ctrl_stack[cidx].br_block;
                    let next_blk = b.create_block();
                    let ci = b.ins().iconst(types::I32, i as i64);
                    let eq = b.ins().icmp(IntCC::Equal, index, ci);
                    b.ins().brif(eq, tblk, &args, next_blk, &[]);
                    b.seal_block(next_blk);
                    b.switch_to_block(next_blk);
                }
                b.ins().jump(ctrl_stack[def_idx].br_block, &args);
                ctrl_stack.last_mut().unwrap().reachable = false;
            }
            Operator::Return => {
                let res = pop_n(&mut stack, fn_results.len());
                let bargs: Vec<_> = res.into_iter().map(Into::into).collect();
                b.ins().jump(fn_exit_block, &bargs);
                ctrl_stack.last_mut().unwrap().reachable = false;
            }
            Operator::Call { function_index } => {
                let ty_idx = if function_index < num_imports {
                    parsed.imports[function_index as usize].type_idx
                } else {
                    parsed.func_type_indices[(function_index - num_imports) as usize]
                };
                let callee_ft = &parsed.types[ty_idx as usize];
                let fref = *func_refs.entry(function_index).or_insert_with(|| {
                    let sig = make_clif_sig(callee_ft, call_conv).unwrap();
                    let sig_ref = b.import_signature(sig);
                    let uref = b.func.declare_imported_user_function(UserExternalName {
                        namespace: USER_NS_FUNC,
                        index: function_index,
                    });
                    b.import_function(cranelift_codegen::ir::ExtFuncData {
                        name: ExternalName::User(uref),
                        signature: sig_ref,
                        colocated: true,
                        patchable: false,
                    })
                });
                let wasm_args = pop_n(&mut stack, callee_ft.params().len());
                let mut all_args = Vec::with_capacity(wasm_args.len() + 1);
                all_args.push(vmctx);
                all_args.extend(wasm_args);
                let call_inst = b.ins().call(fref, &all_args);
                for &r in b.inst_results(call_inst) {
                    stack.push(r);
                }
            }
            Operator::CallIndirect { type_index, .. } => {
                let callee_ft = &parsed.types[type_index as usize];
                let expected_sig = parsed.canonical_sig_ids[type_index as usize];
                let slot_i32 = stack.pop().unwrap();
                let wasm_args = pop_n(&mut stack, callee_ft.params().len());
                let sig_ref = *sig_refs.entry(type_index).or_insert_with(|| {
                    let sig = make_clif_sig(callee_ft, call_conv).unwrap();
                    b.import_signature(sig)
                });
                let mft = mf_trusted(&mut b);
                // 1. Table bounds check: slot < table_len (`SOLID-006`)
                let table_len = b.ins().load(types::I64, mft, vmctx, VMCTX_TABLE_LEN_OFF as i32);
                let slot64 = b.ins().uextend(types::I64, slot_i32);
                let in_bounds = b.ins().icmp(IntCC::UnsignedLessThan, slot64, table_len);
                b.ins().trapz(in_bounds, TrapCode::unwrap_user(2));

                // 2. Load 16-byte table slot: [fn_ptr: u64, canonical_sig_id: u64]
                let table_ptr = b.ins().load(types::I64, mft, vmctx, VMCTX_TABLE_PTR_OFF as i32);
                let byte_off = b.ins().ishl_imm_u(slot64, 4);
                let slot_addr = b.ins().iadd(table_ptr, byte_off);
                let fn_ptr = b.ins().load(types::I64, mft, slot_addr, 0);
                let actual_sig = b.ins().load(types::I64, mft, slot_addr, 8);

                // 3. Non-null target check (`SOLID-006`)
                b.ins().trapz(fn_ptr, TrapCode::unwrap_user(3));

                // 4. Canonical signature CFI check (`SOLID-006`)
                let exp_sig_val = b.ins().iconst(types::I64, expected_sig as i64);
                let sig_ok = b.ins().icmp(IntCC::Equal, actual_sig, exp_sig_val);
                b.ins().trapz(sig_ok, TrapCode::unwrap_user(4));

                let mut all_args = Vec::with_capacity(wasm_args.len() + 1);
                all_args.push(vmctx);
                all_args.extend(wasm_args);
                let call_inst = b.ins().call_indirect(sig_ref, fn_ptr, &all_args);
                for &r in b.inst_results(call_inst) {
                    stack.push(r);
                }
            }

            // Locals & Globals
            Operator::LocalGet { local_index } => {
                let v = b.use_var(locals[local_index as usize]);
                stack.push(v);
            }
            Operator::LocalSet { local_index } => {
                let v = stack.pop().unwrap();
                b.def_var(locals[local_index as usize], v);
            }
            Operator::LocalTee { local_index } => {
                let v = *stack.last().unwrap();
                b.def_var(locals[local_index as usize], v);
            }
            Operator::GlobalGet { global_index } => {
                let (vt, _) = parsed.globals_init.get(global_index as usize).ok_or_else(|| {
                    anyhow!("global index {global_index} out of bounds in GlobalGet")
                })?;
                let gty = wasm_valtype_to_clif(*vt)?;
                let mft = mf_trusted(&mut b);
                let gptr = b.ins().load(types::I64, mft, vmctx, VMCTX_GLOBALS_PTR_OFF as i32);
                let off = (global_index as i32) * 8;
                let v = b.ins().load(gty, mft, gptr, off);
                stack.push(v);
            }
            Operator::GlobalSet { global_index } => {
                if (global_index as usize) >= parsed.globals_init.len() {
                    bail!("global index {global_index} out of bounds in GlobalSet");
                }
                let v = stack.pop().unwrap();
                let mft = mf_trusted(&mut b);
                let gptr = b.ins().load(types::I64, mft, vmctx, VMCTX_GLOBALS_PTR_OFF as i32);
                let off = (global_index as i32) * 8;
                b.ins().store(mft, v, gptr, off);
            }

            // Linear Memory Loads & Stores
            Operator::I32Load { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::I32, None),
            Operator::I64Load { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::I64, None),
            Operator::F32Load { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::F32, None),
            Operator::F64Load { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::F64, None),
            Operator::I32Load8S { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::I8, Some((types::I32, true))),
            Operator::I32Load8U { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::I8, Some((types::I32, false))),
            Operator::I32Load16S { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::I16, Some((types::I32, true))),
            Operator::I32Load16U { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::I16, Some((types::I32, false))),
            Operator::I64Load8S { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::I8, Some((types::I64, true))),
            Operator::I64Load8U { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::I8, Some((types::I64, false))),
            Operator::I64Load16S { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::I16, Some((types::I64, true))),
            Operator::I64Load16U { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::I16, Some((types::I64, false))),
            Operator::I64Load32S { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::I32, Some((types::I64, true))),
            Operator::I64Load32U { memarg } => emit_load(&mut b, &mut stack, vmctx, memarg.offset, types::I32, Some((types::I64, false))),

            Operator::I32Store { memarg } => {
                emit_store(&mut b, &mut stack, vmctx, memarg.offset, 4, None);
            }
            Operator::I64Store { memarg } => {
                emit_store(&mut b, &mut stack, vmctx, memarg.offset, 8, None);
            }
            Operator::F32Store { memarg } => {
                emit_store(&mut b, &mut stack, vmctx, memarg.offset, 4, None);
            }
            Operator::F64Store { memarg } => {
                emit_store(&mut b, &mut stack, vmctx, memarg.offset, 8, None);
            }
            Operator::I32Store8 { memarg } | Operator::I64Store8 { memarg } => {
                emit_store(&mut b, &mut stack, vmctx, memarg.offset, 1, Some(types::I8));
            }
            Operator::I32Store16 { memarg } | Operator::I64Store16 { memarg } => {
                emit_store(&mut b, &mut stack, vmctx, memarg.offset, 2, Some(types::I16));
            }
            Operator::I64Store32 { memarg } => {
                emit_store(&mut b, &mut stack, vmctx, memarg.offset, 4, Some(types::I32));
            }

            Operator::MemorySize { .. } => {
                let mft = mf_trusted(&mut b);
                let pages = b.ins().load(types::I64, mft, vmctx, VMCTX_MEM_PAGES_OFF as i32);
                let p32 = b.ins().ireduce(types::I32, pages);
                stack.push(p32);
            }
            Operator::MemoryGrow { .. } => {
                let delta32 = stack.pop().unwrap();
                let delta = b.ins().uextend(types::I64, delta32);
                let mft = mf_trusted(&mut b);
                let cur = b.ins().load(types::I64, mft, vmctx, VMCTX_MEM_PAGES_OFF as i32);
                let max = b.ins().load(types::I64, mft, vmctx, VMCTX_MEM_MAX_PAGES_OFF as i32);
                let next = b.ins().iadd(cur, delta);
                let ok = b.ins().icmp(IntCC::UnsignedLessThanOrEqual, next, max);
                let stored = b.ins().select(ok, next, cur);
                b.ins().store(mft, stored, vmctx, VMCTX_MEM_PAGES_OFF as i32);
                let cur32 = b.ins().ireduce(types::I32, cur);
                let neg1 = b.ins().iconst(types::I32, -1);
                let res = b.ins().select(ok, cur32, neg1);
                stack.push(res);
            }
            Operator::MemoryCopy { .. } => {
                let n = stack.pop().unwrap();
                let s = stack.pop().unwrap();
                let d = stack.pop().unwrap();
                emit_mem_copy(&mut b, vmctx, d, s, n);
            }
            Operator::MemoryFill { .. } => {
                let n = stack.pop().unwrap();
                let val = stack.pop().unwrap();
                let d = stack.pop().unwrap();
                emit_mem_fill(&mut b, vmctx, d, val, n);
            }

            // Constants
            Operator::I32Const { value } => stack.push(b.ins().iconst(types::I32, value as i64)),
            Operator::I64Const { value } => stack.push(b.ins().iconst(types::I64, value)),
            Operator::F32Const { value } => stack.push(b.ins().f32const(f32::from_bits(value.bits()))),
            Operator::F64Const { value } => stack.push(b.ins().f64const(f64::from_bits(value.bits()))),

            // Integer comparisons
            Operator::I32Eqz => {
                let x = stack.pop().unwrap();
                let z = b.ins().iconst(types::I32, 0);
                let r = b.ins().icmp(IntCC::Equal, x, z);
                stack.push(b.ins().uextend(types::I32, r));
            }
            Operator::I64Eqz => {
                let x = stack.pop().unwrap();
                let z = b.ins().iconst(types::I64, 0);
                let r = b.ins().icmp(IntCC::Equal, x, z);
                stack.push(b.ins().uextend(types::I32, r));
            }
            Operator::I32Eq | Operator::I64Eq => emit_icmp(&mut b, &mut stack, IntCC::Equal),
            Operator::I32Ne | Operator::I64Ne => emit_icmp(&mut b, &mut stack, IntCC::NotEqual),
            Operator::I32LtS | Operator::I64LtS => emit_icmp(&mut b, &mut stack, IntCC::SignedLessThan),
            Operator::I32LtU | Operator::I64LtU => emit_icmp(&mut b, &mut stack, IntCC::UnsignedLessThan),
            Operator::I32GtS | Operator::I64GtS => emit_icmp(&mut b, &mut stack, IntCC::SignedGreaterThan),
            Operator::I32GtU | Operator::I64GtU => emit_icmp(&mut b, &mut stack, IntCC::UnsignedGreaterThan),
            Operator::I32LeS | Operator::I64LeS => emit_icmp(&mut b, &mut stack, IntCC::SignedLessThanOrEqual),
            Operator::I32LeU | Operator::I64LeU => emit_icmp(&mut b, &mut stack, IntCC::UnsignedLessThanOrEqual),
            Operator::I32GeS | Operator::I64GeS => emit_icmp(&mut b, &mut stack, IntCC::SignedGreaterThanOrEqual),
            Operator::I32GeU | Operator::I64GeU => emit_icmp(&mut b, &mut stack, IntCC::UnsignedGreaterThanOrEqual),

            // Float comparisons
            Operator::F32Eq | Operator::F64Eq => emit_fcmp(&mut b, &mut stack, FloatCC::Equal),
            Operator::F32Ne | Operator::F64Ne => emit_fcmp(&mut b, &mut stack, FloatCC::NotEqual),
            Operator::F32Lt | Operator::F64Lt => emit_fcmp(&mut b, &mut stack, FloatCC::LessThan),
            Operator::F32Gt | Operator::F64Gt => emit_fcmp(&mut b, &mut stack, FloatCC::GreaterThan),
            Operator::F32Le | Operator::F64Le => emit_fcmp(&mut b, &mut stack, FloatCC::LessThanOrEqual),
            Operator::F32Ge | Operator::F64Ge => emit_fcmp(&mut b, &mut stack, FloatCC::GreaterThanOrEqual),

            // Integer ALU
            Operator::I32Clz | Operator::I64Clz => { let x = stack.pop().unwrap(); stack.push(b.ins().clz(x)); }
            Operator::I32Ctz | Operator::I64Ctz => { let x = stack.pop().unwrap(); stack.push(b.ins().ctz(x)); }
            Operator::I32Popcnt | Operator::I64Popcnt => { let x = stack.pop().unwrap(); stack.push(b.ins().popcnt(x)); }
            Operator::I32Add | Operator::I64Add => emit_bin(&mut stack, |x, y| b.ins().iadd(x, y)),
            Operator::I32Sub | Operator::I64Sub => emit_bin(&mut stack, |x, y| b.ins().isub(x, y)),
            Operator::I32Mul | Operator::I64Mul => emit_bin(&mut stack, |x, y| b.ins().imul(x, y)),
            Operator::I32DivS | Operator::I64DivS => emit_bin(&mut stack, |x, y| b.ins().sdiv(x, y)),
            Operator::I32DivU | Operator::I64DivU => emit_bin(&mut stack, |x, y| b.ins().udiv(x, y)),
            Operator::I32RemS => emit_srem(&mut b, &mut stack, types::I32),
            Operator::I64RemS => emit_srem(&mut b, &mut stack, types::I64),
            Operator::I32RemU | Operator::I64RemU => emit_bin(&mut stack, |x, y| b.ins().urem(x, y)),
            Operator::I32And | Operator::I64And => emit_bin(&mut stack, |x, y| b.ins().band(x, y)),
            Operator::I32Or | Operator::I64Or => emit_bin(&mut stack, |x, y| b.ins().bor(x, y)),
            Operator::I32Xor | Operator::I64Xor => emit_bin(&mut stack, |x, y| b.ins().bxor(x, y)),
            Operator::I32Shl | Operator::I64Shl => emit_bin(&mut stack, |x, y| b.ins().ishl(x, y)),
            Operator::I32ShrS | Operator::I64ShrS => emit_bin(&mut stack, |x, y| b.ins().sshr(x, y)),
            Operator::I32ShrU | Operator::I64ShrU => emit_bin(&mut stack, |x, y| b.ins().ushr(x, y)),
            Operator::I32Rotl | Operator::I64Rotl => emit_bin(&mut stack, |x, y| b.ins().rotl(x, y)),
            Operator::I32Rotr | Operator::I64Rotr => emit_bin(&mut stack, |x, y| b.ins().rotr(x, y)),

            // Float ALU (native ARM64 FP / x86-64 SSE4.1 instructions!)
            Operator::F32Abs | Operator::F64Abs => { let x = stack.pop().unwrap(); stack.push(b.ins().fabs(x)); }
            Operator::F32Neg | Operator::F64Neg => { let x = stack.pop().unwrap(); stack.push(b.ins().fneg(x)); }
            Operator::F32Ceil | Operator::F64Ceil => { let x = stack.pop().unwrap(); stack.push(b.ins().ceil(x)); }
            Operator::F32Floor | Operator::F64Floor => { let x = stack.pop().unwrap(); stack.push(b.ins().floor(x)); }
            Operator::F32Trunc | Operator::F64Trunc => { let x = stack.pop().unwrap(); stack.push(b.ins().trunc(x)); }
            Operator::F32Nearest | Operator::F64Nearest => { let x = stack.pop().unwrap(); stack.push(b.ins().nearest(x)); }
            Operator::F32Sqrt | Operator::F64Sqrt => { let x = stack.pop().unwrap(); stack.push(b.ins().sqrt(x)); }
            Operator::F32Add | Operator::F64Add => emit_bin(&mut stack, |x, y| b.ins().fadd(x, y)),
            Operator::F32Sub | Operator::F64Sub => emit_bin(&mut stack, |x, y| b.ins().fsub(x, y)),
            Operator::F32Mul | Operator::F64Mul => emit_bin(&mut stack, |x, y| b.ins().fmul(x, y)),
            Operator::F32Div | Operator::F64Div => emit_bin(&mut stack, |x, y| b.ins().fdiv(x, y)),
            Operator::F32Min | Operator::F64Min => emit_bin(&mut stack, |x, y| b.ins().fmin(x, y)),
            Operator::F32Max | Operator::F64Max => emit_bin(&mut stack, |x, y| b.ins().fmax(x, y)),
            Operator::F32Copysign | Operator::F64Copysign => emit_bin(&mut stack, |x, y| b.ins().fcopysign(x, y)),

            // Conversions & Reinterpretations
            Operator::I32WrapI64 => { let x = stack.pop().unwrap(); stack.push(b.ins().ireduce(types::I32, x)); }
            Operator::I64ExtendI32S => { let x = stack.pop().unwrap(); stack.push(b.ins().sextend(types::I64, x)); }
            Operator::I64ExtendI32U => { let x = stack.pop().unwrap(); stack.push(b.ins().uextend(types::I64, x)); }
            Operator::I32Extend8S => { let x = stack.pop().unwrap(); let t = b.ins().ireduce(types::I8, x); stack.push(b.ins().sextend(types::I32, t)); }
            Operator::I32Extend16S => { let x = stack.pop().unwrap(); let t = b.ins().ireduce(types::I16, x); stack.push(b.ins().sextend(types::I32, t)); }
            Operator::I64Extend8S => { let x = stack.pop().unwrap(); let t = b.ins().ireduce(types::I8, x); stack.push(b.ins().sextend(types::I64, t)); }
            Operator::I64Extend16S => { let x = stack.pop().unwrap(); let t = b.ins().ireduce(types::I16, x); stack.push(b.ins().sextend(types::I64, t)); }
            Operator::I64Extend32S => { let x = stack.pop().unwrap(); let t = b.ins().ireduce(types::I32, x); stack.push(b.ins().sextend(types::I64, t)); }
            // Trapping float-to-int conversions (Wasm spec traps on NaN/Inf/OOB, `SOLID-006`)
            Operator::I32TruncF32S | Operator::I32TruncF64S => {
                let x = stack.pop().unwrap();
                stack.push(b.ins().fcvt_to_sint(types::I32, x));
            }
            Operator::I32TruncF32U | Operator::I32TruncF64U => {
                let x = stack.pop().unwrap();
                stack.push(b.ins().fcvt_to_uint(types::I32, x));
            }
            Operator::I64TruncF32S | Operator::I64TruncF64S => {
                let x = stack.pop().unwrap();
                stack.push(b.ins().fcvt_to_sint(types::I64, x));
            }
            Operator::I64TruncF32U | Operator::I64TruncF64U => {
                let x = stack.pop().unwrap();
                stack.push(b.ins().fcvt_to_uint(types::I64, x));
            }
            // Non-trapping saturating float-to-int conversions
            Operator::I32TruncSatF32S | Operator::I32TruncSatF64S => {
                let x = stack.pop().unwrap();
                stack.push(b.ins().fcvt_to_sint_sat(types::I32, x));
            }
            Operator::I32TruncSatF32U | Operator::I32TruncSatF64U => {
                let x = stack.pop().unwrap();
                stack.push(b.ins().fcvt_to_uint_sat(types::I32, x));
            }
            Operator::I64TruncSatF32S | Operator::I64TruncSatF64S => {
                let x = stack.pop().unwrap();
                stack.push(b.ins().fcvt_to_sint_sat(types::I64, x));
            }
            Operator::I64TruncSatF32U | Operator::I64TruncSatF64U => {
                let x = stack.pop().unwrap();
                stack.push(b.ins().fcvt_to_uint_sat(types::I64, x));
            }
            Operator::F32ConvertI32S | Operator::F32ConvertI64S => {
                let x = stack.pop().unwrap();
                stack.push(b.ins().fcvt_from_sint(types::F32, x));
            }
            Operator::F32ConvertI32U | Operator::F32ConvertI64U => {
                let x = stack.pop().unwrap();
                stack.push(b.ins().fcvt_from_uint(types::F32, x));
            }
            Operator::F64ConvertI32S | Operator::F64ConvertI64S => {
                let x = stack.pop().unwrap();
                stack.push(b.ins().fcvt_from_sint(types::F64, x));
            }
            Operator::F64ConvertI32U | Operator::F64ConvertI64U => {
                let x = stack.pop().unwrap();
                stack.push(b.ins().fcvt_from_uint(types::F64, x));
            }
            Operator::F32DemoteF64 => { let x = stack.pop().unwrap(); stack.push(b.ins().fdemote(types::F32, x)); }
            Operator::F64PromoteF32 => { let x = stack.pop().unwrap(); stack.push(b.ins().fpromote(types::F64, x)); }
            Operator::I32ReinterpretF32 => { let x = stack.pop().unwrap(); let mfp = mf_plain(&mut b); stack.push(b.ins().bitcast(types::I32, mfp, x)); }
            Operator::I64ReinterpretF64 => { let x = stack.pop().unwrap(); let mfp = mf_plain(&mut b); stack.push(b.ins().bitcast(types::I64, mfp, x)); }
            Operator::F32ReinterpretI32 => { let x = stack.pop().unwrap(); let mfp = mf_plain(&mut b); stack.push(b.ins().bitcast(types::F32, mfp, x)); }
            Operator::F64ReinterpretI64 => { let x = stack.pop().unwrap(); let mfp = mf_plain(&mut b); stack.push(b.ins().bitcast(types::F64, mfp, x)); }

            other => {
                bail!("unsupported Wasm opcode in native assembler: {other:?}");
            }
        }
    }

    b.finalize(isa.frontend_config());
    emit_compiled_func(func_index, name, clif_ctx, isa, ctrl_plane)
}

fn resolve_block_type(bt: BlockType, types_list: &[FuncType]) -> Result<(Vec<Type>, Vec<Type>)> {
    match bt {
        BlockType::Empty => Ok((Vec::new(), Vec::new())),
        BlockType::Type(vt) => Ok((Vec::new(), vec![wasm_valtype_to_clif(vt)?])),
        BlockType::FuncType(idx) => {
            let ft = &types_list[idx as usize];
            let ps = ft.params().iter().map(|&t| wasm_valtype_to_clif(t)).collect::<Result<Vec<_>>>()?;
            let rs = ft.results().iter().map(|&t| wasm_valtype_to_clif(t)).collect::<Result<Vec<_>>>()?;
            Ok((ps, rs))
        }
    }
}

fn pop_n(stack: &mut Vec<Value>, n: usize) -> Vec<Value> {
    let split = stack.len().saturating_sub(n);
    stack.split_off(split)
}

fn zero_const(b: &mut FunctionBuilder<'_>, ty: Type) -> Value {
    match ty {
        types::I32 => b.ins().iconst(types::I32, 0),
        types::I64 => b.ins().iconst(types::I64, 0),
        types::F32 => b.ins().f32const(0.0),
        types::F64 => b.ins().f64const(0.0),
        _ => b.ins().iconst(types::I64, 0),
    }
}

fn emit_bin<F: FnOnce(Value, Value) -> Value>(stack: &mut Vec<Value>, f: F) {
    let rhs = stack.pop().unwrap();
    let lhs = stack.pop().unwrap();
    stack.push(f(lhs, rhs));
}

fn emit_icmp(b: &mut FunctionBuilder<'_>, stack: &mut Vec<Value>, cc: IntCC) {
    let rhs = stack.pop().unwrap();
    let lhs = stack.pop().unwrap();
    let c = b.ins().icmp(cc, lhs, rhs);
    stack.push(b.ins().uextend(types::I32, c));
}

fn emit_fcmp(b: &mut FunctionBuilder<'_>, stack: &mut Vec<Value>, cc: FloatCC) {
    let rhs = stack.pop().unwrap();
    let lhs = stack.pop().unwrap();
    let c = b.ins().fcmp(cc, lhs, rhs);
    stack.push(b.ins().uextend(types::I32, c));
}

/// Emits Wasm-spec-compliant signed remainder: traps on `rhs == 0`, returns `0` for `rhs == -1`
/// (including `INT_MIN % -1 == 0`), and executes `srem` otherwise (`SOLID-006`).
fn emit_srem(b: &mut FunctionBuilder<'_>, stack: &mut Vec<Value>, ty: Type) {
    let rhs = stack.pop().unwrap();
    let lhs = stack.pop().unwrap();
    let zero = b.ins().iconst(ty, 0);
    let is_zero = b.ins().icmp(IntCC::Equal, rhs, zero);
    b.ins().trapnz(is_zero, TrapCode::INTEGER_DIVISION_BY_ZERO);

    let neg1 = b.ins().iconst(ty, -1);
    let is_neg1 = b.ins().icmp(IntCC::Equal, rhs, neg1);
    let neg1_blk = b.create_block();
    let norm_blk = b.create_block();
    let merge_blk = b.create_block();
    b.append_block_param(merge_blk, ty);

    b.ins().brif(is_neg1, neg1_blk, &[], norm_blk, &[]);

    b.switch_to_block(neg1_blk);
    b.seal_block(neg1_blk);
    b.ins().jump(merge_blk, &[zero.into()]);

    b.switch_to_block(norm_blk);
    b.seal_block(norm_blk);
    let rem = b.ins().srem(lhs, rhs);
    b.ins().jump(merge_blk, &[rem.into()]);

    b.switch_to_block(merge_blk);
    b.seal_block(merge_blk);
    stack.push(b.block_params(merge_blk)[0]);
}

/// Bounds-checks `[start_i64 .. start_i64 + len_i64)` against linear memory (`VMCTX_MEM_PAGES_OFF << 16`)
/// with overflow protection and returns `mem_base + start_i64` (`SOLID-006`).
fn emit_checked_range_addr(
    b: &mut FunctionBuilder<'_>,
    vmctx: Value,
    start_i64: Value,
    len_i64: Value,
) -> Value {
    let mft = mf_trusted(b);
    let mem_base = b.ins().load(types::I64, mft, vmctx, VMCTX_MEM_BASE_OFF as i32);
    let mem_pages = b.ins().load(types::I64, mft, vmctx, VMCTX_MEM_PAGES_OFF as i32);
    let mem_bytes = b.ins().ishl_imm_u(mem_pages, 16);
    let (end, overflow) = b.ins().uadd_overflow(start_i64, len_i64);
    b.ins().trapnz(overflow, TrapCode::HEAP_OUT_OF_BOUNDS);
    let in_bounds = b.ins().icmp(IntCC::UnsignedLessThanOrEqual, end, mem_bytes);
    b.ins().trapz(in_bounds, TrapCode::HEAP_OUT_OF_BOUNDS);
    b.ins().iadd(mem_base, start_i64)
}

fn emit_addr_checked(
    b: &mut FunctionBuilder<'_>,
    vmctx: Value,
    base32: Value,
    offset: u64,
    access_bytes: u64,
) -> Value {
    if offset > u32::MAX as u64 {
        b.ins().trap(TrapCode::HEAP_OUT_OF_BOUNDS);
    }
    let idx64 = b.ins().uextend(types::I64, base32);
    let start = if offset != 0 {
        b.ins().iadd_imm_u(idx64, offset as i64)
    } else {
        idx64
    };
    let len = b.ins().iconst(types::I64, access_bytes as i64);
    emit_checked_range_addr(b, vmctx, start, len)
}

fn emit_load(
    b: &mut FunctionBuilder<'_>,
    stack: &mut Vec<Value>,
    vmctx: Value,
    offset: u64,
    load_ty: Type,
    ext: Option<(Type, bool)>,
) {
    let base32 = stack.pop().unwrap();
    let addr = emit_addr_checked(b, vmctx, base32, offset, load_ty.bytes() as u64);
    let mfp = mf_plain(b);
    let raw = b.ins().load(load_ty, mfp, addr, 0);
    let val = match ext {
        Some((dst, true)) => b.ins().sextend(dst, raw),
        Some((dst, false)) => b.ins().uextend(dst, raw),
        None => raw,
    };
    stack.push(val);
}

fn emit_store(
    b: &mut FunctionBuilder<'_>,
    stack: &mut Vec<Value>,
    vmctx: Value,
    offset: u64,
    access_bytes: u64,
    narrow: Option<Type>,
) {
    let val = stack.pop().unwrap();
    let base32 = stack.pop().unwrap();
    let addr = emit_addr_checked(b, vmctx, base32, offset, access_bytes);
    let stored = match narrow {
        Some(t) => b.ins().ireduce(t, val),
        None => val,
    };
    let mfp = mf_plain(b);
    b.ins().store(mfp, stored, addr, 0);
}

/// Bounds-checked `memory.copy` handling overlapping backward copies (`dst > src`) accurately (`SOLID-006`).
fn emit_mem_copy(b: &mut FunctionBuilder<'_>, vmctx: Value, dst: Value, src: Value, len: Value) {
    let mfp = mf_plain(b);
    let d64 = b.ins().uextend(types::I64, dst);
    let s64 = b.ins().uextend(types::I64, src);
    let n64 = b.ins().uextend(types::I64, len);
    // Bounds-check BOTH dst and src ranges BEFORE writing a single byte!
    let d_addr = emit_checked_range_addr(b, vmctx, d64, n64);
    let s_addr = emit_checked_range_addr(b, vmctx, s64, n64);

    let fwd_hdr = b.create_block();
    let fwd_body = b.create_block();
    let bwd_hdr = b.create_block();
    let bwd_body = b.create_block();
    let done = b.create_block();
    b.append_block_param(fwd_hdr, types::I64);
    b.append_block_param(bwd_hdr, types::I64);

    let z = b.ins().iconst(types::I64, 0);
    let copy_fwd = b.ins().icmp(IntCC::UnsignedLessThanOrEqual, d64, s64);
    b.ins().brif(copy_fwd, fwd_hdr, &[z.into()], bwd_hdr, &[n64.into()]);

    // Forward loop (dst <= src): i = 0 .. n64
    b.switch_to_block(fwd_hdr);
    let i = b.block_params(fwd_hdr)[0];
    let fcond = b.ins().icmp(IntCC::UnsignedLessThan, i, n64);
    b.ins().brif(fcond, fwd_body, &[], done, &[]);

    b.switch_to_block(fwd_body);
    let sp = b.ins().iadd(s_addr, i);
    let dp = b.ins().iadd(d_addr, i);
    let byte = b.ins().load(types::I8, mfp, sp, 0);
    b.ins().store(mfp, byte, dp, 0);
    let next = b.ins().iadd_imm_u(i, 1);
    b.ins().jump(fwd_hdr, &[next.into()]);
    b.seal_block(fwd_body);
    b.seal_block(fwd_hdr);

    // Backward loop (dst > src): rem = n64 down to 0, copying idx = rem - 1
    b.switch_to_block(bwd_hdr);
    let rem = b.block_params(bwd_hdr)[0];
    let bcond = b.ins().icmp(IntCC::UnsignedGreaterThan, rem, z);
    b.ins().brif(bcond, bwd_body, &[], done, &[]);

    b.switch_to_block(bwd_body);
    let idx = b.ins().iadd_imm_u(rem, -1);
    let sp_b = b.ins().iadd(s_addr, idx);
    let dp_b = b.ins().iadd(d_addr, idx);
    let byte_b = b.ins().load(types::I8, mfp, sp_b, 0);
    b.ins().store(mfp, byte_b, dp_b, 0);
    b.ins().jump(bwd_hdr, &[idx.into()]);
    b.seal_block(bwd_body);
    b.seal_block(bwd_hdr);

    b.switch_to_block(done);
    b.seal_block(done);
}

/// Bounds-checked `memory.fill` (`SOLID-006`).
fn emit_mem_fill(b: &mut FunctionBuilder<'_>, vmctx: Value, dst: Value, val: Value, len: Value) {
    let mfp = mf_plain(b);
    let d64 = b.ins().uextend(types::I64, dst);
    let n64 = b.ins().uextend(types::I64, len);
    let d_addr = emit_checked_range_addr(b, vmctx, d64, n64);
    let byte = b.ins().ireduce(types::I8, val);

    let hdr = b.create_block();
    let body = b.create_block();
    let done = b.create_block();
    b.append_block_param(hdr, types::I64);
    let z = b.ins().iconst(types::I64, 0);
    b.ins().jump(hdr, &[z.into()]);

    b.switch_to_block(hdr);
    let i = b.block_params(hdr)[0];
    let cond = b.ins().icmp(IntCC::UnsignedLessThan, i, n64);
    b.ins().brif(cond, body, &[], done, &[]);

    b.switch_to_block(body);
    let dp = b.ins().iadd(d_addr, i);
    b.ins().store(mfp, byte, dp, 0);
    let next = b.ins().iadd_imm_u(i, 1);
    b.ins().jump(hdr, &[next.into()]);

    b.seal_block(body);
    b.seal_block(hdr);
    b.switch_to_block(done);
    b.seal_block(done);
}
