//! Deterministic Chain Mode configuration and integer-only WebAssembly validation gate.
//!
//! Designed for consensus-critical smart contract execution (such as Fortitude / `FORT`)
//! where every validator must produce bit-for-bit identical state roots and fuel counts
//! across all CPU architectures.

use crate::error::{SolidError, SolidResult};
use serde::{Deserialize, Serialize};
use wasmparser::{
    BlockType, ComponentType, ComponentValType, CompositeInnerType, ConstExpr, DataKind,
    ElementItems, ElementKind, MemoryType, Operator, Parser, Payload, PrimitiveValType, TableType,
    TypeRef, ValType,
};

/// Wasmtime pooling allocator settings for sub-millisecond cold starts and
/// parallel execution across pooled slots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolingConfig {
    pub total_component_instances: u32,
    pub total_core_instances: u32,
    pub total_memories: u32,
    pub max_memory_size: usize,
    pub total_tables: u32,
    pub table_elements: usize,
    pub total_stacks: u32,
}

impl Default for PoolingConfig {
    fn default() -> Self {
        Self {
            total_component_instances: 64,
            total_core_instances: 64,
            total_memories: 64,
            max_memory_size: 16 * 1024 * 1024, // 16 MiB per slot
            total_tables: 64,
            table_elements: 10_000,
            total_stacks: 64,
        }
    }
}

/// Locked-down deterministic engine profile for blockchain smart-contract execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainConfig {
    /// Default instruction fuel budget per transaction (`consume_fuel(true)`).
    pub default_fuel: u64,
    /// Hard upper bound on linear memory per contract invocation (bytes).
    pub max_memory_bytes: usize,
    /// Hard upper bound on table elements per contract invocation.
    pub max_table_elements: usize,
    /// Hard upper bound on Wasm call stack depth (bytes).
    pub max_wasm_stack: usize,
    /// Maximum allowed contract bytecode size (bytes).
    pub max_bytecode_bytes: usize,
    /// Reject all floating-point instructions/types, SIMD/relaxed-SIMD, and threads/atomics.
    pub integer_only: bool,
    /// Reject unbounded memory/table declarations (`maximum` must be specified and within limits).
    pub require_bounded_memory: bool,
    /// Optional Wasmtime pooling allocator for parallel zero-JIT `.cwasm` execution.
    pub pooling: Option<PoolingConfig>,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            default_fuel: 10_000_000,
            max_memory_bytes: 16 * 1024 * 1024,
            max_table_elements: 10_000,
            max_wasm_stack: 512 * 1024,
            max_bytecode_bytes: 512 * 1024,
            integer_only: true,
            require_bounded_memory: true,
            pooling: Some(PoolingConfig::default()),
        }
    }
}

impl ChainConfig {
    pub fn with_default_fuel(mut self, fuel: u64) -> Self {
        self.default_fuel = fuel;
        self
    }

    pub fn with_max_memory_bytes(mut self, bytes: usize) -> Self {
        self.max_memory_bytes = bytes;
        if let Some(pool) = &mut self.pooling {
            pool.max_memory_size = bytes;
        }
        self
    }

    pub fn with_max_table_elements(mut self, elements: usize) -> Self {
        self.max_table_elements = elements;
        if let Some(pool) = &mut self.pooling {
            pool.table_elements = elements;
        }
        self
    }

    pub fn with_max_wasm_stack(mut self, bytes: usize) -> Self {
        self.max_wasm_stack = bytes;
        self
    }

    pub fn with_max_bytecode_bytes(mut self, bytes: usize) -> Self {
        self.max_bytecode_bytes = bytes;
        self
    }

    pub fn with_integer_only(mut self, integer_only: bool) -> Self {
        self.integer_only = integer_only;
        self
    }

    pub fn with_require_bounded_memory(mut self, require: bool) -> Self {
        self.require_bounded_memory = require;
        self
    }

    pub fn with_pooling(mut self, pooling: Option<PoolingConfig>) -> Self {
        self.pooling = pooling;
        self
    }
}

fn check_val_type(ty: ValType, context: &str, integer_only: bool) -> SolidResult<()> {
    if !integer_only {
        return Ok(());
    }
    match ty {
        ValType::F32 => Err(SolidError::ChainValidation(format!(
            "floating-point type f32 is forbidden in integer-only chain mode ({context})"
        ))),
        ValType::F64 => Err(SolidError::ChainValidation(format!(
            "floating-point type f64 is forbidden in integer-only chain mode ({context})"
        ))),
        ValType::V128 => Err(SolidError::ChainValidation(format!(
            "SIMD type v128 is forbidden in integer-only chain mode ({context})"
        ))),
        ValType::I32 | ValType::I64 | ValType::Ref(_) => Ok(()),
    }
}

fn check_component_val_type(ty: &ComponentValType, integer_only: bool) -> SolidResult<()> {
    if !integer_only {
        return Ok(());
    }
    if let ComponentValType::Primitive(p) = ty {
        match p {
            PrimitiveValType::F32 => {
                return Err(SolidError::ChainValidation(
                    "component primitive f32 is forbidden in integer-only chain mode".to_string(),
                ));
            }
            PrimitiveValType::F64 => {
                return Err(SolidError::ChainValidation(
                    "component primitive f64 is forbidden in integer-only chain mode".to_string(),
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Strict allow-list of deterministic integer-only WebAssembly operators permitted in Chain Mode.
///
/// Any floating-point, SIMD, relaxed-SIMD, threads/atomic, exception-handling, GC, tail-call,
/// or unknown future operator is rejected by default.
fn validate_integer_operator(op: &Operator<'_>) -> SolidResult<()> {
    match op {
        // Control flow (must have integer or empty block type)
        Operator::Unreachable
        | Operator::Nop
        | Operator::Else
        | Operator::End
        | Operator::Br { .. }
        | Operator::BrIf { .. }
        | Operator::BrTable { .. }
        | Operator::Return
        | Operator::Call { .. }
        | Operator::CallIndirect { .. }
        | Operator::Drop
        | Operator::Select => Ok(()),

        Operator::Block { blockty }
        | Operator::Loop { blockty }
        | Operator::If { blockty } => match blockty {
            BlockType::Empty | BlockType::FuncType(_) => Ok(()),
            BlockType::Type(vt) => check_val_type(*vt, "block type", true),
        },

        Operator::TypedSelect { ty } => check_val_type(*ty, "typed select", true),

        // Locals, globals, tables
        Operator::LocalGet { .. }
        | Operator::LocalSet { .. }
        | Operator::LocalTee { .. }
        | Operator::GlobalGet { .. }
        | Operator::GlobalSet { .. }
        | Operator::TableGet { .. }
        | Operator::TableSet { .. }
        | Operator::TableSize { .. }
        | Operator::TableGrow { .. }
        | Operator::TableFill { .. }
        | Operator::TableCopy { .. }
        | Operator::TableInit { .. }
        | Operator::ElemDrop { .. }
        | Operator::RefNull { .. }
        | Operator::RefIsNull
        | Operator::RefFunc { .. } => Ok(()),

        // Integer memory load/store & bulk memory
        Operator::I32Load { .. }
        | Operator::I64Load { .. }
        | Operator::I32Load8S { .. }
        | Operator::I32Load8U { .. }
        | Operator::I32Load16S { .. }
        | Operator::I32Load16U { .. }
        | Operator::I64Load8S { .. }
        | Operator::I64Load8U { .. }
        | Operator::I64Load16S { .. }
        | Operator::I64Load16U { .. }
        | Operator::I64Load32S { .. }
        | Operator::I64Load32U { .. }
        | Operator::I32Store { .. }
        | Operator::I64Store { .. }
        | Operator::I32Store8 { .. }
        | Operator::I32Store16 { .. }
        | Operator::I64Store8 { .. }
        | Operator::I64Store16 { .. }
        | Operator::I64Store32 { .. }
        | Operator::MemorySize { .. }
        | Operator::MemoryGrow { .. }
        | Operator::MemoryInit { .. }
        | Operator::DataDrop { .. }
        | Operator::MemoryCopy { .. }
        | Operator::MemoryFill { .. } => Ok(()),

        // Integer constants, comparisons, arithmetic, bitwise, shifts, conversions & sign extensions
        Operator::I32Const { .. }
        | Operator::I64Const { .. }
        | Operator::I32Eqz
        | Operator::I32Eq
        | Operator::I32Ne
        | Operator::I32LtS
        | Operator::I32LtU
        | Operator::I32GtS
        | Operator::I32GtU
        | Operator::I32LeS
        | Operator::I32LeU
        | Operator::I32GeS
        | Operator::I32GeU
        | Operator::I64Eqz
        | Operator::I64Eq
        | Operator::I64Ne
        | Operator::I64LtS
        | Operator::I64LtU
        | Operator::I64GtS
        | Operator::I64GtU
        | Operator::I64LeS
        | Operator::I64LeU
        | Operator::I64GeS
        | Operator::I64GeU
        | Operator::I32Clz
        | Operator::I32Ctz
        | Operator::I32Popcnt
        | Operator::I32Add
        | Operator::I32Sub
        | Operator::I32Mul
        | Operator::I32DivS
        | Operator::I32DivU
        | Operator::I32RemS
        | Operator::I32RemU
        | Operator::I32And
        | Operator::I32Or
        | Operator::I32Xor
        | Operator::I32Shl
        | Operator::I32ShrS
        | Operator::I32ShrU
        | Operator::I32Rotl
        | Operator::I32Rotr
        | Operator::I64Clz
        | Operator::I64Ctz
        | Operator::I64Popcnt
        | Operator::I64Add
        | Operator::I64Sub
        | Operator::I64Mul
        | Operator::I64DivS
        | Operator::I64DivU
        | Operator::I64RemS
        | Operator::I64RemU
        | Operator::I64And
        | Operator::I64Or
        | Operator::I64Xor
        | Operator::I64Shl
        | Operator::I64ShrS
        | Operator::I64ShrU
        | Operator::I64Rotl
        | Operator::I64Rotr
        | Operator::I32WrapI64
        | Operator::I64ExtendI32S
        | Operator::I64ExtendI32U
        | Operator::I32Extend8S
        | Operator::I32Extend16S
        | Operator::I64Extend8S
        | Operator::I64Extend16S
        | Operator::I64Extend32S => Ok(()),

        other => Err(SolidError::ChainValidation(format!(
            "operator `{other:?}` is not in the deterministic integer-only allow-list"
        ))),
    }
}

fn validate_const_expr(expr: &ConstExpr<'_>, context: &str) -> SolidResult<()> {
    let mut ops = expr.get_operators_reader();
    while !ops.eof() {
        let op = ops.read().map_err(|e| {
            SolidError::ChainValidation(format!("{context} init expr error: {e}"))
        })?;
        validate_integer_operator(&op)?;
    }
    Ok(())
}

fn validate_memory_type(mem: &MemoryType, config: &ChainConfig, context: &str) -> SolidResult<()> {
    const WASM_PAGE_SIZE: u64 = 65_536;
    if mem.shared {
        return Err(SolidError::ChainValidation(format!(
            "shared memory (wasm threads) is forbidden in chain mode ({context})"
        )));
    }
    if mem.memory64 {
        return Err(SolidError::ChainValidation(format!(
            "memory64 is forbidden in chain mode ({context})"
        )));
    }
    let initial_bytes = mem.initial.saturating_mul(WASM_PAGE_SIZE);
    if initial_bytes > config.max_memory_bytes as u64 {
        return Err(SolidError::ChainValidation(format!(
            "initial memory {} bytes exceeds max_memory_bytes {} ({context})",
            initial_bytes, config.max_memory_bytes
        )));
    }
    if config.require_bounded_memory {
        let max_pages = mem.maximum.ok_or_else(|| {
            SolidError::ChainValidation(format!(
                "unbounded linear memory (missing maximum) is forbidden in chain mode ({context})"
            ))
        })?;
        let max_bytes = max_pages.saturating_mul(WASM_PAGE_SIZE);
        if max_bytes > config.max_memory_bytes as u64 {
            return Err(SolidError::ChainValidation(format!(
                "maximum memory {} bytes exceeds max_memory_bytes {} ({context})",
                max_bytes, config.max_memory_bytes
            )));
        }
    }
    Ok(())
}

fn validate_table_type(table: &TableType, config: &ChainConfig, context: &str) -> SolidResult<()> {
    if table.initial > config.max_table_elements as u64 {
        return Err(SolidError::ChainValidation(format!(
            "initial table size {} exceeds max_table_elements {} ({context})",
            table.initial, config.max_table_elements
        )));
    }
    if config.require_bounded_memory {
        let max_elems = table.maximum.ok_or_else(|| {
            SolidError::ChainValidation(format!(
                "unbounded table (missing maximum) is forbidden in chain mode ({context})"
            ))
        })?;
        if max_elems > config.max_table_elements as u64 {
            return Err(SolidError::ChainValidation(format!(
                "maximum table size {} exceeds max_table_elements {} ({context})",
                max_elems, config.max_table_elements
            )));
        }
    }
    Ok(())
}

/// Validates a core WebAssembly module or WASI Preview 2 Component against `ChainConfig`.
///
/// Enforces:
/// - Maximum bytecode size (`max_bytecode_bytes`)
/// - Integer-only gate (`f32.*`, `f64.*`, float conversions, float locals/globals/params/component types,
///   SIMD/relaxed-SIMD, and threads/atomics rejected when `integer_only == true`)
/// - Bounded memory & table declarations (when `require_bounded_memory == true`)
pub fn validate_chain_wasm(bytes: &[u8], config: &ChainConfig) -> SolidResult<()> {
    if bytes.len() > config.max_bytecode_bytes {
        return Err(SolidError::ChainValidation(format!(
            "contract bytecode size {} exceeds maximum {} bytes",
            bytes.len(),
            config.max_bytecode_bytes
        )));
    }

    let parser = Parser::new(0);

    for payload in parser.parse_all(bytes) {
        let payload = payload.map_err(|e| SolidError::ChainValidation(format!("parse error: {e}")))?;
        match payload {
            Payload::TypeSection(reader) => {
                for rec_group in reader {
                    let rec_group = rec_group
                        .map_err(|e| SolidError::ChainValidation(format!("type section error: {e}")))?;
                    for sub_ty in rec_group.into_types() {
                        match sub_ty.composite_type.inner {
                            CompositeInnerType::Func(func_ty) => {
                                for p in func_ty.params() {
                                    check_val_type(*p, "function param", config.integer_only)?;
                                }
                                for r in func_ty.results() {
                                    check_val_type(*r, "function result", config.integer_only)?;
                                }
                            }
                            CompositeInnerType::Array(arr_ty) => {
                                if let wasmparser::StorageType::Val(vt) = arr_ty.0.element_type {
                                    check_val_type(vt, "array element", config.integer_only)?;
                                }
                            }
                            CompositeInnerType::Struct(struct_ty) => {
                                for field in struct_ty.fields.iter() {
                                    if let wasmparser::StorageType::Val(vt) = field.element_type {
                                        check_val_type(vt, "struct field", config.integer_only)?;
                                    }
                                }
                            }
                            CompositeInnerType::Cont(_) => {}
                        }
                    }
                }
            }
            Payload::ImportSection(reader) => {
                for import in reader {
                    let import = import
                        .map_err(|e| SolidError::ChainValidation(format!("import section error: {e}")))?;
                    match import.ty {
                        TypeRef::Memory(mem) => {
                            validate_memory_type(&mem, config, "imported memory")?;
                        }
                        TypeRef::Table(table) => {
                            validate_table_type(&table, config, "imported table")?;
                        }
                        TypeRef::Global(g) => {
                            check_val_type(g.content_type, "imported global", config.integer_only)?;
                        }
                        TypeRef::Tag(_) => {
                            if config.integer_only {
                                return Err(SolidError::ChainValidation(
                                    "imported exception tag is forbidden in chain mode".to_string(),
                                ));
                            }
                        }
                        TypeRef::Func(_) => {}
                    }
                }
            }
            Payload::GlobalSection(reader) => {
                for global in reader {
                    let global = global
                        .map_err(|e| SolidError::ChainValidation(format!("global section error: {e}")))?;
                    check_val_type(global.ty.content_type, "global", config.integer_only)?;
                    if config.integer_only {
                        validate_const_expr(&global.init_expr, "global")?;
                    }
                }
            }
            Payload::MemorySection(reader) => {
                for mem in reader {
                    let mem = mem.map_err(|e| {
                        SolidError::ChainValidation(format!("memory section error: {e}"))
                    })?;
                    validate_memory_type(&mem, config, "memory section")?;
                }
            }
            Payload::TableSection(reader) => {
                for table in reader {
                    let table = table.map_err(|e| {
                        SolidError::ChainValidation(format!("table section error: {e}"))
                    })?;
                    validate_table_type(&table.ty, config, "table section")?;
                }
            }
            Payload::DataSection(reader) => {
                if config.integer_only {
                    for data in reader {
                        let data = data.map_err(|e| {
                            SolidError::ChainValidation(format!("data section error: {e}"))
                        })?;
                        if let DataKind::Active { offset_expr, .. } = data.kind {
                            validate_const_expr(&offset_expr, "data segment offset")?;
                        }
                    }
                }
            }
            Payload::ElementSection(reader) => {
                if config.integer_only {
                    for elem in reader {
                        let elem = elem.map_err(|e| {
                            SolidError::ChainValidation(format!("element section error: {e}"))
                        })?;
                        if let ElementKind::Active { offset_expr, .. } = elem.kind {
                            validate_const_expr(&offset_expr, "element segment offset")?;
                        }
                        if let ElementItems::Expressions(_, exprs) = elem.items {
                            for expr in exprs {
                                let expr = expr.map_err(|e| {
                                    SolidError::ChainValidation(format!("element expr error: {e}"))
                                })?;
                                validate_const_expr(&expr, "element item")?;
                            }
                        }
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                if config.integer_only {
                    let locals = body.get_locals_reader().map_err(|e| {
                        SolidError::ChainValidation(format!("locals parse error: {e}"))
                    })?;
                    for local in locals {
                        let (_count, vt) = local.map_err(|e| {
                            SolidError::ChainValidation(format!("local type error: {e}"))
                        })?;
                        check_val_type(vt, "function local", true)?;
                    }

                    let mut ops = body.get_operators_reader().map_err(|e| {
                        SolidError::ChainValidation(format!("operators parse error: {e}"))
                    })?;
                    while !ops.eof() {
                        let op = ops.read().map_err(|e| {
                            SolidError::ChainValidation(format!("operator decode error: {e}"))
                        })?;
                        validate_integer_operator(&op)?;
                    }
                }
            }
            Payload::ComponentTypeSection(reader) => {
                if config.integer_only {
                    for cty in reader {
                        let cty = cty.map_err(|e| {
                            SolidError::ChainValidation(format!("component type error: {e}"))
                        })?;
                        match cty {
                            ComponentType::Defined(def) => match def {
                                wasmparser::ComponentDefinedType::Primitive(p) => {
                                    check_component_val_type(&ComponentValType::Primitive(p), true)?;
                                }
                                wasmparser::ComponentDefinedType::Record(fields) => {
                                    for (_, vt) in fields.iter() {
                                        check_component_val_type(vt, true)?;
                                    }
                                }
                                wasmparser::ComponentDefinedType::Variant(cases) => {
                                    for c in cases.iter() {
                                        if let Some(vt) = &c.ty {
                                            check_component_val_type(vt, true)?;
                                        }
                                    }
                                }
                                wasmparser::ComponentDefinedType::List(vt)
                                | wasmparser::ComponentDefinedType::Option(vt) => {
                                    check_component_val_type(&vt, true)?;
                                }
                                wasmparser::ComponentDefinedType::Tuple(types) => {
                                    for vt in types.iter() {
                                        check_component_val_type(vt, true)?;
                                    }
                                }
                                wasmparser::ComponentDefinedType::Result { ok, err } => {
                                    if let Some(vt) = &ok {
                                        check_component_val_type(vt, true)?;
                                    }
                                    if let Some(vt) = &err {
                                        check_component_val_type(vt, true)?;
                                    }
                                }
                                _ => {}
                            },
                            ComponentType::Func(func_ty) => {
                                for (_, vt) in func_ty.params.iter() {
                                    check_component_val_type(vt, true)?;
                                }
                                match &func_ty.results {
                                    wasmparser::ComponentFuncResult::Unnamed(vt) => {
                                        check_component_val_type(vt, true)?;
                                    }
                                    wasmparser::ComponentFuncResult::Named(fields) => {
                                        for (_, vt) in fields.iter() {
                                            check_component_val_type(vt, true)?;
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_integer_only_bounded_module() {
        let wasm = wat::parse_str(
            r#"
            (module
              (memory (export "memory") 1 4)
              (func (export "add") (param i64 i64) (result i64)
                local.get 0
                local.get 1
                i64.add))
            "#,
        )
        .unwrap();
        validate_chain_wasm(&wasm, &ChainConfig::default()).unwrap();
    }

    #[test]
    fn rejects_f32_instructions() {
        let wasm = wat::parse_str(
            r#"
            (module
              (memory 1 2)
              (func (export "bad") (result i32)
                f32.const 1.5
                f32.const 2.5
                f32.add
                i32.trunc_f32_s))
            "#,
        )
        .unwrap();
        let err = validate_chain_wasm(&wasm, &ChainConfig::default()).unwrap_err();
        assert!(matches!(err, SolidError::ChainValidation(_)));
    }

    #[test]
    fn rejects_f64_params_and_locals() {
        let wasm = wat::parse_str(
            r#"
            (module
              (memory 1 2)
              (func (export "bad") (param f64) (result i64)
                (local f64)
                i64.const 42))
            "#,
        )
        .unwrap();
        let err = validate_chain_wasm(&wasm, &ChainConfig::default()).unwrap_err();
        assert!(matches!(err, SolidError::ChainValidation(_)));
    }

    #[test]
    fn rejects_unbounded_memory() {
        let wasm = wat::parse_str(
            r#"
            (module
              (memory 1)
              (func (export "noop")))
            "#,
        )
        .unwrap();
        let err = validate_chain_wasm(&wasm, &ChainConfig::default()).unwrap_err();
        assert!(matches!(err, SolidError::ChainValidation(_)));
    }

    #[test]
    fn rejects_oversized_bytecode() {
        let wasm = wat::parse_str("(module (func))").unwrap();
        let cfg = ChainConfig::default().with_max_bytecode_bytes(4);
        let err = validate_chain_wasm(&wasm, &cfg).unwrap_err();
        assert!(matches!(err, SolidError::ChainValidation(_)));
    }

    #[test]
    fn rejects_imported_unbounded_memory_and_float_global() {
        let unbounded_imp = wat::parse_str(
            r#"(module (import "env" "mem" (memory 1)))"#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&unbounded_imp, &ChainConfig::default()),
            Err(SolidError::ChainValidation(_))
        ));

        let float_glob_imp = wat::parse_str(
            r#"(module (import "env" "g" (global f64)))"#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&float_glob_imp, &ChainConfig::default()),
            Err(SolidError::ChainValidation(_))
        ));
    }

    #[test]
    fn chain_mode_engine_and_zero_ambient_supervisor() {
        use crate::{FsPolicy, NetPolicy, SolidEngine, Supervisor, WorkerSpec};
        use std::time::Duration;

        let engine = SolidEngine::new_chain_mode(ChainConfig::default()).unwrap();
        assert!(engine.chain_config().is_some());
        assert!(engine.metering().fuel.is_some());
        assert!(engine.metering().epoch_interval.is_none());

        let sup = Supervisor::new_chain(engine).unwrap();
        assert!(sup.ceiling().zero_ambient_authority);

        // Rejects non-Deny FS, non-Deny Net, and wall-clock timeouts.
        let bad_timeout = WorkerSpec::from_bytes(vec![]).with_timeout(Duration::from_millis(50));
        assert!(matches!(
            sup.ceiling().validate_worker(&bad_timeout),
            Err(SolidError::PrivilegeEscalation(_))
        ));
        let bad_net = WorkerSpec::from_bytes(vec![]).with_net_policy(NetPolicy::InheritRaw);
        assert!(matches!(
            sup.ceiling().validate_worker(&bad_net),
            Err(SolidError::PrivilegeEscalation(_))
        ));
        let bad_fs = WorkerSpec::from_bytes(vec![]).with_fs_policy(FsPolicy::MountTable(vec![]));
        assert!(matches!(
            sup.ceiling().validate_worker(&bad_fs),
            Err(SolidError::PrivilegeEscalation(_))
        ));

        // Builds a clean zero-ambient-authority linker and fuel-metered chain store.
        let _linker = sup.build_chain_linker().unwrap();
        let store = sup.build_chain_store(100_000, |_| {}).unwrap();
        assert_eq!(store.get_fuel().unwrap(), 100_000);
    }
}
