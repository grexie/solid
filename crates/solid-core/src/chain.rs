//! Deterministic Chain Mode configuration and integer-only WebAssembly validation gate.
//!
//! Designed for consensus-critical smart contract execution (such as Fortitude / `FORT`)
//! where every validator must produce bit-for-bit identical state roots and fuel counts
//! across all CPU architectures.

use crate::error::{SolidError, SolidResult};
use serde::{Deserialize, Serialize};
use wasmparser::{
    BlockType, ComponentAlias, ComponentDefinedType, ComponentExternalKind, ComponentFuncResult,
    ComponentInstance, ComponentOuterAliasKind, ComponentType, ComponentTypeDeclaration,
    ComponentTypeRef, ComponentValType, CompositeInnerType, ConstExpr, CoreType, DataKind,
    ElementItems, ElementKind, InstanceTypeDeclaration, MemoryType, ModuleTypeDeclaration,
    Operator, Parser, Payload, PrimitiveValType, RecGroup, TableInit, TableType, TypeRef, ValType,
};

/// Maximum total functions permitted across a chain-mode module/component (anti-compile-bomb).
pub const MAX_CHAIN_FUNCTIONS: usize = 4096;
/// Maximum total locals permitted per function in chain mode (anti-compile-bomb).
pub const MAX_CHAIN_LOCALS_PER_FUNC: u32 = 4096;
/// Maximum nested core modules permitted in a chain-mode component (anti-compile-bomb).
pub const MAX_CHAIN_CORE_MODULES: usize = 64;
/// Maximum nested components permitted in a chain-mode component (anti-compile-bomb).
pub const MAX_CHAIN_NESTED_COMPONENTS: usize = 16;
/// Maximum core/component instances permitted in a chain-mode component (anti-instantiation-bomb).
pub const MAX_CHAIN_INSTANCES: usize = 64;
/// Maximum nesting depth when recursively validating component types.
const MAX_COMPONENT_TYPE_DEPTH: usize = 64;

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
    /// Allow standard WebAssembly bulk-memory instructions (`memory.copy`, `memory.fill`, `memory.init`).
    /// Defaults to `false` for strict single-instruction fuel proportionality; chains supporting
    /// Rust `wasm32-wasip2` contracts (which emit `memory.copy`/`memory.fill` for `memcpy`/`memset`)
    /// may opt in while relying on `max_memory_bytes` and outer block/tx execution bounds.
    pub allow_bulk_memory: bool,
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
            allow_bulk_memory: false,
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

    pub fn with_allow_bulk_memory(mut self, allow: bool) -> Self {
        self.allow_bulk_memory = allow;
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
fn validate_integer_operator(op: &Operator<'_>, allow_bulk_memory: bool) -> SolidResult<()> {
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

        // Locals, globals, tables (bulk table ops TableFill/TableCopy/TableInit rejected to prevent O(N) single-fuel DoS)
        Operator::LocalGet { .. }
        | Operator::LocalSet { .. }
        | Operator::LocalTee { .. }
        | Operator::GlobalGet { .. }
        | Operator::GlobalSet { .. }
        | Operator::TableGet { .. }
        | Operator::TableSet { .. }
        | Operator::TableSize { .. }
        | Operator::TableGrow { .. }
        | Operator::ElemDrop { .. }
        | Operator::RefNull { .. }
        | Operator::RefIsNull
        | Operator::RefFunc { .. } => Ok(()),

        // Integer memory load/store (bulk memory ops MemoryFill/MemoryCopy/MemoryInit rejected to prevent O(N) single-fuel DoS)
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
        | Operator::DataDrop { .. } => Ok(()),

        Operator::MemoryFill { .. }
        | Operator::MemoryCopy { .. }
        | Operator::MemoryInit { .. }
            if allow_bulk_memory =>
        {
            Ok(())
        }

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
        validate_integer_operator(&op, false)?;
    }
    Ok(())
}

fn validate_memory_type(
    mem: &MemoryType,
    config: &ChainConfig,
    context: &str,
) -> SolidResult<(u64, u64)> {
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
    if mem.page_size_log2.is_some() {
        return Err(SolidError::ChainValidation(format!(
            "custom memory page sizes are forbidden in chain mode ({context})"
        )));
    }
    let initial_bytes = mem.initial.saturating_mul(WASM_PAGE_SIZE);
    if initial_bytes > config.max_memory_bytes as u64 {
        return Err(SolidError::ChainValidation(format!(
            "initial memory {} bytes exceeds max_memory_bytes {} ({context})",
            initial_bytes, config.max_memory_bytes
        )));
    }
    let max_bytes = if config.require_bounded_memory {
        let max_pages = mem.maximum.ok_or_else(|| {
            SolidError::ChainValidation(format!(
                "unbounded linear memory (missing maximum) is forbidden in chain mode ({context})"
            ))
        })?;
        let mb = max_pages.saturating_mul(WASM_PAGE_SIZE);
        if mb > config.max_memory_bytes as u64 {
            return Err(SolidError::ChainValidation(format!(
                "maximum memory {} bytes exceeds max_memory_bytes {} ({context})",
                mb, config.max_memory_bytes
            )));
        }
        mb
    } else {
        mem.maximum
            .map(|p| p.saturating_mul(WASM_PAGE_SIZE))
            .unwrap_or(initial_bytes)
    };
    Ok((initial_bytes, max_bytes))
}

fn validate_table_type(
    table: &TableType,
    config: &ChainConfig,
    context: &str,
) -> SolidResult<(u64, u64)> {
    if table.table64 {
        return Err(SolidError::ChainValidation(format!(
            "table64 is forbidden in chain mode ({context})"
        )));
    }
    if table.shared {
        return Err(SolidError::ChainValidation(format!(
            "shared table is forbidden in chain mode ({context})"
        )));
    }
    if table.initial > config.max_table_elements as u64 {
        return Err(SolidError::ChainValidation(format!(
            "initial table size {} exceeds max_table_elements {} ({context})",
            table.initial, config.max_table_elements
        )));
    }
    let max_elems = if config.require_bounded_memory {
        let m = table.maximum.ok_or_else(|| {
            SolidError::ChainValidation(format!(
                "unbounded table (missing maximum) is forbidden in chain mode ({context})"
            ))
        })?;
        if m > config.max_table_elements as u64 {
            return Err(SolidError::ChainValidation(format!(
                "maximum table size {} exceeds max_table_elements {} ({context})",
                m, config.max_table_elements
            )));
        }
        m
    } else {
        table.maximum.unwrap_or(table.initial)
    };
    Ok((table.initial, max_elems))
}

fn validate_rec_group(rec_group: &RecGroup, integer_only: bool) -> SolidResult<()> {
    for sub_ty in rec_group.types() {
        match &sub_ty.composite_type.inner {
            CompositeInnerType::Func(func_ty) => {
                for p in func_ty.params() {
                    check_val_type(*p, "function param", integer_only)?;
                }
                for r in func_ty.results() {
                    check_val_type(*r, "function result", integer_only)?;
                }
            }
            CompositeInnerType::Array(_) => {
                return Err(SolidError::ChainValidation(
                    "GC array composite type is forbidden in chain mode".to_string(),
                ));
            }
            CompositeInnerType::Struct(_) => {
                return Err(SolidError::ChainValidation(
                    "GC struct composite type is forbidden in chain mode".to_string(),
                ));
            }
            CompositeInnerType::Cont(_) => {
                return Err(SolidError::ChainValidation(
                    "stack-switching continuation type is forbidden in chain mode".to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_core_type(core_ty: &CoreType<'_>, config: &ChainConfig) -> SolidResult<()> {
    match core_ty {
        CoreType::Rec(rec) => validate_rec_group(rec, config.integer_only),
        CoreType::Module(decls) => {
            for decl in decls.iter() {
                match decl {
                    ModuleTypeDeclaration::Type(rec) => {
                        validate_rec_group(rec, config.integer_only)?;
                    }
                    ModuleTypeDeclaration::Export { ty, .. } => {
                        validate_type_ref(ty, config, "core module type export")?;
                    }
                    ModuleTypeDeclaration::Import(imp) => {
                        validate_type_ref(&imp.ty, config, "core module type import")?;
                    }
                    ModuleTypeDeclaration::OuterAlias { .. } => {}
                }
            }
            Ok(())
        }
    }
}

fn validate_type_ref(ty: &TypeRef, config: &ChainConfig, context: &str) -> SolidResult<()> {
    match ty {
        TypeRef::Memory(mem) => {
            validate_memory_type(mem, config, context)?;
        }
        TypeRef::Table(table) => {
            validate_table_type(table, config, context)?;
        }
        TypeRef::Global(g) => {
            check_val_type(g.content_type, context, config.integer_only)?;
        }
        TypeRef::Tag(_) => {
            return Err(SolidError::ChainValidation(format!(
                "exception tag is forbidden in chain mode ({context})"
            )));
        }
        TypeRef::Func(_) => {}
    }
    Ok(())
}

fn validate_component_type_ref(ty: &ComponentTypeRef, integer_only: bool) -> SolidResult<()> {
    if let ComponentTypeRef::Value(vt) = ty {
        check_component_val_type(vt, integer_only)?;
    }
    Ok(())
}

fn validate_component_type(
    cty: &ComponentType<'_>,
    config: &ChainConfig,
    depth: usize,
) -> SolidResult<()> {
    if depth > MAX_COMPONENT_TYPE_DEPTH {
        return Err(SolidError::ChainValidation(format!(
            "component type nesting depth exceeds maximum {MAX_COMPONENT_TYPE_DEPTH}"
        )));
    }
    match cty {
        ComponentType::Defined(def) => match def {
            ComponentDefinedType::Primitive(p) => {
                check_component_val_type(&ComponentValType::Primitive(*p), config.integer_only)?;
            }
            ComponentDefinedType::Record(fields) => {
                for (_, vt) in fields.iter() {
                    check_component_val_type(vt, config.integer_only)?;
                }
            }
            ComponentDefinedType::Variant(cases) => {
                for c in cases.iter() {
                    if let Some(vt) = &c.ty {
                        check_component_val_type(vt, config.integer_only)?;
                    }
                }
            }
            ComponentDefinedType::List(vt) | ComponentDefinedType::Option(vt) => {
                check_component_val_type(vt, config.integer_only)?;
            }
            ComponentDefinedType::Tuple(types) => {
                for vt in types.iter() {
                    check_component_val_type(vt, config.integer_only)?;
                }
            }
            ComponentDefinedType::Result { ok, err } => {
                if let Some(vt) = ok {
                    check_component_val_type(vt, config.integer_only)?;
                }
                if let Some(vt) = err {
                    check_component_val_type(vt, config.integer_only)?;
                }
            }
            ComponentDefinedType::Future(opt) | ComponentDefinedType::Stream(opt) => {
                if let Some(vt) = opt {
                    check_component_val_type(vt, config.integer_only)?;
                }
            }
            ComponentDefinedType::Flags(_)
            | ComponentDefinedType::Enum(_)
            | ComponentDefinedType::Own(_)
            | ComponentDefinedType::Borrow(_)
            | ComponentDefinedType::ErrorContext => {}
        },
        ComponentType::Func(func_ty) => {
            for (_, vt) in func_ty.params.iter() {
                check_component_val_type(vt, config.integer_only)?;
            }
            match &func_ty.results {
                ComponentFuncResult::Unnamed(vt) => {
                    check_component_val_type(vt, config.integer_only)?;
                }
                ComponentFuncResult::Named(fields) => {
                    for (_, vt) in fields.iter() {
                        check_component_val_type(vt, config.integer_only)?;
                    }
                }
            }
        }
        ComponentType::Component(decls) => {
            for decl in decls.iter() {
                match decl {
                    ComponentTypeDeclaration::CoreType(core_ty) => {
                        validate_core_type(core_ty, config)?;
                    }
                    ComponentTypeDeclaration::Type(nested) => {
                        validate_component_type(nested, config, depth + 1)?;
                    }
                    ComponentTypeDeclaration::Import(imp) => {
                        validate_component_type_ref(&imp.ty, config.integer_only)?;
                    }
                    ComponentTypeDeclaration::Export { ty, .. } => {
                        validate_component_type_ref(ty, config.integer_only)?;
                    }
                    ComponentTypeDeclaration::Alias(_) => {}
                }
            }
        }
        ComponentType::Instance(decls) => {
            for decl in decls.iter() {
                match decl {
                    InstanceTypeDeclaration::CoreType(core_ty) => {
                        validate_core_type(core_ty, config)?;
                    }
                    InstanceTypeDeclaration::Type(nested) => {
                        validate_component_type(nested, config, depth + 1)?;
                    }
                    InstanceTypeDeclaration::Export { ty, .. } => {
                        validate_component_type_ref(ty, config.integer_only)?;
                    }
                    InstanceTypeDeclaration::Alias(_) => {}
                }
            }
        }
        ComponentType::Resource { rep, .. } => {
            check_val_type(*rep, "component resource representation", config.integer_only)?;
        }
    }
    Ok(())
}

/// Validates a core WebAssembly module or WASI Preview 2 Component against `ChainConfig`.
///
/// Enforces:
/// - Maximum bytecode size (`max_bytecode_bytes`)
/// - Compile-bomb caps (max functions, locals per function, nested core modules)
/// - Integer-only gate (`f32.*`, `f64.*`, float conversions, float locals/globals/params/component types
///   including recursively nested `Component`/`Instance` interface types, SIMD/relaxed-SIMD,
///   threads/atomics, exceptions, GC, tail-calls, memory64, table64, custom page sizes)
/// - Cumulative bounded memory & table declarations across all core modules in a component
pub fn validate_chain_wasm(bytes: &[u8], config: &ChainConfig) -> SolidResult<()> {
    if bytes.len() > config.max_bytecode_bytes {
        return Err(SolidError::ChainValidation(format!(
            "contract bytecode size {} exceeds maximum {} bytes",
            bytes.len(),
            config.max_bytecode_bytes
        )));
    }

    let parser = Parser::new(0);
    let mut total_initial_mem_bytes: u64 = 0;
    let mut total_max_mem_bytes: u64 = 0;
    let mut total_initial_table_elems: u64 = 0;
    let mut total_max_table_elems: u64 = 0;
    let mut total_functions: usize = 0;
    let mut nested_core_modules: usize = 0;
    let mut nested_components: usize = 0;
    let mut total_instances: usize = 0;

    #[derive(Default, Clone, Copy)]
    struct ResourceSummary {
        init_mem: u64,
        max_mem: u64,
        init_table: u64,
        max_table: u64,
        instantiations: usize,
    }
    impl ResourceSummary {
        fn add_from(&mut self, other: &ResourceSummary) {
            self.init_mem = self.init_mem.saturating_add(other.init_mem);
            self.max_mem = self.max_mem.saturating_add(other.max_mem);
            self.init_table = self.init_table.saturating_add(other.init_table);
            self.max_table = self.max_table.saturating_add(other.max_table);
        }
        fn without_instantiations(mut self) -> Self {
            self.instantiations = 0;
            self
        }
    }
    #[derive(Default)]
    struct ComponentScope {
        /// Core module index space within this component (defined, imported, and aliased).
        modules: Vec<ResourceSummary>,
        /// Nested component index space within this component (defined, imported, and aliased).
        components: Vec<ResourceSummary>,
        /// Cumulative memory & table usage for a single instantiation of this component.
        summary: ResourceSummary,
    }
    // Track per-core-module AND per-component memory/table budgets across nested component
    // scopes so both `InstanceSection` and `ComponentInstanceSection` multipliers are
    // accounted accurately and imports/aliases never drift indices.
    let mut scope_stack: Vec<ComponentScope> = vec![ComponentScope::default()];
    let mut in_core_module_depth: usize = 0;
    let mut current_module_res: Option<ResourceSummary> = None;

    let mut account_memory = |init: u64, max: u64, context: &str| -> SolidResult<()> {
        total_initial_mem_bytes = total_initial_mem_bytes.saturating_add(init);
        total_max_mem_bytes = total_max_mem_bytes.saturating_add(max);
        if total_initial_mem_bytes > config.max_memory_bytes as u64 {
            return Err(SolidError::ChainValidation(format!(
                "cumulative initial memory {} bytes exceeds max_memory_bytes {} ({context})",
                total_initial_mem_bytes, config.max_memory_bytes
            )));
        }
        if config.require_bounded_memory && total_max_mem_bytes > config.max_memory_bytes as u64 {
            return Err(SolidError::ChainValidation(format!(
                "cumulative maximum memory {} bytes exceeds max_memory_bytes {} ({context})",
                total_max_mem_bytes, config.max_memory_bytes
            )));
        }
        Ok(())
    };

    let mut account_table = |init: u64, max: u64, context: &str| -> SolidResult<()> {
        total_initial_table_elems = total_initial_table_elems.saturating_add(init);
        total_max_table_elems = total_max_table_elems.saturating_add(max);
        if total_initial_table_elems > config.max_table_elements as u64 {
            return Err(SolidError::ChainValidation(format!(
                "cumulative initial table elements {} exceeds max_table_elements {} ({context})",
                total_initial_table_elems, config.max_table_elements
            )));
        }
        if config.require_bounded_memory
            && total_max_table_elems > config.max_table_elements as u64
        {
            return Err(SolidError::ChainValidation(format!(
                "cumulative maximum table elements {} exceeds max_table_elements {} ({context})",
                total_max_table_elems, config.max_table_elements
            )));
        }
        Ok(())
    };

    for payload in parser.parse_all(bytes) {
        let payload = payload.map_err(|e| SolidError::ChainValidation(format!("parse error: {e}")))?;
        match payload {
            Payload::ModuleSection { .. } => {
                nested_core_modules += 1;
                if nested_core_modules > MAX_CHAIN_CORE_MODULES {
                    return Err(SolidError::ChainValidation(format!(
                        "nested core module count {nested_core_modules} exceeds maximum {MAX_CHAIN_CORE_MODULES}"
                    )));
                }
                in_core_module_depth += 1;
                current_module_res = Some(ResourceSummary::default());
            }
            Payload::ComponentSection { .. } => {
                nested_components += 1;
                if nested_components > MAX_CHAIN_NESTED_COMPONENTS {
                    return Err(SolidError::ChainValidation(format!(
                        "nested component count {nested_components} exceeds maximum {MAX_CHAIN_NESTED_COMPONENTS}"
                    )));
                }
                scope_stack.push(ComponentScope::default());
            }
            Payload::End(_) => {
                if in_core_module_depth > 0 {
                    in_core_module_depth -= 1;
                    if let Some(res) = current_module_res.take() {
                        if let Some(scope) = scope_stack.last_mut() {
                            scope.summary.add_from(&res);
                            scope.modules.push(res);
                        }
                    }
                } else if scope_stack.len() > 1 {
                    if let Some(finished) = scope_stack.pop() {
                        let child_summary = finished.summary.without_instantiations();
                        if let Some(parent) = scope_stack.last_mut() {
                            parent.summary.add_from(&child_summary);
                            parent.components.push(child_summary);
                        }
                    }
                }
            }
            Payload::InstanceSection(reader) => {
                for inst in reader {
                    let inst = inst.map_err(|e| {
                        SolidError::ChainValidation(format!("core instance section error: {e}"))
                    })?;
                    total_instances += 1;
                    if total_instances > MAX_CHAIN_INSTANCES {
                        return Err(SolidError::ChainValidation(format!(
                            "total instance count {total_instances} exceeds maximum {MAX_CHAIN_INSTANCES}"
                        )));
                    }
                    if let wasmparser::Instance::Instantiate { module_index, .. } = inst {
                        if let Some(scope) = scope_stack.last_mut() {
                            if let Some(mres) = scope.modules.get_mut(module_index as usize) {
                                mres.instantiations += 1;
                                // First instantiation is already accounted on module definition;
                                // every additional instantiation multiplies memory and table usage!
                                if mres.instantiations > 1 {
                                    let dup = *mres;
                                    account_memory(
                                        dup.init_mem,
                                        dup.max_mem,
                                        "core instance multiplier",
                                    )?;
                                    account_table(
                                        dup.init_table,
                                        dup.max_table,
                                        "core instance multiplier",
                                    )?;
                                    scope.summary.add_from(&dup);
                                }
                            }
                        }
                    }
                }
            }
            Payload::ComponentInstanceSection(reader) => {
                for inst in reader {
                    let inst = inst.map_err(|e| {
                        SolidError::ChainValidation(format!("component instance section error: {e}"))
                    })?;
                    total_instances += 1;
                    if total_instances > MAX_CHAIN_INSTANCES {
                        return Err(SolidError::ChainValidation(format!(
                            "total instance count {total_instances} exceeds maximum {MAX_CHAIN_INSTANCES}"
                        )));
                    }
                    if let ComponentInstance::Instantiate { component_index, .. } = inst {
                        if let Some(scope) = scope_stack.last_mut() {
                            if let Some(cres) = scope.components.get_mut(component_index as usize) {
                                cres.instantiations += 1;
                                // First instantiation is already accounted when parsing the nested
                                // component; each additional instantiation multiplies its full
                                // cumulative memory & table footprint!
                                if cres.instantiations > 1 {
                                    let dup = *cres;
                                    account_memory(
                                        dup.init_mem,
                                        dup.max_mem,
                                        "component instance multiplier",
                                    )?;
                                    account_table(
                                        dup.init_table,
                                        dup.max_table,
                                        "component instance multiplier",
                                    )?;
                                    scope.summary.add_from(&dup);
                                }
                            }
                        }
                    }
                }
            }
            Payload::ComponentAliasSection(reader) => {
                for alias in reader {
                    let alias = alias.map_err(|e| {
                        SolidError::ChainValidation(format!("component alias section error: {e}"))
                    })?;
                    match alias {
                        ComponentAlias::Outer {
                            kind: ComponentOuterAliasKind::CoreModule,
                            count,
                            index,
                        } => {
                            let target_depth = scope_stack
                                .len()
                                .checked_sub(1 + count as usize)
                                .unwrap_or(0);
                            let res = scope_stack
                                .get(target_depth)
                                .and_then(|s| s.modules.get(index as usize).copied())
                                .map(ResourceSummary::without_instantiations)
                                .unwrap_or_default();
                            if let Some(scope) = scope_stack.last_mut() {
                                scope.modules.push(res);
                            }
                        }
                        ComponentAlias::Outer {
                            kind: ComponentOuterAliasKind::Component,
                            count,
                            index,
                        } => {
                            let target_depth = scope_stack
                                .len()
                                .checked_sub(1 + count as usize)
                                .unwrap_or(0);
                            let res = scope_stack
                                .get(target_depth)
                                .and_then(|s| s.components.get(index as usize).copied())
                                .map(ResourceSummary::without_instantiations)
                                .unwrap_or_default();
                            if let Some(scope) = scope_stack.last_mut() {
                                scope.components.push(res);
                            }
                        }
                        ComponentAlias::InstanceExport {
                            kind: ComponentExternalKind::Module,
                            ..
                        } => {
                            if let Some(scope) = scope_stack.last_mut() {
                                scope.modules.push(ResourceSummary::default());
                            }
                        }
                        ComponentAlias::InstanceExport {
                            kind: ComponentExternalKind::Component,
                            ..
                        } => {
                            if let Some(scope) = scope_stack.last_mut() {
                                scope.components.push(ResourceSummary::default());
                            }
                        }
                        _ => {}
                    }
                }
            }
            Payload::TagSection(_) => {
                return Err(SolidError::ChainValidation(
                    "exception handling TagSection is forbidden in chain mode".to_string(),
                ));
            }
            Payload::TypeSection(reader) => {
                for rec_group in reader {
                    let rec_group = rec_group.map_err(|e| {
                        SolidError::ChainValidation(format!("type section error: {e}"))
                    })?;
                    validate_rec_group(&rec_group, config.integer_only)?;
                }
            }
            Payload::CoreTypeSection(reader) => {
                for core_ty in reader {
                    let core_ty = core_ty.map_err(|e| {
                        SolidError::ChainValidation(format!("core type section error: {e}"))
                    })?;
                    validate_core_type(&core_ty, config)?;
                }
            }
            Payload::FunctionSection(reader) => {
                let count = reader.count() as usize;
                total_functions = total_functions.saturating_add(count);
                if total_functions > MAX_CHAIN_FUNCTIONS {
                    return Err(SolidError::ChainValidation(format!(
                        "total function count {total_functions} exceeds maximum {MAX_CHAIN_FUNCTIONS}"
                    )));
                }
            }
            Payload::ImportSection(reader) => {
                for import in reader {
                    let import = import
                        .map_err(|e| SolidError::ChainValidation(format!("import section error: {e}")))?;
                    match import.ty {
                        TypeRef::Memory(mem) => {
                            let (init, max) = validate_memory_type(&mem, config, "imported memory")?;
                            if let Some(ref mut mres) = current_module_res {
                                mres.init_mem = mres.init_mem.saturating_add(init);
                                mres.max_mem = mres.max_mem.saturating_add(max);
                            }
                            account_memory(init, max, "imported memory")?;
                        }
                        TypeRef::Table(table) => {
                            let (init, max) = validate_table_type(&table, config, "imported table")?;
                            if let Some(ref mut mres) = current_module_res {
                                mres.init_table = mres.init_table.saturating_add(init);
                                mres.max_table = mres.max_table.saturating_add(max);
                            }
                            account_table(init, max, "imported table")?;
                        }
                        TypeRef::Global(g) => {
                            check_val_type(g.content_type, "imported global", config.integer_only)?;
                        }
                        TypeRef::Tag(_) => {
                            return Err(SolidError::ChainValidation(
                                "imported exception tag is forbidden in chain mode".to_string(),
                            ));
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
                    let (init, max) = validate_memory_type(&mem, config, "memory section")?;
                    if let Some(ref mut mres) = current_module_res {
                        mres.init_mem = mres.init_mem.saturating_add(init);
                        mres.max_mem = mres.max_mem.saturating_add(max);
                    }
                    account_memory(init, max, "memory section")?;
                }
            }
            Payload::TableSection(reader) => {
                for table in reader {
                    let table = table.map_err(|e| {
                        SolidError::ChainValidation(format!("table section error: {e}"))
                    })?;
                    let (init, max) = validate_table_type(&table.ty, config, "table section")?;
                    if let Some(ref mut mres) = current_module_res {
                        mres.init_table = mres.init_table.saturating_add(init);
                        mres.max_table = mres.max_table.saturating_add(max);
                    }
                    account_table(init, max, "table section")?;
                    if config.integer_only {
                        if let TableInit::Expr(ref expr) = table.init {
                            validate_const_expr(expr, "table init")?;
                        }
                    }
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
                let locals = body.get_locals_reader().map_err(|e| {
                    SolidError::ChainValidation(format!("locals parse error: {e}"))
                })?;
                let mut total_locals: u32 = 0;
                for local in locals {
                    let (count, vt) = local.map_err(|e| {
                        SolidError::ChainValidation(format!("local type error: {e}"))
                    })?;
                    total_locals = total_locals.checked_add(count).ok_or_else(|| {
                        SolidError::ChainValidation("function locals count overflow".to_string())
                    })?;
                    if total_locals > MAX_CHAIN_LOCALS_PER_FUNC {
                        return Err(SolidError::ChainValidation(format!(
                            "function locals count {total_locals} exceeds maximum {MAX_CHAIN_LOCALS_PER_FUNC}"
                        )));
                    }
                    if config.integer_only {
                        check_val_type(vt, "function local", true)?;
                    }
                }

                if config.integer_only {
                    let mut ops = body.get_operators_reader().map_err(|e| {
                        SolidError::ChainValidation(format!("operators parse error: {e}"))
                    })?;
                    while !ops.eof() {
                        let op = ops.read().map_err(|e| {
                            SolidError::ChainValidation(format!("operator decode error: {e}"))
                        })?;
                        validate_integer_operator(&op, config.allow_bulk_memory)?;
                    }
                }
            }
            Payload::ComponentTypeSection(reader) => {
                for cty in reader {
                    let cty = cty.map_err(|e| {
                        SolidError::ChainValidation(format!("component type error: {e}"))
                    })?;
                    validate_component_type(&cty, config, 0)?;
                }
            }
            Payload::ComponentImportSection(reader) => {
                for imp in reader {
                    let imp = imp.map_err(|e| {
                        SolidError::ChainValidation(format!("component import error: {e}"))
                    })?;
                    validate_component_type_ref(&imp.ty, config.integer_only)?;
                    // Keep core module and component index spaces aligned with imported items.
                    if let Some(scope) = scope_stack.last_mut() {
                        match imp.ty {
                            ComponentTypeRef::Module(_) => {
                                scope.modules.push(ResourceSummary::default());
                            }
                            ComponentTypeRef::Component(_) => {
                                scope.components.push(ResourceSummary::default());
                            }
                            _ => {}
                        }
                    }
                }
            }
            Payload::ComponentExportSection(reader) => {
                for exp in reader {
                    let exp = exp.map_err(|e| {
                        SolidError::ChainValidation(format!("component export error: {e}"))
                    })?;
                    if let Some(ty) = &exp.ty {
                        validate_component_type_ref(ty, config.integer_only)?;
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

    #[test]
    fn rejects_float_inside_component_instance_interface() {
        let comp = wat::parse_str(
            r#"
            (component
              (import "evil:iface" (instance
                (export "leak" (func (param "x" f64)))
              ))
            )
            "#,
        )
        .unwrap();
        let err = validate_chain_wasm(&comp, &ChainConfig::default()).unwrap_err();
        assert!(matches!(err, SolidError::ChainValidation(_)));
    }

    #[test]
    fn rejects_tag_section_and_cumulative_memory_overflow() {
        // Exception TagSection rejected
        let with_tag = wat::parse_str(
            r#"
            (module
              (tag $e (param i32))
              (memory 1 2)
              (func (export "noop")))
            "#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&with_tag, &ChainConfig::default()),
            Err(SolidError::ChainValidation(_))
        ));

        // Cumulative memory across two core modules in a component exceeding max_memory_bytes
        let multi_mod_comp = wat::parse_str(
            r#"
            (component
              (core module $m1 (memory 2 2))
              (core module $m2 (memory 2 2))
            )
            "#,
        )
        .unwrap();
        let tight_cfg = ChainConfig::default().with_max_memory_bytes(3 * 65_536);
        assert!(matches!(
            validate_chain_wasm(&multi_mod_comp, &tight_cfg),
            Err(SolidError::ChainValidation(_))
        ));
    }

    #[test]
    fn rejects_locals_bomb() {
        let mut wat_src = String::from("(module (memory 1 2) (func (export \"bomb\")");
        for _ in 0..4097 {
            wat_src.push_str(" (local i32)");
        }
        wat_src.push_str("))");
        let wasm = wat::parse_str(&wat_src).unwrap();
        assert!(matches!(
            validate_chain_wasm(&wasm, &ChainConfig::default()),
            Err(SolidError::ChainValidation(_))
        ));
    }

    #[test]
    fn rejects_bulk_memory_and_instance_multiplier_and_float_export() {
        // Bulk memory op `memory.fill` rejected
        let bulk_mem = wat::parse_str(
            r#"
            (module
              (memory 1 2)
              (func (export "fill")
                i32.const 0
                i32.const 1
                i32.const 64
                memory.fill))
            "#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&bulk_mem, &ChainConfig::default()),
            Err(SolidError::ChainValidation(_))
        ));

        // Core instance multiplier exceeding max_memory_bytes rejected
        let mult_comp = wat::parse_str(
            r#"
            (component
              (core module $m (memory 2 2))
              (core instance $i1 (instantiate $m))
              (core instance $i2 (instantiate $m))
              (core instance $i3 (instantiate $m))
            )
            "#,
        )
        .unwrap();
        let tight = ChainConfig::default().with_max_memory_bytes(4 * 65_536);
        assert!(matches!(
            validate_chain_wasm(&mult_comp, &tight),
            Err(SolidError::ChainValidation(_))
        ));

        // Component instance multiplier exceeding max_memory_bytes rejected
        let nested_comp_mult = wat::parse_str(
            r#"
            (component
              (component $inner
                (core module $m (memory 2 2))
                (core instance $i (instantiate $m))
              )
              (instance $c1 (instantiate $inner))
              (instance $c2 (instantiate $inner))
              (instance $c3 (instantiate $inner))
            )
            "#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&nested_comp_mult, &tight),
            Err(SolidError::ChainValidation(_))
        ));

        // Core module index alignment when a core module is imported before a defined module
        let imported_core_mod = wat::parse_str(
            r#"
            (component
              (import "ext" (core module $ext))
              (core module $local (memory 2 2))
              (core instance $i1 (instantiate $local))
              (core instance $i2 (instantiate $local))
              (core instance $i3 (instantiate $local))
            )
            "#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&imported_core_mod, &tight),
            Err(SolidError::ChainValidation(_))
        ));
    }
}
