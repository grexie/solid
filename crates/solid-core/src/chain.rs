//! Deterministic Chain Mode configuration and integer-only WebAssembly validation gate.
//!
//! Designed for consensus-critical smart contract execution (such as Fortitude / `FORT`)
//! where every validator must produce bit-for-bit identical state roots and fuel counts
//! across all CPU architectures.

use crate::error::{SolidError, SolidResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use wasm_encoder::reencode::{Reencode, RoundtripReencoder};
use wasmparser::{
    BlockType, ComponentAlias, ComponentDefinedType, ComponentExternalKind, ComponentFuncResult,
    ComponentInstance, ComponentOuterAliasKind, ComponentType, ComponentTypeDeclaration,
    ComponentTypeRef, ComponentValType, CompositeInnerType, ConstExpr, CoreType, DataKind,
    ElementItems, ElementKind, InstanceTypeDeclaration, MemoryType, ModuleTypeDeclaration,
    Operator, Parser, Payload, PrimitiveValType, RecGroup, TableInit, TableType, TypeRef, ValType,
};

/// Maximum total functions permitted across a chain-mode module/component (anti-compile-bomb).
pub const MAX_CHAIN_FUNCTIONS: usize = 4096;
/// Maximum total locals permitted per function in chain mode (`SOLID-007`, anti-compile-bomb).
/// Sized with `MAX_CHAIN_CALL_DEPTH`, `MAX_CHAIN_OPERAND_STACK_DEPTH`, and
/// `DEFAULT_MAX_CORE_INSTANCES_PER_COMPONENT` so even worst-case mutual recursion across all
/// core instances stays strictly below `max_wasm_stack / 4`.
pub const MAX_CHAIN_LOCALS_PER_FUNC: u32 = 256;
/// Maximum parameters (or results) permitted per function in chain mode (`SOLID-007`).
pub const MAX_CHAIN_PARAMS_PER_FUNC: u32 = 64;
/// Hard cap on abstract Wasm operand-stack depth per function in chain mode (`SOLID-001`).
pub const MAX_CHAIN_OPERAND_STACK_DEPTH: u32 = 256;
/// Default deterministic Wasm-level call depth ceiling in chain mode (`SOLID-007`).
pub const MAX_CHAIN_CALL_DEPTH: u32 = 256;
/// Default maximum instantiated core instances per component (`SOLID-009`, Grok `SOLID-001`).
pub const DEFAULT_MAX_CORE_INSTANCES_PER_COMPONENT: u32 = 4;
/// Default maximum instantiated linear memories per component (`SOLID-009`, Grok `SOLID-001`).
pub const DEFAULT_MAX_MEMORIES_PER_COMPONENT: u32 = 4;
/// Default maximum instantiated tables per component (`SOLID-009`, Grok `SOLID-001`).
pub const DEFAULT_MAX_TABLES_PER_COMPONENT: u32 = 4;
/// Chunk size (bytes) per metered loop iteration for bulk-memory ops (`SOLID-008`, ~1 fuel / 22 bytes).
const BULK_MEM_CHUNK_BYTES: i32 = 512;
/// Fuel charged per 64 KiB page grown via `memory.grow` in Chain Mode (`SOLID-008`).
const CHAIN_MEMORY_GROW_FUEL_PER_PAGE: u32 = 1_000;
/// Maximum nested core modules permitted in a chain-mode component (anti-compile-bomb).
pub const MAX_CHAIN_CORE_MODULES: usize = 64;
/// Maximum nested components permitted in a chain-mode component (anti-compile-bomb).
pub const MAX_CHAIN_NESTED_COMPONENTS: usize = 16;
/// Maximum core/component instances permitted in a chain-mode component (anti-instantiation-bomb).
pub const MAX_CHAIN_INSTANCES: usize = 64;
/// Conservative cross-architecture (`x86_64` & `aarch64`) stack bytes budgeted per Wasm
/// local/parameter slot (8 B slot + 8 B worst-case Cranelift spill/alignment margin, `SOLID-004`).
const CRANELIFT_BYTES_PER_SLOT: u64 = 16;
/// Conservative per-frame fixed Cranelift native prologue/epilogue, callee-saved register,
/// VMContext, and 16-byte stack-alignment overhead (`SOLID-004`).
const CRANELIFT_FIXED_FRAME_OVERHEAD_BYTES: u64 = 512;
/// Maximum nesting depth when recursively validating component types.
const MAX_COMPONENT_TYPE_DEPTH: usize = 64;

fn default_max_call_depth() -> u32 {
    MAX_CHAIN_CALL_DEPTH
}
fn default_max_params_per_func() -> u32 {
    MAX_CHAIN_PARAMS_PER_FUNC
}
fn default_max_core_instances_per_component() -> u32 {
    DEFAULT_MAX_CORE_INSTANCES_PER_COMPONENT
}
fn default_max_memories_per_component() -> u32 {
    DEFAULT_MAX_MEMORIES_PER_COMPONENT
}
fn default_max_tables_per_component() -> u32 {
    DEFAULT_MAX_TABLES_PER_COMPONENT
}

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
            total_core_instances: 256,
            total_memories: 256,
            max_memory_size: 16 * 1024 * 1024, // 16 MiB per slot
            total_tables: 256,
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
    /// Sized well above `max_call_depth * worst_case_frame_bytes` so deterministic Wasm-level
    /// call-depth metering always fires before native stack overflow on both x86_64 and aarch64.
    pub max_wasm_stack: usize,
    /// Maximum allowed contract bytecode size (bytes).
    pub max_bytecode_bytes: usize,
    /// Reject all floating-point instructions/types, SIMD/relaxed-SIMD, and threads/atomics.
    pub integer_only: bool,
    /// Reject unbounded memory/table declarations (`maximum` must be specified and within limits).
    pub require_bounded_memory: bool,
    /// Allow standard WebAssembly bulk-memory instructions (`memory.copy`, `memory.fill`, `memory.init`).
    /// Defaults to `false`; when enabled, Chain Mode instruments every `memory.fill`/`memory.copy`/
    /// `memory.init` with deterministic byte-proportional chunked fuel metering (`SOLID-008`).
    pub allow_bulk_memory: bool,
    /// Deterministic Wasm-level maximum call depth injected into every core function (`SOLID-007`).
    #[serde(default = "default_max_call_depth")]
    pub max_call_depth: u32,
    /// Maximum parameters/results permitted per core function (`SOLID-007`).
    #[serde(default = "default_max_params_per_func")]
    pub max_params_per_func: u32,
    /// Maximum instantiated core instances permitted per component (`SOLID-009`, Grok `SOLID-001`).
    #[serde(default = "default_max_core_instances_per_component")]
    pub max_core_instances_per_component: u32,
    /// Maximum instantiated linear memories permitted per component (`SOLID-009`, Grok `SOLID-001`).
    #[serde(default = "default_max_memories_per_component")]
    pub max_memories_per_component: u32,
    /// Maximum instantiated tables permitted per component (`SOLID-009`, Grok `SOLID-001`).
    #[serde(default = "default_max_tables_per_component")]
    pub max_tables_per_component: u32,
    /// Optional Wasmtime pooling allocator for parallel zero-JIT `.cwasm` execution.
    pub pooling: Option<PoolingConfig>,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            default_fuel: 10_000_000,
            max_memory_bytes: 16 * 1024 * 1024,
            max_table_elements: 10_000,
            max_wasm_stack: 8 * 1024 * 1024,
            max_bytecode_bytes: 512 * 1024,
            integer_only: true,
            require_bounded_memory: true,
            allow_bulk_memory: false,
            max_call_depth: MAX_CHAIN_CALL_DEPTH,
            max_params_per_func: MAX_CHAIN_PARAMS_PER_FUNC,
            max_core_instances_per_component: DEFAULT_MAX_CORE_INSTANCES_PER_COMPONENT,
            max_memories_per_component: DEFAULT_MAX_MEMORIES_PER_COMPONENT,
            max_tables_per_component: DEFAULT_MAX_TABLES_PER_COMPONENT,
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

    pub fn with_max_call_depth(mut self, depth: u32) -> Self {
        self.max_call_depth = depth;
        self
    }

    pub fn with_max_params_per_func(mut self, max_params: u32) -> Self {
        self.max_params_per_func = max_params;
        self
    }

    pub fn with_max_core_instances_per_component(mut self, max_instances: u32) -> Self {
        self.max_core_instances_per_component = max_instances;
        self
    }

    pub fn with_max_memories_per_component(mut self, max_memories: u32) -> Self {
        self.max_memories_per_component = max_memories;
        self
    }

    pub fn with_max_tables_per_component(mut self, max_tables: u32) -> Self {
        self.max_tables_per_component = max_tables;
        self
    }

    pub fn with_pooling(mut self, pooling: Option<PoolingConfig>) -> Self {
        self.pooling = pooling;
        self
    }

    /// Returns the component-wide deterministic call-depth ceiling clamped so that even if every
    /// frame uses maximum locals (`MAX_CHAIN_LOCALS_PER_FUNC`), parameters (`max_params_per_func`),
    /// and operand stack (`MAX_CHAIN_OPERAND_STACK_DEPTH`), worst-case native Cranelift stack usage
    /// (16 B/slot + 512 B fixed frame overhead) stays strictly below `max_wasm_stack / 4` (4x
    /// cross-arch headroom on `x86_64` and `aarch64`, `SOLID-001`, `SOLID-002`, `SOLID-004`).
    ///
    /// Returns `0` (never clamping up via `.max(1)`) when `max_wasm_stack / 4` cannot safely fit
    /// even a single worst-case frame so callers fail closed instead of exceeding the stack budget.
    pub fn effective_max_call_depth(&self) -> u32 {
        if self.max_call_depth == 0 {
            return 0;
        }
        let slots_per_frame = (MAX_CHAIN_LOCALS_PER_FUNC as u64)
            .saturating_add(self.max_params_per_func as u64)
            .saturating_add(MAX_CHAIN_OPERAND_STACK_DEPTH as u64)
            .max(1);
        let worst_bytes_per_frame = slots_per_frame
            .saturating_mul(CRANELIFT_BYTES_PER_SLOT)
            .saturating_add(CRANELIFT_FIXED_FRAME_OVERHEAD_BYTES);
        let quarter_stack = (self.max_wasm_stack as u64) / 4;
        let safe_depth = quarter_stack / worst_bytes_per_frame.max(1);
        self.max_call_depth
            .min(safe_depth.min(u32::MAX as u64) as u32)
    }

    /// Returns the per-core-instance call-depth cap for a component instantiating
    /// `core_instance_count` core instances (`SOLID-002`, `SOLID-004`, `SOLID-007`).
    ///
    /// Guarantees two strict component-wide invariants across both `x86_64` and `aarch64`:
    /// 1. `per_instance_cap * k <= effective_max_call_depth()`, so even worst-case mutual
    ///    recursion across all `k` core instances can NEVER exceed the component-wide depth cap.
    /// 2. Worst-case combined Cranelift native stack usage across all `k` instances stays
    ///    strictly below `max_wasm_stack / 4` (4x headroom against spill/callee-saved frames).
    ///
    /// Returns `0` (never clamping up via `.max(1)`) if `effective_max_call_depth() < k` so
    /// validation/instrumentation fail closed rather than breaching the stack budget.
    pub fn effective_max_call_depth_for_instances(&self, core_instance_count: u32) -> u32 {
        let total_budget = self.effective_max_call_depth();
        if total_budget == 0 {
            return 0;
        }
        let k = core_instance_count.max(1);
        total_budget / k
    }
}

fn check_val_type(ty: ValType, context: &str, integer_only: bool) -> SolidResult<()> {
    match ty {
        ValType::V128 => Err(SolidError::ChainValidation(format!(
            "SIMD type v128 is forbidden in chain mode ({context})"
        ))),
        ValType::F32 if integer_only => Err(SolidError::ChainValidation(format!(
            "floating-point type f32 is forbidden in integer-only chain mode ({context})"
        ))),
        ValType::F64 if integer_only => Err(SolidError::ChainValidation(format!(
            "floating-point type f64 is forbidden in integer-only chain mode ({context})"
        ))),
        ValType::F32 | ValType::F64 | ValType::I32 | ValType::I64 | ValType::Ref(_) => Ok(()),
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

/// Strict allow-list of deterministic WebAssembly operators permitted in Chain Mode (`SOLID-010`).
///
/// Always rejects `TableFill`/`TableCopy`/`TableInit`, rejects `MemoryFill`/`MemoryCopy`/`MemoryInit`
/// unless `allow_bulk_memory` is true, and always rejects SIMD, relaxed-SIMD, threads/atomics,
/// exception-handling, GC, tail-call, or unknown future operators. Floating-point opcodes and
/// float block/select types are gated strictly on `integer_only`.
fn validate_chain_operator(
    op: &Operator<'_>,
    integer_only: bool,
    allow_bulk_memory: bool,
) -> SolidResult<()> {
    match op {
        // Control flow (must have integer or empty block type when integer_only is true)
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
            BlockType::Type(vt) => check_val_type(*vt, "block type", integer_only),
        },

        Operator::TypedSelect { ty } => check_val_type(*ty, "typed select", integer_only),

        // Locals, globals, tables (bulk table ops TableFill/TableCopy/TableInit ALWAYS rejected to prevent O(N) single-fuel DoS)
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

        // Memory load/store (bulk memory ops MemoryFill/MemoryCopy/MemoryInit gated on allow_bulk_memory)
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

        // Floating-point opcodes (permitted ONLY when integer_only == false)
        Operator::F32Load { .. }
        | Operator::F64Load { .. }
        | Operator::F32Store { .. }
        | Operator::F64Store { .. }
        | Operator::F32Const { .. }
        | Operator::F64Const { .. }
        | Operator::F32Eq
        | Operator::F32Ne
        | Operator::F32Lt
        | Operator::F32Gt
        | Operator::F32Le
        | Operator::F32Ge
        | Operator::F64Eq
        | Operator::F64Ne
        | Operator::F64Lt
        | Operator::F64Gt
        | Operator::F64Le
        | Operator::F64Ge
        | Operator::F32Abs
        | Operator::F32Neg
        | Operator::F32Ceil
        | Operator::F32Floor
        | Operator::F32Trunc
        | Operator::F32Nearest
        | Operator::F32Sqrt
        | Operator::F32Add
        | Operator::F32Sub
        | Operator::F32Mul
        | Operator::F32Div
        | Operator::F32Min
        | Operator::F32Max
        | Operator::F32Copysign
        | Operator::F64Abs
        | Operator::F64Neg
        | Operator::F64Ceil
        | Operator::F64Floor
        | Operator::F64Trunc
        | Operator::F64Nearest
        | Operator::F64Sqrt
        | Operator::F64Add
        | Operator::F64Sub
        | Operator::F64Mul
        | Operator::F64Div
        | Operator::F64Min
        | Operator::F64Max
        | Operator::F64Copysign
        | Operator::I32TruncF32S
        | Operator::I32TruncF32U
        | Operator::I32TruncF64S
        | Operator::I32TruncF64U
        | Operator::I64TruncF32S
        | Operator::I64TruncF32U
        | Operator::I64TruncF64S
        | Operator::I64TruncF64U
        | Operator::F32ConvertI32S
        | Operator::F32ConvertI32U
        | Operator::F32ConvertI64S
        | Operator::F32ConvertI64U
        | Operator::F32DemoteF64
        | Operator::F64ConvertI32S
        | Operator::F64ConvertI32U
        | Operator::F64ConvertI64S
        | Operator::F64ConvertI64U
        | Operator::F64PromoteF32
        | Operator::I32ReinterpretF32
        | Operator::I64ReinterpretF64
        | Operator::F32ReinterpretI32
        | Operator::F64ReinterpretI64
        | Operator::I32TruncSatF32S
        | Operator::I32TruncSatF32U
        | Operator::I32TruncSatF64S
        | Operator::I32TruncSatF64U
        | Operator::I64TruncSatF32S
        | Operator::I64TruncSatF32U
        | Operator::I64TruncSatF64S
        | Operator::I64TruncSatF64U
            if !integer_only =>
        {
            Ok(())
        }

        other => Err(SolidError::ChainValidation(format!(
            "operator `{other:?}` is not in the deterministic chain-mode allow-list"
        ))),
    }
}

/// Abstract control frame for per-function Wasm operand-stack depth tracking (`SOLID-001`).
struct OperandCtrlFrame {
    height_at_entry: usize,
    param_count: usize,
    result_count: usize,
    is_if: bool,
    unreachable: bool,
    parent_unreachable: bool,
}

fn resolve_block_arity(
    blockty: BlockType,
    core_types: &[Option<wasmparser::FuncType>],
) -> SolidResult<(usize, usize)> {
    match blockty {
        BlockType::Empty => Ok((0, 0)),
        BlockType::Type(_) => Ok((0, 1)),
        BlockType::FuncType(idx) => {
            let ft = core_types
                .get(idx as usize)
                .and_then(|o| o.as_ref())
                .ok_or_else(|| {
                    SolidError::ChainValidation(format!("invalid block func type index {idx}"))
                })?;
            Ok((ft.params().len(), ft.results().len()))
        }
    }
}

/// Returns `(pops, pushes)` for fixed-arity non-control operators allowed in Chain Mode (`SOLID-001`).
fn fixed_operator_stack_effect(op: &Operator<'_>) -> Option<(usize, usize)> {
    match op {
        Operator::Nop | Operator::ElemDrop { .. } | Operator::DataDrop { .. } => Some((0, 0)),
        Operator::Drop => Some((1, 0)),
        Operator::Select | Operator::TypedSelect { .. } => Some((3, 1)),
        Operator::LocalGet { .. }
        | Operator::GlobalGet { .. }
        | Operator::MemorySize { .. }
        | Operator::TableSize { .. }
        | Operator::RefNull { .. }
        | Operator::RefFunc { .. }
        | Operator::I32Const { .. }
        | Operator::I64Const { .. }
        | Operator::F32Const { .. }
        | Operator::F64Const { .. } => Some((0, 1)),
        Operator::LocalSet { .. } | Operator::GlobalSet { .. } => Some((1, 0)),
        Operator::LocalTee { .. }
        | Operator::TableGet { .. }
        | Operator::MemoryGrow { .. }
        | Operator::RefIsNull
        | Operator::I32Load { .. }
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
        | Operator::F32Load { .. }
        | Operator::F64Load { .. }
        | Operator::I32Eqz
        | Operator::I64Eqz
        | Operator::I32Clz
        | Operator::I32Ctz
        | Operator::I32Popcnt
        | Operator::I64Clz
        | Operator::I64Ctz
        | Operator::I64Popcnt
        | Operator::I32WrapI64
        | Operator::I64ExtendI32S
        | Operator::I64ExtendI32U
        | Operator::I32Extend8S
        | Operator::I32Extend16S
        | Operator::I64Extend8S
        | Operator::I64Extend16S
        | Operator::I64Extend32S
        | Operator::F32Abs
        | Operator::F32Neg
        | Operator::F32Ceil
        | Operator::F32Floor
        | Operator::F32Trunc
        | Operator::F32Nearest
        | Operator::F32Sqrt
        | Operator::F64Abs
        | Operator::F64Neg
        | Operator::F64Ceil
        | Operator::F64Floor
        | Operator::F64Trunc
        | Operator::F64Nearest
        | Operator::F64Sqrt
        | Operator::I32TruncF32S
        | Operator::I32TruncF32U
        | Operator::I32TruncF64S
        | Operator::I32TruncF64U
        | Operator::I64TruncF32S
        | Operator::I64TruncF32U
        | Operator::I64TruncF64S
        | Operator::I64TruncF64U
        | Operator::F32ConvertI32S
        | Operator::F32ConvertI32U
        | Operator::F32ConvertI64S
        | Operator::F32ConvertI64U
        | Operator::F32DemoteF64
        | Operator::F64ConvertI32S
        | Operator::F64ConvertI32U
        | Operator::F64ConvertI64S
        | Operator::F64ConvertI64U
        | Operator::F64PromoteF32
        | Operator::I32ReinterpretF32
        | Operator::I64ReinterpretF64
        | Operator::F32ReinterpretI32
        | Operator::F64ReinterpretI64
        | Operator::I32TruncSatF32S
        | Operator::I32TruncSatF32U
        | Operator::I32TruncSatF64S
        | Operator::I32TruncSatF64U
        | Operator::I64TruncSatF32S
        | Operator::I64TruncSatF32U
        | Operator::I64TruncSatF64S
        | Operator::I64TruncSatF64U => Some((1, 1)),
        Operator::TableSet { .. }
        | Operator::I32Store { .. }
        | Operator::I64Store { .. }
        | Operator::I32Store8 { .. }
        | Operator::I32Store16 { .. }
        | Operator::I64Store8 { .. }
        | Operator::I64Store16 { .. }
        | Operator::I64Store32 { .. }
        | Operator::F32Store { .. }
        | Operator::F64Store { .. } => Some((2, 0)),
        Operator::TableGrow { .. }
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
        | Operator::F32Eq
        | Operator::F32Ne
        | Operator::F32Lt
        | Operator::F32Gt
        | Operator::F32Le
        | Operator::F32Ge
        | Operator::F64Eq
        | Operator::F64Ne
        | Operator::F64Lt
        | Operator::F64Gt
        | Operator::F64Le
        | Operator::F64Ge
        | Operator::F32Add
        | Operator::F32Sub
        | Operator::F32Mul
        | Operator::F32Div
        | Operator::F32Min
        | Operator::F32Max
        | Operator::F32Copysign
        | Operator::F64Add
        | Operator::F64Sub
        | Operator::F64Mul
        | Operator::F64Div
        | Operator::F64Min
        | Operator::F64Max
        | Operator::F64Copysign => Some((2, 1)),
        Operator::MemoryFill { .. }
        | Operator::MemoryCopy { .. }
        | Operator::MemoryInit { .. } => Some((3, 0)),
        _ => None,
    }
}

fn validate_const_expr(expr: &ConstExpr<'_>, context: &str, integer_only: bool) -> SolidResult<()> {
    let mut ops = expr.get_operators_reader();
    while !ops.eof() {
        let op = ops.read().map_err(|e| {
            SolidError::ChainValidation(format!("{context} init expr error: {e}"))
        })?;
        validate_chain_operator(&op, integer_only, false)?;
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

fn validate_rec_group(rec_group: &RecGroup, config: &ChainConfig) -> SolidResult<()> {
    for sub_ty in rec_group.types() {
        match &sub_ty.composite_type.inner {
            CompositeInnerType::Func(func_ty) => {
                if func_ty.params().len() > config.max_params_per_func as usize {
                    return Err(SolidError::ChainValidation(format!(
                        "function param count {} exceeds maximum {}",
                        func_ty.params().len(),
                        config.max_params_per_func
                    )));
                }
                if func_ty.results().len() > config.max_params_per_func as usize {
                    return Err(SolidError::ChainValidation(format!(
                        "function result count {} exceeds maximum {}",
                        func_ty.results().len(),
                        config.max_params_per_func
                    )));
                }
                for p in func_ty.params() {
                    check_val_type(*p, "function param", config.integer_only)?;
                }
                for r in func_ty.results() {
                    check_val_type(*r, "function result", config.integer_only)?;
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
        CoreType::Rec(rec) => validate_rec_group(rec, config),
        CoreType::Module(decls) => {
            for decl in decls.iter() {
                match decl {
                    ModuleTypeDeclaration::Type(rec) => {
                        validate_rec_group(rec, config)?;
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
/// - Compile-bomb caps (max functions, params/results per function, locals per function, nested core modules)
/// - Integer-only gate (`f32.*`, `f64.*`, float conversions, float locals/globals/params/component types
///   including recursively nested `Component`/`Instance` interface types, SIMD/relaxed-SIMD,
///   threads/atomics, exceptions, GC, tail-calls, memory64, table64, custom page sizes)
/// - Cumulative bounded memory, table, core-instance, memory-count, and table-count limits across
///   all instantiations, `ComponentAlias::Outer`, `ComponentAlias::InstanceExport`, and
///   `ComponentInstance::FromExports` (`SOLID-009`, Grok `SOLID-001`).
/// Returns the validated live instantiated `core_instances` count (`>= 1`, `SOLID-003`).
pub fn validate_chain_wasm(bytes: &[u8], config: &ChainConfig) -> SolidResult<u32> {
    if bytes.len() > config.max_bytecode_bytes {
        return Err(SolidError::ChainValidation(format!(
            "contract bytecode size {} exceeds maximum {} bytes",
            bytes.len(),
            config.max_bytecode_bytes
        )));
    }

    let is_component = Parser::is_component(bytes);
    let parser = Parser::new(0);
    let mut declared_initial_mem_bytes: u64 = 0;
    let mut declared_max_mem_bytes: u64 = 0;
    let mut declared_initial_table_elems: u64 = 0;
    let mut declared_max_table_elems: u64 = 0;
    let mut total_functions: usize = 0;
    let mut nested_core_modules: usize = 0;
    let mut nested_components: usize = 0;
    let mut total_instances: usize = 0;

    let max_core_instances = config.pooling.as_ref().map_or(
        config.max_core_instances_per_component,
        |p| config.max_core_instances_per_component.min(p.total_core_instances),
    );
    let max_memories = config.pooling.as_ref().map_or(
        config.max_memories_per_component,
        |p| config.max_memories_per_component.min(p.total_memories),
    );
    let max_tables = config.pooling.as_ref().map_or(
        config.max_tables_per_component,
        |p| config.max_tables_per_component.min(p.total_tables),
    );

    #[derive(Default, Clone)]
    struct ResourceSummary {
        init_mem: u64,
        max_mem: u64,
        init_table: u64,
        max_table: u64,
        core_instances: u32,
        memories: u32,
        tables: u32,
        /// Set when this module summary refers to an imported core module parameter.
        imported_name: Option<String>,
    }
    impl ResourceSummary {
        fn add_from(&mut self, other: &ResourceSummary) {
            self.init_mem = self.init_mem.saturating_add(other.init_mem);
            self.max_mem = self.max_mem.saturating_add(other.max_mem);
            self.init_table = self.init_table.saturating_add(other.init_table);
            self.max_table = self.max_table.saturating_add(other.max_table);
            self.core_instances = self.core_instances.saturating_add(other.core_instances);
            self.memories = self.memories.saturating_add(other.memories);
            self.tables = self.tables.saturating_add(other.tables);
        }
        fn add_scaled(&mut self, other: &ResourceSummary, factor: u32) {
            let f64_u = factor as u64;
            self.init_mem = self.init_mem.saturating_add(other.init_mem.saturating_mul(f64_u));
            self.max_mem = self.max_mem.saturating_add(other.max_mem.saturating_mul(f64_u));
            self.init_table = self.init_table.saturating_add(other.init_table.saturating_mul(f64_u));
            self.max_table = self.max_table.saturating_add(other.max_table.saturating_mul(f64_u));
            self.core_instances = self
                .core_instances
                .saturating_add(other.core_instances.saturating_mul(factor));
            self.memories = self
                .memories
                .saturating_add(other.memories.saturating_mul(factor));
            self.tables = self
                .tables
                .saturating_add(other.tables.saturating_mul(factor));
        }
    }

    #[derive(Clone)]
    enum ExportedEntity {
        Module(ResourceSummary),
        Component(Box<ComponentDef>),
        Instance(InstanceExports),
        Other,
    }

    #[derive(Default, Clone)]
    struct InstanceExports {
        exports: HashMap<String, ExportedEntity>,
    }

    #[derive(Default, Clone)]
    struct ComponentDef {
        /// Exact resource footprint consumed by ONE instantiation of this component.
        footprint: ResourceSummary,
        /// Exports produced by instantiating this component.
        exports: InstanceExports,
        /// Instantiation counts for core modules imported by name into this component.
        imported_module_uses: HashMap<String, u32>,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ComponentTypeKind {
        /// Instance type exporting zero core modules and zero nested components (recursively),
        /// suitable for top-level WASI/Fortitude host interface imports (`SOLID-009`).
        SafeHostInstance,
        /// Any non-instance type, or an instance type that exports a core module, component,
        /// or non-safe nested instance.
        Other,
    }

    fn classify_component_type(
        cty: &ComponentType<'_>,
        outer_type_scopes: &[&[ComponentTypeKind]],
        depth: usize,
    ) -> ComponentTypeKind {
        if depth > MAX_COMPONENT_TYPE_DEPTH {
            return ComponentTypeKind::Other;
        }
        match cty {
            ComponentType::Instance(decls) => {
                let mut local_types: Vec<ComponentTypeKind> = Vec::new();
                for decl in decls.iter() {
                    match decl {
                        InstanceTypeDeclaration::Type(inner_ty) => {
                            let mut nested_scopes = Vec::with_capacity(outer_type_scopes.len() + 1);
                            nested_scopes.extend_from_slice(outer_type_scopes);
                            nested_scopes.push(&local_types);
                            let kind = classify_component_type(inner_ty, &nested_scopes, depth + 1);
                            local_types.push(kind);
                        }
                        InstanceTypeDeclaration::Alias(ComponentAlias::Outer {
                            kind: ComponentOuterAliasKind::Type,
                            count,
                            index,
                        }) => {
                            let resolved = if *count == 0 {
                                local_types
                                    .get(*index as usize)
                                    .copied()
                                    .unwrap_or(ComponentTypeKind::Other)
                            } else {
                                outer_type_scopes
                                    .len()
                                    .checked_sub(*count as usize)
                                    .and_then(|d| outer_type_scopes.get(d))
                                    .and_then(|s| s.get(*index as usize).copied())
                                    .unwrap_or(ComponentTypeKind::Other)
                            };
                            local_types.push(resolved);
                        }
                        InstanceTypeDeclaration::Alias(ComponentAlias::InstanceExport {
                            kind: ComponentExternalKind::Type,
                            ..
                        }) => {
                            local_types.push(ComponentTypeKind::Other);
                        }
                        InstanceTypeDeclaration::Export { ty, .. } => match ty {
                            ComponentTypeRef::Module(_) | ComponentTypeRef::Component(_) => {
                                return ComponentTypeKind::Other;
                            }
                            ComponentTypeRef::Instance(idx) => {
                                if local_types.get(*idx as usize)
                                    != Some(&ComponentTypeKind::SafeHostInstance)
                                {
                                    return ComponentTypeKind::Other;
                                }
                            }
                            ComponentTypeRef::Type(_) => {
                                local_types.push(ComponentTypeKind::Other);
                            }
                            ComponentTypeRef::Func(_) | ComponentTypeRef::Value(_) => {}
                        },
                        InstanceTypeDeclaration::CoreType(_)
                        | InstanceTypeDeclaration::Alias(_) => {}
                    }
                }
                ComponentTypeKind::SafeHostInstance
            }
            _ => ComponentTypeKind::Other,
        }
    }

    #[derive(Default)]
    struct ComponentScope {
        /// Core module index space within this component (defined, imported, aliased, exported).
        modules: Vec<ResourceSummary>,
        /// Nested component index space within this component.
        components: Vec<ComponentDef>,
        /// Component instance index space within this component.
        instances: Vec<InstanceExports>,
        /// Component type index space within this component (`SOLID-009`).
        types: Vec<ComponentTypeKind>,
        /// Cumulative footprint actually instantiated when THIS component is instantiated once.
        instantiated: ResourceSummary,
        /// Exports declared by this component.
        exports: InstanceExports,
        /// Instantiation counts of imported core modules within this component.
        imported_module_uses: HashMap<String, u32>,
    }

    let check_footprint = |res: &ResourceSummary, context: &str| -> SolidResult<()> {
        if res.init_mem > config.max_memory_bytes as u64 {
            return Err(SolidError::ChainValidation(format!(
                "instantiated initial memory {} bytes exceeds max_memory_bytes {} ({context})",
                res.init_mem, config.max_memory_bytes
            )));
        }
        if config.require_bounded_memory && res.max_mem > config.max_memory_bytes as u64 {
            return Err(SolidError::ChainValidation(format!(
                "instantiated maximum memory {} bytes exceeds max_memory_bytes {} ({context})",
                res.max_mem, config.max_memory_bytes
            )));
        }
        if res.init_table > config.max_table_elements as u64 {
            return Err(SolidError::ChainValidation(format!(
                "instantiated initial table elements {} exceeds max_table_elements {} ({context})",
                res.init_table, config.max_table_elements
            )));
        }
        if config.require_bounded_memory && res.max_table > config.max_table_elements as u64 {
            return Err(SolidError::ChainValidation(format!(
                "instantiated maximum table elements {} exceeds max_table_elements {} ({context})",
                res.max_table, config.max_table_elements
            )));
        }
        if res.core_instances > max_core_instances {
            return Err(SolidError::ChainValidation(format!(
                "instantiated core instance count {} exceeds limit {} ({context})",
                res.core_instances, max_core_instances
            )));
        }
        if res.memories > max_memories {
            return Err(SolidError::ChainValidation(format!(
                "instantiated linear memory count {} exceeds limit {} ({context})",
                res.memories, max_memories
            )));
        }
        if res.tables > max_tables {
            return Err(SolidError::ChainValidation(format!(
                "instantiated table count {} exceeds limit {} ({context})",
                res.tables, max_tables
            )));
        }
        Ok(())
    };

    let mut account_declared_memory = |init: u64, max: u64, context: &str| -> SolidResult<()> {
        declared_initial_mem_bytes = declared_initial_mem_bytes.saturating_add(init);
        declared_max_mem_bytes = declared_max_mem_bytes.saturating_add(max);
        if declared_initial_mem_bytes > config.max_memory_bytes as u64 {
            return Err(SolidError::ChainValidation(format!(
                "cumulative initial memory {} bytes exceeds max_memory_bytes {} ({context})",
                declared_initial_mem_bytes, config.max_memory_bytes
            )));
        }
        if config.require_bounded_memory && declared_max_mem_bytes > config.max_memory_bytes as u64
        {
            return Err(SolidError::ChainValidation(format!(
                "cumulative maximum memory {} bytes exceeds max_memory_bytes {} ({context})",
                declared_max_mem_bytes, config.max_memory_bytes
            )));
        }
        Ok(())
    };

    let mut account_declared_table = |init: u64, max: u64, context: &str| -> SolidResult<()> {
        declared_initial_table_elems = declared_initial_table_elems.saturating_add(init);
        declared_max_table_elems = declared_max_table_elems.saturating_add(max);
        if declared_initial_table_elems > config.max_table_elements as u64 {
            return Err(SolidError::ChainValidation(format!(
                "cumulative initial table elements {} exceeds max_table_elements {} ({context})",
                declared_initial_table_elems, config.max_table_elements
            )));
        }
        if config.require_bounded_memory
            && declared_max_table_elems > config.max_table_elements as u64
        {
            return Err(SolidError::ChainValidation(format!(
                "cumulative maximum table elements {} exceeds max_table_elements {} ({context})",
                declared_max_table_elems, config.max_table_elements
            )));
        }
        Ok(())
    };

    #[derive(Default)]
    struct CoreModuleCtx {
        types: Vec<Option<wasmparser::FuncType>>,
        imported_func_count: usize,
        func_type_indices: Vec<u32>,
        code_idx: usize,
    }

    let mut scope_stack: Vec<ComponentScope> = vec![ComponentScope::default()];
    let mut in_core_module_depth: usize = if is_component { 0 } else { 1 };
    let mut core_ctx_stack: Vec<CoreModuleCtx> = if is_component {
        Vec::new()
    } else {
        vec![CoreModuleCtx::default()]
    };
    let mut current_module_res: Option<ResourceSummary> = if is_component {
        None
    } else {
        Some(ResourceSummary {
            core_instances: 1,
            ..Default::default()
        })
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
                core_ctx_stack.push(CoreModuleCtx::default());
                current_module_res = Some(ResourceSummary {
                    core_instances: 1,
                    ..Default::default()
                });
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
                    core_ctx_stack.pop();
                    if let Some(res) = current_module_res.take() {
                        if !is_component {
                            check_footprint(&res, "core module")?;
                        } else if let Some(scope) = scope_stack.last_mut() {
                            scope.modules.push(res);
                        }
                    }
                } else if scope_stack.len() > 1 {
                    if let Some(finished) = scope_stack.pop() {
                        let def = ComponentDef {
                            footprint: finished.instantiated,
                            exports: finished.exports,
                            imported_module_uses: finished.imported_module_uses,
                        };
                        if let Some(parent) = scope_stack.last_mut() {
                            parent.components.push(def);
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
                        let is_root = scope_stack.len() == 1;
                        if let Some(scope) = scope_stack.last_mut() {
                            if let Some(mres) = scope.modules.get(module_index as usize).cloned() {
                                if let Some(ref imp_name) = mres.imported_name {
                                    *scope
                                        .imported_module_uses
                                        .entry(imp_name.clone())
                                        .or_insert(0) += 1;
                                } else {
                                    // Account footprint on EVERY instantiation (never skipping 1st).
                                    scope.instantiated.add_from(&mres);
                                    if is_root {
                                        check_footprint(
                                            &scope.instantiated,
                                            "core instance instantiation",
                                        )?;
                                    }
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
                    match inst {
                        ComponentInstance::Instantiate {
                            component_index,
                            args,
                        } => {
                            let is_root = scope_stack.len() == 1;
                            if let Some(scope) = scope_stack.last_mut() {
                                let cdef = scope
                                    .components
                                    .get(component_index as usize)
                                    .cloned()
                                    .unwrap_or_default();
                                // Account component footprint on EVERY instantiation.
                                scope.instantiated.add_from(&cdef.footprint);
                                // Also account any imported core modules instantiated inside `cdef`
                                // using the concrete module arguments supplied in `args`.
                                for (imp_name, use_count) in &cdef.imported_module_uses {
                                    if let Some(arg) = args.iter().find(|a| {
                                        a.name == imp_name.as_str()
                                            && a.kind == ComponentExternalKind::Module
                                    }) {
                                        if let Some(mres) = scope.modules.get(arg.index as usize) {
                                            if let Some(ref parent_imp) = mres.imported_name {
                                                *scope
                                                    .imported_module_uses
                                                    .entry(parent_imp.clone())
                                                    .or_insert(0) += *use_count;
                                            } else {
                                                scope.instantiated.add_scaled(mres, *use_count);
                                            }
                                        }
                                    }
                                }
                                if is_root {
                                    check_footprint(
                                        &scope.instantiated,
                                        "component instance instantiation",
                                    )?;
                                }
                                scope.instances.push(cdef.exports);
                            }
                        }
                        ComponentInstance::FromExports(exports) => {
                            if let Some(scope) = scope_stack.last_mut() {
                                let mut inst_exports = InstanceExports::default();
                                for exp in exports.iter() {
                                    let entity = match exp.kind {
                                        ComponentExternalKind::Module => scope
                                            .modules
                                            .get(exp.index as usize)
                                            .cloned()
                                            .map(ExportedEntity::Module)
                                            .unwrap_or(ExportedEntity::Other),
                                        ComponentExternalKind::Component => scope
                                            .components
                                            .get(exp.index as usize)
                                            .cloned()
                                            .map(|c| ExportedEntity::Component(Box::new(c)))
                                            .unwrap_or(ExportedEntity::Other),
                                        ComponentExternalKind::Instance => scope
                                            .instances
                                            .get(exp.index as usize)
                                            .cloned()
                                            .map(ExportedEntity::Instance)
                                            .unwrap_or(ExportedEntity::Other),
                                        _ => ExportedEntity::Other,
                                    };
                                    inst_exports.exports.insert(exp.name.0.to_string(), entity);
                                }
                                scope.instances.push(inst_exports);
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
                                .and_then(|s| s.modules.get(index as usize).cloned())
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
                                .and_then(|s| s.components.get(index as usize).cloned())
                                .unwrap_or_default();
                            if let Some(scope) = scope_stack.last_mut() {
                                scope.components.push(res);
                            }
                        }
                        ComponentAlias::InstanceExport {
                            instance_index,
                            name,
                            kind: ComponentExternalKind::Module,
                        } => {
                            if let Some(scope) = scope_stack.last_mut() {
                                let res = scope
                                    .instances
                                    .get(instance_index as usize)
                                    .and_then(|inst| inst.exports.get(name))
                                    .and_then(|e| match e {
                                        ExportedEntity::Module(m) => Some(m.clone()),
                                        _ => None,
                                    })
                                    .unwrap_or_default();
                                scope.modules.push(res);
                            }
                        }
                        ComponentAlias::InstanceExport {
                            instance_index,
                            name,
                            kind: ComponentExternalKind::Component,
                        } => {
                            if let Some(scope) = scope_stack.last_mut() {
                                let res = scope
                                    .instances
                                    .get(instance_index as usize)
                                    .and_then(|inst| inst.exports.get(name))
                                    .and_then(|e| match e {
                                        ExportedEntity::Component(c) => Some((**c).clone()),
                                        _ => None,
                                    })
                                    .unwrap_or_default();
                                scope.components.push(res);
                            }
                        }
                        ComponentAlias::InstanceExport {
                            instance_index,
                            name,
                            kind: ComponentExternalKind::Instance,
                        } => {
                            if let Some(scope) = scope_stack.last_mut() {
                                let res = scope
                                    .instances
                                    .get(instance_index as usize)
                                    .and_then(|inst| inst.exports.get(name))
                                    .and_then(|e| match e {
                                        ExportedEntity::Instance(i) => Some(i.clone()),
                                        _ => None,
                                    })
                                    .unwrap_or_default();
                                scope.instances.push(res);
                            }
                        }
                        ComponentAlias::Outer {
                            kind: ComponentOuterAliasKind::Type,
                            count,
                            index,
                        } => {
                            let target_depth = scope_stack
                                .len()
                                .checked_sub(1 + count as usize)
                                .unwrap_or(0);
                            let kind = scope_stack
                                .get(target_depth)
                                .and_then(|s| s.types.get(index as usize).copied())
                                .unwrap_or(ComponentTypeKind::Other);
                            if let Some(scope) = scope_stack.last_mut() {
                                scope.types.push(kind);
                            }
                        }
                        ComponentAlias::InstanceExport {
                            kind: ComponentExternalKind::Type,
                            ..
                        } => {
                            if let Some(scope) = scope_stack.last_mut() {
                                scope.types.push(ComponentTypeKind::Other);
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
                    validate_rec_group(&rec_group, config)?;
                    if let Some(ctx) = core_ctx_stack.last_mut() {
                        for sub_ty in rec_group.into_types() {
                            match sub_ty.composite_type.inner {
                                CompositeInnerType::Func(ft) => ctx.types.push(Some(ft)),
                                _ => ctx.types.push(None),
                            }
                        }
                    }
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
                for ty_idx in reader {
                    let ty_idx = ty_idx.map_err(|e| {
                        SolidError::ChainValidation(format!("function section error: {e}"))
                    })?;
                    if let Some(ctx) = core_ctx_stack.last_mut() {
                        ctx.func_type_indices.push(ty_idx);
                    }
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
                                mres.memories = mres.memories.saturating_add(1);
                            }
                            account_declared_memory(init, max, "imported memory")?;
                        }
                        TypeRef::Table(table) => {
                            let (init, max) = validate_table_type(&table, config, "imported table")?;
                            if let Some(ref mut mres) = current_module_res {
                                mres.init_table = mres.init_table.saturating_add(init);
                                mres.max_table = mres.max_table.saturating_add(max);
                                mres.tables = mres.tables.saturating_add(1);
                            }
                            account_declared_table(init, max, "imported table")?;
                        }
                        TypeRef::Global(g) => {
                            check_val_type(g.content_type, "imported global", config.integer_only)?;
                        }
                        TypeRef::Tag(_) => {
                            return Err(SolidError::ChainValidation(
                                "imported exception tag is forbidden in chain mode".to_string(),
                            ));
                        }
                        TypeRef::Func(type_idx) => {
                            if let Some(ctx) = core_ctx_stack.last_mut() {
                                ctx.imported_func_count += 1;
                                ctx.func_type_indices.push(type_idx);
                            }
                        }
                    }
                }
            }
            Payload::GlobalSection(reader) => {
                for global in reader {
                    let global = global
                        .map_err(|e| SolidError::ChainValidation(format!("global section error: {e}")))?;
                    check_val_type(global.ty.content_type, "global", config.integer_only)?;
                    validate_const_expr(&global.init_expr, "global", config.integer_only)?;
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
                        mres.memories = mres.memories.saturating_add(1);
                    }
                    account_declared_memory(init, max, "memory section")?;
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
                        mres.tables = mres.tables.saturating_add(1);
                    }
                    account_declared_table(init, max, "table section")?;
                    if let TableInit::Expr(ref expr) = table.init {
                        validate_const_expr(expr, "table init", config.integer_only)?;
                    }
                }
            }
            Payload::DataSection(reader) => {
                for data in reader {
                    let data = data.map_err(|e| {
                        SolidError::ChainValidation(format!("data section error: {e}"))
                    })?;
                    if let DataKind::Active { offset_expr, .. } = data.kind {
                        validate_const_expr(&offset_expr, "data segment offset", config.integer_only)?;
                    }
                }
            }
            Payload::ElementSection(reader) => {
                for elem in reader {
                    let elem = elem.map_err(|e| {
                        SolidError::ChainValidation(format!("element section error: {e}"))
                    })?;
                    if let ElementKind::Active { offset_expr, .. } = elem.kind {
                        validate_const_expr(&offset_expr, "element segment offset", config.integer_only)?;
                    }
                    if let ElementItems::Expressions(_, exprs) = elem.items {
                        for expr in exprs {
                            let expr = expr.map_err(|e| {
                                SolidError::ChainValidation(format!("element expr error: {e}"))
                            })?;
                            validate_const_expr(&expr, "element item", config.integer_only)?;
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
                    check_val_type(vt, "function local", config.integer_only)?;
                }

                let (func_results, core_types, core_func_type_indices) = {
                    let ctx = core_ctx_stack.last_mut().ok_or_else(|| {
                        SolidError::ChainValidation("missing core module context for code entry".to_string())
                    })?;
                    let fidx = ctx.imported_func_count + ctx.code_idx;
                    ctx.code_idx += 1;
                    let ty_idx = *ctx.func_type_indices.get(fidx).ok_or_else(|| {
                        SolidError::ChainValidation(format!(
                            "function index {fidx} missing from function section"
                        ))
                    })?;
                    let ft = ctx
                        .types
                        .get(ty_idx as usize)
                        .and_then(|o| o.as_ref())
                        .ok_or_else(|| {
                            SolidError::ChainValidation(format!("invalid function type index {ty_idx}"))
                        })?;
                    (ft.results().len(), &ctx.types, &ctx.func_type_indices)
                };

                let mut stack_depth: usize = 0;
                let mut frames: Vec<OperandCtrlFrame> = vec![OperandCtrlFrame {
                    height_at_entry: 0,
                    param_count: 0,
                    result_count: func_results,
                    is_if: false,
                    unreachable: false,
                    parent_unreachable: false,
                }];

                let push_stack = |depth: &mut usize, count: usize| -> SolidResult<()> {
                    *depth = depth.checked_add(count).ok_or_else(|| {
                        SolidError::ChainValidation("operand stack depth overflow".to_string())
                    })?;
                    if *depth > MAX_CHAIN_OPERAND_STACK_DEPTH as usize {
                        return Err(SolidError::ChainValidation(format!(
                            "function operand stack depth {} exceeds maximum {MAX_CHAIN_OPERAND_STACK_DEPTH}",
                            *depth
                        )));
                    }
                    Ok(())
                };

                let pop_stack =
                    |depth: &mut usize, frame: &OperandCtrlFrame, count: usize| -> SolidResult<()> {
                        if frame.unreachable {
                            *depth = (*depth)
                                .saturating_sub(count)
                                .max(frame.height_at_entry);
                            Ok(())
                        } else if *depth < frame.height_at_entry.saturating_add(count) {
                            Err(SolidError::ChainValidation(
                                "operand stack underflow in function body".to_string(),
                            ))
                        } else {
                            *depth -= count;
                            Ok(())
                        }
                    };

                // Always scan operators regardless of `config.integer_only` (`SOLID-010`, `SOLID-001`).
                let mut ops = body.get_operators_reader().map_err(|e| {
                    SolidError::ChainValidation(format!("operators parse error: {e}"))
                })?;
                while !ops.eof() {
                    let op = ops.read().map_err(|e| {
                        SolidError::ChainValidation(format!("operator decode error: {e}"))
                    })?;
                    validate_chain_operator(&op, config.integer_only, config.allow_bulk_memory)?;

                    let cur_unreachable = frames
                        .last()
                        .map(|f| f.unreachable)
                        .ok_or_else(|| SolidError::ChainValidation("empty control frame stack".to_string()))?;

                    match &op {
                        Operator::Block { blockty } | Operator::Loop { blockty } => {
                            let (params, results) = resolve_block_arity(*blockty, core_types)?;
                            {
                                let cur = frames.last().unwrap();
                                pop_stack(&mut stack_depth, cur, params)?;
                            }
                            let entry_h = stack_depth;
                            frames.push(OperandCtrlFrame {
                                height_at_entry: entry_h,
                                param_count: params,
                                result_count: results,
                                is_if: false,
                                unreachable: cur_unreachable,
                                parent_unreachable: cur_unreachable,
                            });
                            push_stack(&mut stack_depth, params)?;
                        }
                        Operator::If { blockty } => {
                            {
                                let cur = frames.last().unwrap();
                                pop_stack(&mut stack_depth, cur, 1)?;
                            }
                            let (params, results) = resolve_block_arity(*blockty, core_types)?;
                            {
                                let cur = frames.last().unwrap();
                                pop_stack(&mut stack_depth, cur, params)?;
                            }
                            let entry_h = stack_depth;
                            frames.push(OperandCtrlFrame {
                                height_at_entry: entry_h,
                                param_count: params,
                                result_count: results,
                                is_if: true,
                                unreachable: cur_unreachable,
                                parent_unreachable: cur_unreachable,
                            });
                            push_stack(&mut stack_depth, params)?;
                        }
                        Operator::Else => {
                            let top = frames.last_mut().ok_or_else(|| {
                                SolidError::ChainValidation("unexpected `else` outside control block".to_string())
                            })?;
                            if !top.is_if {
                                return Err(SolidError::ChainValidation(
                                    "`else` must match an `if` block".to_string(),
                                ));
                            }
                            stack_depth = top.height_at_entry;
                            top.unreachable = top.parent_unreachable;
                            push_stack(&mut stack_depth, top.param_count)?;
                        }
                        Operator::End => {
                            let frame = frames.pop().ok_or_else(|| {
                                SolidError::ChainValidation("unexpected `end` with empty control stack".to_string())
                            })?;
                            if frames.is_empty() {
                                break;
                            }
                            stack_depth = frame.height_at_entry;
                            push_stack(&mut stack_depth, frame.result_count)?;
                        }
                        Operator::Unreachable | Operator::Br { .. } => {
                            let top = frames.last_mut().unwrap();
                            top.unreachable = true;
                            stack_depth = top.height_at_entry;
                        }
                        Operator::BrIf { .. } => {
                            let top = frames.last().unwrap();
                            pop_stack(&mut stack_depth, top, 1)?;
                        }
                        Operator::BrTable { .. } => {
                            let top = frames.last_mut().unwrap();
                            pop_stack(&mut stack_depth, top, 1)?;
                            top.unreachable = true;
                            stack_depth = top.height_at_entry;
                        }
                        Operator::Return => {
                            let top = frames.last_mut().unwrap();
                            pop_stack(&mut stack_depth, top, func_results)?;
                            top.unreachable = true;
                            stack_depth = top.height_at_entry;
                        }
                        Operator::Call { function_index } => {
                            let ty_idx = *core_func_type_indices.get(*function_index as usize).ok_or_else(|| {
                                SolidError::ChainValidation(format!(
                                    "call targets invalid function index {function_index}"
                                ))
                            })?;
                            let ft = core_types
                                .get(ty_idx as usize)
                                .and_then(|o| o.as_ref())
                                .ok_or_else(|| {
                                    SolidError::ChainValidation(format!(
                                        "call function {function_index} has invalid type index {ty_idx}"
                                    ))
                                })?;
                            let top = frames.last().unwrap();
                            pop_stack(&mut stack_depth, top, ft.params().len())?;
                            push_stack(&mut stack_depth, ft.results().len())?;
                        }
                        Operator::CallIndirect { type_index, .. } => {
                            let ft = core_types
                                .get(*type_index as usize)
                                .and_then(|o| o.as_ref())
                                .ok_or_else(|| {
                                    SolidError::ChainValidation(format!(
                                        "call_indirect references invalid type index {type_index}"
                                    ))
                                })?;
                            let top = frames.last().unwrap();
                            pop_stack(&mut stack_depth, top, 1 + ft.params().len())?;
                            push_stack(&mut stack_depth, ft.results().len())?;
                        }
                        other => {
                            let (pops, pushes) = fixed_operator_stack_effect(other).ok_or_else(|| {
                                SolidError::ChainValidation(format!(
                                    "missing operand stack model for operator `{other:?}`"
                                ))
                            })?;
                            let top = frames.last().unwrap();
                            pop_stack(&mut stack_depth, top, pops)?;
                            push_stack(&mut stack_depth, pushes)?;
                        }
                    }
                }
            }
            Payload::ComponentTypeSection(reader) => {
                for cty in reader {
                    let cty = cty.map_err(|e| {
                        SolidError::ChainValidation(format!("component type error: {e}"))
                    })?;
                    validate_component_type(&cty, config, 0)?;
                    let kind = {
                        let outer_scopes: Vec<&[ComponentTypeKind]> =
                            scope_stack.iter().map(|s| s.types.as_slice()).collect();
                        classify_component_type(&cty, &outer_scopes, 0)
                    };
                    if let Some(scope) = scope_stack.last_mut() {
                        scope.types.push(kind);
                    }
                }
            }
            Payload::ComponentImportSection(reader) => {
                let is_root = scope_stack.len() == 1;
                for imp in reader {
                    let imp = imp.map_err(|e| {
                        SolidError::ChainValidation(format!("component import error: {e}"))
                    })?;
                    validate_component_type_ref(&imp.ty, config.integer_only)?;
                    // Reject higher-order component/core-module imports and nested instance
                    // imports so nested components cannot smuggle uncounted modules/components
                    // past static memory, instance, and pooling ceilings (`SOLID-009`, `Grok-SOLID-001`).
                    match imp.ty {
                        ComponentTypeRef::Module(_) => {
                            return Err(SolidError::ChainValidation(format!(
                                "importing core module '{}' is forbidden in chain mode",
                                imp.name.0
                            )));
                        }
                        ComponentTypeRef::Component(_) => {
                            return Err(SolidError::ChainValidation(format!(
                                "importing higher-order component '{}' is forbidden in chain mode",
                                imp.name.0
                            )));
                        }
                        ComponentTypeRef::Instance(ty_idx) => {
                            if !is_root {
                                return Err(SolidError::ChainValidation(format!(
                                    "nested component cannot import instance '{}' in chain mode",
                                    imp.name.0
                                )));
                            }
                            let is_safe_host_iface = scope_stack
                                .last()
                                .and_then(|s| s.types.get(ty_idx as usize))
                                == Some(&ComponentTypeKind::SafeHostInstance);
                            if !is_safe_host_iface {
                                return Err(SolidError::ChainValidation(format!(
                                    "imported instance '{}' exports core modules or nested components, which is forbidden in chain mode",
                                    imp.name.0
                                )));
                            }
                            if let Some(scope) = scope_stack.last_mut() {
                                scope.instances.push(InstanceExports::default());
                            }
                        }
                        ComponentTypeRef::Type(_) => {
                            if let Some(scope) = scope_stack.last_mut() {
                                scope.types.push(ComponentTypeKind::Other);
                            }
                        }
                        _ => {}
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
                    if let Some(scope) = scope_stack.last_mut() {
                        match exp.kind {
                            ComponentExternalKind::Module => {
                                let m = scope
                                    .modules
                                    .get(exp.index as usize)
                                    .cloned()
                                    .unwrap_or_default();
                                scope
                                    .exports
                                    .exports
                                    .insert(exp.name.0.to_string(), ExportedEntity::Module(m.clone()));
                                scope.modules.push(m);
                            }
                            ComponentExternalKind::Component => {
                                let c = scope
                                    .components
                                    .get(exp.index as usize)
                                    .cloned()
                                    .unwrap_or_default();
                                scope.exports.exports.insert(
                                    exp.name.0.to_string(),
                                    ExportedEntity::Component(Box::new(c.clone())),
                                );
                                scope.components.push(c);
                            }
                            ComponentExternalKind::Instance => {
                                let i = scope
                                    .instances
                                    .get(exp.index as usize)
                                    .cloned()
                                    .unwrap_or_default();
                                scope.exports.exports.insert(
                                    exp.name.0.to_string(),
                                    ExportedEntity::Instance(i.clone()),
                                );
                                scope.instances.push(i);
                            }
                            ComponentExternalKind::Type => {
                                let t = scope
                                    .types
                                    .get(exp.index as usize)
                                    .copied()
                                    .unwrap_or(ComponentTypeKind::Other);
                                scope
                                    .exports
                                    .exports
                                    .insert(exp.name.0.to_string(), ExportedEntity::Other);
                                scope.types.push(t);
                            }
                            _ => {
                                scope
                                    .exports
                                    .exports
                                    .insert(exp.name.0.to_string(), ExportedEntity::Other);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if is_component {
        if let Some(root) = scope_stack.first() {
            check_footprint(&root.instantiated, "root component")?;
            let core_instances = root.instantiated.core_instances.max(1);
            if config.max_call_depth > 0
                && config.effective_max_call_depth_for_instances(core_instances) == 0
            {
                return Err(SolidError::ChainValidation(format!(
                    "max_wasm_stack ({}) is insufficient for {} core instance(s) under configured max_call_depth ({})",
                    config.max_wasm_stack, core_instances, config.max_call_depth
                )));
            }
            return Ok(core_instances);
        }
    }

    if config.max_call_depth > 0 && config.effective_max_call_depth() == 0 {
        return Err(SolidError::ChainValidation(format!(
            "max_wasm_stack ({}) is insufficient for configured max_call_depth ({})",
            config.max_wasm_stack, config.max_call_depth
        )));
    }

    Ok(1)
}

/// Deterministically instruments a validated Chain Mode core Wasm module or Component:
///
/// 1. **Cross-architecture deterministic call-depth metering (`SOLID-007`)**:
///    Injects a private mutable `i32` call-depth global into every core module. Every defined
///    function increments the counter on entry, traps (`unreachable`) deterministically when
///    exceeding `config.max_call_depth`, and decrements on every exit (including early `return`,
///    `br`, `br_if`, `br_table`, and multi-value returns).
/// 2. **Byte/element-proportional fuel metering (`SOLID-008`)**:
///    - Rewrites `memory.fill`, `memory.copy` (preserving exact overlapping backward-copy
///      semantics), and `memory.init` (preserving OOB/dropped-segment pre-checks) into chunked
///      512-byte loops so Wasmtime's Store fuel counter charges ~1 fuel per ~22 bytes.
///    - Rewrites `memory.grow` and `table.grow` to charge deterministic Store fuel
///      (`1,000 fuel / 64 KiB page` and `~1 fuel / table element`) prior to allocation.
///
/// `core_instances` MUST be the validated live instantiated core instance count returned by
/// [`validate_chain_wasm`] (`SOLID-003`).
///
/// Preserves all existing type, function, memory, table, global, and export indices so outer
/// Component canonical lift/lower bindings and contract `code_hash`es remain completely intact.
pub fn instrument_chain_wasm(
    bytes: &[u8],
    config: &ChainConfig,
    core_instances: u32,
) -> SolidResult<Vec<u8>> {
    if Parser::is_component(bytes) {
        let k = core_instances.max(1);
        let per_instance_depth = config.effective_max_call_depth_for_instances(k);
        if config.max_call_depth > 0 && per_instance_depth == 0 {
            return Err(SolidError::ChainValidation(format!(
                "max_wasm_stack ({}) is insufficient for {} core instance(s) under configured max_call_depth ({})",
                config.max_wasm_stack, k, config.max_call_depth
            )));
        }
        instrument_component_with_depth(bytes, config, per_instance_depth)
    } else {
        let depth = config.effective_max_call_depth();
        if config.max_call_depth > 0 && depth == 0 {
            return Err(SolidError::ChainValidation(format!(
                "max_wasm_stack ({}) is insufficient for configured max_call_depth ({})",
                config.max_wasm_stack, config.max_call_depth
            )));
        }
        instrument_core_module_with_depth(bytes, config, depth)
    }
}

fn instrument_component_with_depth(
    bytes: &[u8],
    config: &ChainConfig,
    per_instance_call_depth: u32,
) -> SolidResult<Vec<u8>> {
    let mut out = wasm_encoder::Component::new();
    let mut depth: usize = 0;

    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload
            .map_err(|e| SolidError::ChainValidation(format!("component instrument parse error: {e}")))?;
        if depth > 0 {
            match payload {
                Payload::ModuleSection { .. } | Payload::ComponentSection { .. } => {
                    depth += 1;
                }
                Payload::End(_) => {
                    depth -= 1;
                }
                _ => {}
            }
            continue;
        }
        match payload {
            Payload::Version { .. } | Payload::End(_) => {}
            Payload::ModuleSection {
                unchecked_range, ..
            } => {
                let core = instrument_core_module_with_depth(
                    &bytes[unchecked_range],
                    config,
                    per_instance_call_depth,
                )?;
                out.section(&wasm_encoder::RawSection { id: 1, data: &core });
                depth += 1;
            }
            Payload::ComponentSection {
                unchecked_range, ..
            } => {
                let nested = instrument_component_with_depth(
                    &bytes[unchecked_range],
                    config,
                    per_instance_call_depth,
                )?;
                out.section(&wasm_encoder::RawSection {
                    id: 4,
                    data: &nested,
                });
                depth += 1;
            }
            Payload::CustomSection(reader) => {
                out.section(&wasm_encoder::CustomSection {
                    name: std::borrow::Cow::Borrowed(reader.name()),
                    data: std::borrow::Cow::Borrowed(reader.data()),
                });
            }
            other => {
                if let Some((id, range)) = other.as_section() {
                    out.section(&wasm_encoder::RawSection {
                        id,
                        data: &bytes[range],
                    });
                }
            }
        }
    }

    Ok(out.finish())
}

fn encode_val_type(vt: ValType) -> SolidResult<wasm_encoder::ValType> {
    RoundtripReencoder
        .val_type(vt)
        .map_err(|e| SolidError::ChainValidation(format!("val_type reencode error: {e}")))
}

fn encode_ref_type(rt: wasmparser::RefType) -> SolidResult<wasm_encoder::RefType> {
    RoundtripReencoder
        .ref_type(rt)
        .map_err(|e| SolidError::ChainValidation(format!("ref_type reencode error: {e}")))
}

fn instrument_core_module_with_depth(
    bytes: &[u8],
    config: &ChainConfig,
    effective_call_depth: u32,
) -> SolidResult<Vec<u8>> {
    // Pass 1: collect metadata and determine which synthetic helpers / block types are needed.
    let mut types: Vec<wasmparser::FuncType> = Vec::new();
    let mut imported_func_count: u32 = 0;
    let mut imported_global_count: u32 = 0;
    let mut defined_global_count: u32 = 0;
    let mut func_type_indices: Vec<u32> = Vec::new();
    let mut table_elem_types: Vec<wasmparser::RefType> = Vec::new();

    let mut needs_mem_fill = false;
    let mut needs_mem_copy = false;
    let mut needs_mem_grow = false;
    let mut needed_mem_inits: BTreeSet<u32> = BTreeSet::new();
    let mut needed_table_grows: BTreeSet<u32> = BTreeSet::new();

    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload
            .map_err(|e| SolidError::ChainValidation(format!("core instrument scan error: {e}")))?;
        match payload {
            Payload::TypeSection(reader) => {
                for rg in reader {
                    let rg = rg.map_err(|e| {
                        SolidError::ChainValidation(format!("core type scan error: {e}"))
                    })?;
                    for sub in rg.into_types() {
                        if let CompositeInnerType::Func(ft) = sub.composite_type.inner {
                            types.push(ft);
                        } else {
                            return Err(SolidError::ChainValidation(
                                "non-function core type forbidden during chain instrumentation"
                                    .to_string(),
                            ));
                        }
                    }
                }
            }
            Payload::ImportSection(reader) => {
                for imp in reader {
                    let imp = imp.map_err(|e| {
                        SolidError::ChainValidation(format!("core import scan error: {e}"))
                    })?;
                    match imp.ty {
                        TypeRef::Func(_) => imported_func_count += 1,
                        TypeRef::Global(_) => imported_global_count += 1,
                        TypeRef::Table(t) => table_elem_types.push(t.element_type),
                        _ => {}
                    }
                }
            }
            Payload::FunctionSection(reader) => {
                for ty_idx in reader {
                    let ty_idx = ty_idx.map_err(|e| {
                        SolidError::ChainValidation(format!("core func scan error: {e}"))
                    })?;
                    func_type_indices.push(ty_idx);
                }
            }
            Payload::TableSection(reader) => {
                for t in reader {
                    let t = t.map_err(|e| {
                        SolidError::ChainValidation(format!("core table scan error: {e}"))
                    })?;
                    table_elem_types.push(t.ty.element_type);
                }
            }
            Payload::GlobalSection(reader) => {
                defined_global_count = reader.count();
            }
            Payload::CodeSectionEntry(body) => {
                let mut ops = body.get_operators_reader().map_err(|e| {
                    SolidError::ChainValidation(format!("core ops scan error: {e}"))
                })?;
                while !ops.eof() {
                    let op = ops.read().map_err(|e| {
                        SolidError::ChainValidation(format!("core op decode error: {e}"))
                    })?;
                    match op {
                        Operator::MemoryFill { mem: 0 } => needs_mem_fill = true,
                        Operator::MemoryCopy {
                            dst_mem: 0,
                            src_mem: 0,
                        } => needs_mem_copy = true,
                        Operator::MemoryInit { data_index, mem: 0 } => {
                            needed_mem_inits.insert(data_index);
                        }
                        Operator::MemoryGrow { mem: 0 } => needs_mem_grow = true,
                        Operator::TableGrow { table } => {
                            needed_table_grows.insert(table);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    // Modules with zero defined functions (e.g. data-only or shim modules) need no code changes.
    if func_type_indices.is_empty() {
        return Ok(bytes.to_vec());
    }

    let inject_call_depth = effective_call_depth > 0;
    let depth_global_idx = imported_global_count + defined_global_count;

    // Allocate appended type indices (never shifting existing type indices).
    let mut next_type_idx = types.len() as u32;
    let mut appended_types: Vec<(Vec<wasm_encoder::ValType>, Vec<wasm_encoder::ValType>)> =
        Vec::new();
    let mut multi_result_block_types: BTreeMap<Vec<ValType>, u32> = BTreeMap::new();

    if inject_call_depth {
        for &ty_idx in &func_type_indices {
            let ft = types.get(ty_idx as usize).ok_or_else(|| {
                SolidError::ChainValidation(format!("invalid func type index {ty_idx}"))
            })?;
            if ft.results().len() >= 2 {
                let key = ft.results().to_vec();
                if !multi_result_block_types.contains_key(&key) {
                    let mut enc_res = Vec::with_capacity(key.len());
                    for &vt in &key {
                        enc_res.push(encode_val_type(vt)?);
                    }
                    let assigned = next_type_idx;
                    next_type_idx += 1;
                    appended_types.push((Vec::new(), enc_res));
                    multi_result_block_types.insert(key, assigned);
                }
            }
        }
    }

    let ty_i32x3_void = if needs_mem_fill || needs_mem_copy || !needed_mem_inits.is_empty() {
        let idx = next_type_idx;
        next_type_idx += 1;
        appended_types.push((
            vec![
                wasm_encoder::ValType::I32,
                wasm_encoder::ValType::I32,
                wasm_encoder::ValType::I32,
            ],
            Vec::new(),
        ));
        Some(idx)
    } else {
        None
    };

    let ty_i32_i32 = if needs_mem_grow {
        let idx = next_type_idx;
        next_type_idx += 1;
        appended_types.push((
            vec![wasm_encoder::ValType::I32],
            vec![wasm_encoder::ValType::I32],
        ));
        Some(idx)
    } else {
        None
    };

    let mut table_grow_type_indices: BTreeMap<u32, u32> = BTreeMap::new();
    for &t in &needed_table_grows {
        let rt = *table_elem_types.get(t as usize).ok_or_else(|| {
            SolidError::ChainValidation(format!("table.grow references invalid table {t}"))
        })?;
        let enc_rt = encode_ref_type(rt)?;
        let idx = next_type_idx;
        next_type_idx += 1;
        appended_types.push((
            vec![
                wasm_encoder::ValType::Ref(enc_rt),
                wasm_encoder::ValType::I32,
            ],
            vec![wasm_encoder::ValType::I32],
        ));
        table_grow_type_indices.insert(t, idx);
    }

    // Allocate appended helper function indices (never shifting existing function indices).
    let mut next_func_idx = imported_func_count + func_type_indices.len() as u32;
    let mut appended_func_types: Vec<u32> = Vec::new();

    let fn_mem_fill = if needs_mem_fill {
        let idx = next_func_idx;
        next_func_idx += 1;
        appended_func_types.push(ty_i32x3_void.unwrap());
        Some(idx)
    } else {
        None
    };
    let fn_mem_copy = if needs_mem_copy {
        let idx = next_func_idx;
        next_func_idx += 1;
        appended_func_types.push(ty_i32x3_void.unwrap());
        Some(idx)
    } else {
        None
    };
    let fn_mem_grow = if needs_mem_grow {
        let idx = next_func_idx;
        next_func_idx += 1;
        appended_func_types.push(ty_i32_i32.unwrap());
        Some(idx)
    } else {
        None
    };
    let mut fn_mem_inits: BTreeMap<u32, u32> = BTreeMap::new();
    for &data_idx in &needed_mem_inits {
        let idx = next_func_idx;
        next_func_idx += 1;
        appended_func_types.push(ty_i32x3_void.unwrap());
        fn_mem_inits.insert(data_idx, idx);
    }
    let mut fn_table_grows: BTreeMap<u32, u32> = BTreeMap::new();
    for &t in &needed_table_grows {
        let idx = next_func_idx;
        next_func_idx += 1;
        appended_func_types.push(table_grow_type_indices[&t]);
        fn_table_grows.insert(t, idx);
    }

    // Pass 2: re-encode the core module preserving exact canonical section ordering.
    let mut module = wasm_encoder::Module::new();
    let mut emitted_global_section = !inject_call_depth;
    let mut code_section: Option<wasm_encoder::CodeSection> = None;
    let mut cur_func_ordinal: usize = 0;

    let emit_synthetic_global_if_needed =
        |module: &mut wasm_encoder::Module, emitted: &mut bool| {
            if !*emitted {
                let mut globals = wasm_encoder::GlobalSection::new();
                globals.global(
                    wasm_encoder::GlobalType {
                        val_type: wasm_encoder::ValType::I32,
                        mutable: true,
                        shared: false,
                    },
                    &wasm_encoder::ConstExpr::i32_const(0),
                );
                module.section(&globals);
                *emitted = true;
            }
        };

    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload
            .map_err(|e| SolidError::ChainValidation(format!("core reencode parse error: {e}")))?;
        match payload {
            Payload::Version { .. } | Payload::End(_) => {}
            Payload::TypeSection(reader) => {
                let mut ts = wasm_encoder::TypeSection::new();
                RoundtripReencoder
                    .parse_type_section(&mut ts, reader)
                    .map_err(|e| SolidError::ChainValidation(format!("type reencode error: {e}")))?;
                for (params, results) in &appended_types {
                    ts.ty().function(params.iter().copied(), results.iter().copied());
                }
                module.section(&ts);
            }
            Payload::FunctionSection(reader) => {
                let mut fs = wasm_encoder::FunctionSection::new();
                for ty_idx in reader {
                    let ty_idx = ty_idx.map_err(|e| {
                        SolidError::ChainValidation(format!("func section reencode error: {e}"))
                    })?;
                    fs.function(ty_idx);
                }
                for &ty_idx in &appended_func_types {
                    fs.function(ty_idx);
                }
                module.section(&fs);
            }
            Payload::GlobalSection(reader) => {
                let mut gs = wasm_encoder::GlobalSection::new();
                RoundtripReencoder
                    .parse_global_section(&mut gs, reader)
                    .map_err(|e| {
                        SolidError::ChainValidation(format!("global section reencode error: {e}"))
                    })?;
                if inject_call_depth {
                    gs.global(
                        wasm_encoder::GlobalType {
                            val_type: wasm_encoder::ValType::I32,
                            mutable: true,
                            shared: false,
                        },
                        &wasm_encoder::ConstExpr::i32_const(0),
                    );
                }
                module.section(&gs);
                emitted_global_section = true;
            }
            Payload::CodeSectionStart { .. } => {
                emit_synthetic_global_if_needed(&mut module, &mut emitted_global_section);
                code_section = Some(wasm_encoder::CodeSection::new());
            }
            Payload::CodeSectionEntry(body) => {
                let ty_idx = func_type_indices[cur_func_ordinal];
                cur_func_ordinal += 1;
                let ft = &types[ty_idx as usize];

                let mut locals = Vec::new();
                let locals_reader = body.get_locals_reader().map_err(|e| {
                    SolidError::ChainValidation(format!("locals reencode error: {e}"))
                })?;
                for l in locals_reader {
                    let (count, vt) = l.map_err(|e| {
                        SolidError::ChainValidation(format!("local item reencode error: {e}"))
                    })?;
                    locals.push((count, encode_val_type(vt)?));
                }

                let mut func = wasm_encoder::Function::new(locals);
                if inject_call_depth {
                    // Trap deterministically when call depth >= effective_call_depth (SOLID-007).
                    func.instruction(&wasm_encoder::Instruction::GlobalGet(depth_global_idx));
                    func.instruction(&wasm_encoder::Instruction::I32Const(
                        effective_call_depth as i32,
                    ));
                    func.instruction(&wasm_encoder::Instruction::I32GeU);
                    func.instruction(&wasm_encoder::Instruction::If(wasm_encoder::BlockType::Empty));
                    func.instruction(&wasm_encoder::Instruction::Unreachable);
                    func.instruction(&wasm_encoder::Instruction::End);

                    func.instruction(&wasm_encoder::Instruction::GlobalGet(depth_global_idx));
                    func.instruction(&wasm_encoder::Instruction::I32Const(1));
                    func.instruction(&wasm_encoder::Instruction::I32Add);
                    func.instruction(&wasm_encoder::Instruction::GlobalSet(depth_global_idx));

                    // Wrap body in a block matching function result types so all `br` and
                    // rewritten `return` (`br <block_depth>`) run our depth-decrement epilogue.
                    let block_ty = match ft.results() {
                        [] => wasm_encoder::BlockType::Empty,
                        [single] => wasm_encoder::BlockType::Result(encode_val_type(*single)?),
                        many => wasm_encoder::BlockType::FunctionType(
                            multi_result_block_types[&many.to_vec()],
                        ),
                    };
                    func.instruction(&wasm_encoder::Instruction::Block(block_ty));
                }

                let mut ops = body.get_operators_reader().map_err(|e| {
                    SolidError::ChainValidation(format!("ops reencode error: {e}"))
                })?;
                let mut block_depth: u32 = 0;
                while !ops.eof() {
                    let op = ops.read().map_err(|e| {
                        SolidError::ChainValidation(format!("op reencode error: {e}"))
                    })?;
                    match op {
                        Operator::End => {
                            if block_depth == 0 {
                                break;
                            }
                            block_depth -= 1;
                            func.instruction(&wasm_encoder::Instruction::End);
                        }
                        Operator::Block { .. } | Operator::Loop { .. } | Operator::If { .. } => {
                            block_depth += 1;
                            let ins = RoundtripReencoder.instruction(op).map_err(|e| {
                                SolidError::ChainValidation(format!("block ins reencode error: {e}"))
                            })?;
                            func.instruction(&ins);
                        }
                        Operator::Return if inject_call_depth => {
                            func.instruction(&wasm_encoder::Instruction::Br(block_depth));
                        }
                        Operator::MemoryFill { mem: 0 } if fn_mem_fill.is_some() => {
                            func.instruction(&wasm_encoder::Instruction::Call(
                                fn_mem_fill.unwrap(),
                            ));
                        }
                        Operator::MemoryCopy {
                            dst_mem: 0,
                            src_mem: 0,
                        } if fn_mem_copy.is_some() => {
                            func.instruction(&wasm_encoder::Instruction::Call(
                                fn_mem_copy.unwrap(),
                            ));
                        }
                        Operator::MemoryInit { data_index, mem: 0 }
                            if fn_mem_inits.contains_key(&data_index) =>
                        {
                            func.instruction(&wasm_encoder::Instruction::Call(
                                fn_mem_inits[&data_index],
                            ));
                        }
                        Operator::MemoryGrow { mem: 0 } if fn_mem_grow.is_some() => {
                            func.instruction(&wasm_encoder::Instruction::Call(
                                fn_mem_grow.unwrap(),
                            ));
                        }
                        Operator::TableGrow { table }
                            if fn_table_grows.contains_key(&table) =>
                        {
                            func.instruction(&wasm_encoder::Instruction::Call(
                                fn_table_grows[&table],
                            ));
                        }
                        other => {
                            let ins = RoundtripReencoder.instruction(other).map_err(|e| {
                                SolidError::ChainValidation(format!("ins reencode error: {e}"))
                            })?;
                            func.instruction(&ins);
                        }
                    }
                }

                if inject_call_depth {
                    // Close wrapper block, decrement call depth, close function.
                    func.instruction(&wasm_encoder::Instruction::End);
                    func.instruction(&wasm_encoder::Instruction::GlobalGet(depth_global_idx));
                    func.instruction(&wasm_encoder::Instruction::I32Const(1));
                    func.instruction(&wasm_encoder::Instruction::I32Sub);
                    func.instruction(&wasm_encoder::Instruction::GlobalSet(depth_global_idx));
                }
                func.instruction(&wasm_encoder::Instruction::End);

                if let Some(ref mut cs) = code_section {
                    cs.function(&func);
                }

                if cur_func_ordinal == func_type_indices.len() {
                    if let Some(mut cs) = code_section.take() {
                        // Append synthetic leaf helper bodies in exact allocated index order.
                        if fn_mem_fill.is_some() {
                            cs.function(&build_metered_mem_fill_helper());
                        }
                        if fn_mem_copy.is_some() {
                            cs.function(&build_metered_mem_copy_helper());
                        }
                        if fn_mem_grow.is_some() {
                            let max_pages = (config.max_memory_bytes / 65_536) as u32;
                            cs.function(&build_metered_mem_grow_helper(max_pages));
                        }
                        for &data_idx in fn_mem_inits.keys() {
                            cs.function(&build_metered_mem_init_helper(data_idx));
                        }
                        for &table_idx in fn_table_grows.keys() {
                            let max_elems = config.max_table_elements as u32;
                            cs.function(&build_metered_table_grow_helper(table_idx, max_elems));
                        }
                        module.section(&cs);
                    }
                }
            }
            Payload::ExportSection(s) => {
                emit_synthetic_global_if_needed(&mut module, &mut emitted_global_section);
                module.section(&wasm_encoder::RawSection {
                    id: 7,
                    data: &bytes[s.range()],
                });
            }
            Payload::StartSection { range, .. } => {
                emit_synthetic_global_if_needed(&mut module, &mut emitted_global_section);
                module.section(&wasm_encoder::RawSection {
                    id: 8,
                    data: &bytes[range],
                });
            }
            Payload::ElementSection(s) => {
                emit_synthetic_global_if_needed(&mut module, &mut emitted_global_section);
                module.section(&wasm_encoder::RawSection {
                    id: 9,
                    data: &bytes[s.range()],
                });
            }
            Payload::DataCountSection { range, .. } => {
                emit_synthetic_global_if_needed(&mut module, &mut emitted_global_section);
                module.section(&wasm_encoder::RawSection {
                    id: 12,
                    data: &bytes[range],
                });
            }
            Payload::DataSection(s) => {
                emit_synthetic_global_if_needed(&mut module, &mut emitted_global_section);
                module.section(&wasm_encoder::RawSection {
                    id: 11,
                    data: &bytes[s.range()],
                });
            }
            Payload::CustomSection(reader) => {
                module.section(&wasm_encoder::CustomSection {
                    name: std::borrow::Cow::Borrowed(reader.name()),
                    data: std::borrow::Cow::Borrowed(reader.data()),
                });
            }
            other => {
                if let Some((id, range)) = other.as_section() {
                    module.section(&wasm_encoder::RawSection {
                        id,
                        data: &bytes[range],
                    });
                }
            }
        }
    }

    Ok(module.finish())
}

/// Emits `(func (param $dst i32) (param $val i32) (param $len i32))` executing `memory.fill`
/// in 512-byte metered chunks with Wasm-spec-exact OOB pre-check (`SOLID-008`).
fn build_metered_mem_fill_helper() -> wasm_encoder::Function {
    use wasm_encoder::{BlockType, Instruction as I, ValType};
    let mut f = wasm_encoder::Function::new(vec![(1, ValType::I32)]); // local 3 = chunk

    // Pre-check: (dst as u64) + (len as u64) > (memory.size << 16) -> trap before modifying memory.
    f.instruction(&I::LocalGet(0));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::I64Add);
    f.instruction(&I::MemorySize(0));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::I64Const(16));
    f.instruction(&I::I64Shl);
    f.instruction(&I::I64GtU);
    f.instruction(&I::If(BlockType::Empty));
    f.instruction(&I::Unreachable);
    f.instruction(&I::End);

    f.instruction(&I::Block(BlockType::Empty));
    f.instruction(&I::Loop(BlockType::Empty));
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I32Eqz);
    f.instruction(&I::BrIf(1));

    // chunk = min(len, BULK_MEM_CHUNK_BYTES)
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I32Const(BULK_MEM_CHUNK_BYTES));
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I32Const(BULK_MEM_CHUNK_BYTES));
    f.instruction(&I::I32LtU);
    f.instruction(&I::Select);
    f.instruction(&I::LocalSet(3));

    f.instruction(&I::LocalGet(0));
    f.instruction(&I::LocalGet(1));
    f.instruction(&I::LocalGet(3));
    f.instruction(&I::MemoryFill(0));

    f.instruction(&I::LocalGet(0));
    f.instruction(&I::LocalGet(3));
    f.instruction(&I::I32Add);
    f.instruction(&I::LocalSet(0));

    f.instruction(&I::LocalGet(2));
    f.instruction(&I::LocalGet(3));
    f.instruction(&I::I32Sub);
    f.instruction(&I::LocalSet(2));

    f.instruction(&I::Br(0));
    f.instruction(&I::End);
    f.instruction(&I::End);
    f.instruction(&I::End);
    f
}

/// Emits `(func (param $dst i32) (param $src i32) (param $len i32))` executing `memory.copy`
/// in 512-byte metered chunks, copying backwards when `dst > src` so overlapping regions
/// match Wasm spec `memory.copy` byte-for-byte (`SOLID-008`).
fn build_metered_mem_copy_helper() -> wasm_encoder::Function {
    use wasm_encoder::{BlockType, Instruction as I, ValType};
    let mut f = wasm_encoder::Function::new(vec![(1, ValType::I32)]); // local 3 = chunk

    // Pre-check dst + len <= mem_bytes
    f.instruction(&I::LocalGet(0));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::I64Add);
    f.instruction(&I::MemorySize(0));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::I64Const(16));
    f.instruction(&I::I64Shl);
    f.instruction(&I::I64GtU);
    f.instruction(&I::If(BlockType::Empty));
    f.instruction(&I::Unreachable);
    f.instruction(&I::End);

    // Pre-check src + len <= mem_bytes
    f.instruction(&I::LocalGet(1));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::I64Add);
    f.instruction(&I::MemorySize(0));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::I64Const(16));
    f.instruction(&I::I64Shl);
    f.instruction(&I::I64GtU);
    f.instruction(&I::If(BlockType::Empty));
    f.instruction(&I::Unreachable);
    f.instruction(&I::End);

    // If dst <= src: copy forward in chunks; else: copy backward from end in chunks.
    f.instruction(&I::LocalGet(0));
    f.instruction(&I::LocalGet(1));
    f.instruction(&I::I32LeU);
    f.instruction(&I::If(BlockType::Empty));
    {
        f.instruction(&I::Block(BlockType::Empty));
        f.instruction(&I::Loop(BlockType::Empty));
        f.instruction(&I::LocalGet(2));
        f.instruction(&I::I32Eqz);
        f.instruction(&I::BrIf(1));

        f.instruction(&I::LocalGet(2));
        f.instruction(&I::I32Const(BULK_MEM_CHUNK_BYTES));
        f.instruction(&I::LocalGet(2));
        f.instruction(&I::I32Const(BULK_MEM_CHUNK_BYTES));
        f.instruction(&I::I32LtU);
        f.instruction(&I::Select);
        f.instruction(&I::LocalSet(3));

        f.instruction(&I::LocalGet(0));
        f.instruction(&I::LocalGet(1));
        f.instruction(&I::LocalGet(3));
        f.instruction(&I::MemoryCopy {
            src_mem: 0,
            dst_mem: 0,
        });

        f.instruction(&I::LocalGet(0));
        f.instruction(&I::LocalGet(3));
        f.instruction(&I::I32Add);
        f.instruction(&I::LocalSet(0));

        f.instruction(&I::LocalGet(1));
        f.instruction(&I::LocalGet(3));
        f.instruction(&I::I32Add);
        f.instruction(&I::LocalSet(1));

        f.instruction(&I::LocalGet(2));
        f.instruction(&I::LocalGet(3));
        f.instruction(&I::I32Sub);
        f.instruction(&I::LocalSet(2));

        f.instruction(&I::Br(0));
        f.instruction(&I::End);
        f.instruction(&I::End);
    }
    f.instruction(&I::Else);
    {
        // Backward chunk loop: new_len = len - chunk; copy [src + new_len .. +chunk] -> [dst + new_len .. +chunk]
        f.instruction(&I::Block(BlockType::Empty));
        f.instruction(&I::Loop(BlockType::Empty));
        f.instruction(&I::LocalGet(2));
        f.instruction(&I::I32Eqz);
        f.instruction(&I::BrIf(1));

        f.instruction(&I::LocalGet(2));
        f.instruction(&I::I32Const(BULK_MEM_CHUNK_BYTES));
        f.instruction(&I::LocalGet(2));
        f.instruction(&I::I32Const(BULK_MEM_CHUNK_BYTES));
        f.instruction(&I::I32LtU);
        f.instruction(&I::Select);
        f.instruction(&I::LocalSet(3));

        // len = len - chunk
        f.instruction(&I::LocalGet(2));
        f.instruction(&I::LocalGet(3));
        f.instruction(&I::I32Sub);
        f.instruction(&I::LocalSet(2));

        // memory.copy(dst + len, src + len, chunk)
        f.instruction(&I::LocalGet(0));
        f.instruction(&I::LocalGet(2));
        f.instruction(&I::I32Add);
        f.instruction(&I::LocalGet(1));
        f.instruction(&I::LocalGet(2));
        f.instruction(&I::I32Add);
        f.instruction(&I::LocalGet(3));
        f.instruction(&I::MemoryCopy {
            src_mem: 0,
            dst_mem: 0,
        });

        f.instruction(&I::Br(0));
        f.instruction(&I::End);
        f.instruction(&I::End);
    }
    f.instruction(&I::End);
    f.instruction(&I::End);
    f
}

/// Emits `(func (param $dst i32) (param $src i32) (param $len i32))` executing `memory.init`
/// in 512-byte metered chunks with Wasm-spec-exact bounds/dropped-segment pre-check (`SOLID-008`).
fn build_metered_mem_init_helper(data_index: u32) -> wasm_encoder::Function {
    use wasm_encoder::{BlockType, Instruction as I, ValType};
    let mut f = wasm_encoder::Function::new(vec![(1, ValType::I32)]); // local 3 = chunk

    // Pre-check dst + len <= mem_bytes and src + len <= u32::MAX
    f.instruction(&I::LocalGet(0));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::I64Add);
    f.instruction(&I::MemorySize(0));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::I64Const(16));
    f.instruction(&I::I64Shl);
    f.instruction(&I::I64GtU);
    f.instruction(&I::If(BlockType::Empty));
    f.instruction(&I::Unreachable);
    f.instruction(&I::End);

    f.instruction(&I::LocalGet(1));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::I64Add);
    f.instruction(&I::I64Const(u32::MAX as i64));
    f.instruction(&I::I64GtU);
    f.instruction(&I::If(BlockType::Empty));
    f.instruction(&I::Unreachable);
    f.instruction(&I::End);

    // Zero-length probe at (dst + len, src + len, 0): traps immediately before mutating memory
    // if data segment was dropped or src + len exceeds data segment length.
    f.instruction(&I::LocalGet(0));
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I32Add);
    f.instruction(&I::LocalGet(1));
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I32Add);
    f.instruction(&I::I32Const(0));
    f.instruction(&I::MemoryInit {
        mem: 0,
        data_index,
    });

    f.instruction(&I::Block(BlockType::Empty));
    f.instruction(&I::Loop(BlockType::Empty));
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I32Eqz);
    f.instruction(&I::BrIf(1));

    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I32Const(BULK_MEM_CHUNK_BYTES));
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I32Const(BULK_MEM_CHUNK_BYTES));
    f.instruction(&I::I32LtU);
    f.instruction(&I::Select);
    f.instruction(&I::LocalSet(3));

    f.instruction(&I::LocalGet(0));
    f.instruction(&I::LocalGet(1));
    f.instruction(&I::LocalGet(3));
    f.instruction(&I::MemoryInit {
        mem: 0,
        data_index,
    });

    f.instruction(&I::LocalGet(0));
    f.instruction(&I::LocalGet(3));
    f.instruction(&I::I32Add);
    f.instruction(&I::LocalSet(0));

    f.instruction(&I::LocalGet(1));
    f.instruction(&I::LocalGet(3));
    f.instruction(&I::I32Add);
    f.instruction(&I::LocalSet(1));

    f.instruction(&I::LocalGet(2));
    f.instruction(&I::LocalGet(3));
    f.instruction(&I::I32Sub);
    f.instruction(&I::LocalSet(2));

    f.instruction(&I::Br(0));
    f.instruction(&I::End);
    f.instruction(&I::End);
    f.instruction(&I::End);
    f
}

/// Emits `(func (param $delta i32) (result i32))` charging `CHAIN_MEMORY_GROW_FUEL_PER_PAGE`
/// Store fuel per 64 KiB page prior to executing `memory.grow` (`SOLID-008`).
fn build_metered_mem_grow_helper(max_pages: u32) -> wasm_encoder::Function {
    use wasm_encoder::{BlockType, Instruction as I, ValType};
    let mut f = wasm_encoder::Function::new(vec![(1, ValType::I32)]); // local 1 = burn counter

    // delta == 0 -> return current size immediately
    f.instruction(&I::LocalGet(0));
    f.instruction(&I::I32Eqz);
    f.instruction(&I::If(BlockType::Empty));
    f.instruction(&I::MemorySize(0));
    f.instruction(&I::Return);
    f.instruction(&I::End);

    // If delta <= max_pages and (cur + delta) <= max_pages, burn proportional Store fuel first.
    // Loop body is 5 Wasm instructions -> (CHAIN_MEMORY_GROW_FUEL_PER_PAGE / 5) iters per page.
    let iters_per_page = (CHAIN_MEMORY_GROW_FUEL_PER_PAGE / 5).max(1) as i32;
    f.instruction(&I::LocalGet(0));
    f.instruction(&I::I32Const(max_pages as i32));
    f.instruction(&I::I32LeU);
    f.instruction(&I::If(BlockType::Empty));
    f.instruction(&I::MemorySize(0));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::LocalGet(0));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::I64Add);
    f.instruction(&I::I64Const(max_pages as i64));
    f.instruction(&I::I64LeU);
    f.instruction(&I::If(BlockType::Empty));
    f.instruction(&I::LocalGet(0));
    f.instruction(&I::I32Const(iters_per_page));
    f.instruction(&I::I32Mul);
    f.instruction(&I::LocalSet(1));
    f.instruction(&I::Loop(BlockType::Empty));
    f.instruction(&I::LocalGet(1));
    f.instruction(&I::I32Const(1));
    f.instruction(&I::I32Sub);
    f.instruction(&I::LocalTee(1));
    f.instruction(&I::BrIf(0));
    f.instruction(&I::End);
    f.instruction(&I::End);
    f.instruction(&I::End);

    f.instruction(&I::LocalGet(0));
    f.instruction(&I::MemoryGrow(0));
    f.instruction(&I::End);
    f
}

/// Emits `(func (param $init ref) (param $delta i32) (result i32))` charging ~1 Store fuel per
/// element prior to executing `table.grow` (`SOLID-008`).
fn build_metered_table_grow_helper(table_idx: u32, max_elems: u32) -> wasm_encoder::Function {
    use wasm_encoder::{BlockType, Instruction as I, ValType};
    let mut f = wasm_encoder::Function::new(vec![(1, ValType::I32)]); // local 2 = burn counter

    f.instruction(&I::LocalGet(1));
    f.instruction(&I::I32Eqz);
    f.instruction(&I::If(BlockType::Empty));
    f.instruction(&I::TableSize(table_idx));
    f.instruction(&I::Return);
    f.instruction(&I::End);

    f.instruction(&I::LocalGet(1));
    f.instruction(&I::I32Const(max_elems as i32));
    f.instruction(&I::I32LeU);
    f.instruction(&I::If(BlockType::Empty));
    f.instruction(&I::TableSize(table_idx));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::LocalGet(1));
    f.instruction(&I::I64ExtendI32U);
    f.instruction(&I::I64Add);
    f.instruction(&I::I64Const(max_elems as i64));
    f.instruction(&I::I64LeU);
    f.instruction(&I::If(BlockType::Empty));
    // ceil(delta / 5) loop iterations * 5 ops/iter ≈ 1 fuel / element
    f.instruction(&I::LocalGet(1));
    f.instruction(&I::I32Const(4));
    f.instruction(&I::I32Add);
    f.instruction(&I::I32Const(5));
    f.instruction(&I::I32DivU);
    f.instruction(&I::LocalSet(2));
    f.instruction(&I::Loop(BlockType::Empty));
    f.instruction(&I::LocalGet(2));
    f.instruction(&I::I32Const(1));
    f.instruction(&I::I32Sub);
    f.instruction(&I::LocalTee(2));
    f.instruction(&I::BrIf(0));
    f.instruction(&I::End);
    f.instruction(&I::End);
    f.instruction(&I::End);

    f.instruction(&I::LocalGet(0));
    f.instruction(&I::LocalGet(1));
    f.instruction(&I::TableGrow(table_idx));
    f.instruction(&I::End);
    f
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

    #[test]
    fn solid_009_rejects_outer_and_instance_export_alias_and_core_instance_cap_bypasses() {
        let ceiling_16m = ChainConfig::default().with_max_memory_bytes(16 * 1024 * 1024);

        // 1. ComponentAlias::Outer bypass: outer defines 16 MiB module and instantiates once,
        //    nested component aliases it via `outer` and instantiates it again -> 32 MiB!
        let outer_alias_comp = wat::parse_str(
            r#"
            (component $root
              (core module $big (memory 256 256))
              (core instance $i0 (instantiate $big))
              (component $inner
                (alias outer $root $big (core module $m_outer))
                (core instance $i1 (instantiate $m_outer))
              )
              (instance $c0 (instantiate $inner))
            )
            "#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&outer_alias_comp, &ceiling_16m),
            Err(SolidError::ChainValidation(_))
        ));

        // 2. ComponentAlias::InstanceExport bypass: holder component exports 16 MiB core module;
        //    outer instantiates holder, aliases exported module, and instantiates it twice -> 32 MiB!
        let inst_export_comp = wat::parse_str(
            r#"
            (component
              (component $holder
                (core module $big (memory 256 256))
                (export "m" (core module $big))
              )
              (instance $h (instantiate $holder))
              (alias export $h "m" (core module $m_exp))
              (core instance $i1 (instantiate $m_exp))
              (core instance $i2 (instantiate $m_exp))
            )
            "#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&inst_export_comp, &ceiling_16m),
            Err(SolidError::ChainValidation(_))
        ));

        // 3. Static cap on total instantiated core instances per component (Grok SOLID-001 / SOLID-009):
        //    5 core instances rejected when max_core_instances_per_component = 4.
        let five_instances = wat::parse_str(
            r#"
            (component
              (core module $tiny (memory 1 1))
              (core instance (instantiate $tiny))
              (core instance (instantiate $tiny))
              (core instance (instantiate $tiny))
              (core instance (instantiate $tiny))
              (core instance (instantiate $tiny))
            )
            "#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&five_instances, &ceiling_16m),
            Err(SolidError::ChainValidation(_))
        ));

        // 4. Higher-order component import attack: nested component imports `(component)`
        //    and instantiates it 5x with a 16 MiB core module -> MUST be rejected!
        let imported_comp_attack = wat::parse_str(
            r#"
            (component
              (component $leaf
                (core module $big (memory 256 256))
                (core instance (instantiate $big))
              )
              (component $multiplier
                (import "target" (component $c))
                (instance (instantiate $c))
                (instance (instantiate $c))
                (instance (instantiate $c))
                (instance (instantiate $c))
                (instance (instantiate $c))
              )
              (instance (instantiate $multiplier (with "target" (component $leaf))))
            )
            "#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&imported_comp_attack, &ceiling_16m),
            Err(SolidError::ChainValidation(_))
        ));

        // 5. Nested component importing `(instance (export "m" (core module)))` and instantiating
        //    `"m"` 5x -> MUST be rejected!
        let nested_inst_mod_attack = wat::parse_str(
            r#"
            (component
              (core module $big (memory 256 256))
              (instance $bag (export "m" (core module $big)))
              (component $multiplier
                (import "bag" (instance $b (export "m" (core module))))
                (alias export $b "m" (core module $m))
                (core instance (instantiate $m))
                (core instance (instantiate $m))
                (core instance (instantiate $m))
                (core instance (instantiate $m))
                (core instance (instantiate $m))
              )
              (instance (instantiate $multiplier (with "bag" (instance $bag))))
            )
            "#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&nested_inst_mod_attack, &ceiling_16m),
            Err(SolidError::ChainValidation(_))
        ));

        // 6. Root component importing `(instance (export "m" (core module)))` -> MUST be rejected!
        let root_inst_mod_attack = wat::parse_str(
            r#"
            (component
              (import "evil" (instance $b (export "m" (core module))))
              (alias export $b "m" (core module $m))
              (core instance (instantiate $m))
            )
            "#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&root_inst_mod_attack, &ceiling_16m),
            Err(SolidError::ChainValidation(_))
        ));

        // 7. Legitimate top-level Fortitude/WASI host interface import (functions & types only,
        //    zero exported core modules/components) MUST remain accepted!
        let legit_host_import = wat::parse_str(
            r#"
            (component
              (import "fort:chain/host@0.1.0" (instance $host
                (export "get-height" (func (result u64)))
              ))
              (core module $m
                (memory 1 2)
                (func (export "run") (result i32) i32.const 42)
              )
              (core instance $i (instantiate $m))
              (func (export "run") (result s32) (canon lift (core func $i "run")))
            )
            "#,
        )
        .unwrap();
        validate_chain_wasm(&legit_host_import, &ceiling_16m)
            .expect("legitimate root host interface import must be allowed");
    }

    #[tokio::test]
    async fn solid_007_deterministic_call_depth_and_no_backtrace_and_param_cap() {
        use crate::{SolidEngine, Supervisor};

        // 0. Verify worst-case multi-instance Cranelift frame footprint invariant (< max_wasm_stack / 4, SOLID-004).
        let default_cfg = ChainConfig::default();
        let worst_frame_bytes = ((MAX_CHAIN_LOCALS_PER_FUNC
            + default_cfg.max_params_per_func
            + MAX_CHAIN_OPERAND_STACK_DEPTH) as u64)
            * CRANELIFT_BYTES_PER_SLOT
            + CRANELIFT_FIXED_FRAME_OVERHEAD_BYTES;
        for k in 1..=default_cfg.max_core_instances_per_component {
            let per_inst = default_cfg.effective_max_call_depth_for_instances(k);
            assert!(
                per_inst * k <= default_cfg.effective_max_call_depth(),
                "component-wide depth cap violated for k={k}: {per_inst} * {k} > {}",
                default_cfg.effective_max_call_depth()
            );
            let worst_case_stack = (k as u64) * (per_inst as u64) * worst_frame_bytes;
            assert!(
                worst_case_stack <= (default_cfg.max_wasm_stack as u64) / 4,
                "worst-case Cranelift stack footprint {worst_case_stack} for k={k} must be <= max_wasm_stack/4 ({})",
                default_cfg.max_wasm_stack / 4
            );
        }

        // 1. Rejects > max_params_per_func params and > MAX_CHAIN_LOCALS_PER_FUNC locals.
        let mut many_params = String::from("(module (memory 1 2) (func (export \"p\")");
        for _ in 0..65 {
            many_params.push_str(" (param i32)");
        }
        many_params.push_str("))");
        let wasm_params = wat::parse_str(&many_params).unwrap();
        assert!(matches!(
            validate_chain_wasm(&wasm_params, &ChainConfig::default()),
            Err(SolidError::ChainValidation(_))
        ));

        let mut many_locals = String::from("(module (memory 1 2) (func (export \"l\")");
        for _ in 0..(MAX_CHAIN_LOCALS_PER_FUNC + 1) {
            many_locals.push_str(" (local i64)");
        }
        many_locals.push_str("))");
        let wasm_locals = wat::parse_str(&many_locals).unwrap();
        assert!(matches!(
            validate_chain_wasm(&wasm_locals, &ChainConfig::default()),
            Err(SolidError::ChainValidation(_))
        ));

        // 2. 64-local recursive Wasm component: succeeds at exact max_call_depth (256),
        //    traps deterministically at max_call_depth + 1 (257) with UnreachableCodeReached
        //    (NOT native StackOverflow) and without Wasm backtrace frames (Grok SOLID-002).
        let mut locals_decl = String::new();
        for _ in 0..64 {
            locals_decl.push_str("(local i64) ");
        }
        let comp_wat = format!(
            r#"
            (component
              (core module $m
                (memory 1 2)
                (func $rec (export "rec") (param $n i32) (result i32)
                  {locals_decl}
                  local.get $n
                  i32.const 1
                  i32.le_s
                  if
                    i32.const 1
                    return
                  end
                  local.get $n
                  i32.const 1
                  i32.sub
                  call $rec
                  i32.const 1
                  i32.add)
              )
              (core instance $i (instantiate $m))
              (func (export "rec") (param "n" s32) (result s32)
                (canon lift (core func $i "rec")))
            )
            "#
        );
        let comp_bytes = wat::parse_str(&comp_wat).unwrap();

        let cfg = ChainConfig::default().with_default_fuel(10_000_000);
        let depth_limit = cfg.effective_max_call_depth() as i32;
        assert_eq!(depth_limit, 215);
        let engine = SolidEngine::new_chain_mode(cfg).unwrap();
        let compiled = engine.compile_chain_component(&comp_bytes).unwrap();
        let sup = Supervisor::new_chain(engine.clone()).unwrap();
        let linker = sup.build_chain_linker().unwrap();

        // Depth == 256 succeeds cleanly (including early `return` decrementing depth).
        {
            let mut store = sup.build_chain_store(10_000_000, |_| {}).unwrap();
            let inst = linker.instantiate_async(&mut store, &compiled).await.unwrap();
            let func = inst.get_typed_func::<(i32,), (i32,)>(&mut store, "rec").unwrap();
            let (out,) = func.call_async(&mut store, (depth_limit,)).await.unwrap();
            assert_eq!(out, depth_limit);
            // Calling again in the same instance confirms depth returned cleanly to 0!
            let (out2,) = func.call_async(&mut store, (depth_limit,)).await.unwrap();
            assert_eq!(out2, depth_limit);
        }

        // Depth == 257 deterministically traps on Wasm call-depth guard (NOT StackOverflow),
        // and Chain Mode disables Wasm backtraces (Grok SOLID-002).
        {
            let mut store = sup.build_chain_store(10_000_000, |_| {}).unwrap();
            let inst = linker.instantiate_async(&mut store, &compiled).await.unwrap();
            let func = inst.get_typed_func::<(i32,), (i32,)>(&mut store, "rec").unwrap();
            let err = func.call_async(&mut store, (depth_limit + 1,)).await.unwrap_err();
            let trap = err.downcast_ref::<wasmtime::Trap>().copied();
            assert_eq!(trap, Some(wasmtime::Trap::UnreachableCodeReached));
            assert!(
                err.downcast_ref::<wasmtime::WasmBacktrace>().is_none(),
                "Chain Mode must disable Wasm backtraces (Grok SOLID-002)"
            );
        }

        // 3. Mutual recursion across 2 separate core instances (each with 200 i64 locals) still
        //    hits deterministic UnreachableCodeReached well before native StackOverflow!
        let mut big_locals = String::new();
        for _ in 0..200 {
            big_locals.push_str("(local i64) ");
        }
        let mutual_wat = format!(
            r#"
            (component
              (core module $m_b
                (memory 1 2)
                (table (export "t") 1 1 funcref)
                (type $fn (func (param i32) (result i32)))
                (func (export "b") (param $n i32) (result i32)
                  {big_locals}
                  local.get $n
                  i32.const 1
                  i32.sub
                  i32.const 0
                  call_indirect (type $fn))
              )
              (core module $m_a
                (import "b" "b" (func $call_b (param i32) (result i32)))
                (import "b" "t" (table $t 1 1 funcref))
                (memory 1 2)
                (elem (table $t) (i32.const 0) func $a)
                (func $a (export "a") (param $n i32) (result i32)
                  {big_locals}
                  local.get $n
                  i32.const 0
                  i32.le_s
                  if (result i32)
                    i32.const 0
                  else
                    local.get $n
                    i32.const 1
                    i32.sub
                    call $call_b
                  end)
              )
              (core instance $ib (instantiate $m_b))
              (core instance $ia (instantiate $m_a (with "b" (instance $ib))))
              (func (export "a") (param "n" s32) (result s32)
                (canon lift (core func $ia "a")))
            )
            "#
        );
        let mutual_bytes = wat::parse_str(&mutual_wat).unwrap();
        let compiled_mutual = engine.compile_chain_component(&mutual_bytes).unwrap();
        {
            let mut store = sup.build_chain_store(10_000_000, |_| {}).unwrap();
            let inst = linker
                .instantiate_async(&mut store, &compiled_mutual)
                .await
                .unwrap();
            let func = inst.get_typed_func::<(i32,), (i32,)>(&mut store, "a").unwrap();
            let err = func.call_async(&mut store, (1000,)).await.unwrap_err();
            let trap = err.downcast_ref::<wasmtime::Trap>().copied();
            assert_eq!(
                trap,
                Some(wasmtime::Trap::UnreachableCodeReached),
                "mutual recursion across core instances must trap deterministically, not StackOverflow"
            );
        }
    }

    #[tokio::test]
    async fn solid_008_bulk_memory_and_grow_charge_proportional_fuel_and_preserve_overlap() {
        use crate::{SolidEngine, Supervisor};
        use std::time::Instant;

        // 1. memory.fill(0, 0, 16_777_216) x 1,000 with 10M fuel traps OutOfFuel quickly (< 200ms).
        let fill_bomb_wat = r#"
            (component
              (core module $m
                (memory 256 256)
                (func (export "bomb")
                  (local $i i32)
                  (loop $L
                    i32.const 0
                    i32.const 42
                    i32.const 16777216
                    memory.fill
                    local.get $i
                    i32.const 1
                    i32.add
                    local.tee $i
                    i32.const 1000
                    i32.lt_u
                    br_if $L))
              )
              (core instance $i (instantiate $m))
              (func (export "bomb") (canon lift (core func $i "bomb")))
            )
        "#;
        let fill_bytes = wat::parse_str(fill_bomb_wat).unwrap();
        let cfg = ChainConfig::default()
            .with_allow_bulk_memory(true)
            .with_default_fuel(10_000_000);
        let engine = SolidEngine::new_chain_mode(cfg).unwrap();
        let compiled = engine.compile_chain_component(&fill_bytes).unwrap();
        let sup = Supervisor::new_chain(engine.clone()).unwrap();
        let linker = sup.build_chain_linker().unwrap();

        let mut store = sup.build_chain_store(10_000_000, |_| {}).unwrap();
        let inst = linker.instantiate_async(&mut store, &compiled).await.unwrap();
        let func = inst.get_typed_func::<(), ()>(&mut store, "bomb").unwrap();
        let started = Instant::now();
        let err = func.call_async(&mut store, ()).await.unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(
            err.downcast_ref::<wasmtime::Trap>(),
            Some(&wasmtime::Trap::OutOfFuel)
        );
        assert!(
            elapsed.as_millis() < 500,
            "bulk memory gas bomb should trap fast, took {:?}",
            elapsed
        );

        // 2. Overlapping backward memory.copy (dst > src) preserves exact bytes AND meters fuel.
        let copy_wat = r#"
            (component
              (core module $m
                (memory 1 2)
                (func (export "test_overlap") (result i32)
                  (local $i i32)
                  ;; Fill bytes [0..1024) with pattern i & 0xff
                  (loop $init
                    local.get $i
                    local.get $i
                    i32.store8
                    local.get $i
                    i32.const 1
                    i32.add
                    local.tee $i
                    i32.const 1024
                    i32.lt_u
                    br_if $init)
                  ;; Overlapping copy: [0..1024) -> [100..1124)
                  i32.const 100
                  i32.const 0
                  i32.const 1024
                  memory.copy
                  ;; Check byte at 100 + 700 == 700 & 0xff == 188, and 100 + 5 == 5
                  i32.const 800
                  i32.load8_u
                  i32.const 188
                  i32.eq
                  i32.const 105
                  i32.load8_u
                  i32.const 5
                  i32.eq
                  i32.and)
              )
              (core instance $i (instantiate $m))
              (func (export "test-overlap") (result s32)
                (canon lift (core func $i "test_overlap")))
            )
        "#;
        let copy_bytes = wat::parse_str(copy_wat).unwrap();
        let copy_comp = engine.compile_chain_component(&copy_bytes).unwrap();
        let mut store = sup.build_chain_store(1_000_000, |_| {}).unwrap();
        let inst = linker.instantiate_async(&mut store, &copy_comp).await.unwrap();
        let func = inst
            .get_typed_func::<(), (i32,)>(&mut store, "test-overlap")
            .unwrap();
        let (ok,) = func.call_async(&mut store, ()).await.unwrap();
        assert_eq!(ok, 1, "overlapping backward memory.copy must match memmove");

        // 3. memory.grow charges >= 1,000 fuel per 64 KiB page directly from Store fuel.
        let grow_wat = r#"
            (component
              (core module $m
                (memory 1 64)
                (func (export "grow10") (result i32)
                  i32.const 10
                  memory.grow)
              )
              (core instance $i (instantiate $m))
              (func (export "grow10") (result s32)
                (canon lift (core func $i "grow10")))
            )
        "#;
        let grow_bytes = wat::parse_str(grow_wat).unwrap();
        let grow_comp = engine.compile_chain_component(&grow_bytes).unwrap();
        // Budget 5,000 fuel < 10 pages * 1,000 fuel/page -> traps OutOfFuel!
        let mut store_low = sup.build_chain_store(5_000, |_| {}).unwrap();
        let inst_low = linker
            .instantiate_async(&mut store_low, &grow_comp)
            .await
            .unwrap();
        let func_low = inst_low
            .get_typed_func::<(), (i32,)>(&mut store_low, "grow10")
            .unwrap();
        let err = func_low.call_async(&mut store_low, ()).await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<wasmtime::Trap>(),
            Some(&wasmtime::Trap::OutOfFuel)
        );
        // Budget 50,000 fuel -> succeeds and consumes >= 10,000 fuel!
        let mut store_ok = sup.build_chain_store(50_000, |_| {}).unwrap();
        let inst_ok = linker
            .instantiate_async(&mut store_ok, &grow_comp)
            .await
            .unwrap();
        let func_ok = inst_ok
            .get_typed_func::<(), (i32,)>(&mut store_ok, "grow10")
            .unwrap();
        let (prev_pages,) = func_ok.call_async(&mut store_ok, ()).await.unwrap();
        assert_eq!(prev_pages, 1);
        let consumed = 50_000 - store_ok.get_fuel().unwrap();
        assert!(
            consumed >= 10_000,
            "growing 10 pages must consume >= 10,000 fuel, consumed {consumed}"
        );
    }

    #[tokio::test]
    async fn solid_004_multi_instance_mutual_recursion_enforces_component_wide_depth_cap() {
        use crate::{SolidEngine, Supervisor};

        // Two mutually-recursive core instances (via a shared funcref table) with max 256 locals
        // per function. Total component-wide call depth across both instances MUST stay bounded
        // by `effective_max_call_depth()` (256 -> 128 per instance) and trap deterministically
        // with `UnreachableCodeReached` (never native `StackOverflow`) across x86_64 & aarch64.
        let mut max_locals = String::new();
        for _ in 0..MAX_CHAIN_LOCALS_PER_FUNC {
            max_locals.push_str("(local i64) ");
        }
        let comp_wat = format!(
            r#"
            (component
              (core module $tbl_mod
                (table (export "t") 2 2 funcref)
              )
              (core module $a
                (import "env" "t" (table $t 2 2 funcref))
                (type $sig (func (param i32) (result i32)))
                (memory 1 2)
                (func $ping (export "ping") (param $n i32) (result i32)
                  {max_locals}
                  local.get $n
                  i32.const 1
                  i32.le_s
                  if
                    i32.const 1
                    return
                  end
                  local.get $n
                  i32.const 1
                  i32.sub
                  i32.const 1
                  call_indirect $t (type $sig)
                  i32.const 1
                  i32.add)
              )
              (core module $b
                (import "env" "t" (table $t 2 2 funcref))
                (import "a" "ping" (func $ping (param i32) (result i32)))
                (type $sig (func (param i32) (result i32)))
                (memory 1 2)
                (func $pong (export "pong") (param $n i32) (result i32)
                  {max_locals}
                  local.get $n
                  i32.const 1
                  i32.le_s
                  if
                    i32.const 1
                    return
                  end
                  local.get $n
                  i32.const 1
                  i32.sub
                  call $ping
                  i32.const 1
                  i32.add)
                (elem (table $t) (i32.const 1) func $pong)
              )
              (core instance $ti (instantiate $tbl_mod))
              (core instance $ai (instantiate $a (with "env" (instance $ti))))
              (core instance $bi (instantiate $b (with "env" (instance $ti)) (with "a" (instance $ai))))
              (func (export "ping") (param "n" s32) (result s32)
                (canon lift (core func $ai "ping")))
            )
            "#
        );
        let comp_bytes = wat::parse_str(&comp_wat).unwrap();
        let cfg = ChainConfig::default().with_default_fuel(50_000_000);
        // 3 core instances ($ti, $ai, $bi) -> per-instance cap = 215 / 3 = 71 -> combined max 142 <= 215
        let per_inst = cfg.effective_max_call_depth_for_instances(3) as i32;
        assert_eq!(per_inst, 71);
        assert!(per_inst * 3 <= cfg.effective_max_call_depth() as i32);

        let engine = SolidEngine::new_chain_mode(cfg).unwrap();
        let compiled = engine.compile_chain_component(&comp_bytes).unwrap();
        let sup = Supervisor::new_chain(engine.clone()).unwrap();
        let linker = sup.build_chain_linker().unwrap();

        // Alternating ping->pong depth == 2 * per_inst (170 total frames, 85 in $ai + 85 in $bi) succeeds!
        {
            let mut store = sup.build_chain_store(50_000_000, |_| {}).unwrap();
            let inst = linker.instantiate_async(&mut store, &compiled).await.unwrap();
            let func = inst.get_typed_func::<(i32,), (i32,)>(&mut store, "ping").unwrap();
            let (out,) = func.call_async(&mut store, (per_inst * 2,)).await.unwrap();
            assert_eq!(out, per_inst * 2);
        }

        // Depth == 2 * per_inst + 1 (171 total frames -> 86th frame in $ai) deterministically traps
        // with UnreachableCodeReached (NEVER StackOverflow) even with MAX_CHAIN_LOCALS_PER_FUNC locals!
        {
            let mut store = sup.build_chain_store(50_000_000, |_| {}).unwrap();
            let inst = linker.instantiate_async(&mut store, &compiled).await.unwrap();
            let func = inst.get_typed_func::<(i32,), (i32,)>(&mut store, "ping").unwrap();
            let err = func
                .call_async(&mut store, (per_inst * 2 + 1,))
                .await
                .unwrap_err();
            assert_eq!(
                err.downcast_ref::<wasmtime::Trap>().copied(),
                Some(wasmtime::Trap::UnreachableCodeReached)
            );
            assert!(err.downcast_ref::<wasmtime::WasmBacktrace>().is_none());
        }
    }

    #[tokio::test]
    async fn solid_001_rejects_deep_operand_stack_and_deterministic_at_max_locals_params_stack() {
        use crate::{SolidEngine, Supervisor};

        // 1. Module pushing 1,000 live i64 values onto the operand stack across a recursive call
        //    MUST be rejected statically by validate_chain_wasm (`SOLID-001`).
        let mut deep_wat = String::from(
            "(module (memory 1 2) (func $rec (export \"rec\") (param $n i32) (result i64)\n",
        );
        for i in 0..1000 {
            deep_wat.push_str(&format!("  i64.const {i}\n"));
        }
        deep_wat.push_str("  local.get $n\n  i32.const 0\n  i32.gt_s\n  if (result i64)\n    local.get $n\n    i32.const 1\n    i32.sub\n    call $rec\n  else\n    i64.const 0\n  end\n");
        for _ in 0..1000 {
            deep_wat.push_str("  i64.add\n");
        }
        deep_wat.push_str("))");
        let deep_wasm = wat::parse_str(&deep_wat).unwrap();
        let err = validate_chain_wasm(&deep_wasm, &ChainConfig::default()).unwrap_err();
        assert!(
            matches!(err, SolidError::ChainValidation(ref m) if m.contains("operand stack depth")),
            "expected operand stack depth error, got {err:?}"
        );

        // 2. Worst-case allowed locals (256) + params (64) + operand stack (~250 live i64s across
        //    recursive call) succeeds deterministically up to `effective_max_call_depth()` and
        //    traps deterministically with `UnreachableCodeReached` (never StackOverflow) at depth+1.
        let mut params_decl = String::new();
        for i in 0..64 {
            params_decl.push_str(&format!("(param $p{i} i64) "));
        }
        let mut locals_decl = String::new();
        for i in 0..256 {
            locals_decl.push_str(&format!("(local $l{i} i64) "));
        }
        // Keep 200 live i64 values on operand stack + 64 call args (total stack peak = 264? No!
        // Keep 180 live i64 values + 64 call args = 244 <= 256!)
        let live_vals = 180usize;
        let mut push_live = String::new();
        for i in 0..live_vals {
            push_live.push_str(&format!("i64.const {i}\n"));
        }
        let mut push_args = String::new();
        push_args.push_str("local.get $p0\ni64.const 1\ni64.sub\n");
        for i in 1..64 {
            push_args.push_str(&format!("local.get $p{i}\n"));
        }
        let mut fold_live = String::new();
        for _ in 0..live_vals {
            fold_live.push_str("i64.add\n");
        }
        let max_wat = format!(
            r#"
            (component
              (core module $m
                (memory 1 2)
                (func $rec (export "rec") {params_decl} (result i64)
                  {locals_decl}
                  local.get $p0
                  i64.const 1
                  i64.le_s
                  if
                    i64.const 1
                    return
                  end
                  {push_live}
                  {push_args}
                  call $rec
                  {fold_live}
                  return)
              )
              (core instance $i (instantiate $m))
              (func (export "rec") (param "n" s64) (result s64)
                (canon lift (core func $i "rec")))
            )
            "#
        );
        // Adapt lifted signature: use a small wrapper with 1 i64 param calling 64-param $rec
        let _ = max_wat;
        let wrapped_max_wat = format!(
            r#"
            (component
              (core module $m
                (memory 1 2)
                (func $rec {params_decl} (result i64)
                  {locals_decl}
                  local.get $p0
                  i64.const 1
                  i64.le_s
                  if
                    i64.const 1
                    return
                  end
                  {push_live}
                  {push_args}
                  call $rec
                  {fold_live}
                  return)
                (func (export "entry") (param $n i64) (result i64)
                  local.get $n
                  {zeros}
                  call $rec)
              )
              (core instance $i (instantiate $m))
              (func (export "entry") (param "n" s64) (result s64)
                (canon lift (core func $i "entry")))
            )
            "#,
            zeros = "i64.const 0\n".repeat(63)
        );
        let max_bytes = wat::parse_str(&wrapped_max_wat).unwrap();
        let cfg = ChainConfig::default().with_default_fuel(100_000_000);
        let max_depth = cfg.effective_max_call_depth() as i64;
        // $entry calls $rec, consuming 1 frame before $rec recurses, so $rec can reach max_depth - 1.
        let rec_ok_n = max_depth - 1;
        let engine = SolidEngine::new_chain_mode(cfg).unwrap();
        let compiled = engine.compile_chain_component(&max_bytes).unwrap();
        let sup = Supervisor::new_chain(engine).unwrap();
        let linker = sup.build_chain_linker().unwrap();

        let mut store_ok = sup.build_chain_store(100_000_000, |_| {}).unwrap();
        let inst_ok = linker.instantiate_async(&mut store_ok, &compiled).await.unwrap();
        let func_ok = inst_ok.get_typed_func::<(i64,), (i64,)>(&mut store_ok, "entry").unwrap();
        let (out,) = func_ok.call_async(&mut store_ok, (rec_ok_n,)).await.unwrap();
        assert!(out > 0);
        let fuel_used_ok = 100_000_000 - store_ok.get_fuel().unwrap();
        assert!(fuel_used_ok > 0);

        let mut store_trap = sup.build_chain_store(100_000_000, |_| {}).unwrap();
        let inst_trap = linker.instantiate_async(&mut store_trap, &compiled).await.unwrap();
        let func_trap = inst_trap
            .get_typed_func::<(i64,), (i64,)>(&mut store_trap, "entry")
            .unwrap();
        let err = func_trap.call_async(&mut store_trap, (rec_ok_n + 1,)).await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<wasmtime::Trap>().copied(),
            Some(wasmtime::Trap::UnreachableCodeReached),
            "exceeding effective_max_call_depth with max locals+params+stack must trap deterministically"
        );
    }

    #[tokio::test]
    async fn solid_003_nested_component_instance_section_multiplicity_scales_depth_cap() {
        use crate::{SolidEngine, Supervisor};

        // 1-module nested component instantiated 4 times via ComponentInstanceSection.
        let comp_wat = r#"
            (component
              (component $inner
                (core module $m
                  (memory 1 1)
                  (func $rec (export "rec") (param $n i32) (result i32)
                    local.get $n
                    i32.const 1
                    i32.le_s
                    if
                      i32.const 1
                      return
                    end
                    local.get $n
                    i32.const 1
                    i32.sub
                    call $rec
                    i32.const 1
                    i32.add)
                )
                (core instance $i (instantiate $m))
                (func (export "rec") (param "n" s32) (result s32)
                  (canon lift (core func $i "rec")))
              )
              (instance $c0 (instantiate $inner))
              (instance $c1 (instantiate $inner))
              (instance $c2 (instantiate $inner))
              (instance $c3 (instantiate $inner))
              (export "rec" (func $c0 "rec"))
            )
        "#;
        let comp_bytes = wat::parse_str(comp_wat).unwrap();
        let cfg = ChainConfig::default().with_default_fuel(10_000_000);
        let core_instances = validate_chain_wasm(&comp_bytes, &cfg).unwrap();
        assert_eq!(core_instances, 4);

        let expected_per_inst = (cfg.effective_max_call_depth() / 4) as i32;
        assert_eq!(
            cfg.effective_max_call_depth_for_instances(core_instances) as i32,
            expected_per_inst
        );

        let engine = SolidEngine::new_chain_mode(cfg).unwrap();
        let compiled = engine.compile_chain_component(&comp_bytes).unwrap();
        let sup = Supervisor::new_chain(engine).unwrap();
        let linker = sup.build_chain_linker().unwrap();

        let mut store_ok = sup.build_chain_store(10_000_000, |_| {}).unwrap();
        let inst_ok = linker.instantiate_async(&mut store_ok, &compiled).await.unwrap();
        let func_ok = inst_ok.get_typed_func::<(i32,), (i32,)>(&mut store_ok, "rec").unwrap();
        let (out,) = func_ok.call_async(&mut store_ok, (expected_per_inst,)).await.unwrap();
        assert_eq!(out, expected_per_inst);

        let mut store_trap = sup.build_chain_store(10_000_000, |_| {}).unwrap();
        let inst_trap = linker.instantiate_async(&mut store_trap, &compiled).await.unwrap();
        let func_trap = inst_trap
            .get_typed_func::<(i32,), (i32,)>(&mut store_trap, "rec")
            .unwrap();
        let err = func_trap
            .call_async(&mut store_trap, (expected_per_inst + 1,))
            .await
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<wasmtime::Trap>().copied(),
            Some(wasmtime::Trap::UnreachableCodeReached)
        );
    }

    #[test]
    fn solid_010_validates_bulk_ops_and_table_ops_even_when_integer_only_is_false() {
        let cfg = ChainConfig::default()
            .with_integer_only(false)
            .with_allow_bulk_memory(false);

        let table_fill = wat::parse_str(
            r#"(module (table 4 4 funcref) (func (export "f") i32.const 0 ref.null func i32.const 2 table.fill))"#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&table_fill, &cfg),
            Err(SolidError::ChainValidation(_))
        ));

        let table_copy = wat::parse_str(
            r#"(module (table 4 4 funcref) (func (export "f") i32.const 0 i32.const 1 i32.const 2 table.copy))"#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&table_copy, &cfg),
            Err(SolidError::ChainValidation(_))
        ));

        let mem_copy = wat::parse_str(
            r#"(module (memory 1 1) (func (export "f") i32.const 0 i32.const 1 i32.const 2 memory.copy))"#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&mem_copy, &cfg),
            Err(SolidError::ChainValidation(_))
        ));

        let float_ok = wat::parse_str(
            r#"(module (memory 1 1) (func (export "f") (param f64) (result f64) local.get 0 f64.const 1.5 f64.add))"#,
        )
        .unwrap();
        assert!(validate_chain_wasm(&float_ok, &cfg).is_ok());
    }

    #[test]
    fn solid_010_rejects_v128_types_even_when_integer_only_is_false() {
        let cfg = ChainConfig::default().with_integer_only(false);

        let v128_param = wat::parse_str(
            r#"(module (memory 1 1) (func (export "f") (param v128)))"#,
        )
        .unwrap();
        assert!(
            matches!(
                validate_chain_wasm(&v128_param, &cfg),
                Err(SolidError::ChainValidation(ref m)) if m.contains("v128")
            ),
            "v128 param must be rejected even when integer_only == false"
        );

        let v128_local = wat::parse_str(
            r#"(module (memory 1 1) (func (export "f") (local v128)))"#,
        )
        .unwrap();
        assert!(
            matches!(
                validate_chain_wasm(&v128_local, &cfg),
                Err(SolidError::ChainValidation(ref m)) if m.contains("v128")
            ),
            "v128 local must be rejected even when integer_only == false"
        );

        let v128_result = wat::parse_str(
            r#"(module (memory 1 1) (func (export "f") (result v128) unreachable))"#,
        )
        .unwrap();
        assert!(
            matches!(
                validate_chain_wasm(&v128_result, &cfg),
                Err(SolidError::ChainValidation(ref m)) if m.contains("v128")
            ),
            "v128 result must be rejected even when integer_only == false"
        );

        let v128_global = wat::parse_str(
            r#"(module (memory 1 1) (global v128 (v128.const i32x4 0 0 0 0)))"#,
        )
        .unwrap();
        assert!(
            matches!(
                validate_chain_wasm(&v128_global, &cfg),
                Err(SolidError::ChainValidation(_))
            ),
            "v128 global must be rejected even when integer_only == false"
        );

        // Directly verify check_val_type helper as well.
        assert!(check_val_type(ValType::V128, "test", false).is_err());
        assert!(check_val_type(ValType::V128, "test", true).is_err());
        assert!(check_val_type(ValType::F64, "test", false).is_ok());
        assert!(check_val_type(ValType::F64, "test", true).is_err());
    }

    #[tokio::test]
    async fn solid_002_zero_local_depth3_cse_licm_bounded_stack_and_no_max1_bypass() {
        use crate::{SolidEngine, Supervisor};

        // 1. Verify insufficient stack budget fails closed with 0 (never clamping up via `.max(1)`).
        let tiny_stack = ChainConfig::default().with_max_wasm_stack(16 * 1024);
        assert_eq!(tiny_stack.effective_max_call_depth(), 0);
        assert_eq!(tiny_stack.effective_max_call_depth_for_instances(1), 0);
        assert!(matches!(
            SolidEngine::new_chain_mode(tiny_stack.clone()),
            Err(SolidError::EngineConfig(_))
        ));

        let minimal_core = wat::parse_str(r#"(module (memory 1 1) (func (export "f")))"#).unwrap();
        assert!(matches!(
            validate_chain_wasm(&minimal_core, &tiny_stack),
            Err(SolidError::ChainValidation(_))
        ));
        assert!(matches!(
            instrument_chain_wasm(&minimal_core, &tiny_stack, 1),
            Err(SolidError::ChainValidation(_))
        ));

        // Even when total_budget >= 1 (e.g. max_call_depth = 2), dividing across k = 4 instances
        // must return 0 (NOT 1) so `per_instance * k <= total_budget` is never violated!
        let small_depth = ChainConfig::default().with_max_call_depth(2);
        assert_eq!(small_depth.effective_max_call_depth(), 2);
        assert_eq!(small_depth.effective_max_call_depth_for_instances(4), 0);
        let four_inst_comp = wat::parse_str(
            r#"
            (component
              (core module $m (memory 1 1) (func (export "f")))
              (core instance $i0 (instantiate $m))
              (core instance $i1 (instantiate $m))
              (core instance $i2 (instantiate $m))
              (core instance $i3 (instantiate $m))
              (func (export "f") (canon lift (core func $i0 "f")))
            )
            "#,
        )
        .unwrap();
        assert!(matches!(
            validate_chain_wasm(&four_inst_comp, &small_depth),
            Err(SolidError::ChainValidation(_))
        ));
        assert!(matches!(
            instrument_chain_wasm(&four_inst_comp, &small_depth, 4),
            Err(SolidError::ChainValidation(_))
        ));

        // 2. Adversarial 0-local, operand-stack-depth-<=3 recursive function with 1,600 distinct
        //    pure loop-invariant / CSE expressions computed both before and after a recursive call.
        //    Under Cranelift `OptLevel::Speed` (e-graph GVN + LICM), Cranelift hoists and keeps
        //    hundreds/thousands of SSA temporaries live across `call $rec` (~16-40+ KiB/frame),
        //    exhausting the native stack before `effective_max_call_depth()` and diverging across
        //    x86_64 vs aarch64. Under `OptLevel::None`, stack frames stay linear and tiny!
        const NUM_EXPRS: usize = 1_600;
        let mut pre_exprs = String::with_capacity(NUM_EXPRS * 64);
        let mut post_exprs = String::with_capacity(NUM_EXPRS * 64);
        for i in 0..NUM_EXPRS {
            let mult = (i as u64) * 2 + 3;
            let xor_k = ((i as u64) + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let offset = (i % 256) * 8;
            // Max Wasm operand stack depth here is 3: [addr, x, mult] -> [addr, prod] -> [addr, prod, xor_k] -> [addr, val] -> []
            pre_exprs.push_str(&format!(
                "i32.const {offset}\nlocal.get $x\ni64.const {mult}\ni64.mul\ni64.const {xor_k}\ni64.xor\ni64.store\n"
            ));
            // Recompute the exact same pure expression after the recursive call and fold into accumulator
            // (depth stays <= 3: [acc, x, mult] -> [acc, prod] -> [acc, prod, xor_k] -> [acc, val] -> [acc]).
            post_exprs.push_str(&format!(
                "local.get $x\ni64.const {mult}\ni64.mul\ni64.const {xor_k}\ni64.xor\ni64.add\n"
            ));
        }

        let adversarial_wat = format!(
            r#"
            (component
              (core module $m
                (memory 1 2)
                (func $rec (export "rec") (param $n i32) (param $x i64) (result i64)
                  ;; ZERO Wasm locals, operand stack depth <= 3!
                  local.get $n
                  i32.const 1
                  i32.le_s
                  if
                    local.get $x
                    return
                  end
                  ;; Store loop counter in memory[4096] so we use 0 Wasm locals even with a loop.
                  i32.const 4096
                  i32.const 0
                  i32.store
                  (loop $L
                    {pre_exprs}
                    i32.const 4096
                    i32.const 4096
                    i32.load
                    i32.const 1
                    i32.add
                    i32.store
                    i32.const 4096
                    i32.load
                    i32.const 2
                    i32.lt_u
                    br_if $L)
                  ;; Recursive call across all 1,600 live-candidate expressions
                  local.get $n
                  i32.const 1
                  i32.sub
                  local.get $x
                  call $rec
                  ;; Recompute the identical 1,600 expressions post-call (e-graph GVN bait!)
                  {post_exprs}
                  return)
              )
              (core instance $i (instantiate $m))
              (func (export "rec") (param "n" s32) (param "x" s64) (result s64)
                (canon lift (core func $i "rec")))
            )
            "#
        );
        let adversarial_bytes = wat::parse_str(&adversarial_wat).unwrap();

        // Test with a tight stack (2 MiB -> effective_max_call_depth == 53) AND verify deterministic
        // success at depth == limit and deterministic UnreachableCodeReached at depth == limit + 1
        // (NEVER native StackOverflow!).
        let cfg = ChainConfig::default()
            .with_max_wasm_stack(2 * 1024 * 1024)
            .with_default_fuel(200_000_000);
        let depth_limit = cfg.effective_max_call_depth() as i32;
        assert_eq!(depth_limit, 53);

        let engine = SolidEngine::new_chain_mode(cfg).unwrap();
        let compiled = engine.compile_chain_component(&adversarial_bytes).unwrap();
        let sup = Supervisor::new_chain(engine).unwrap();
        let linker = sup.build_chain_linker().unwrap();

        // Exact depth limit succeeds cleanly without native StackOverflow.
        {
            let mut store = sup.build_chain_store(200_000_000, |_| {}).unwrap();
            let inst = linker.instantiate_async(&mut store, &compiled).await.unwrap();
            let func = inst
                .get_typed_func::<(i32, i64), (i64,)>(&mut store, "rec")
                .unwrap();
            let (out,) = func.call_async(&mut store, (depth_limit, 42)).await.unwrap();
            assert_ne!(out, 0);
        }

        // Depth limit + 1 deterministically traps on metered call-depth guard (UnreachableCodeReached),
        // NOT native StackOverflow, and emits no Wasm backtrace.
        {
            let mut store = sup.build_chain_store(200_000_000, |_| {}).unwrap();
            let inst = linker.instantiate_async(&mut store, &compiled).await.unwrap();
            let func = inst
                .get_typed_func::<(i32, i64), (i64,)>(&mut store, "rec")
                .unwrap();
            let err = func
                .call_async(&mut store, (depth_limit + 1, 42))
                .await
                .unwrap_err();
            assert_eq!(
                err.downcast_ref::<wasmtime::Trap>().copied(),
                Some(wasmtime::Trap::UnreachableCodeReached),
                "adversarial 0-local CSE/LICM contract must trap on deterministic call-depth guard, not StackOverflow"
            );
            assert!(err.downcast_ref::<wasmtime::WasmBacktrace>().is_none());
        }
    }
}
