use crate::chain::{instrument_chain_wasm, validate_chain_wasm, ChainConfig};
use crate::error::{SolidError, SolidResult};
use crate::metering::MeteringConfig;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use wasmtime::component::Component;
use wasmtime::{
    Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig, WasmBacktraceDetails,
};

/// Shared Wasmtime engine with optional deterministic fuel metering and epoch interruption.
#[derive(Clone)]
pub struct SolidEngine {
    engine: Engine,
    metering: MeteringConfig,
    chain_config: Option<ChainConfig>,
    current_epoch: Arc<AtomicU64>,
    _ticker_guard: Option<Arc<EpochTickerGuard>>,
}

struct EpochTickerGuard {
    stop: Arc<AtomicBool>,
}

impl Drop for EpochTickerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl SolidEngine {
    pub fn new(metering: MeteringConfig) -> SolidResult<Self> {
        let mut config = Config::new();
        config.wasm_component_model(true);

        if metering.fuel.is_some() {
            config.consume_fuel(true);
        }
        if metering.epoch_interval.is_some() {
            config.epoch_interruption(true);
        }

        let engine = Engine::new(&config).map_err(|e| SolidError::EngineConfig(e.to_string()))?;
        let current_epoch = Arc::new(AtomicU64::new(0));

        let ticker_guard = if let Some(interval) = metering.epoch_interval {
            let stop = Arc::new(AtomicBool::new(false));
            let stop_clone = stop.clone();
            let engine_clone = engine.clone();
            let epoch_counter = current_epoch.clone();

            // Always run the epoch ticker on its own dedicated OS thread so that even
            // in single-vCPU containers (e.g. Docker `cpus: "1.0"`), a CPU-bound Wasm loop
            // running on Tokio worker threads can never starve epoch increments!
            std::thread::Builder::new()
                .name("solid-epoch-ticker".to_string())
                .spawn(move || {
                    while !stop_clone.load(Ordering::Relaxed) {
                        std::thread::sleep(interval);
                        engine_clone.increment_epoch();
                        epoch_counter.fetch_add(1, Ordering::Relaxed);
                    }
                })
                .map_err(|e| SolidError::EngineConfig(e.to_string()))?;

            Some(Arc::new(EpochTickerGuard { stop }))
        } else {
            None
        };

        Ok(Self {
            engine,
            metering,
            chain_config: None,
            current_epoch,
            _ticker_guard: ticker_guard,
        })
    }

    /// Creates a deterministic Chain Mode engine configured for consensus-critical smart contracts.
    ///
    /// Enforces:
    /// - `consume_fuel(true)` for exact instruction-level gas metering
    /// - `epoch_interruption(false)` (no wall-clock non-determinism)
    /// - `memory_init_cow(false)` (deterministic instantiation fuel across platforms)
    /// - `cranelift_nan_canonicalization(true)` (defense-in-depth alongside integer-only gate)
    /// - `cranelift_opt_level(OptLevel::None)` and `compiler_inlining(Inlining::No)` so Cranelift
    ///   never runs e-graph GVN/CSE/LICM hoisting that can bloat native stack frames across calls
    ///   and diverge across `x86_64` vs `aarch64` (`SOLID-002`)
    /// - Pinned WebAssembly proposal flags (`wasm_threads(false)`, `wasm_relaxed_simd(false)`, `wasm_simd(false)`)
    /// - Optional Wasmtime pooling allocator for parallel zero-JIT `.cwasm` execution
    pub fn new_chain_mode(chain_config: ChainConfig) -> SolidResult<Self> {
        if chain_config.max_call_depth > 0 && chain_config.effective_max_call_depth() == 0 {
            return Err(SolidError::EngineConfig(format!(
                "max_wasm_stack ({}) is insufficient for even 1 worst-case frame under configured max_call_depth ({})",
                chain_config.max_wasm_stack, chain_config.max_call_depth
            )));
        }

        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        config.epoch_interruption(false);
        config.memory_init_cow(false);
        config.cranelift_nan_canonicalization(true);
        // Disable Cranelift e-graph GVN/CSE/LICM/alias-analysis passes and function inlining so
        // native stack frames stay linear and strictly bounded by Wasm locals + params + operand
        // stack on both x86_64 and aarch64 (SOLID-002).
        config.cranelift_opt_level(wasmtime::OptLevel::None);
        config.compiler_inlining(wasmtime::Inlining::No);
        unsafe {
            config.cranelift_flag_set("enable_licm", "false");
            config.cranelift_flag_set("enable_alias_analysis", "false");
        }
        config.cranelift_regalloc_algorithm(wasmtime::RegallocAlgorithm::Backtracking);
        // Disable host/Wasm backtraces in Chain Mode so trap strings are canonical and never
        // leak platform- or debug-symbol-dependent backtraces across consensus (Grok SOLID-002).
        config.wasm_backtrace_max_frames(None);
        config.wasm_backtrace_details(WasmBacktraceDetails::Disable);

        // Ensure fiber async stack strictly exceeds max_wasm_stack so deterministic Wasm-level
        // call-depth metering always fires before native stack overflow on all architectures (SOLID-007).
        let async_stack_size = chain_config
            .max_wasm_stack
            .saturating_add(1024 * 1024)
            .max(2 * 1024 * 1024);
        config.async_stack_size(async_stack_size);
        config.max_wasm_stack(chain_config.max_wasm_stack);

        // Pin portable baseline ISA Cranelift flags so CPU feature auto-detection does not vary
        // codegen across heterogeneous validator CPUs within each architecture (SOLID-007).
        #[cfg(target_arch = "x86_64")]
        unsafe {
            for flag in [
                "has_sse3",
                "has_ssse3",
                "has_sse41",
                "has_sse42",
                "has_avx",
                "has_avx2",
                "has_fma",
                "has_avx512bitalg",
                "has_avx512dq",
                "has_avx512vl",
                "has_avx512vbmi",
                "has_avx512f",
                "has_popcnt",
                "has_bmi1",
                "has_bmi2",
                "has_lzcnt",
            ] {
                config.cranelift_flag_set(flag, "false");
            }
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            for flag in [
                "has_lse",
                "has_pauth",
                "has_fp16",
                "has_dotprod",
                "has_i8mm",
                "sign_return_address",
                "use_bti",
            ] {
                config.cranelift_flag_set(flag, "false");
            }
        }

        // Pin exact Wasm proposal feature flags for cross-architecture consensus determinism.
        config.wasm_threads(false);
        config.wasm_shared_everything_threads(false);
        config.wasm_relaxed_simd(false);
        config.wasm_simd(false);
        config.wasm_tail_call(false);
        config.wasm_exceptions(false);
        config.wasm_gc(false);
        config.wasm_memory64(false);
        config.wasm_multi_memory(false);
        config.wasm_function_references(false);
        config.wasm_extended_const(false);
        config.wasm_wide_arithmetic(false);
        config.wasm_custom_page_sizes(false);
        config.wasm_stack_switching(false);
        config.wasm_multi_value(true);
        config.wasm_bulk_memory(true);
        config.wasm_reference_types(true);

        if let Some(pool) = &chain_config.pooling {
            let mut pooling_cfg = PoolingAllocationConfig::default();
            pooling_cfg.total_component_instances(pool.total_component_instances);
            pooling_cfg.total_core_instances(pool.total_core_instances);
            pooling_cfg.total_memories(pool.total_memories);
            pooling_cfg.max_memory_size(pool.max_memory_size);
            pooling_cfg.total_tables(pool.total_tables);
            pooling_cfg.table_elements(pool.table_elements);
            pooling_cfg.total_stacks(pool.total_stacks);
            config.allocation_strategy(InstanceAllocationStrategy::Pooling(pooling_cfg));
        }

        let engine = Engine::new(&config).map_err(|e| SolidError::EngineConfig(e.to_string()))?;
        let metering = MeteringConfig {
            fuel: Some(chain_config.default_fuel),
            epoch_interval: None,
            max_memory_bytes: Some(chain_config.max_memory_bytes),
        };

        Ok(Self {
            engine,
            metering,
            chain_config: Some(chain_config),
            current_epoch: Arc::new(AtomicU64::new(0)),
            _ticker_guard: None,
        })
    }

    pub fn chain_config(&self) -> Option<&ChainConfig> {
        self.chain_config.as_ref()
    }

    /// Validates raw Wasm/component bytes against this engine's `ChainConfig` (or default `ChainConfig`).
    pub fn validate_chain_component(&self, wasm_bytes: &[u8]) -> SolidResult<()> {
        if let Some(cfg) = &self.chain_config {
            validate_chain_wasm(wasm_bytes, cfg).map(|_| ())
        } else {
            validate_chain_wasm(wasm_bytes, &ChainConfig::default()).map(|_| ())
        }
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn metering(&self) -> &MeteringConfig {
        &self.metering
    }

    pub fn current_epoch(&self) -> u64 {
        self.current_epoch.load(Ordering::Relaxed)
    }

    /// Converts a wall-clock timeout duration into a target epoch number.
    pub fn deadline_epoch_for(&self, timeout: Duration) -> Option<u64> {
        let interval = self.metering.epoch_interval?;
        let nanos = interval.as_nanos().max(1);
        let ticks = ((timeout.as_nanos() + nanos - 1) / nanos).max(1) as u64;
        Some(self.current_epoch().saturating_add(ticks))
    }

    /// Compiles portable `wasip2` component bytes into a `Component`.
    ///
    /// When the engine is in Chain Mode (`SolidEngine::new_chain_mode`), this automatically
    /// runs the deterministic integer-only & bounded-memory validation gate AND injects
    /// deterministic call-depth / bulk-memory / growth fuel instrumentation before compiling.
    pub fn compile_component(&self, wasm_bytes: &[u8]) -> SolidResult<Component> {
        if let Some(cfg) = &self.chain_config {
            let core_instances = validate_chain_wasm(wasm_bytes, cfg)?;
            let instrumented = instrument_chain_wasm(wasm_bytes, cfg, core_instances)?;
            return Component::new(&self.engine, &instrumented)
                .map_err(|e| SolidError::Compile(e.to_string()));
        }
        Component::new(&self.engine, wasm_bytes)
            .map_err(|e| SolidError::Compile(e.to_string()))
    }

    /// Explicitly validates `wasm_bytes` against `ChainConfig`, injects deterministic
    /// call-depth and bulk-memory/grow fuel instrumentation, and compiles into a `Component`.
    pub fn compile_chain_component(&self, wasm_bytes: &[u8]) -> SolidResult<Component> {
        let cfg = self.chain_config.clone().unwrap_or_default();
        let core_instances = validate_chain_wasm(wasm_bytes, &cfg)?;
        let instrumented = instrument_chain_wasm(wasm_bytes, &cfg, core_instances)?;
        Component::new(&self.engine, &instrumented)
            .map_err(|e| SolidError::Compile(e.to_string()))
    }

    /// Serializes a compiled component into a target-specific `.cwasm` slice for fast cold starts.
    pub fn serialize_component(&self, component: &Component) -> SolidResult<Vec<u8>> {
        component
            .serialize()
            .map_err(|e| SolidError::Compile(e.to_string()))
    }

    /// Ahead-of-time compiles a portable WASI Preview 2 component directly into native CPU
    /// machine code (`.cwasm`) for ANY target architecture triple (e.g.
    /// `"x86_64-unknown-linux-gnu"`, `"aarch64-unknown-linux-gnu"`, `"aarch64-apple-darwin"`,
    /// `"x86_64-pc-windows-msvc"`) matching `metering`'s fuel & epoch configuration.
    ///
    /// Works seamlessly for cross-compilation (zero LLVM, pure Cranelift codegen).
    pub fn precompile_component_for_target(
        metering: MeteringConfig,
        target_triple: &str,
        wasm_bytes: &[u8],
    ) -> SolidResult<Vec<u8>> {
        let mut config = Config::new();
        config.wasm_component_model(true);
        if metering.fuel.is_some() {
            config.consume_fuel(true);
        }
        if metering.epoch_interval.is_some() {
            config.epoch_interruption(true);
        }
        config
            .target(target_triple)
            .map_err(|e| SolidError::EngineConfig(format!("invalid target triple '{target_triple}': {e}")))?;
        let engine = Engine::new(&config).map_err(|e| SolidError::EngineConfig(e.to_string()))?;
        engine
            .precompile_component(wasm_bytes)
            .map_err(|e| SolidError::Compile(e.to_string()))
    }

    /// Deserializes a precompiled `.cwasm` slice produced by this engine.
    ///
    /// # Safety
    /// Caller must ensure `cwasm_bytes` is a valid, trusted precompiled artifact (e.g. verified via signature).
    pub unsafe fn deserialize_component(&self, cwasm_bytes: &[u8]) -> SolidResult<Component> {
        Component::deserialize(&self.engine, cwasm_bytes)
            .map_err(|e| SolidError::Compile(e.to_string()))
    }
}
