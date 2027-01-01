//! Runtime-only Wasmtime engine (ZERO Cranelift, ZERO JIT, ZERO tokio, ZERO sockets, ZERO filesystem).
//!
//! Only deserializes authenticated ahead-of-time compiled `.cwasm` slices and registers
//! the non-network, non-filesystem WASI Preview 2 CLI interfaces (`cli`, `clocks`, `random`, `io`).

use crate::wasi_cli::{add_core_wasi_to_linker, bindings::CliCore, I32Exit};
use anyhow::{bail, Context, Result};
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, ResourceLimiter, Store, StoreLimits, StoreLimitsBuilder, Trap};
use wasmtime_wasi_io::IoView;

fn wt_err(e: wasmtime::Error) -> anyhow::Error {
    anyhow::anyhow!("{e:#}")
}

#[derive(Debug, Clone)]
pub struct MeteringOptions {
    pub fuel: Option<u64>,
    pub epoch_interval: Option<Duration>,
    pub timeout: Option<Duration>,
    pub max_memory_bytes: Option<usize>,
}

struct EpochTickerGuard {
    stop: Arc<AtomicBool>,
}

impl Drop for EpochTickerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub struct RuntimeEngine {
    engine: Engine,
    metering: MeteringOptions,
    current_epoch: Arc<AtomicU64>,
    _ticker: Option<Arc<EpochTickerGuard>>,
}

impl RuntimeEngine {
    pub fn new(metering: MeteringOptions) -> Result<Self> {
        let mut config = Config::new();
        config.wasm_component_model(true);
        // Always enable fuel + epoch hooks on the Wasmtime Engine so precompiled native
        // `.cwasm` slices deserialize identically whether or not `fuel_default` / `timeout_ms`
        // is configured in the manifest (matching `precompile_metering_for_manifest`).
        config.consume_fuel(true);
        config.epoch_interruption(true);

        let engine = Engine::new(&config)
            .map_err(wt_err)
            .context("failed to initialize Wasmtime runtime engine")?;
        let current_epoch = Arc::new(AtomicU64::new(0));

        let ticker = if let Some(interval) = metering.epoch_interval {
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = stop.clone();
            let eng_c = engine.clone();
            let ep_c = current_epoch.clone();
            std::thread::Builder::new()
                .name("solid-rt-epoch".to_string())
                .spawn(move || {
                    while !stop_c.load(Ordering::Relaxed) {
                        std::thread::sleep(interval);
                        eng_c.increment_epoch();
                        ep_c.fetch_add(1, Ordering::Relaxed);
                    }
                })
                .context("failed to spawn epoch ticker thread")?;
            Some(Arc::new(EpochTickerGuard { stop }))
        } else {
            None
        };

        Ok(Self {
            engine,
            metering,
            current_epoch,
            _ticker: ticker,
        })
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn metering(&self) -> &MeteringOptions {
        &self.metering
    }

    pub fn current_epoch(&self) -> u64 {
        self.current_epoch.load(Ordering::Relaxed)
    }

    pub fn deadline_ticks_for(&self, timeout: Duration) -> Option<u64> {
        let interval = self.metering.epoch_interval?;
        let nanos = interval.as_nanos().max(1);
        Some(((timeout.as_nanos() + nanos - 1) / nanos).max(1) as u64)
    }

    /// Loads an authenticated ahead-of-time compiled `.cwasm` slice.
    ///
    /// Safety: caller MUST have verified the link-time archive hash / Ed25519 signature and
    /// `metadata.cwasm_sha256` before calling this function (enforced by `RuntimeBundle`).
    pub unsafe fn deserialize_authenticated_cwasm(&self, cwasm: &[u8]) -> Result<Component> {
        Component::deserialize(&self.engine, cwasm)
            .map_err(wt_err)
            .context(
                "failed to deserialize precompiled .cwasm (architecture, OS, or Wasmtime version mismatch)",
            )
    }
}

pub struct RuntimeWorkerState {
    pub table: ResourceTable,
    pub args: Vec<String>,
    pub env_vars: Vec<(String, String)>,
    pub exit_code: Option<i32>,
    pub limits: StoreLimits,
    pub sandbox: bool,
    pub out_of_fuel: bool,
    pub host_fuel_charged: u64,
    pub egress_bytes: Arc<AtomicU64>,
    extensions: HashMap<TypeId, Box<dyn Any + Send>>,
}

impl RuntimeWorkerState {
    pub fn new(
        args: &[String],
        env: &[(String, String)],
        max_memory_bytes: Option<usize>,
        sandbox: bool,
    ) -> Self {
        let mut lb = StoreLimitsBuilder::new();
        if let Some(max_mem) = max_memory_bytes {
            lb = lb.memory_size(max_mem);
        }
        Self {
            table: ResourceTable::new(),
            args: args.to_vec(),
            env_vars: env.to_vec(),
            exit_code: None,
            limits: lb.build(),
            sandbox,
            out_of_fuel: false,
            host_fuel_charged: 0,
            egress_bytes: Arc::new(AtomicU64::new(0)),
            extensions: HashMap::new(),
        }
    }

    pub fn insert_extension<T: Send + 'static>(&mut self, val: T) {
        self.extensions.insert(TypeId::of::<T>(), Box::new(val));
    }

    pub fn get_extension<T: Send + 'static>(&self) -> Option<&T> {
        self.extensions
            .get(&TypeId::of::<T>())
            .and_then(|b| b.downcast_ref::<T>())
    }

    pub fn get_extension_mut<T: Send + 'static>(&mut self) -> Option<&mut T> {
        self.extensions
            .get_mut(&TypeId::of::<T>())
            .and_then(|b| b.downcast_mut::<T>())
    }
}

impl IoView for RuntimeWorkerState {
    fn table(&mut self) -> &mut ResourceTable {
        &mut self.table
    }
}

impl ResourceLimiter for RuntimeWorkerState {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.limits.memory_growing(current, desired, maximum)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.limits.table_growing(current, desired, maximum)
    }
}

/// Registers ONLY zero-network, zero-filesystem, zero-tokio WASI Preview 2 CLI interfaces.
pub fn add_cli_only_wasi_to_linker(linker: &mut Linker<RuntimeWorkerState>) -> Result<()> {
    add_core_wasi_to_linker(linker)
}

/// Deducts host-side fuel from a worker store when fuel metering is active.
pub fn consume_host_fuel(
    store: &mut wasmtime::StoreContextMut<'_, RuntimeWorkerState>,
    cost: u64,
) -> wasmtime::Result<()> {
    if cost == 0 {
        return Ok(());
    }
    if store.data().out_of_fuel {
        return Err(wasmtime::Error::from(Trap::OutOfFuel));
    }
    if let Ok(rem) = store.get_fuel() {
        if rem < cost {
            let _ = store.set_fuel(0);
            store.data_mut().out_of_fuel = true;
            return Err(wasmtime::Error::from(Trap::OutOfFuel));
        }
        store.set_fuel(rem - cost)?;
        store.data_mut().host_fuel_charged = store.data_mut().host_fuel_charged.saturating_add(cost);
    }
    Ok(())
}

pub fn build_configured_store(
    engine: &RuntimeEngine,
    state: RuntimeWorkerState,
) -> Result<Store<RuntimeWorkerState>> {
    let mut store = Store::new(engine.engine(), state);
    store.limiter(|s| s);
    if let Some(fuel) = engine.metering().fuel {
        store.set_fuel(fuel).map_err(wt_err)?;
    } else {
        // Fuel checks are compiled into `.cwasm` instructions; grant effectively unlimited fuel
        // when no explicit fuel budget is set.
        store.set_fuel(u64::MAX / 2).map_err(wt_err)?;
    }
    if let Some(timeout) = engine.metering().timeout {
        if let Some(ticks) = engine.deadline_ticks_for(timeout) {
            store.set_epoch_deadline(ticks);
            store.epoch_deadline_trap();
        }
    } else {
        store.set_epoch_deadline(u64::MAX / 2);
    }
    Ok(store)
}

pub fn component_exports_http(engine: &RuntimeEngine, component: &Component) -> bool {
    let ty = component.component_type();
    for (name, _) in ty.exports(engine.engine()) {
        if name.starts_with("wasi:http/incoming-handler") {
            return true;
        }
    }
    false
}

/// Executes a WASI Preview 2 `wasi:cli/run` (or plain `run`) component and returns its exit code.
pub async fn run_cli_component(
    engine: &RuntimeEngine,
    linker: &Linker<RuntimeWorkerState>,
    component: &Component,
    state: RuntimeWorkerState,
) -> Result<i32> {
    let mut store = build_configured_store(engine, state)?;
    // Support both standard `wasi:cli/run` command components and bare `run: func()` components.
    if let Ok(cmd) = CliCore::instantiate_async(&mut store, component, linker).await {
        return match cmd.wasi_cli_run().call_run(&mut store).await {
            Ok(Ok(())) => Ok(store.data().exit_code.unwrap_or(0)),
            Ok(Err(())) => Ok(store.data().exit_code.unwrap_or(1)),
            Err(err) => {
                if let Some(exit) = err.downcast_ref::<I32Exit>() {
                    return Ok(exit.0);
                }
                if let Some(code) = store.data().exit_code {
                    return Ok(code);
                }
                if let Some(trap) = err.downcast_ref::<Trap>() {
                    match trap {
                        Trap::OutOfFuel => bail!("worker exhausted fuel budget"),
                        Trap::Interrupt => bail!("worker timed out"),
                        _ => {}
                    }
                }
                Err(wt_err(err)).context("WASI CLI component trapped")
            }
        };
    }

    let instance = linker
        .instantiate_async(&mut store, component)
        .await
        .map_err(wt_err)
        .context("failed to instantiate CLI component")?;
    if let Ok(run_fn) = instance.get_typed_func::<(), ()>(&mut store, "run") {
        if let Err(err) = run_fn.call_async(&mut store, ()).await {
            if let Some(exit) = err.downcast_ref::<I32Exit>() {
                return Ok(exit.0);
            }
            if let Some(code) = store.data().exit_code {
                return Ok(code);
            }
            if let Some(trap) = err.downcast_ref::<Trap>() {
                match trap {
                    Trap::OutOfFuel => bail!("worker exhausted fuel budget"),
                    Trap::Interrupt => bail!("worker timed out"),
                    _ => {}
                }
            }
            return Err(wt_err(err)).context("CLI component trapped");
        }
        return Ok(store.data().exit_code.unwrap_or(0));
    }

    bail!("component exports neither wasi:cli/run nor run()")
}
