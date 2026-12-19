use crate::engine::SolidEngine;
use crate::error::{SolidError, SolidResult};
use crate::metering::{ExecutionReport, MemoryLimiter, WorkerOutcome};
use crate::net::http_adapter::SolidHttpHooks;
use crate::net::{NetPolicy, NetRule};
use crate::vfs::wasi_adapter::{add_mount_table_to_linker, MountTableView};
use crate::vfs::{FsPolicy, MountTable};
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{Store, StoreContextMut, Trap, UpdateDeadline};
use wasmtime_wasi::p2::pipe::MemoryOutputPipe;
use wasmtime_wasi::{FsPerms, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wasmtime_wasi_http::io::TokioIo;
use wasmtime_wasi_http::p2::bindings::http::types::Scheme;
use wasmtime_wasi_http::p2::bindings::ProxyPre;
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpView};

pub mod wit_bindings {
    wasmtime::component::bindgen!({
        path: "../../wit/supervisor.wit",
        world: "supervisor",
        imports: { default: async },
    });
}

/// Extension hook allowing optional domain crates (`solid-crypto`, `solid-onnx`, `solid-ui`)
/// to register their WIT host bindings onto a worker `Linker`.
pub trait HostExtension: Send + Sync + 'static {
    fn add_to_linker(&self, linker: &mut Linker<WorkerState>) -> anyhow::Result<()>;
}

/// Applies any fuel dynamically added via `WorkerHandle::add_fuel` into the running `Store`.
pub fn apply_pending_fuel(store: &mut StoreContextMut<'_, WorkerState>) {
    let added = store
        .data()
        .control
        .pending_fuel_add
        .swap(0, Ordering::AcqRel);
    if added > 0 {
        if let Ok(rem) = store.get_fuel() {
            let _ = store.set_fuel(rem.saturating_add(added));
        }
    }
}

/// Deducts additional host-side fuel from a worker's `Store` when fuel metering is enabled.
///
/// If fuel metering is disabled on the engine, this is a zero-cost no-op.
/// If remaining fuel is insufficient, marks the worker as out-of-fuel and returns `Trap::OutOfFuel`.
pub fn consume_host_fuel(
    store: &mut StoreContextMut<'_, WorkerState>,
    cost: u64,
) -> wasmtime::Result<()> {
    apply_pending_fuel(store);
    if cost == 0 {
        return Ok(());
    }
    if let Ok(remaining) = store.get_fuel() {
        if remaining < cost {
            let _ = store.set_fuel(0);
            store.data_mut().out_of_fuel = true;
            return Err(wasmtime::Error::from(Trap::OutOfFuel));
        }
        store.set_fuel(remaining - cost)?;
        store.data_mut().host_fuel_charged =
            store.data_mut().host_fuel_charged.saturating_add(cost);
    }
    Ok(())
}

/// Upper bound of capabilities a supervisor may grant to child workers (Privilege Attenuation).
#[derive(Debug, Clone)]
pub struct CapabilityCeiling {
    pub allow_host_fs: bool,
    pub allow_raw_net: bool,
    pub allowed_net_rules: Option<Vec<NetRule>>,
    pub max_fuel: Option<u64>,
    pub max_memory_bytes: Option<usize>,
    pub max_timeout: Option<Duration>,
    /// When true (Chain Mode), strips all ambient WASI authority (FS, HTTP, sockets, clocks,
    /// randomness, supervisor control) so only explicitly registered `HostExtension`s are linked.
    pub zero_ambient_authority: bool,
}

impl CapabilityCeiling {
    /// Full capabilities (default for the root CLI supervisor).
    pub fn root() -> Self {
        Self {
            allow_host_fs: true,
            allow_raw_net: true,
            allowed_net_rules: None,
            max_fuel: None,
            max_memory_bytes: None,
            max_timeout: None,
            zero_ambient_authority: false,
        }
    }

    /// Strict sandboxed ceiling (no host FS, no raw network).
    pub fn sandboxed() -> Self {
        Self {
            allow_host_fs: false,
            allow_raw_net: false,
            allowed_net_rules: None,
            max_fuel: None,
            max_memory_bytes: None,
            max_timeout: None,
            zero_ambient_authority: false,
        }
    }

    /// Zero-ambient-authority deterministic Chain Mode ceiling.
    pub fn chain_mode(max_fuel: u64, max_memory_bytes: usize) -> Self {
        Self {
            allow_host_fs: false,
            allow_raw_net: false,
            allowed_net_rules: Some(Vec::new()),
            max_fuel: Some(max_fuel),
            max_memory_bytes: Some(max_memory_bytes),
            max_timeout: None,
            zero_ambient_authority: true,
        }
    }

    /// Validates that `spec` does not exceed this ceiling.
    pub fn validate_worker(&self, spec: &WorkerSpec) -> SolidResult<()> {
        if self.zero_ambient_authority {
            if !matches!(spec.fs_policy, FsPolicy::Deny) {
                return Err(SolidError::PrivilegeEscalation(
                    "chain mode enforces FsPolicy::Deny (zero ambient authority)".to_string(),
                ));
            }
            if !matches!(spec.net_policy, NetPolicy::Deny) {
                return Err(SolidError::PrivilegeEscalation(
                    "chain mode enforces NetPolicy::Deny (zero ambient authority)".to_string(),
                ));
            }
            if spec.timeout.is_some() {
                return Err(SolidError::PrivilegeEscalation(
                    "wall-clock timeout/epoch interruption is forbidden in deterministic chain mode"
                        .to_string(),
                ));
            }
        }
        if matches!(spec.fs_policy, FsPolicy::InheritHost { .. }) && !self.allow_host_fs {
            return Err(SolidError::PrivilegeEscalation(
                "worker requested FsPolicy::InheritHost under a ceiling that forbids host FS"
                    .to_string(),
            ));
        }
        match &spec.net_policy {
            NetPolicy::InheritRaw if !self.allow_raw_net => {
                return Err(SolidError::PrivilegeEscalation(
                    "worker requested NetPolicy::InheritRaw under a ceiling that forbids raw networking"
                        .to_string(),
                ));
            }
            NetPolicy::AllowList(child_rules) => {
                if let Some(parent_rules) = &self.allowed_net_rules {
                    for cr in child_rules {
                        let port = cr.port.unwrap_or(443);
                        if !parent_rules
                            .iter()
                            .any(|pr| pr.matches_host_port(&cr.host, port))
                        {
                            return Err(SolidError::PrivilegeEscalation(format!(
                                "worker network allow-list rule {}:{} exceeds parent ceiling",
                                cr.host, port
                            )));
                        }
                    }
                }
            }
            _ => {}
        }
        if let (Some(max_f), Some(req_f)) = (self.max_fuel, spec.fuel) {
            if req_f > max_f {
                return Err(SolidError::PrivilegeEscalation(format!(
                    "requested fuel {req_f} exceeds ceiling {max_f}"
                )));
            }
        }
        if let (Some(max_m), Some(req_m)) = (self.max_memory_bytes, spec.max_memory_bytes) {
            if req_m > max_m {
                return Err(SolidError::PrivilegeEscalation(format!(
                    "requested memory {req_m} exceeds ceiling {max_m}"
                )));
            }
        }
        if let (Some(max_t), Some(req_t)) = (self.max_timeout, spec.timeout) {
            if req_t > max_t {
                return Err(SolidError::PrivilegeEscalation(format!(
                    "requested timeout {:?} exceeds ceiling {:?}",
                    req_t, max_t
                )));
            }
        }
        Ok(())
    }

    /// Produces an attenuated child ceiling that is strictly equal to or narrower than `self`.
    pub fn attenuate(&self, child: CapabilityCeiling) -> SolidResult<CapabilityCeiling> {
        if child.allow_host_fs && !self.allow_host_fs {
            return Err(SolidError::PrivilegeEscalation(
                "cannot grant allow_host_fs beyond parent ceiling".to_string(),
            ));
        }
        if child.allow_raw_net && !self.allow_raw_net {
            return Err(SolidError::PrivilegeEscalation(
                "cannot grant allow_raw_net beyond parent ceiling".to_string(),
            ));
        }
        let max_fuel = match (self.max_fuel, child.max_fuel) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let max_memory_bytes = match (self.max_memory_bytes, child.max_memory_bytes) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let max_timeout = match (self.max_timeout, child.max_timeout) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let allowed_net_rules = match (&self.allowed_net_rules, child.allowed_net_rules) {
            (Some(p), None) => Some(p.clone()),
            (None, c) => c,
            (Some(p), Some(c)) => {
                // Keep only child rules permitted by parent.
                let filtered = c
                    .into_iter()
                    .filter(|cr| {
                        let port = cr.port.unwrap_or(443);
                        p.iter().any(|pr| pr.matches_host_port(&cr.host, port))
                    })
                    .collect();
                Some(filtered)
            }
        };
        if self.zero_ambient_authority && !child.zero_ambient_authority {
            return Err(SolidError::PrivilegeEscalation(
                "cannot relax zero_ambient_authority beyond parent ceiling".to_string(),
            ));
        }
        Ok(CapabilityCeiling {
            allow_host_fs: self.allow_host_fs && child.allow_host_fs,
            allow_raw_net: self.allow_raw_net && child.allow_raw_net,
            allowed_net_rules,
            max_fuel,
            max_memory_bytes,
            max_timeout,
            zero_ambient_authority: self.zero_ambient_authority || child.zero_ambient_authority,
        })
    }
}

/// Source of the component executed by a worker.
#[derive(Clone)]
pub enum ComponentSource {
    Compiled(Component),
    Bytes(Arc<[u8]>),
    NamedModule(String),
}

/// Per-worker execution specification.
#[derive(Clone)]
pub struct WorkerSpec {
    pub component: ComponentSource,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub fs_policy: FsPolicy,
    pub net_policy: NetPolicy,
    pub fuel: Option<u64>,
    pub timeout: Option<Duration>,
    pub max_memory_bytes: Option<usize>,
    pub capture_stdio: bool,
    pub init_state: Option<Arc<dyn Fn(&mut WorkerState) + Send + Sync>>,
}

impl WorkerSpec {
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            component: ComponentSource::Bytes(Arc::from(bytes.into().into_boxed_slice())),
            args: vec!["solid-worker".to_string()],
            env: Vec::new(),
            fs_policy: FsPolicy::Deny,
            net_policy: NetPolicy::Deny,
            fuel: None,
            timeout: None,
            max_memory_bytes: None,
            capture_stdio: false,
            init_state: None,
        }
    }

    pub fn from_component(component: Component) -> Self {
        Self {
            component: ComponentSource::Compiled(component),
            args: vec!["solid-worker".to_string()],
            env: Vec::new(),
            fs_policy: FsPolicy::Deny,
            net_policy: NetPolicy::Deny,
            fuel: None,
            timeout: None,
            max_memory_bytes: None,
            capture_stdio: false,
            init_state: None,
        }
    }

    pub fn from_named(name: impl Into<String>) -> Self {
        Self {
            component: ComponentSource::NamedModule(name.into()),
            args: vec!["solid-worker".to_string()],
            env: Vec::new(),
            fs_policy: FsPolicy::Deny,
            net_policy: NetPolicy::Deny,
            fuel: None,
            timeout: None,
            max_memory_bytes: None,
            capture_stdio: false,
            init_state: None,
        }
    }

    pub fn with_args(mut self, args: Vec<String>) -> Self {
        self.args = args;
        self
    }

    pub fn with_env(mut self, env: Vec<(String, String)>) -> Self {
        self.env = env;
        self
    }

    pub fn with_fs_policy(mut self, policy: FsPolicy) -> Self {
        self.fs_policy = policy;
        self
    }

    pub fn with_net_policy(mut self, policy: NetPolicy) -> Self {
        self.net_policy = policy;
        self
    }

    pub fn with_fuel(mut self, fuel: u64) -> Self {
        self.fuel = Some(fuel);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn with_max_memory_bytes(mut self, bytes: usize) -> Self {
        self.max_memory_bytes = Some(bytes);
        self
    }

    pub fn with_capture_stdio(mut self, capture: bool) -> Self {
        self.capture_stdio = capture;
        self
    }

    pub fn with_state_init<F>(mut self, f: F) -> Self
    where
        F: Fn(&mut WorkerState) + Send + Sync + 'static,
    {
        self.init_state = Some(Arc::new(f));
        self
    }
}

/// Live status snapshot of a worker.
#[derive(Debug, Clone)]
pub struct WorkerStatus {
    pub state: WorkerStateKind,
    pub fuel_consumed: Option<u64>,
    pub elapsed: Duration,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerStateKind {
    Running,
    Completed,
    OutOfFuel,
    TimedOut,
    Cancelled,
    Trapped,
}

/// Shared atomic control block between `WorkerHandle` and the running `Store`.
pub struct WorkerControl {
    cancelled: AtomicBool,
    /// `u64::MAX` means no deadline.
    deadline_epoch: AtomicU64,
    pending_fuel_add: AtomicU64,
    total_fuel_granted: AtomicU64,
    started_at: Instant,
    status: Mutex<WorkerStatus>,
}

impl WorkerControl {
    fn new(initial_fuel: Option<u64>, deadline_epoch: Option<u64>) -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            deadline_epoch: AtomicU64::new(deadline_epoch.unwrap_or(u64::MAX)),
            pending_fuel_add: AtomicU64::new(0),
            total_fuel_granted: AtomicU64::new(initial_fuel.unwrap_or(0)),
            started_at: Instant::now(),
            status: Mutex::new(WorkerStatus {
                state: WorkerStateKind::Running,
                fuel_consumed: None,
                elapsed: Duration::ZERO,
                error: None,
            }),
        }
    }

    pub(crate) fn current_state(&self) -> WorkerStateKind {
        self.status.lock().unwrap().state
    }

    pub(crate) fn request_cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.deadline_epoch.store(0, Ordering::Release);
    }

    pub(crate) fn request_add_fuel(&self, delta: u64) {
        self.pending_fuel_add.fetch_add(delta, Ordering::AcqRel);
        self.total_fuel_granted.fetch_add(delta, Ordering::AcqRel);
    }

    fn finish(&self, report: &ExecutionReport) {
        let mut st = self.status.lock().unwrap();
        st.fuel_consumed = report.fuel_consumed;
        st.elapsed = report.elapsed;
        match &report.outcome {
            WorkerOutcome::Completed => st.state = WorkerStateKind::Completed,
            WorkerOutcome::OutOfFuel => st.state = WorkerStateKind::OutOfFuel,
            WorkerOutcome::TimedOut => st.state = WorkerStateKind::TimedOut,
            WorkerOutcome::Cancelled => st.state = WorkerStateKind::Cancelled,
            WorkerOutcome::Trapped(msg) => {
                st.state = WorkerStateKind::Trapped;
                st.error = Some(msg.clone());
            }
        }
    }
}

/// Store state owned by each isolated worker instance.
pub struct WorkerState {
    pub table: ResourceTable,
    pub wasi: WasiCtx,
    pub http_ctx: WasiHttpCtx,
    pub http_hooks: SolidHttpHooks,
    pub mount_table: Option<Arc<MountTable>>,
    pub limiter: MemoryLimiter,
    extensions: HashMap<TypeId, Box<dyn Any + Send>>,
    pub out_of_fuel: bool,
    pub timed_out: bool,
    pub cancelled: bool,
    pub host_fuel_charged: u64,
    pub control: Arc<WorkerControl>,
    pub supervisor: Option<Supervisor>,
    pub ipc_from_parent: Option<mpsc::Receiver<Vec<u8>>>,
    pub ipc_to_parent: Option<mpsc::Sender<Vec<u8>>>,
}

impl WorkerState {
    /// Stores typed per-worker extension state (used by `solid-crypto`, `solid-onnx`, `solid-ui`).
    pub fn insert_extension<T: Send + 'static>(&mut self, val: T) {
        self.extensions.insert(TypeId::of::<T>(), Box::new(val));
    }

    /// Retrieves immutable typed per-worker extension state.
    pub fn get_extension<T: Send + 'static>(&self) -> Option<&T> {
        self.extensions
            .get(&TypeId::of::<T>())
            .and_then(|b| b.downcast_ref::<T>())
    }

    /// Retrieves mutable typed per-worker extension state.
    pub fn get_extension_mut<T: Send + 'static>(&mut self) -> Option<&mut T> {
        self.extensions
            .get_mut(&TypeId::of::<T>())
            .and_then(|b| b.downcast_mut::<T>())
    }

    pub fn mount_table_view(&mut self) -> MountTableView<'_> {
        MountTableView {
            mount_table: self
                .mount_table
                .as_ref()
                .expect("MountTableView requested without FsPolicy::MountTable"),
            table: &mut self.table,
        }
    }
}

impl WasiView for WorkerState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for WorkerState {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http_ctx,
            table: &mut self.table,
            hooks: &mut self.http_hooks,
        }
    }
}

/// Handle to a running or completed managed worker.
pub struct WorkerHandle {
    id: u64,
    engine: SolidEngine,
    control: Arc<WorkerControl>,
    join: Option<tokio::task::JoinHandle<ExecutionReport>>,
    ipc_to_worker: mpsc::Sender<Vec<u8>>,
    ipc_from_worker: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl WorkerHandle {
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Dynamically adds fuel to this worker (applied at the next epoch yield or check).
    pub fn add_fuel(&self, delta: u64) {
        self.control.pending_fuel_add.fetch_add(delta, Ordering::AcqRel);
        self.control
            .total_fuel_granted
            .fetch_add(delta, Ordering::AcqRel);
    }

    /// Dynamically sets a new wall-clock deadline relative to now.
    pub fn set_deadline(&self, timeout: Duration) {
        if let Some(target_epoch) = self.engine.deadline_epoch_for(timeout) {
            self.control
                .deadline_epoch
                .store(target_epoch, Ordering::Release);
        }
    }

    /// Cancels the worker cooperatively via epoch interruption.
    pub fn cancel(&self) {
        self.control.cancelled.store(true, Ordering::Release);
        self.control.deadline_epoch.store(0, Ordering::Release);
    }

    /// Returns a snapshot of the worker's current status.
    pub fn status(&self) -> WorkerStatus {
        let mut st = self.control.status.lock().unwrap().clone();
        if st.state == WorkerStateKind::Running {
            st.elapsed = self.control.started_at.elapsed();
        }
        st
    }

    /// Sends an IPC message to the worker.
    pub async fn send_message(&self, payload: Vec<u8>) -> SolidResult<()> {
        self.ipc_to_worker
            .send(payload)
            .await
            .map_err(|e| SolidError::Runtime(anyhow::anyhow!("ipc send failed: {e}")))
    }

    /// Attempts to receive the next IPC message from the worker without blocking.
    pub fn try_recv_message(&self) -> Option<Vec<u8>> {
        self.ipc_from_worker.lock().unwrap().try_recv().ok()
    }

    /// Waits for the worker to finish and returns its `ExecutionReport`.
    pub async fn wait(mut self) -> ExecutionReport {
        if let Some(j) = self.join.take() {
            match j.await {
                Ok(report) => report,
                Err(e) => ExecutionReport {
                    fuel_consumed: None,
                    elapsed: self.control.started_at.elapsed(),
                    outcome: WorkerOutcome::Trapped(format!("worker task join error: {e}")),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    network_egress_bytes: 0,
                },
            }
        } else {
            let st = self.status();
            ExecutionReport {
                fuel_consumed: st.fuel_consumed,
                elapsed: st.elapsed,
                outcome: WorkerOutcome::Completed,
                stdout: Vec::new(),
                stderr: Vec::new(),
                network_egress_bytes: 0,
            }
        }
    }
}

/// Handle to a repeatedly-scheduled interval worker (`spawn_interval`).
pub struct IntervalHandle {
    id: u64,
    cancelled: Arc<AtomicBool>,
    run_count: Arc<AtomicU64>,
    reports: Arc<Mutex<Vec<ExecutionReport>>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl IntervalHandle {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn run_count(&self) -> u64 {
        self.run_count.load(Ordering::Acquire)
    }

    pub fn reports_snapshot(&self) -> Vec<ExecutionReport> {
        self.reports.lock().unwrap().clone()
    }

    /// Cancels the interval loop and waits for any in-flight execution to settle,
    /// returning all collected `ExecutionReport`s.
    pub async fn cancel_and_wait(mut self) -> Vec<ExecutionReport> {
        self.cancel();
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
        self.reports.lock().unwrap().clone()
    }
}

/// Handle to a running `wasi:http/incoming-handler` HTTP server.
pub struct HttpServerHandle {
    pub local_addr: SocketAddr,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl HttpServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
    }

    pub async fn wait(mut self) {
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
    }
}

struct ManagedRegistry {
    next_id: AtomicU64,
    workers: Mutex<HashMap<u64, Arc<WorkerControl>>>,
    worker_ipc_tx: Mutex<HashMap<u64, mpsc::Sender<Vec<u8>>>>,
    worker_ipc_rx: Mutex<HashMap<u64, mpsc::Receiver<Vec<u8>>>>,
    intervals: Mutex<HashMap<u64, Arc<AtomicBool>>>,
}

impl ManagedRegistry {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            workers: Mutex::new(HashMap::new()),
            worker_ipc_tx: Mutex::new(HashMap::new()),
            worker_ipc_rx: Mutex::new(HashMap::new()),
            intervals: Mutex::new(HashMap::new()),
        }
    }
}

/// Manages spawning, metering, isolation, and lifecycle of `wasip2` Component workers.
#[derive(Clone)]
pub struct Supervisor {
    engine: SolidEngine,
    ceiling: CapabilityCeiling,
    modules: Arc<RwLock<HashMap<String, Component>>>,
    extensions: Arc<RwLock<Vec<Arc<dyn HostExtension>>>>,
    registry: Arc<ManagedRegistry>,
    debug_hub: crate::debug::DebugHub,
}

impl Supervisor {
    pub fn new_root(engine: SolidEngine) -> Self {
        Self::new_with_ceiling(engine, CapabilityCeiling::root())
    }

    /// Creates a zero-ambient-authority deterministic Chain Mode supervisor.
    ///
    /// Requires an engine created via `SolidEngine::new_chain_mode`.
    pub fn new_chain(engine: SolidEngine) -> SolidResult<Self> {
        let cfg = engine.chain_config().ok_or_else(|| {
            SolidError::EngineConfig(
                "Supervisor::new_chain requires SolidEngine::new_chain_mode".to_string(),
            )
        })?;
        let ceiling = CapabilityCeiling::chain_mode(cfg.default_fuel, cfg.max_memory_bytes);
        Ok(Self::new_with_ceiling(engine, ceiling))
    }

    pub fn new_with_ceiling(engine: SolidEngine, ceiling: CapabilityCeiling) -> Self {
        Self {
            engine,
            ceiling,
            modules: Arc::new(RwLock::new(HashMap::new())),
            extensions: Arc::new(RwLock::new(Vec::new())),
            registry: Arc::new(ManagedRegistry::new()),
            debug_hub: crate::debug::DebugHub::new(),
        }
    }

    /// Returns the built-in `solid-debug` telemetry & remote debugging hub for this supervisor tree.
    pub fn debug_hub(&self) -> &crate::debug::DebugHub {
        &self.debug_hub
    }

    /// Starts a token-authenticated remote debug HTTP server (`solid-debug`) attached to this supervisor.
    pub async fn start_remote_debugger(
        &self,
        bind_addr: SocketAddr,
        auth_token: impl Into<String>,
    ) -> anyhow::Result<crate::debug::DebugServerHandle> {
        crate::debug::start_debug_server(self.debug_hub.clone(), bind_addr, auth_token.into()).await
    }

    pub fn engine(&self) -> &SolidEngine {
        &self.engine
    }

    pub fn ceiling(&self) -> &CapabilityCeiling {
        &self.ceiling
    }

    /// Creates a child supervisor whose capability ceiling is attenuated relative to `self`.
    pub fn child_supervisor(&self, requested: CapabilityCeiling) -> SolidResult<Self> {
        let ceiling = self.ceiling.attenuate(requested)?;
        Ok(Self {
            engine: self.engine.clone(),
            ceiling,
            modules: self.modules.clone(),
            extensions: self.extensions.clone(),
            registry: Arc::new(ManagedRegistry::new()),
            debug_hub: self.debug_hub.clone(),
        })
    }

    pub fn register_module(&self, name: impl Into<String>, component: Component) {
        self.modules.write().unwrap().insert(name.into(), component);
    }

    pub fn register_module_bytes(
        &self,
        name: impl Into<String>,
        bytes: &[u8],
    ) -> SolidResult<()> {
        let component = self.engine.compile_component(bytes)?;
        self.register_module(name, component);
        Ok(())
    }

    pub fn get_module(&self, name: &str) -> Option<Component> {
        self.modules.read().unwrap().get(name).cloned()
    }

    pub fn add_extension(&self, ext: Arc<dyn HostExtension>) {
        self.extensions.write().unwrap().push(ext);
    }

    fn resolve_component(&self, source: &ComponentSource) -> SolidResult<Component> {
        match source {
            ComponentSource::Compiled(c) => Ok(c.clone()),
            ComponentSource::Bytes(b) => self.engine.compile_component(b),
            ComponentSource::NamedModule(name) => self
                .get_module(name)
                .ok_or_else(|| SolidError::ModuleNotFound(name.clone())),
        }
    }

    /// Checks whether a compiled component exports `wasi:http/incoming-handler`.
    pub fn component_exports_http(&self, component: &Component) -> bool {
        let ty = component.component_type();
        let found = ty
            .exports(self.engine.engine())
            .any(|(name, _)| name.starts_with("wasi:http/incoming-handler"));
        found
    }

    fn build_linker(&self, has_mount_table: bool) -> SolidResult<Linker<WorkerState>> {
        let mut linker = Linker::<WorkerState>::new(self.engine.engine());

        if !self.ceiling.zero_ambient_authority {
            wasmtime_wasi::p2::add_to_linker_async(&mut linker)
                .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
            wasmtime_wasi_http::p2::add_only_http_to_linker_async(&mut linker)
                .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;

            if has_mount_table {
                add_mount_table_to_linker(&mut linker, WorkerState::mount_table_view)
                    .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
            }

            wit_bindings::solid::supervisor::control::add_to_linker::<_, HasSelf<_>>(
                &mut linker,
                |s| s,
            )
            .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
        }

        for ext in self.extensions.read().unwrap().iter() {
            ext.add_to_linker(&mut linker)?;
        }

        Ok(linker)
    }

    /// Builds a zero-ambient-authority `Linker<WorkerState>` containing only registered
    /// `HostExtension`s (intended for deterministic Chain Mode embedders such as `fort-vm`).
    pub fn build_chain_linker(&self) -> SolidResult<Linker<WorkerState>> {
        if !self.ceiling.zero_ambient_authority {
            return Err(SolidError::PrivilegeEscalation(
                "build_chain_linker requires a Chain Mode supervisor".to_string(),
            ));
        }
        self.build_linker(false)
    }

    /// Builds an isolated, fuel-metered `Store<WorkerState>` for a single deterministic
    /// contract transaction in Chain Mode, with zero FS/Net access and custom `WorkerState`
    /// extension initialization.
    pub fn build_chain_store<F>(
        &self,
        fuel: u64,
        init_state: F,
    ) -> SolidResult<Store<WorkerState>>
    where
        F: FnOnce(&mut WorkerState),
    {
        if !self.ceiling.zero_ambient_authority {
            return Err(SolidError::PrivilegeEscalation(
                "build_chain_store requires a Chain Mode supervisor".to_string(),
            ));
        }
        if let Some(max_f) = self.ceiling.max_fuel {
            if fuel > max_f {
                return Err(SolidError::PrivilegeEscalation(format!(
                    "requested chain fuel {fuel} exceeds ceiling {max_f}"
                )));
            }
        }
        let max_mem = self
            .engine
            .metering()
            .max_memory_bytes
            .or(self.ceiling.max_memory_bytes);
        let control = Arc::new(WorkerControl::new(Some(fuel), None));
        let egress_bytes = Arc::new(AtomicU64::new(0));
        let mut limiter = MemoryLimiter::new(max_mem);
        if let Some(cfg) = self.engine.chain_config() {
            limiter.max_table_elements = cfg.max_table_elements;
        }

        let mut wasi_builder = WasiCtxBuilder::new();
        wasi_builder
            .allow_tcp(false)
            .allow_udp(false)
            .allow_ip_name_lookup(false);

        let mut state = WorkerState {
            table: ResourceTable::new(),
            wasi: wasi_builder.build(),
            http_ctx: WasiHttpCtx::new(),
            http_hooks: SolidHttpHooks::new(NetPolicy::Deny, egress_bytes),
            mount_table: None,
            limiter,
            extensions: HashMap::new(),
            out_of_fuel: false,
            timed_out: false,
            cancelled: false,
            host_fuel_charged: 0,
            control,
            supervisor: None,
            ipc_from_parent: None,
            ipc_to_parent: None,
        };
        init_state(&mut state);

        let mut store = Store::new(self.engine.engine(), state);
        store.limiter(|s| &mut s.limiter);
        store
            .set_fuel(fuel)
            .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
        Ok(store)
    }

    fn build_store(
        &self,
        spec: &WorkerSpec,
        control: Arc<WorkerControl>,
        ipc_from_parent: mpsc::Receiver<Vec<u8>>,
        ipc_to_parent: mpsc::Sender<Vec<u8>>,
    ) -> SolidResult<(
        Store<WorkerState>,
        Option<MemoryOutputPipe>,
        Option<MemoryOutputPipe>,
        Arc<AtomicU64>,
    )> {
        let mut wasi_builder = WasiCtxBuilder::new();
        wasi_builder.args(&spec.args);
        for (k, v) in &spec.env {
            wasi_builder.env(k, v);
        }

        let (stdout_pipe, stderr_pipe) = if spec.capture_stdio {
            let out = MemoryOutputPipe::new(4 * 1024 * 1024);
            let err = MemoryOutputPipe::new(4 * 1024 * 1024);
            wasi_builder.stdout(out.clone());
            wasi_builder.stderr(err.clone());
            (Some(out), Some(err))
        } else {
            wasi_builder.inherit_stdio();
            (None, None)
        };

        // Filesystem policy
        let mount_table = match &spec.fs_policy {
            FsPolicy::InheritHost {
                host_path,
                guest_path,
            } => {
                wasi_builder
                    .preopened_dir(host_path, guest_path, FsPerms::ReadWrite)
                    .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
                None
            }
            FsPolicy::Deny => None,
            FsPolicy::MountTable(entries) => Some(Arc::new(MountTable::new(entries.clone()))),
        };

        // Network policy (Wasmtime 48+ explicit socket opt-ins)
        match &spec.net_policy {
            NetPolicy::InheritRaw => {
                wasi_builder
                    .inherit_network()
                    .allow_tcp(true)
                    .allow_udp(true)
                    .allow_ip_name_lookup(true);
            }
            NetPolicy::Deny | NetPolicy::Tunnel(_) => {
                wasi_builder
                    .allow_tcp(false)
                    .allow_udp(false)
                    .allow_ip_name_lookup(false);
            }
            NetPolicy::AllowList(rules) => {
                let rules_owned = rules.clone();
                wasi_builder
                    .allow_tcp(true)
                    .allow_udp(false)
                    .allow_ip_name_lookup(true)
                    .socket_addr_check(move |addr, _use| {
                        let allowed = rules_owned.iter().any(|r| r.matches_socket_addr(&addr));
                        Box::pin(async move { allowed })
                    });
            }
        }

        let egress_bytes = Arc::new(AtomicU64::new(0));
        let max_mem = spec
            .max_memory_bytes
            .or(self.engine.metering().max_memory_bytes)
            .or(self.ceiling.max_memory_bytes);

        let mut state = WorkerState {
            table: ResourceTable::new(),
            wasi: wasi_builder.build(),
            http_ctx: WasiHttpCtx::new(),
            http_hooks: SolidHttpHooks::new(spec.net_policy.clone(), egress_bytes.clone()),
            mount_table,
            limiter: MemoryLimiter::new(max_mem),
            extensions: HashMap::new(),
            out_of_fuel: false,
            timed_out: false,
            cancelled: false,
            host_fuel_charged: 0,
            control: control.clone(),
            supervisor: Some(self.clone()),
            ipc_from_parent: Some(ipc_from_parent),
            ipc_to_parent: Some(ipc_to_parent),
        };

        if let Some(init) = &spec.init_state {
            init(&mut state);
        }

        let mut store = Store::new(self.engine.engine(), state);
        store.limiter(|s| &mut s.limiter);

        // Configure fuel budget if engine has fuel metering enabled.
        let effective_fuel = spec
            .fuel
            .or(self.engine.metering().fuel)
            .or(self.ceiling.max_fuel);
        if let Some(fuel) = effective_fuel {
            if self.engine.metering().fuel.is_some() {
                store
                    .set_fuel(fuel)
                    .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
                control.total_fuel_granted.store(fuel, Ordering::Release);
            }
        }

        // Configure epoch interruption / cooperative async yielding if engine has epoch enabled.
        if self.engine.metering().epoch_interval.is_some() {
            store.set_epoch_deadline(1);
            let engine_ref = self.engine.clone();
            let ctrl = control.clone();
            store.epoch_deadline_callback(move |mut store_ctx| {
                // 1. Check cancellation
                if ctrl.cancelled.load(Ordering::Acquire) {
                    store_ctx.data_mut().cancelled = true;
                    return Ok(UpdateDeadline::Interrupt);
                }
                // 2. Check wall-clock deadline
                let deadline = ctrl.deadline_epoch.load(Ordering::Acquire);
                if deadline != u64::MAX && engine_ref.current_epoch() >= deadline {
                    store_ctx.data_mut().timed_out = true;
                    return Ok(UpdateDeadline::Interrupt);
                }
                // 3. Yield cooperatively to Tokio and re-arm for the next epoch tick.
                Ok(UpdateDeadline::Yield(1))
            });
        }

        Ok((store, stdout_pipe, stderr_pipe, egress_bytes))
    }

    /// Spawns a child `wasip2` Component worker on a host-managed Tokio task.
    pub fn spawn(&self, spec: WorkerSpec) -> SolidResult<WorkerHandle> {
        self.ceiling.validate_worker(&spec)?;
        let component = self.resolve_component(&spec.component)?;
        let has_mount_table = matches!(spec.fs_policy, FsPolicy::MountTable(_));
        let linker = self.build_linker(has_mount_table)?;

        let effective_fuel = spec
            .fuel
            .or(self.engine.metering().fuel)
            .or(self.ceiling.max_fuel);
        let effective_timeout = spec.timeout.or(self.ceiling.max_timeout);
        let deadline_epoch = effective_timeout.and_then(|t| self.engine.deadline_epoch_for(t));

        let control = Arc::new(WorkerControl::new(effective_fuel, deadline_epoch));
        let (to_worker_tx, to_worker_rx) = mpsc::channel(64);
        let (from_worker_tx, from_worker_rx) = mpsc::channel(64);

        let (mut store, stdout_pipe, stderr_pipe, egress_bytes) =
            self.build_store(&spec, control.clone(), to_worker_rx, from_worker_tx)?;

        let id = self.registry.next_id.fetch_add(1, Ordering::Relaxed);
        self.registry
            .workers
            .lock()
            .unwrap()
            .insert(id, control.clone());

        self.debug_hub.record_spawn(
            id,
            spec.args.clone(),
            format!("{:?}", spec.fs_policy),
            format!("{:?}", spec.net_policy),
            effective_fuel,
            control.clone(),
        );

        let control_clone = control.clone();
        let debug_hub_clone = self.debug_hub.clone();
        let fuel_enabled = self.engine.metering().fuel.is_some();

        let join = tokio::spawn(async move {
            let started = Instant::now();
            let run_result: wasmtime::Result<()> = async {
                let exports_cli_run = component
                    .component_type()
                    .exports(store.engine())
                    .any(|(name, _)| name.starts_with("wasi:cli/run"));

                if exports_cli_run {
                    let cmd = wasmtime_wasi::p2::bindings::Command::instantiate_async(
                        &mut store,
                        &component,
                        &linker,
                    )
                    .await?;
                    match cmd.wasi_cli_run().call_run(&mut store).await {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(())) => Err(wasmtime::Error::msg("wasi:cli/run returned Err(())")),
                        Err(e) => Err(e),
                    }
                } else {
                    let instance = linker
                        .instantiate_async(&mut store, &component)
                        .await?;
                    if let Ok(func) = instance.get_typed_func::<(), ()>(&mut store, "run") {
                        func.call_async(&mut store, ()).await
                    } else if let Ok(func) =
                        instance.get_typed_func::<(), (Result<(), ()>,)>(&mut store, "run")
                    {
                        match func.call_async(&mut store, ()).await? {
                            (Ok(()),) => Ok(()),
                            (Err(()),) => Err(wasmtime::Error::msg("run returned Err")),
                        }
                    } else if let Ok(func) =
                        instance.get_typed_func::<(), ()>(&mut store, "_start")
                    {
                        func.call_async(&mut store, ()).await
                    } else {
                        // Component ran its start/init logic during instantiation or had no run export.
                        Ok(())
                    }
                }
            }
            .await;

            let elapsed = started.elapsed();
            let fuel_consumed = if fuel_enabled {
                let granted = control_clone.total_fuel_granted.load(Ordering::Acquire);
                let remaining = store.get_fuel().unwrap_or(0);
                Some(granted.saturating_sub(remaining))
            } else {
                None
            };

            let outcome = match run_result {
                Ok(()) => WorkerOutcome::Completed,
                Err(err) => {
                    if store.data().cancelled {
                        WorkerOutcome::Cancelled
                    } else if store.data().timed_out {
                        WorkerOutcome::TimedOut
                    } else if store.data().out_of_fuel {
                        WorkerOutcome::OutOfFuel
                    } else if let Some(trap) = err.downcast_ref::<Trap>() {
                        match trap {
                            Trap::OutOfFuel => WorkerOutcome::OutOfFuel,
                            Trap::Interrupt => {
                                if control_clone.cancelled.load(Ordering::Acquire) {
                                    WorkerOutcome::Cancelled
                                } else {
                                    WorkerOutcome::TimedOut
                                }
                            }
                            other => WorkerOutcome::Trapped(other.to_string()),
                        }
                    } else {
                        let msg = err.to_string();
                        if msg.contains("all fuel consumed") || msg.contains("OutOfFuel") {
                            WorkerOutcome::OutOfFuel
                        } else if msg.contains("epoch deadline") {
                            if control_clone.cancelled.load(Ordering::Acquire) {
                                WorkerOutcome::Cancelled
                            } else {
                                WorkerOutcome::TimedOut
                            }
                        } else {
                            WorkerOutcome::Trapped(msg)
                        }
                    }
                }
            };

            let stdout = stdout_pipe
                .map(|p| p.contents().to_vec())
                .unwrap_or_default();
            let stderr = stderr_pipe
                .map(|p| p.contents().to_vec())
                .unwrap_or_default();

            let report = ExecutionReport {
                fuel_consumed,
                elapsed,
                outcome,
                stdout,
                stderr,
                network_egress_bytes: egress_bytes.load(Ordering::Relaxed),
            };
            control_clone.finish(&report);
            debug_hub_clone.record_finish(id, &report);
            report
        });

        Ok(WorkerHandle {
            id,
            engine: self.engine.clone(),
            control,
            join: Some(join),
            ipc_to_worker: to_worker_tx,
            ipc_from_worker: Mutex::new(from_worker_rx),
        })
    }

    /// Runs a worker to completion and returns its `ExecutionReport`.
    pub async fn run_component(&self, spec: WorkerSpec) -> SolidResult<ExecutionReport> {
        let handle = self.spawn(spec)?;
        Ok(handle.wait().await)
    }

    /// Repeatedly spawns a worker on a fixed interval until cancelled, enforcing per-run
    /// fuel and timeout budgets.
    pub fn spawn_interval(&self, spec: WorkerSpec, every: Duration) -> SolidResult<IntervalHandle> {
        self.ceiling.validate_worker(&spec)?;
        // Pre-compile component once so every tick is fast.
        let compiled = self.resolve_component(&spec.component)?;
        let mut compiled_spec = spec;
        compiled_spec.component = ComponentSource::Compiled(compiled);

        let id = self.registry.next_id.fetch_add(1, Ordering::Relaxed);
        let cancelled = Arc::new(AtomicBool::new(false));
        let run_count = Arc::new(AtomicU64::new(0));
        let reports = Arc::new(Mutex::new(Vec::new()));

        self.registry
            .intervals
            .lock()
            .unwrap()
            .insert(id, cancelled.clone());

        let supervisor = self.clone();
        let cancelled_c = cancelled.clone();
        let run_count_c = run_count.clone();
        let reports_c = reports.clone();

        let join = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(every);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            while !cancelled_c.load(Ordering::Acquire) {
                ticker.tick().await;
                if cancelled_c.load(Ordering::Acquire) {
                    break;
                }
                match supervisor.spawn(compiled_spec.clone()) {
                    Ok(handle) => {
                        let report = handle.wait().await;
                        run_count_c.fetch_add(1, Ordering::AcqRel);
                        reports_c.lock().unwrap().push(report);
                    }
                    Err(e) => {
                        reports_c.lock().unwrap().push(ExecutionReport {
                            fuel_consumed: None,
                            elapsed: Duration::ZERO,
                            outcome: WorkerOutcome::Trapped(e.to_string()),
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            network_egress_bytes: 0,
                        });
                    }
                }
            }
        });

        Ok(IntervalHandle {
            id,
            cancelled,
            run_count,
            reports,
            join: Some(join),
        })
    }

    /// Serves a `wasi:http/incoming-handler` component over HTTP/1.1 on `bind_addr`.
    ///
    /// Each incoming HTTP request executes in an isolated per-request `Store<WorkerState>`
    /// with the configured `FsPolicy`, `NetPolicy`, fuel, and timeout budgets.
    pub async fn serve_http(
        &self,
        spec: WorkerSpec,
        bind_addr: SocketAddr,
    ) -> SolidResult<HttpServerHandle> {
        self.ceiling.validate_worker(&spec)?;
        let component = self.resolve_component(&spec.component)?;
        let has_mount_table = matches!(spec.fs_policy, FsPolicy::MountTable(_));
        let linker = self.build_linker(has_mount_table)?;
        let instance_pre = linker
            .instantiate_pre(&component)
            .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
        let proxy_pre = Arc::new(
            ProxyPre::new(instance_pre).map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?,
        );

        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| SolidError::Network(format!("failed to bind {bind_addr}: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| SolidError::Network(e.to_string()))?;

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let supervisor = self.clone();

        let join = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        let (stream, _peer) = match accept_res {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::warn!("HTTP accept error: {e}");
                                continue;
                            }
                        };
                        let sup = supervisor.clone();
                        let spec_c = spec.clone();
                        let pre_c = proxy_pre.clone();
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let service = hyper::service::service_fn(move |req| {
                                let sup = sup.clone();
                                let spec_c = spec_c.clone();
                                let pre_c = pre_c.clone();
                                async move {
                                    handle_wasi_http_request(sup, spec_c, pre_c, req).await
                                }
                            });
                            if let Err(e) = hyper::server::conn::http1::Builder::new()
                                .keep_alive(true)
                                .serve_connection(io, service)
                                .await
                            {
                                tracing::debug!("HTTP connection ended: {e}");
                            }
                        });
                    }
                }
            }
        });

        Ok(HttpServerHandle {
            local_addr,
            shutdown: Some(shutdown_tx),
            join: Some(join),
        })
    }
}

async fn handle_wasi_http_request(
    supervisor: Supervisor,
    spec: WorkerSpec,
    proxy_pre: Arc<ProxyPre<WorkerState>>,
    req: hyper::Request<hyper::body::Incoming>,
) -> Result<hyper::Response<wasmtime_wasi_http::p2::body::HyperOutgoingBody>, anyhow::Error> {
    let effective_fuel = spec
        .fuel
        .or(supervisor.engine.metering().fuel)
        .or(supervisor.ceiling.max_fuel);
    let effective_timeout = spec.timeout.or(supervisor.ceiling.max_timeout);
    let deadline_epoch = effective_timeout.and_then(|t| supervisor.engine.deadline_epoch_for(t));

    let control = Arc::new(WorkerControl::new(effective_fuel, deadline_epoch));
    let (_to_tx, to_rx) = mpsc::channel(4);
    let (from_tx, _from_rx) = mpsc::channel(4);

    let (mut store, _out, _err, _egress) =
        supervisor.build_store(&spec, control, to_rx, from_tx)?;

    let (sender, receiver) = tokio::sync::oneshot::channel();
    let incoming_req = store
        .data_mut()
        .http()
        .new_incoming_request(Scheme::Http, req)
        .map_err(|e| anyhow::anyhow!(e))?;
    let outparam = store
        .data_mut()
        .http()
        .new_response_outparam(sender)
        .map_err(|e| anyhow::anyhow!(e))?;

    let proxy = proxy_pre
        .instantiate_async(&mut store)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;

    let task = tokio::spawn(async move {
        if let Err(e) = proxy
            .wasi_http_incoming_handler()
            .call_handle(&mut store, incoming_req, outparam)
            .await
        {
            tracing::warn!("wasi:http incoming-handler error: {e}");
        }
    });

    match receiver.await {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(err_code)) => {
            let _ = task.await;
            anyhow::bail!("wasi:http response error: {err_code:?}")
        }
        Err(_) => {
            let _ = task.await;
            anyhow::bail!("guest did not send HTTP response")
        }
    }
}

// Implement `solid:supervisor/control` WIT host interface for Wasm supervisor components.
impl wit_bindings::solid::supervisor::control::Host for WorkerState {
    async fn spawn(
        &mut self,
        spec: wit_bindings::solid::supervisor::control::WorkerSpec,
    ) -> Result<u64, String> {
        let sup = self
            .supervisor
            .clone()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        let mut wspec = WorkerSpec::from_named(spec.module_name).with_args(spec.args);
        if let Some(f) = spec.fuel {
            wspec = wspec.with_fuel(f);
        }
        if let Some(ms) = spec.timeout_ms {
            wspec = wspec.with_timeout(Duration::from_millis(ms));
        }
        if let Some(mem) = spec.max_memory_bytes {
            wspec = wspec.with_max_memory_bytes(mem as usize);
        }
        let handle = sup.spawn(wspec).map_err(|e| e.to_string())?;
        let id = handle.id();
        sup.registry
            .worker_ipc_tx
            .lock()
            .unwrap()
            .insert(id, handle.ipc_to_worker.clone());
        // Detach wait task; status remains queryable in registry.
        let _ = handle.join;
        Ok(id)
    }

    async fn spawn_interval(
        &mut self,
        spec: wit_bindings::solid::supervisor::control::WorkerSpec,
        interval_ms: u64,
    ) -> Result<u64, String> {
        let sup = self
            .supervisor
            .clone()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        let mut wspec = WorkerSpec::from_named(spec.module_name).with_args(spec.args);
        if let Some(f) = spec.fuel {
            wspec = wspec.with_fuel(f);
        }
        if let Some(ms) = spec.timeout_ms {
            wspec = wspec.with_timeout(Duration::from_millis(ms));
        }
        if let Some(mem) = spec.max_memory_bytes {
            wspec = wspec.with_max_memory_bytes(mem as usize);
        }
        let handle = sup
            .spawn_interval(wspec, Duration::from_millis(interval_ms.max(1)))
            .map_err(|e| e.to_string())?;
        Ok(handle.id())
    }

    async fn add_fuel(&mut self, worker_id: u64, delta: u64) -> Result<(), String> {
        let sup = self
            .supervisor
            .as_ref()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        let ctrl = sup
            .registry
            .workers
            .lock()
            .unwrap()
            .get(&worker_id)
            .cloned()
            .ok_or_else(|| format!("worker {worker_id} not found"))?;
        ctrl.pending_fuel_add.fetch_add(delta, Ordering::AcqRel);
        ctrl.total_fuel_granted.fetch_add(delta, Ordering::AcqRel);
        Ok(())
    }

    async fn set_deadline(&mut self, worker_id: u64, timeout_ms: u64) -> Result<(), String> {
        let sup = self
            .supervisor
            .as_ref()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        let ctrl = sup
            .registry
            .workers
            .lock()
            .unwrap()
            .get(&worker_id)
            .cloned()
            .ok_or_else(|| format!("worker {worker_id} not found"))?;
        if let Some(target) = sup
            .engine
            .deadline_epoch_for(Duration::from_millis(timeout_ms))
        {
            ctrl.deadline_epoch.store(target, Ordering::Release);
        }
        Ok(())
    }

    async fn cancel(&mut self, worker_id: u64) -> Result<(), String> {
        let sup = self
            .supervisor
            .as_ref()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        if let Some(ctrl) = sup.registry.workers.lock().unwrap().get(&worker_id).cloned() {
            ctrl.cancelled.store(true, Ordering::Release);
            ctrl.deadline_epoch.store(0, Ordering::Release);
            return Ok(());
        }
        if let Some(flag) = sup
            .registry
            .intervals
            .lock()
            .unwrap()
            .get(&worker_id)
            .cloned()
        {
            flag.store(true, Ordering::Release);
            return Ok(());
        }
        Err(format!("worker or interval {worker_id} not found"))
    }

    async fn status(
        &mut self,
        worker_id: u64,
    ) -> Result<wit_bindings::solid::supervisor::control::WorkerStatus, String> {
        use wit_bindings::solid::supervisor::control as wit;
        let sup = self
            .supervisor
            .as_ref()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        let ctrl = sup
            .registry
            .workers
            .lock()
            .unwrap()
            .get(&worker_id)
            .cloned()
            .ok_or_else(|| format!("worker {worker_id} not found"))?;
        let st = ctrl.status.lock().unwrap().clone();
        let state = match st.state {
            WorkerStateKind::Running => wit::WorkerState::Running,
            WorkerStateKind::Completed => wit::WorkerState::Completed,
            WorkerStateKind::OutOfFuel => wit::WorkerState::OutOfFuel,
            WorkerStateKind::TimedOut => wit::WorkerState::TimedOut,
            WorkerStateKind::Cancelled => wit::WorkerState::Cancelled,
            WorkerStateKind::Trapped => wit::WorkerState::Trapped,
        };
        let elapsed = if st.state == WorkerStateKind::Running {
            ctrl.started_at.elapsed()
        } else {
            st.elapsed
        };
        Ok(wit::WorkerStatus {
            state,
            fuel_consumed: st.fuel_consumed,
            elapsed_ms: elapsed.as_millis() as u64,
            error: st.error,
        })
    }

    async fn send_message(&mut self, worker_id: u64, payload: Vec<u8>) -> Result<(), String> {
        let sup = self
            .supervisor
            .as_ref()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        let tx = sup
            .registry
            .worker_ipc_tx
            .lock()
            .unwrap()
            .get(&worker_id)
            .cloned()
            .ok_or_else(|| format!("worker {worker_id} not found"))?;
        tx.send(payload).await.map_err(|e| e.to_string())
    }

    async fn recv_message(&mut self, worker_id: u64) -> Result<Option<Vec<u8>>, String> {
        let sup = self
            .supervisor
            .as_ref()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        let mut rx_map = sup.registry.worker_ipc_rx.lock().unwrap();
        if let Some(rx) = rx_map.get_mut(&worker_id) {
            Ok(rx.try_recv().ok())
        } else {
            Ok(None)
        }
    }
}
