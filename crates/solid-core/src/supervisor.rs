use crate::debug::TokioTimer;
use crate::engine::SolidEngine;
use crate::error::{SolidError, SolidResult};
use crate::metering::{ExecutionReport, MemoryLimiter, WorkerOutcome};
use crate::net::http_adapter::SolidHttpHooks;
use crate::net::{is_blocked_ssrf_ip, NetPolicy, NetRule};
use crate::vfs::wasi_adapter::{add_mount_table_to_linker, MountTableView};
use crate::vfs::{FsPolicy, MountTable};
use std::any::{Any, TypeId};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Notify, Semaphore};
use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{AsContext, Store, StoreContextMut, Trap, UpdateDeadline};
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

    /// Optional hook invoked when a parent worker spawns a child worker, returning an
    /// initializer that propagates or attenuates per-worker extension state (e.g.
    /// `WorkerCryptoPolicy`) into the child's `WorkerState`.
    fn capture_child_init(
        &self,
        _parent: &WorkerState,
    ) -> Option<Arc<dyn Fn(&mut WorkerState) + Send + Sync>> {
        None
    }
}

/// Maximum active child workers a single guest worker may spawn via `solid:supervisor/control`.
pub const MAX_CHILD_WORKERS: usize = 64;
/// Default maximum active workers across an entire supervisor tree (anti-fork-bomb).
pub const DEFAULT_MAX_TREE_WORKERS: usize = 64;
/// Maximum nested supervisor/worker spawn depth.
pub const MAX_SPAWN_DEPTH: u32 = 8;
/// Maximum retained `ExecutionReport` entries in a `spawn_interval` ring buffer.
pub const MAX_INTERVAL_REPORTS: usize = 16;
/// Minimum interval (ms) permitted when a guest worker calls `wit::spawn_interval`.
pub const MIN_WIT_INTERVAL_MS: u64 = 100;
/// Maximum interval (ms) permitted for `spawn_interval` (24 hours; prevents `tokio::time::interval` overflow panics).
pub const MAX_WIT_INTERVAL_MS: u64 = 86_400_000;
/// Maximum single IPC message payload size (64 KiB).
pub const MAX_IPC_MESSAGE_BYTES: usize = 64 * 1024;
const MAX_HTTP_CONNS: usize = 256;
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

fn min_opt<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

/// Applies any fuel dynamically added via `WorkerHandle::add_fuel` (and drains any host VFS fuel
/// debits) into the running `Store`.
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
    let debited = store
        .data()
        .control
        .pending_fuel_debit
        .swap(0, Ordering::AcqRel);
    if debited > 0 {
        if let Ok(rem) = store.get_fuel() {
            if rem < debited {
                let _ = store.set_fuel(0);
                store.data_mut().out_of_fuel = true;
            } else {
                let _ = store.set_fuel(rem - debited);
            }
            store.data_mut().host_fuel_charged =
                store.data_mut().host_fuel_charged.saturating_add(debited);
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
    if store.data().out_of_fuel {
        return Err(wasmtime::Error::from(Trap::OutOfFuel));
    }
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
        match &spec.fs_policy {
            FsPolicy::InheritHost { .. } if !self.allow_host_fs => {
                return Err(SolidError::PrivilegeEscalation(
                    "worker requested FsPolicy::InheritHost under a ceiling that forbids host FS"
                        .to_string(),
                ));
            }
            FsPolicy::MountTable(entries)
                if !self.allow_host_fs && entries.iter().any(|e| e.fs.is_host_backed()) =>
            {
                return Err(SolidError::PrivilegeEscalation(
                    "worker requested a host-backed MountTable entry under a ceiling that forbids host FS"
                        .to_string(),
                ));
            }
            _ => {}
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
                        if !parent_rules.iter().any(|pr| pr.permits_rule(cr)) {
                            return Err(SolidError::PrivilegeEscalation(format!(
                                "worker network allow-list rule {}:{:?} exceeds parent ceiling",
                                cr.host, cr.port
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
                // Keep only child rules strictly permitted by parent (including port attenuation).
                let filtered = c
                    .into_iter()
                    .filter(|cr| p.iter().any(|pr| pr.permits_rule(cr)))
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
    pending_fuel_debit: AtomicU64,
    total_fuel_granted: AtomicU64,
    fuel_enabled: AtomicBool,
    started_at: Instant,
    status: Mutex<WorkerStatus>,
}

impl WorkerControl {
    fn new(initial_fuel: Option<u64>, deadline_epoch: Option<u64>) -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            deadline_epoch: AtomicU64::new(deadline_epoch.unwrap_or(u64::MAX)),
            pending_fuel_add: AtomicU64::new(0),
            pending_fuel_debit: AtomicU64::new(0),
            total_fuel_granted: AtomicU64::new(initial_fuel.unwrap_or(0)),
            fuel_enabled: AtomicBool::new(initial_fuel.is_some()),
            started_at: Instant::now(),
            status: Mutex::new(WorkerStatus {
                state: WorkerStateKind::Running,
                fuel_consumed: None,
                elapsed: Duration::ZERO,
                error: None,
            }),
        }
    }

    pub(crate) fn charge_host_fuel(&self, cost: u64) -> Result<(), Trap> {
        if !self.fuel_enabled.load(Ordering::Acquire) || cost == 0 {
            return Ok(());
        }
        let prev = self.pending_fuel_debit.fetch_add(cost, Ordering::AcqRel);
        let new_debit = prev.saturating_add(cost);
        let granted = self.total_fuel_granted.load(Ordering::Acquire);
        if new_debit > granted {
            return Err(Trap::OutOfFuel);
        }
        Ok(())
    }

    pub(crate) fn charge_vfs_op_fuel(&self) -> Result<(), Trap> {
        self.charge_host_fuel(250)
    }

    pub(crate) fn charge_vfs_read_fuel(&self, bytes: usize) -> Result<(), Trap> {
        let kib = bytes.div_ceil(1024) as u64;
        let cost = 200u64.saturating_add(kib.saturating_mul(25));
        self.charge_host_fuel(cost)
    }

    pub(crate) fn charge_vfs_write_fuel(&self, bytes: usize) -> Result<(), Trap> {
        let kib = bytes.div_ceil(1024) as u64;
        let cost = 500u64.saturating_add(kib.saturating_mul(100));
        self.charge_host_fuel(cost)
    }

    pub(crate) fn current_state(&self) -> WorkerStateKind {
        self.status.lock().unwrap_or_else(|e| e.into_inner()).state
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
        let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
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
    pub fs_policy: FsPolicy,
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
            control: self.control.clone(),
            out_of_fuel: &mut self.out_of_fuel,
        }
    }
}

impl Drop for WorkerState {
    fn drop(&mut self) {
        // Cancel and immediately wake any child interval timers spawned by this worker when it exits/drops.
        if let Some(ref sup) = self.supervisor {
            let mut intervals = sup
                .registry
                .intervals
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (flag, notify) in intervals.values() {
                flag.store(true, Ordering::Release);
                notify.notify_waiters();
            }
            intervals.clear();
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
        let mut st = self
            .control
            .status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if st.state == WorkerStateKind::Running {
            st.elapsed = self.control.started_at.elapsed();
        }
        st
    }

    /// Sends an IPC message to the worker.
    pub async fn send_message(&self, payload: Vec<u8>) -> SolidResult<()> {
        if payload.len() > MAX_IPC_MESSAGE_BYTES {
            return Err(SolidError::Runtime(anyhow::anyhow!(
                "ipc payload size {} exceeds maximum {} bytes",
                payload.len(),
                MAX_IPC_MESSAGE_BYTES
            )));
        }
        self.ipc_to_worker
            .send(payload)
            .await
            .map_err(|e| SolidError::Runtime(anyhow::anyhow!("ipc send failed: {e}")))
    }

    /// Attempts to receive the next IPC message from the worker without blocking.
    pub fn try_recv_message(&self) -> Option<Vec<u8>> {
        self.ipc_from_worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_recv()
            .ok()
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
    cancel_notify: Arc<Notify>,
    run_count: Arc<AtomicU64>,
    reports: Arc<Mutex<VecDeque<ExecutionReport>>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl IntervalHandle {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.cancel_notify.notify_waiters();
    }

    pub fn run_count(&self) -> u64 {
        self.run_count.load(Ordering::Acquire)
    }

    pub fn reports_snapshot(&self) -> Vec<ExecutionReport> {
        self.reports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// Cancels the interval loop and waits for any in-flight execution to settle,
    /// returning the bounded ring buffer of collected `ExecutionReport`s.
    pub async fn cancel_and_wait(mut self) -> Vec<ExecutionReport> {
        self.cancel();
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
        self.reports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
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
    /// Tree-wide monotonic worker/interval ID generator shared across parent and child
    /// supervisors so `DebugHub::record_spawn` never collides on ID `1`.
    next_id: Arc<AtomicU64>,
    workers: Mutex<HashMap<u64, Arc<WorkerControl>>>,
    worker_ipc_tx: Mutex<HashMap<u64, mpsc::Sender<Vec<u8>>>>,
    worker_ipc_rx: Mutex<HashMap<u64, mpsc::Receiver<Vec<u8>>>>,
    intervals: Mutex<HashMap<u64, (Arc<AtomicBool>, Arc<Notify>)>>,
}

impl ManagedRegistry {
    fn new(next_id: Arc<AtomicU64>) -> Self {
        Self {
            next_id,
            workers: Mutex::new(HashMap::new()),
            worker_ipc_tx: Mutex::new(HashMap::new()),
            worker_ipc_rx: Mutex::new(HashMap::new()),
            intervals: Mutex::new(HashMap::new()),
        }
    }

    /// Prunes finished workers when the registry exceeds `MAX_CHILD_WORKERS` and returns the
    /// current number of active (`Running`) workers.
    fn prune_completed_and_count_active(&self) -> usize {
        let mut workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        let active = workers
            .values()
            .filter(|c| c.current_state() == WorkerStateKind::Running)
            .count();
        if workers.len() >= MAX_CHILD_WORKERS {
            let mut finished_ids: Vec<u64> = workers
                .iter()
                .filter(|(_, c)| c.current_state() != WorkerStateKind::Running)
                .map(|(id, _)| *id)
                .collect();
            finished_ids.sort_unstable();
            let to_remove = workers.len().saturating_sub(MAX_CHILD_WORKERS / 2);
            let mut tx_map = self.worker_ipc_tx.lock().unwrap_or_else(|e| e.into_inner());
            let mut rx_map = self.worker_ipc_rx.lock().unwrap_or_else(|e| e.into_inner());
            for id in finished_ids.into_iter().take(to_remove) {
                workers.remove(&id);
                tx_map.remove(&id);
                rx_map.remove(&id);
            }
        }
        active
    }
}

/// RAII drop guard bounding concurrent active workers across an entire supervisor tree.
struct ActiveWorkerGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveWorkerGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> SolidResult<Self> {
        loop {
            let cur = counter.load(Ordering::Acquire);
            if cur >= limit {
                return Err(SolidError::PrivilegeEscalation(format!(
                    "maximum tree-wide active workers ({limit}) reached"
                )));
            }
            if counter
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(Self {
                    counter: counter.clone(),
                });
            }
        }
    }
}

impl Drop for ActiveWorkerGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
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
    spawn_depth: u32,
    allow_supervisor_control: bool,
    tree_active_workers: Arc<AtomicUsize>,
    max_tree_workers: usize,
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
        let allow_control = !ceiling.zero_ambient_authority;
        Self {
            engine,
            ceiling,
            modules: Arc::new(RwLock::new(HashMap::new())),
            extensions: Arc::new(RwLock::new(Vec::new())),
            registry: Arc::new(ManagedRegistry::new(Arc::new(AtomicU64::new(1)))),
            debug_hub: crate::debug::DebugHub::new(),
            spawn_depth: 0,
            allow_supervisor_control: allow_control,
            tree_active_workers: Arc::new(AtomicUsize::new(0)),
            max_tree_workers: DEFAULT_MAX_TREE_WORKERS,
        }
    }

    /// Configures the tree-wide active worker limit shared across this supervisor and all descendants.
    pub fn with_max_tree_workers(mut self, max_workers: usize) -> Self {
        self.max_tree_workers = max_workers.max(1);
        self
    }

    /// Returns the current number of active workers across this supervisor tree.
    pub fn tree_active_workers(&self) -> usize {
        self.tree_active_workers.load(Ordering::Acquire)
    }

    /// Opt-in / opt-out toggle for exposing `solid:supervisor/control` to spawned workers.
    pub fn with_supervisor_control(mut self, allow: bool) -> Self {
        self.allow_supervisor_control = allow && !self.ceiling.zero_ambient_authority;
        self
    }

    /// Verifies this supervisor has not exceeded `MAX_SPAWN_DEPTH`, `MAX_CHILD_WORKERS`, or
    /// the shared tree-wide active worker cap.
    pub fn check_spawn_limits(&self) -> SolidResult<()> {
        if self.spawn_depth >= MAX_SPAWN_DEPTH {
            return Err(SolidError::PrivilegeEscalation(format!(
                "maximum worker spawn depth ({MAX_SPAWN_DEPTH}) exceeded"
            )));
        }
        let active = self.registry.prune_completed_and_count_active();
        if active >= MAX_CHILD_WORKERS {
            return Err(SolidError::PrivilegeEscalation(format!(
                "maximum active child workers ({MAX_CHILD_WORKERS}) reached"
            )));
        }
        if self.tree_active_workers.load(Ordering::Acquire) >= self.max_tree_workers {
            return Err(SolidError::PrivilegeEscalation(format!(
                "maximum tree-wide active workers ({}) reached",
                self.max_tree_workers
            )));
        }
        Ok(())
    }

    /// Registers a `WorkerHandle` spawned on an isolated child supervisor (e.g., via
    /// `execute-solid`) inside `self.registry` with a unique ID from `self.registry.next_id`
    /// so `status`, `cancel`, `add_fuel`, `set_deadline`, IPC, and per-supervisor limits work.
    pub fn register_child_worker(&self, handle: WorkerHandle) -> u64 {
        let id = handle.id();
        self.registry
            .workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, handle.control.clone());
        self.registry
            .worker_ipc_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, handle.ipc_to_worker.clone());
        if let Ok(rx) = handle.ipc_from_worker.into_inner() {
            self.registry
                .worker_ipc_rx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id, rx);
        }
        let _ = handle.join;
        id
    }

    /// Captures inheritable extension initializers from `parent` (e.g. `WorkerCryptoPolicy`,
    /// `WorkerDbState`, `WorkerMlState`) and attaches them to `spec.init_state` AFTER any
    /// caller-provided `init_state` so parent attenuation always intersects/overrides.
    pub fn propagate_parent_state(&self, parent: &WorkerState, mut spec: WorkerSpec) -> WorkerSpec {
        let captured: Vec<Arc<dyn Fn(&mut WorkerState) + Send + Sync>> = self
            .extensions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|ext| ext.capture_child_init(parent))
            .collect();
        if captured.is_empty() {
            return spec;
        }
        let existing = spec.init_state.take();
        spec.init_state = Some(Arc::new(move |child: &mut WorkerState| {
            if let Some(ref orig) = existing {
                orig(child);
            }
            for init_fn in &captured {
                init_fn(child);
            }
        }));
        spec
    }

    /// Creates an isolated child supervisor with its own `ManagedRegistry` and cloned module map
    /// so untrusted bundles or child workers cannot overwrite parent modules or control
    /// sibling/parent workers, while sharing the tree-wide active-worker counter and worker ID generator.
    pub fn isolated_child(&self) -> Self {
        let modules_snapshot = self
            .modules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Self {
            engine: self.engine.clone(),
            ceiling: self.ceiling.clone(),
            modules: Arc::new(RwLock::new(modules_snapshot)),
            extensions: self.extensions.clone(),
            registry: Arc::new(ManagedRegistry::new(self.registry.next_id.clone())),
            debug_hub: self.debug_hub.clone(),
            spawn_depth: self.spawn_depth.saturating_add(1),
            allow_supervisor_control: self.allow_supervisor_control,
            tree_active_workers: self.tree_active_workers.clone(),
            max_tree_workers: self.max_tree_workers,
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
        let allow_control = self.allow_supervisor_control && !ceiling.zero_ambient_authority;
        let modules_snapshot = self
            .modules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Ok(Self {
            engine: self.engine.clone(),
            ceiling,
            modules: Arc::new(RwLock::new(modules_snapshot)),
            extensions: self.extensions.clone(),
            registry: Arc::new(ManagedRegistry::new(self.registry.next_id.clone())),
            debug_hub: self.debug_hub.clone(),
            spawn_depth: self.spawn_depth.saturating_add(1),
            allow_supervisor_control: allow_control,
            tree_active_workers: self.tree_active_workers.clone(),
            max_tree_workers: self.max_tree_workers,
        })
    }

    pub fn register_module(&self, name: impl Into<String>, component: Component) {
        self.modules
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.into(), component);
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
        self.modules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    pub fn add_extension(&self, ext: Arc<dyn HostExtension>) {
        self.extensions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .push(ext);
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

            if self.allow_supervisor_control {
                wit_bindings::solid::supervisor::control::add_to_linker::<_, HasSelf<_>>(
                    &mut linker,
                    |s| s,
                )
                .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
            }
        }

        for ext in self.extensions.read().unwrap_or_else(|e| e.into_inner()).iter() {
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
        let max_mem = min_opt(
            self.ceiling.max_memory_bytes,
            self.engine.metering().max_memory_bytes,
        );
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
            fs_policy: FsPolicy::Deny,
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
                    .allow_ip_name_lookup(false)
                    .socket_addr_check(move |addr, _use| {
                        let ip = addr.ip();
                        let port = addr.port();
                        let allowed = if is_blocked_ssrf_ip(ip) {
                            rules_owned
                                .iter()
                                .any(|r| r.is_explicit_ip() && r.matches_ip_port(ip, port))
                        } else {
                            rules_owned.iter().any(|r| r.matches_socket_addr(&addr))
                        };
                        Box::pin(async move { allowed })
                    });
            }
        }

        let egress_bytes = Arc::new(AtomicU64::new(0));
        let max_mem = min_opt(
            spec.max_memory_bytes
                .or(self.engine.metering().max_memory_bytes),
            self.ceiling.max_memory_bytes,
        );

        let worker_supervisor = if self.allow_supervisor_control {
            Some(self.isolated_child())
        } else {
            None
        };

        let mut limiter = MemoryLimiter::new(max_mem);
        if let Some(cfg) = self.engine.chain_config() {
            limiter.max_table_elements = cfg.max_table_elements;
        }

        let mut state = WorkerState {
            table: ResourceTable::new(),
            wasi: wasi_builder.build(),
            http_ctx: WasiHttpCtx::new(),
            http_hooks: SolidHttpHooks::new(spec.net_policy.clone(), egress_bytes.clone()),
            mount_table,
            fs_policy: spec.fs_policy.clone(),
            limiter,
            extensions: HashMap::new(),
            out_of_fuel: false,
            timed_out: false,
            cancelled: false,
            host_fuel_charged: 0,
            control: control.clone(),
            supervisor: worker_supervisor,
            ipc_from_parent: Some(ipc_from_parent),
            ipc_to_parent: Some(ipc_to_parent),
        };

        if let Some(init) = &spec.init_state {
            init(&mut state);
        }

        let mut store = Store::new(self.engine.engine(), state);
        store.limiter(|s| &mut s.limiter);

        // Configure fuel budget: spec overrides engine default, strictly capped by ceiling.max_fuel.
        // Fail closed if fuel was requested on an engine built without fuel metering enabled.
        let effective_fuel = min_opt(
            spec.fuel.or(self.engine.metering().fuel),
            self.ceiling.max_fuel,
        );
        if let Some(fuel) = effective_fuel {
            if self.engine.metering().fuel.is_some() {
                store
                    .set_fuel(fuel)
                    .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
                control.total_fuel_granted.store(fuel, Ordering::Release);
                control.fuel_enabled.store(true, Ordering::Release);
            } else {
                return Err(SolidError::EngineConfig(
                    "worker requested fuel budget on an engine without fuel metering enabled"
                        .to_string(),
                ));
            }
        }

        // Fail closed if a wall-clock timeout was requested on an engine without epoch interruption.
        let effective_timeout = min_opt(spec.timeout, self.ceiling.max_timeout);
        if effective_timeout.is_some() && self.engine.metering().epoch_interval.is_none() {
            return Err(SolidError::EngineConfig(
                "worker requested timeout on an engine without epoch interruption enabled"
                    .to_string(),
            ));
        }

        // Configure epoch interruption / cooperative async yielding if engine has epoch enabled.
        if self.engine.metering().epoch_interval.is_some() {
            store.set_epoch_deadline(1);
            let engine_ref = self.engine.clone();
            let ctrl = control.clone();
            store.epoch_deadline_callback(move |mut store_ctx| {
                // 0. Check VFS/host fuel debits against remaining Store fuel (+ any pending fuel add).
                // Note: Wasmtime 50's StoreHookState provides read-only AsContext (not AsContextMut),
                // so pending_fuel_add is flushed into Store::set_fuel on host calls via apply_pending_fuel,
                // while epoch ticks enforce host fuel debits against (remaining + pending_add).
                if let Ok(rem) = store_ctx.as_context().get_fuel() {
                    let pending_add = ctrl.pending_fuel_add.load(Ordering::Acquire);
                    let pending_debit = ctrl.pending_fuel_debit.load(Ordering::Acquire);
                    if pending_debit > rem.saturating_add(pending_add) {
                        store_ctx.data_mut().out_of_fuel = true;
                        return Ok(UpdateDeadline::Interrupt);
                    }
                }
                if store_ctx.data().out_of_fuel {
                    return Ok(UpdateDeadline::Interrupt);
                }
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

        let effective_fuel = min_opt(
            spec.fuel.or(self.engine.metering().fuel),
            self.ceiling.max_fuel,
        );
        let effective_timeout = min_opt(spec.timeout, self.ceiling.max_timeout);
        let deadline_epoch = effective_timeout.and_then(|t| self.engine.deadline_epoch_for(t));

        let control = Arc::new(WorkerControl::new(effective_fuel, deadline_epoch));
        let (to_worker_tx, to_worker_rx) = mpsc::channel(64);
        let (from_worker_tx, from_worker_rx) = mpsc::channel(64);

        let (mut store, stdout_pipe, stderr_pipe, egress_bytes) =
            self.build_store(&spec, control.clone(), to_worker_rx, from_worker_tx)?;

        // Atomically reserve a slot in the tree-wide active worker counter BEFORE spawning.
        let active_guard =
            ActiveWorkerGuard::try_acquire(&self.tree_active_workers, self.max_tree_workers)?;

        let id = self.registry.next_id.fetch_add(1, Ordering::Relaxed);
        self.registry
            .workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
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
            let _active_guard = active_guard;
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
                let unapplied_add = control_clone.pending_fuel_add.load(Ordering::Acquire);
                let pending_debit = control_clone
                    .pending_fuel_debit
                    .swap(0, Ordering::AcqRel);
                let effective_granted = granted.saturating_sub(unapplied_add);
                let remaining = store.get_fuel().unwrap_or(0).saturating_sub(pending_debit);
                Some(effective_granted.saturating_sub(remaining))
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
        let clamped_every = every
            .max(Duration::from_millis(1))
            .min(Duration::from_millis(MAX_WIT_INTERVAL_MS));
        // Pre-compile component once so every tick is fast.
        let compiled = self.resolve_component(&spec.component)?;
        let mut compiled_spec = spec;
        compiled_spec.component = ComponentSource::Compiled(compiled);

        let id = self.registry.next_id.fetch_add(1, Ordering::Relaxed);
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(Notify::new());
        let run_count = Arc::new(AtomicU64::new(0));
        let reports = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_INTERVAL_REPORTS)));

        self.registry
            .intervals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, (cancelled.clone(), cancel_notify.clone()));

        let supervisor = self.clone();
        let cancelled_c = cancelled.clone();
        let cancel_notify_c = cancel_notify.clone();
        let run_count_c = run_count.clone();
        let reports_c = reports.clone();

        let join = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(clamped_every);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            while !cancelled_c.load(Ordering::Acquire) {
                tokio::select! {
                    _ = cancel_notify_c.notified() => break,
                    _ = ticker.tick() => {}
                }
                if cancelled_c.load(Ordering::Acquire) {
                    break;
                }
                let report = match supervisor.spawn(compiled_spec.clone()) {
                    Ok(handle) => {
                        let rep = handle.wait().await;
                        run_count_c.fetch_add(1, Ordering::AcqRel);
                        rep
                    }
                    Err(e) => ExecutionReport {
                        fuel_consumed: None,
                        elapsed: Duration::ZERO,
                        outcome: WorkerOutcome::Trapped(e.to_string()),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        network_egress_bytes: 0,
                    },
                };
                let mut ring = reports_c.lock().unwrap_or_else(|e| e.into_inner());
                if ring.len() >= MAX_INTERVAL_REPORTS {
                    ring.pop_front();
                }
                ring.push_back(report);
            }
            supervisor
                .registry
                .intervals
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
        });

        Ok(IntervalHandle {
            id,
            cancelled,
            cancel_notify,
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
        let conn_sem = Arc::new(Semaphore::new(MAX_HTTP_CONNS));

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
                        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let sup = supervisor.clone();
                        let spec_c = spec.clone();
                        let pre_c = proxy_pre.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let io = TokioIo::new(stream);
                            let service = hyper::service::service_fn(move |req| {
                                let sup = sup.clone();
                                let spec_c = spec_c.clone();
                                let pre_c = pre_c.clone();
                                async move {
                                    handle_wasi_http_request(sup, spec_c, pre_c, req).await
                                }
                            });
                            match tokio::time::timeout(
                                HTTP_CONNECTION_TIMEOUT,
                                hyper::server::conn::http1::Builder::new()
                                    .timer(TokioTimer)
                                    .header_read_timeout(HTTP_HEADER_READ_TIMEOUT)
                                    .keep_alive(false)
                                    .serve_connection(io, service),
                            )
                            .await
                            {
                                Ok(Err(e)) => {
                                    tracing::debug!("HTTP connection ended: {e}");
                                }
                                Err(_) => {
                                    tracing::debug!("HTTP connection timed out");
                                }
                                Ok(Ok(())) => {}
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
    let effective_fuel = min_opt(
        spec.fuel.or(supervisor.engine.metering().fuel),
        supervisor.ceiling.max_fuel,
    );
    let effective_timeout = min_opt(spec.timeout, supervisor.ceiling.max_timeout);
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
//
// Each worker receives an isolated child `Supervisor` with its own `ManagedRegistry`, so it can
// ONLY inspect, message, extend, or cancel children IT itself spawned (never siblings or parent).
impl wit_bindings::solid::supervisor::control::Host for WorkerState {
    async fn spawn(
        &mut self,
        spec: wit_bindings::solid::supervisor::control::WorkerSpec,
    ) -> Result<u64, String> {
        if self.control.charge_host_fuel(5_000).is_err() {
            self.out_of_fuel = true;
            return Err("out of fuel".to_string());
        }
        let sup = self
            .supervisor
            .clone()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        if !sup.allow_supervisor_control {
            return Err("solid:supervisor/control is disabled".to_string());
        }
        sup.check_spawn_limits().map_err(|e| e.to_string())?;
        let mut wspec = WorkerSpec::from_named(spec.module_name).with_args(spec.args);
        if let Some(f) = spec.fuel {
            wspec = wspec.with_fuel(f);
        }
        if let Some(ms) = spec.timeout_ms {
            wspec = wspec.with_timeout(Duration::from_millis(ms));
        }
        if let Some(mem) = spec.max_memory_bytes {
            wspec = wspec.with_max_memory_bytes(usize::try_from(mem).unwrap_or(usize::MAX));
        }
        wspec = sup.propagate_parent_state(self, wspec);
        let handle = sup.spawn(wspec).map_err(|e| e.to_string())?;
        let id = handle.id();
        sup.registry
            .worker_ipc_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, handle.ipc_to_worker.clone());
        if let Ok(rx) = handle.ipc_from_worker.into_inner() {
            sup.registry
                .worker_ipc_rx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id, rx);
        }
        // Detach wait task; status remains queryable in registry.
        let _ = handle.join;
        Ok(id)
    }

    async fn spawn_interval(
        &mut self,
        spec: wit_bindings::solid::supervisor::control::WorkerSpec,
        interval_ms: u64,
    ) -> Result<u64, String> {
        if self.control.charge_host_fuel(10_000).is_err() {
            self.out_of_fuel = true;
            return Err("out of fuel".to_string());
        }
        if interval_ms < MIN_WIT_INTERVAL_MS {
            return Err(format!(
                "interval_ms {interval_ms} is below minimum allowed interval ({MIN_WIT_INTERVAL_MS} ms)"
            ));
        }
        if interval_ms > MAX_WIT_INTERVAL_MS {
            return Err(format!(
                "interval_ms {interval_ms} exceeds maximum allowed interval ({MAX_WIT_INTERVAL_MS} ms)"
            ));
        }
        let sup = self
            .supervisor
            .clone()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        if !sup.allow_supervisor_control {
            return Err("solid:supervisor/control is disabled".to_string());
        }
        sup.check_spawn_limits().map_err(|e| e.to_string())?;
        let active = sup.registry.prune_completed_and_count_active();
        let active_intervals = sup
            .registry
            .intervals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|(c, _)| !c.load(Ordering::Acquire))
            .count();
        if active + active_intervals >= MAX_CHILD_WORKERS {
            return Err(format!(
                "maximum active child workers/intervals ({MAX_CHILD_WORKERS}) reached"
            ));
        }
        let mut wspec = WorkerSpec::from_named(spec.module_name).with_args(spec.args);
        if let Some(f) = spec.fuel {
            wspec = wspec.with_fuel(f);
        }
        if let Some(ms) = spec.timeout_ms {
            wspec = wspec.with_timeout(Duration::from_millis(ms));
        }
        if let Some(mem) = spec.max_memory_bytes {
            wspec = wspec.with_max_memory_bytes(usize::try_from(mem).unwrap_or(usize::MAX));
        }
        wspec = sup.propagate_parent_state(self, wspec);
        let handle = sup
            .spawn_interval(wspec, Duration::from_millis(interval_ms))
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
            .unwrap_or_else(|e| e.into_inner())
            .get(&worker_id)
            .cloned()
            .ok_or_else(|| format!("worker {worker_id} not found"))?;
        if let Some(max_f) = sup.ceiling.max_fuel {
            loop {
                let current = ctrl.total_fuel_granted.load(Ordering::Acquire);
                let new_total = current
                    .checked_add(delta)
                    .ok_or_else(|| "fuel addition overflow".to_string())?;
                if new_total > max_f {
                    return Err(format!(
                        "add_fuel would grant {new_total} fuel, exceeding ceiling {max_f}"
                    ));
                }
                if ctrl
                    .total_fuel_granted
                    .compare_exchange(current, new_total, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break;
                }
            }
            ctrl.pending_fuel_add.fetch_add(delta, Ordering::AcqRel);
        } else {
            ctrl.pending_fuel_add.fetch_add(delta, Ordering::AcqRel);
            ctrl.total_fuel_granted.fetch_add(delta, Ordering::AcqRel);
        }
        Ok(())
    }

    async fn set_deadline(&mut self, worker_id: u64, timeout_ms: u64) -> Result<(), String> {
        let sup = self
            .supervisor
            .as_ref()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        if sup.ceiling.zero_ambient_authority {
            return Err("wall-clock deadlines are forbidden in chain mode".to_string());
        }
        let ctrl = sup
            .registry
            .workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&worker_id)
            .cloned()
            .ok_or_else(|| format!("worker {worker_id} not found"))?;
        let requested = Duration::from_millis(timeout_ms);
        if let Some(max_t) = sup.ceiling.max_timeout {
            if requested > max_t || ctrl.started_at.elapsed().saturating_add(requested) > max_t {
                return Err(format!(
                    "set_deadline {:?} exceeds ceiling max_timeout {:?}",
                    requested, max_t
                ));
            }
        }
        if let Some(target) = sup.engine.deadline_epoch_for(requested) {
            ctrl.deadline_epoch.store(target, Ordering::Release);
        }
        Ok(())
    }

    async fn cancel(&mut self, worker_id: u64) -> Result<(), String> {
        let sup = self
            .supervisor
            .as_ref()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        if let Some(ctrl) = sup
            .registry
            .workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&worker_id)
            .cloned()
        {
            ctrl.cancelled.store(true, Ordering::Release);
            ctrl.deadline_epoch.store(0, Ordering::Release);
            return Ok(());
        }
        if let Some((flag, notify)) = sup
            .registry
            .intervals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&worker_id)
        {
            flag.store(true, Ordering::Release);
            notify.notify_waiters();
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
            .unwrap_or_else(|e| e.into_inner())
            .get(&worker_id)
            .cloned()
            .ok_or_else(|| format!("worker {worker_id} not found"))?;
        let st = ctrl.status.lock().unwrap_or_else(|e| e.into_inner()).clone();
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
        if payload.len() > MAX_IPC_MESSAGE_BYTES {
            return Err(format!(
                "ipc payload size {} exceeds maximum {} bytes",
                payload.len(),
                MAX_IPC_MESSAGE_BYTES
            ));
        }
        let sup = self
            .supervisor
            .as_ref()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        let tx = sup
            .registry
            .worker_ipc_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&worker_id)
            .cloned()
            .ok_or_else(|| format!("worker {worker_id} not found"))?;
        match tokio::time::timeout(Duration::from_secs(1), tx.send(payload)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("ipc send timed out (channel full)".to_string()),
        }
    }

    async fn recv_message(&mut self, worker_id: u64) -> Result<Option<Vec<u8>>, String> {
        let sup = self
            .supervisor
            .as_ref()
            .ok_or_else(|| "supervisor context unavailable".to_string())?;
        let mut rx_map = sup
            .registry
            .worker_ipc_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(rx) = rx_map.get_mut(&worker_id) {
            Ok(rx.try_recv().ok())
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metering::MeteringConfig;

    #[test]
    fn ceiling_attenuation_enforces_port_and_stricter_defaults() {
        let parent = CapabilityCeiling {
            allow_host_fs: false,
            allow_raw_net: false,
            allowed_net_rules: Some(vec![NetRule::new("*.example.com", Some(443))]),
            max_fuel: Some(50_000),
            max_memory_bytes: Some(2 * 1024 * 1024),
            max_timeout: Some(Duration::from_millis(100)),
            zero_ambient_authority: false,
        };

        // Child omitting port (port: None) MUST be rejected when parent pins port 443!
        let bad_port = WorkerSpec::from_bytes(vec![])
            .with_net_policy(NetPolicy::AllowList(vec![NetRule::new("api.example.com", None)]));
        assert!(matches!(
            parent.validate_worker(&bad_port),
            Err(SolidError::PrivilegeEscalation(_))
        ));

        // Child matching exact port 443 on subdomain succeeds!
        let good_port = WorkerSpec::from_bytes(vec![])
            .with_net_policy(NetPolicy::AllowList(vec![NetRule::new(
                "api.example.com",
                Some(443),
            )]));
        assert!(parent.validate_worker(&good_port).is_ok());

        // Child requesting bare apex example.com rejected when parent only allows *.example.com!
        let bad_apex = WorkerSpec::from_bytes(vec![])
            .with_net_policy(NetPolicy::AllowList(vec![NetRule::new(
                "example.com",
                Some(443),
            )]));
        assert!(matches!(
            parent.validate_worker(&bad_apex),
            Err(SolidError::PrivilegeEscalation(_))
        ));

        // Engine default (10M fuel) must NOT override stricter ceiling (50k) when spec.fuel is None!
        let engine = SolidEngine::new(
            MeteringConfig::default()
                .with_fuel(10_000_000)
                .with_epoch_interval(Duration::from_millis(10))
                .with_max_memory_bytes(64 * 1024 * 1024),
        )
        .unwrap();
        let sup = Supervisor::new_with_ceiling(engine, parent);
        let control = Arc::new(WorkerControl::new(Some(50_000), None));
        let (_tx1, rx1) = mpsc::channel(4);
        let (tx2, _rx2) = mpsc::channel(4);
        let spec = WorkerSpec::from_bytes(vec![]);
        let (store, _, _, _) = sup.build_store(&spec, control, rx1, tx2).unwrap();
        assert_eq!(store.get_fuel().unwrap(), 50_000);
        assert_eq!(store.data().limiter.max_memory_bytes, Some(2 * 1024 * 1024));

        // Unmetered engine must fail closed when fuel or timeout is requested.
        let unmetered_engine = SolidEngine::new(MeteringConfig::unmetered()).unwrap();
        let unmetered_sup = Supervisor::new_root(unmetered_engine);
        let (_tx3, rx3) = mpsc::channel(4);
        let (tx4, _rx4) = mpsc::channel(4);
        assert!(unmetered_sup
            .build_store(
                &WorkerSpec::from_bytes(vec![]).with_fuel(1_000),
                Arc::new(WorkerControl::new(Some(1_000), None)),
                rx3,
                tx4,
            )
            .is_err());
        let (_tx5, rx5) = mpsc::channel(4);
        let (tx6, _rx6) = mpsc::channel(4);
        assert!(unmetered_sup
            .build_store(
                &WorkerSpec::from_bytes(vec![]).with_timeout(Duration::from_millis(50)),
                Arc::new(WorkerControl::new(None, None)),
                rx5,
                tx6,
            )
            .is_err());
    }

    #[test]
    fn worker_supervisor_has_isolated_registry_and_modules() {
        let engine = SolidEngine::new(MeteringConfig::default().with_fuel(100_000)).unwrap();
        let parent = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
        let child = parent.isolated_child();

        // Inserting into parent registry must not be visible in child registry.
        let dummy = Arc::new(WorkerControl::new(Some(1000), None));
        parent.registry.workers.lock().unwrap().insert(99, dummy);
        assert!(child.registry.workers.lock().unwrap().get(&99).is_none());
        assert_eq!(child.spawn_depth, 1);
        // Tree-wide active counter is shared between parent and isolated_child!
        assert!(Arc::ptr_eq(
            &parent.tree_active_workers,
            &child.tree_active_workers
        ));
    }

    #[test]
    fn capability_ceiling_blocks_host_backed_mount_table_when_host_fs_forbidden() {
        use crate::vfs::{HostDirFs, MemFs, MountEntry};
        let ceiling = CapabilityCeiling::sandboxed();
        let mem = Arc::new(MemFs::new());
        let ok_spec = WorkerSpec::from_bytes(vec![])
            .with_fs_policy(FsPolicy::MountTable(vec![MountEntry::new("/tmp", mem, false)]));
        assert!(ceiling.validate_worker(&ok_spec).is_ok());

        let tmp = std::env::temp_dir();
        let host = Arc::new(HostDirFs::new(&tmp, true).unwrap());
        let bad_spec = WorkerSpec::from_bytes(vec![]).with_fs_policy(FsPolicy::MountTable(vec![
            MountEntry::new("/host", host, true),
        ]));
        assert!(matches!(
            ceiling.validate_worker(&bad_spec),
            Err(SolidError::PrivilegeEscalation(_))
        ));
    }
}
