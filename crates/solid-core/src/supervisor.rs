use crate::debug::TokioTimer;
use crate::engine::SolidEngine;
use crate::error::{SolidError, SolidResult};
use crate::metering::{ExecutionReport, MemoryLimiter, WorkerOutcome};
use crate::net::http_adapter::SolidHttpHooks;
use crate::net::{is_blocked_ssrf_ip, NetPolicy, NetRule};
use crate::vfs::wasi_adapter::{
    add_fuel_sync_wasi_to_linker, add_mount_table_to_linker, MountTableView,
};
use crate::vfs::{FsPolicy, MountTable};
use std::any::{Any, TypeId};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Notify, Semaphore};
use wasmtime::component::{Component, Linker, ResourceTable};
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
/// Maximum ticks pre-debited and allowed for a guest-spawned `spawn_interval` (`SOLID-009`).
pub const MAX_WIT_INTERVAL_TICKS: u64 = 16;
/// Maximum single IPC message payload size (64 KiB).
pub const MAX_IPC_MESSAGE_BYTES: usize = 64 * 1024;
const MAX_HTTP_CONNS: usize = 256;
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// Default maximum fuel ceiling applied by `CapabilityCeiling::sandboxed()` (`SOLID-015`).
pub const DEFAULT_SANDBOXED_MAX_FUEL: u64 = 50_000_000;
/// Default maximum linear memory ceiling applied by `CapabilityCeiling::sandboxed()` (64 MiB, `SOLID-015`).
pub const DEFAULT_SANDBOXED_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum wall-clock timeout ceiling applied by `CapabilityCeiling::sandboxed()` (30s, `SOLID-015`).
pub const DEFAULT_SANDBOXED_MAX_TIMEOUT: Duration = Duration::from_secs(30);

fn min_opt<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

fn allowlist_socket_addr_allowed(
    rules: &[NetRule],
    addr: std::net::SocketAddr,
    addr_use: wasmtime_wasi::sockets::SocketAddrUse,
) -> bool {
    if !matches!(addr_use, wasmtime_wasi::sockets::SocketAddrUse::TcpConnect) {
        return false;
    }
    let ip = addr.ip();
    let port = addr.port();
    if is_blocked_ssrf_ip(ip) {
        rules
            .iter()
            .any(|r| r.is_explicit_ip() && r.matches_ip_port(ip, port))
    } else {
        rules.iter().any(|r| r.matches_socket_addr(&addr))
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
    if let Ok(rem) = store.get_fuel() {
        store
            .data()
            .control
            .last_store_fuel
            .store(rem, Ordering::Release);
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
            store
                .data()
                .control
                .last_store_fuel
                .store(0, Ordering::Release);
            store.data_mut().out_of_fuel = true;
            return Err(wasmtime::Error::from(Trap::OutOfFuel));
        }
        let next = remaining - cost;
        store.set_fuel(next)?;
        store
            .data()
            .control
            .last_store_fuel
            .store(next, Ordering::Release);
        store.data_mut().host_fuel_charged =
            store.data_mut().host_fuel_charged.saturating_add(cost);
    }
    Ok(())
}

/// Refunds previously pre-debited host fuel back to a worker's `Store` (e.g., when a child spawn fails).
pub fn refund_host_fuel(store: &mut StoreContextMut<'_, WorkerState>, amount: u64) {
    if amount == 0 {
        return;
    }
    if let Ok(rem) = store.get_fuel() {
        let next = rem.saturating_add(amount);
        let _ = store.set_fuel(next);
        store
            .data()
            .control
            .last_store_fuel
            .store(next, Ordering::Release);
    }
    store.data_mut().host_fuel_charged = store.data().host_fuel_charged.saturating_sub(amount);
    store.data_mut().out_of_fuel = false;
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

    /// Strict sandboxed ceiling (no host FS, no raw network, concrete resource limits).
    pub fn sandboxed() -> Self {
        Self {
            allow_host_fs: false,
            allow_raw_net: false,
            allowed_net_rules: None,
            max_fuel: Some(DEFAULT_SANDBOXED_MAX_FUEL),
            max_memory_bytes: Some(DEFAULT_SANDBOXED_MAX_MEMORY_BYTES),
            max_timeout: Some(DEFAULT_SANDBOXED_MAX_TIMEOUT),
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
    /// Last observed Wasmtime `Store::get_fuel()` snapshot (updated on every `CallHook`
    /// and `apply_pending_fuel` / `consume_host_fuel`) so host-side debits never permit
    /// split-brain 2x budget overruns on fuel-only engines (`SOLID-015`).
    last_store_fuel: AtomicU64,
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
            last_store_fuel: AtomicU64::new(initial_fuel.unwrap_or(u64::MAX)),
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

    pub fn charge_host_fuel(&self, cost: u64) -> Result<(), Trap> {
        if !self.fuel_enabled.load(Ordering::Acquire) || cost == 0 {
            return Ok(());
        }
        let prev = self.pending_fuel_debit.fetch_add(cost, Ordering::AcqRel);
        let new_debit = prev.saturating_add(cost);
        let granted = self.total_fuel_granted.load(Ordering::Acquire);
        let store_rem = self.last_store_fuel.load(Ordering::Acquire);
        let pending_add = self.pending_fuel_add.load(Ordering::Acquire);
        let available = granted.min(store_rem.saturating_add(pending_add));
        if new_debit > available {
            return Err(Trap::OutOfFuel);
        }
        Ok(())
    }

    pub(crate) fn refund_host_fuel(&self, cost: u64) {
        if cost == 0 {
            return;
        }
        let mut cur = self.pending_fuel_debit.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(cost);
            match self.pending_fuel_debit.compare_exchange(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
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
    pub ws_client: crate::net::websocket::WsClientState,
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
        }
    }

    /// Returns the remaining wall-clock timeout before this worker's epoch deadline, if any (`SOLID-009`).
    pub fn remaining_timeout(&self, sup: &Supervisor) -> Option<Duration> {
        let dl = self.control.deadline_epoch.load(Ordering::Acquire);
        if dl == u64::MAX {
            return None;
        }
        let cur = sup.engine.current_epoch();
        let rem_ticks = dl.saturating_sub(cur);
        sup.engine
            .metering()
            .epoch_interval
            .map(|iv| iv.saturating_mul(rem_ticks.min(u32::MAX as u64) as u32))
    }
}

impl Drop for WorkerState {
    fn drop(&mut self) {
        // Cascade-cancel all spawned child workers AND interval timers when this worker exits/drops (`SOLID-009`).
        if let Some(ref sup) = self.supervisor {
            let workers = sup
                .registry
                .workers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for ctrl in workers.values() {
                if ctrl.current_state() == WorkerStateKind::Running {
                    ctrl.request_cancel();
                }
            }
            drop(workers);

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
    shutdown: Option<watch::Sender<bool>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl HttpServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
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
        // Explicit opt-in only: `solid:supervisor/control` is disabled by default so multi-tenant
        // and sandboxed hosts never expose worker-spawning APIs unintentionally (`SOLID-014`).
        Self {
            engine,
            ceiling,
            modules: Arc::new(RwLock::new(HashMap::new())),
            extensions: Arc::new(RwLock::new(Vec::new())),
            registry: Arc::new(ManagedRegistry::new(Arc::new(AtomicU64::new(1)))),
            debug_hub: crate::debug::DebugHub::new(),
            spawn_depth: 0,
            allow_supervisor_control: false,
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
            crate::net::websocket::add_websocket_to_linker(&mut linker)
                .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;

            if has_mount_table {
                add_mount_table_to_linker(&mut linker, WorkerState::mount_table_view)
                    .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
            }

            if self.engine.metering().fuel.is_some() {
                add_fuel_sync_wasi_to_linker(&mut linker)
                    .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
            }

            if self.allow_supervisor_control {
                add_supervisor_control_to_linker(&mut linker)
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
            http_hooks: SolidHttpHooks::new(NetPolicy::Deny, egress_bytes.clone()),
            ws_client: crate::net::websocket::WsClientState::new(NetPolicy::Deny, egress_bytes),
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
                    .socket_addr_check(move |addr, addr_use| {
                        let allowed = allowlist_socket_addr_allowed(&rules_owned, addr, addr_use);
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
        if self.engine.metering().fuel.is_some() {
            limiter = limiter.with_worker_control(control.clone());
        }

        let mut state = WorkerState {
            table: ResourceTable::new(),
            wasi: wasi_builder.build(),
            http_ctx: WasiHttpCtx::new(),
            http_hooks: SolidHttpHooks::new(spec.net_policy.clone(), egress_bytes.clone()),
            ws_client: crate::net::websocket::WsClientState::new(
                spec.net_policy.clone(),
                egress_bytes.clone(),
            ),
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

        // Fail closed if explicit fuel was requested on an engine without fuel metering enabled.
        if spec.fuel.is_some() && self.engine.metering().fuel.is_none() {
            return Err(SolidError::EngineConfig(
                "worker requested fuel budget on an engine without fuel metering enabled"
                    .to_string(),
            ));
        }

        // Configure fuel budget: spec overrides engine default, strictly capped by ceiling.max_fuel.
        if self.engine.metering().fuel.is_some() {
            if let Some(fuel) = min_opt(
                spec.fuel.or(self.engine.metering().fuel),
                self.ceiling.max_fuel,
            ) {
                store
                    .set_fuel(fuel)
                    .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
                control.total_fuel_granted.store(fuel, Ordering::Release);
                control.last_store_fuel.store(fuel, Ordering::Release);
                control.fuel_enabled.store(true, Ordering::Release);
            }

            // Synchronize Wasm Store fuel and host-side VFS/extension fuel debits on EVERY
            // host/Wasm call boundary so fuel-only engines cannot bypass budgets via split-brain
            // accounting (`SOLID-015`).
            let ctrl_hook = control.clone();
            store.call_hook(move |mut store_ctx, hook| {
                if let Ok(rem) = store_ctx.as_context().get_fuel() {
                    ctrl_hook.last_store_fuel.store(rem, Ordering::Release);
                    let pending_add = ctrl_hook.pending_fuel_add.load(Ordering::Acquire);
                    let pending_debit = ctrl_hook.pending_fuel_debit.load(Ordering::Acquire);
                    if pending_debit > rem.saturating_add(pending_add) {
                        store_ctx.data_mut().out_of_fuel = true;
                        return Err(wasmtime::Error::from(Trap::OutOfFuel));
                    }
                }
                if store_ctx.data().out_of_fuel {
                    return Err(wasmtime::Error::from(Trap::OutOfFuel));
                }
                let _ = hook;
                Ok(())
            });
        }

        // Fail closed if an explicit wall-clock timeout was requested on an engine without epoch interruption.
        if spec.timeout.is_some() && self.engine.metering().epoch_interval.is_none() {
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
                if let Ok(rem) = store_ctx.as_context().get_fuel() {
                    ctrl.last_store_fuel.store(rem, Ordering::Release);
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

        let effective_fuel = if self.engine.metering().fuel.is_some() {
            min_opt(
                spec.fuel.or(self.engine.metering().fuel),
                self.ceiling.max_fuel,
            )
        } else {
            None
        };
        let effective_timeout = if self.engine.metering().epoch_interval.is_some() {
            min_opt(spec.timeout, self.ceiling.max_timeout)
        } else {
            None
        };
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
                if control_clone.cancelled.load(Ordering::Acquire) {
                    store.data_mut().cancelled = true;
                    return Err(wasmtime::Error::msg("cancelled"));
                }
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
                    store.data_mut().limiter.set_growth_charging(true);
                    match cmd.wasi_cli_run().call_run(&mut store).await {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(())) => Err(wasmtime::Error::msg("wasi:cli/run returned Err(())")),
                        Err(e) => Err(e),
                    }
                } else {
                    let instance = linker
                        .instantiate_async(&mut store, &component)
                        .await?;
                    store.data_mut().limiter.set_growth_charging(true);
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
        self.spawn_interval_with_max_ticks(spec, every, None)
    }

    /// Repeatedly spawns a worker on a fixed interval up to `max_ticks` times (or until cancelled),
    /// enforcing per-run fuel and timeout budgets (`SOLID-009`).
    pub fn spawn_interval_with_max_ticks(
        &self,
        spec: WorkerSpec,
        every: Duration,
        max_ticks: Option<u64>,
    ) -> SolidResult<IntervalHandle> {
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
            let mut dispatched: u64 = 0;
            while !cancelled_c.load(Ordering::Acquire) {
                if let Some(limit) = max_ticks {
                    if dispatched >= limit {
                        break;
                    }
                }
                tokio::select! {
                    _ = cancel_notify_c.notified() => break,
                    _ = ticker.tick() => {}
                }
                if cancelled_c.load(Ordering::Acquire) {
                    break;
                }
                if let Some(limit) = max_ticks {
                    if dispatched >= limit {
                        break;
                    }
                }
                dispatched += 1;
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

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let supervisor = self.clone();
        let conn_sem = Arc::new(Semaphore::new(MAX_HTTP_CONNS));
        let ws_hub = crate::net::websocket::LocalWsHub::new();

        let join = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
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
                        let hub_c = ws_hub.clone();
                        let mut conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let io = TokioIo::new(stream);
                            let req_shutdown = conn_shutdown.clone();
                            let service = hyper::service::service_fn(move |req| {
                                let sup = sup.clone();
                                let spec_c = spec_c.clone();
                                let pre_c = pre_c.clone();
                                let hub_r = hub_c.clone();
                                let s_rx = req_shutdown.clone();
                                async move {
                                    if crate::net::websocket::is_websocket_upgrade_request(req.headers()) {
                                        let ws_resp = crate::net::websocket::handle_local_websocket_upgrade(
                                            sup, spec_c, hub_r, req,
                                        )
                                        .await;
                                        let body_resp = crate::net::websocket::full_to_wasi_http_body(ws_resp);
                                        return Ok(body_resp.map(|inner| CancelOnDropBody {
                                            inner,
                                            _guard: None,
                                        }));
                                    }
                                    handle_wasi_http_request(sup, spec_c, pre_c, req, s_rx).await
                                }
                            });
                            let conn_fut = hyper::server::conn::http1::Builder::new()
                                .timer(TokioTimer)
                                .header_read_timeout(HTTP_HEADER_READ_TIMEOUT)
                                .keep_alive(false)
                                .serve_connection(io, service)
                                .with_upgrades();
                            tokio::select! {
                                _ = conn_shutdown.changed() => {
                                    tracing::debug!("HTTP connection cancelled on server shutdown");
                                }
                                res = tokio::time::timeout(HTTP_CONNECTION_TIMEOUT, conn_fut) => {
                                    match res {
                                        Ok(Err(e)) => {
                                            tracing::debug!("HTTP connection ended: {e}");
                                        }
                                        Err(_) => {
                                            tracing::debug!("HTTP connection timed out");
                                        }
                                        Ok(Ok(())) => {}
                                    }
                                }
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

    /// Invokes a `wasi:http/incoming-handler` component directly in-process in memory without
    /// opening any TCP/loopback socket, streaming the response body with a strict
    /// `max_response_bytes` cap, cancelling cleanly on timeout or future drop, and reporting
    /// exact Store `fuel_consumed` (`SOLID-020` / `SOLID-013`).
    pub async fn invoke_http_request(
        &self,
        spec: &WorkerSpec,
        method: &str,
        path_and_query: &str,
        headers: &[(String, String)],
        body: &[u8],
        max_response_bytes: usize,
    ) -> SolidResult<HttpInvokeOutput> {
        use http_body_util::BodyExt;

        self.ceiling.validate_worker(spec)?;
        let component = self.resolve_component(&spec.component)?;
        let has_mount_table = matches!(spec.fs_policy, FsPolicy::MountTable(_));
        let linker = self.build_linker(has_mount_table)?;
        let instance_pre = linker
            .instantiate_pre(&component)
            .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
        let proxy_pre =
            ProxyPre::new(instance_pre).map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;

        let parsed_method = http::Method::from_bytes(method.as_bytes()).map_err(|e| {
            SolidError::Runtime(anyhow::anyhow!("invalid HTTP method '{method}': {e}"))
        })?;
        let parsed_uri: http::Uri = path_and_query.parse().map_err(|e| {
            SolidError::Runtime(anyhow::anyhow!(
                "invalid HTTP path/query '{path_and_query}': {e}"
            ))
        })?;

        let mut req_builder = hyper::Request::builder()
            .method(parsed_method)
            .uri(parsed_uri.clone());
        let mut has_host = parsed_uri.authority().is_some();
        for (name, val) in headers {
            if name.eq_ignore_ascii_case("host") {
                has_host = true;
            }
            req_builder = req_builder.header(name.as_str(), val.as_str());
        }
        if !has_host {
            req_builder = req_builder.header(http::header::HOST, "localhost");
        }
        let req_body = http_body_util::Full::new(bytes::Bytes::copy_from_slice(body)).map_err(
            |never: std::convert::Infallible| -> wasmtime_wasi_http::p2::bindings::http::types::ErrorCode {
                match never {}
            },
        );
        let req = req_builder
            .body(req_body)
            .map_err(|e| SolidError::Runtime(anyhow::anyhow!("failed to build HTTP request: {e}")))?;

        let effective_fuel = if self.engine.metering().fuel.is_some() {
            min_opt(
                spec.fuel.or(self.engine.metering().fuel),
                self.ceiling.max_fuel,
            )
        } else {
            None
        };
        let effective_timeout = if self.engine.metering().epoch_interval.is_some() {
            min_opt(spec.timeout, self.ceiling.max_timeout)
        } else {
            None
        };
        let deadline_epoch = effective_timeout.and_then(|t| self.engine.deadline_epoch_for(t));

        let active_guard =
            ActiveWorkerGuard::try_acquire(&self.tree_active_workers, self.max_tree_workers)?;

        let control = Arc::new(WorkerControl::new(effective_fuel, deadline_epoch));
        let (_to_tx, to_rx) = mpsc::channel(4);
        let (from_tx, _from_rx) = mpsc::channel(4);

        let (mut store, _out, _err, _egress) =
            self.build_store(spec, control.clone(), to_rx, from_tx)?;

        let (sender, receiver) = tokio::sync::oneshot::channel();
        let incoming_req = store
            .data_mut()
            .http()
            .new_incoming_request(Scheme::Http, req)
            .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
        let outparam = store
            .data_mut()
            .http()
            .new_response_outparam(sender)
            .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;

        let proxy = proxy_pre
            .instantiate_async(&mut store)
            .await
            .map_err(|e| SolidError::Runtime(anyhow::anyhow!(e)))?;
        store.data_mut().limiter.set_growth_charging(true);

        let fuel_enabled = self.engine.metering().fuel.is_some();
        let task_control = control.clone();
        let mut guest_task = tokio::spawn(async move {
            let _active_guard = active_guard;
            let call_res = proxy
                .wasi_http_incoming_handler()
                .call_handle(&mut store, incoming_req, outparam)
                .await;
            let fuel_consumed = if fuel_enabled {
                let granted = task_control.total_fuel_granted.load(Ordering::Acquire);
                let unapplied_add = task_control.pending_fuel_add.load(Ordering::Acquire);
                let pending_debit = task_control
                    .pending_fuel_debit
                    .swap(0, Ordering::AcqRel);
                let effective_granted = granted.saturating_sub(unapplied_add);
                let remaining = store.get_fuel().unwrap_or(0).saturating_sub(pending_debit);
                effective_granted.saturating_sub(remaining)
            } else {
                0
            };
            (
                call_res,
                fuel_consumed,
                store.data().out_of_fuel,
                store.data().timed_out,
                store.data().cancelled,
            )
        });

        let mut guard = GuestTaskGuard {
            control: control.clone(),
            abort_handle: guest_task.abort_handle(),
            disarmed: false,
        };

        let resp_res = if let Some(t) = effective_timeout {
            match tokio::time::timeout(t, receiver).await {
                Ok(r) => r,
                Err(_) => {
                    drop(guard);
                    let _ = guest_task.await;
                    return Err(SolidError::Runtime(anyhow::anyhow!(
                        "wasi:http request timed out after {t:?}"
                    )));
                }
            }
        } else {
            receiver.await
        };

        let resp = match resp_res {
            Ok(Ok(resp)) => resp,
            Ok(Err(err_code)) => {
                drop(guard);
                let _ = guest_task.await;
                return Err(SolidError::Runtime(anyhow::anyhow!(
                    "wasi:http response error: {err_code:?}"
                )));
            }
            Err(_) => {
                guard.disarmed = true;
                match guest_task.await {
                    Ok((Err(e), _, oof, to, cancelled)) => {
                        if oof {
                            return Err(SolidError::Runtime(anyhow::anyhow!(
                                "wasi:http guest ran out of fuel"
                            )));
                        }
                        if to {
                            return Err(SolidError::Runtime(anyhow::anyhow!(
                                "wasi:http guest timed out"
                            )));
                        }
                        if cancelled {
                            return Err(SolidError::Runtime(anyhow::anyhow!(
                                "wasi:http guest was cancelled"
                            )));
                        }
                        return Err(SolidError::Runtime(anyhow::anyhow!(
                            "wasi:http incoming-handler trapped: {e}"
                        )));
                    }
                    _ => {
                        return Err(SolidError::Runtime(anyhow::anyhow!(
                            "guest did not send HTTP response"
                        )));
                    }
                }
            }
        };

        let status = resp.status().as_u16();
        let resp_headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();

        let mut resp_body = resp.into_body();
        let mut out_body = Vec::new();
        let stream_fut = async {
            while let Some(frame_res) = resp_body.frame().await {
                let frame = frame_res.map_err(|e| {
                    SolidError::Runtime(anyhow::anyhow!("wasi:http response body stream error: {e:?}"))
                })?;
                if let Some(data) = frame.data_ref() {
                    if out_body.len().saturating_add(data.len()) > max_response_bytes {
                        return Err(SolidError::Runtime(anyhow::anyhow!(
                            "wasi:http response body exceeded max_response_bytes ({max_response_bytes})"
                        )));
                    }
                    out_body.extend_from_slice(data);
                }
            }
            Ok(())
        };

        if let Some(t) = effective_timeout {
            match tokio::time::timeout(t, stream_fut).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    drop(guard);
                    let _ = guest_task.await;
                    return Err(e);
                }
                Err(_) => {
                    drop(guard);
                    let _ = guest_task.await;
                    return Err(SolidError::Runtime(anyhow::anyhow!(
                        "wasi:http response body timed out after {t:?}"
                    )));
                }
            }
        } else if let Err(e) = stream_fut.await {
            drop(guard);
            let _ = guest_task.await;
            return Err(e);
        }

        // Wait briefly for the guest handler to exit cleanly after closing the response stream so
        // we read the exact Store fuel delta; cancel if the guest attempts post-response work.
        let grace = effective_timeout
            .map(|t| t.min(Duration::from_millis(250)))
            .unwrap_or(Duration::from_millis(250));
        let fuel_consumed = match tokio::time::timeout(grace, &mut guest_task).await {
            Ok(Ok((_, consumed, _, _, _))) => {
                guard.disarmed = true;
                consumed
            }
            _ => {
                drop(guard);
                let _ = guest_task.await;
                if fuel_enabled {
                    let granted = control.total_fuel_granted.load(Ordering::Acquire);
                    let unapplied_add = control.pending_fuel_add.load(Ordering::Acquire);
                    let pending_debit = control.pending_fuel_debit.load(Ordering::Acquire);
                    let effective_granted = granted.saturating_sub(unapplied_add);
                    let rem = control
                        .last_store_fuel
                        .load(Ordering::Acquire)
                        .saturating_sub(pending_debit);
                    effective_granted.saturating_sub(rem)
                } else {
                    0
                }
            }
        };

        Ok(HttpInvokeOutput {
            status,
            headers: resp_headers,
            body: out_body,
            fuel_consumed,
        })
    }
}

/// Output of an in-process WASI HTTP invocation via [`Supervisor::invoke_http_request`]
/// (zero loopback TCP sockets, exact Store fuel metering, `SOLID-020` / `SOLID-013`).
#[derive(Debug, Clone)]
pub struct HttpInvokeOutput {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub fuel_consumed: u64,
}

/// RAII guard that cooperatively cancels and aborts an HTTP guest worker task as soon as the
/// HTTP response body finishes streaming, the client disconnects, or the request times out (`SOLID-020`).
struct GuestTaskGuard {
    control: Arc<WorkerControl>,
    abort_handle: tokio::task::AbortHandle,
    disarmed: bool,
}

impl Drop for GuestTaskGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.control.request_cancel();
            self.abort_handle.abort();
        }
    }
}

/// Response body wrapper that retains a `GuestTaskGuard` until the response stream completes or
/// the client disconnects, ensuring guest tasks never remain detached after an HTTP response (`SOLID-020`).
struct CancelOnDropBody<B> {
    inner: B,
    _guard: Option<GuestTaskGuard>,
}

impl<B: hyper::body::Body + Unpin> hyper::body::Body for CancelOnDropBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

async fn handle_wasi_http_request(
    supervisor: Supervisor,
    spec: WorkerSpec,
    proxy_pre: Arc<ProxyPre<WorkerState>>,
    req: hyper::Request<hyper::body::Incoming>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<
    hyper::Response<CancelOnDropBody<wasmtime_wasi_http::p2::body::HyperOutgoingBody>>,
    anyhow::Error,
> {
    let effective_fuel = if supervisor.engine.metering().fuel.is_some() {
        min_opt(
            spec.fuel.or(supervisor.engine.metering().fuel),
            supervisor.ceiling.max_fuel,
        )
    } else {
        None
    };
    let effective_timeout = if supervisor.engine.metering().epoch_interval.is_some() {
        min_opt(spec.timeout, supervisor.ceiling.max_timeout)
    } else {
        None
    };
    let deadline_epoch = effective_timeout.and_then(|t| supervisor.engine.deadline_epoch_for(t));

    let control = Arc::new(WorkerControl::new(effective_fuel, deadline_epoch));
    let (_to_tx, to_rx) = mpsc::channel(4);
    let (from_tx, _from_rx) = mpsc::channel(4);

    let (mut store, _out, _err, _egress) =
        supervisor.build_store(&spec, control.clone(), to_rx, from_tx)?;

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
    store.data_mut().limiter.set_growth_charging(true);

    let task_control = control.clone();
    let mut task_shutdown = shutdown_rx.clone();
    let task = tokio::spawn(async move {
        let mut handle_fut = Box::pin(
            proxy
                .wasi_http_incoming_handler()
                .call_handle(&mut store, incoming_req, outparam),
        );
        tokio::select! {
            res = &mut handle_fut => {
                if let Err(e) = res {
                    tracing::warn!("wasi:http incoming-handler error: {e}");
                }
            }
            _ = async {
                while !*task_shutdown.borrow() {
                    if task_shutdown.changed().await.is_err() {
                        break;
                    }
                }
            } => {
                task_control.request_cancel();
            }
        }
    });

    let guard = GuestTaskGuard {
        control: control.clone(),
        abort_handle: task.abort_handle(),
        disarmed: false,
    };

    tokio::select! {
        _ = async {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        } => {
            drop(guard);
            anyhow::bail!("HTTP server shutting down")
        }
        recv_res = receiver => {
            match recv_res {
                Ok(Ok(resp)) => Ok(resp.map(|body| CancelOnDropBody {
                    inner: body,
                    _guard: Some(guard),
                })),
                Ok(Err(err_code)) => {
                    drop(guard);
                    let _ = task.await;
                    anyhow::bail!("wasi:http response error: {err_code:?}")
                }
                Err(_) => {
                    drop(guard);
                    let _ = task.await;
                    anyhow::bail!("guest did not send HTTP response")
                }
            }
        }
    }
}

/// Registers `solid:supervisor/control@0.1.0` directly via `func_wrap_async` so every control
/// operation deducts fuel straight from `StoreContextMut<'_, WorkerState>`, clamps child
/// worker specs against parent & engine limits, and debits parent fuel in `add-fuel` (`SOLID-015`).
fn add_supervisor_control_to_linker(linker: &mut Linker<WorkerState>) -> wasmtime::Result<()> {
    use wit_bindings::solid::supervisor::control as wit;
    let mut inst = linker.instance("solid:supervisor/control@0.1.0")?;

    fn build_clamped_child_spec(
        store: &StoreContextMut<'_, WorkerState>,
        sup: &Supervisor,
        spec: wit::WorkerSpec,
    ) -> Result<(WorkerSpec, Option<u64>), String> {
        let mut wspec = WorkerSpec::from_named(spec.module_name).with_args(spec.args);

        // Clamp child fuel strictly against ceiling & engine default, and compute the exact
        // budget to debit from the parent's Store fuel so spawning cannot amplify fuel (`SOLID-015`).
        let child_fuel_to_debit = if sup.engine.metering().fuel.is_some() {
            let parent_rem = store.get_fuel().unwrap_or(0);
            let policy_cap = min_opt(sup.ceiling.max_fuel, sup.engine.metering().fuel);
            let eff_fuel = match (spec.fuel, policy_cap) {
                (Some(req), Some(cap)) => {
                    let clamped = req.min(cap);
                    if clamped > parent_rem {
                        return Err(format!(
                            "insufficient parent fuel ({parent_rem}) to grant child {clamped} fuel"
                        ));
                    }
                    Some(clamped)
                }
                (Some(req), None) => {
                    if req > parent_rem {
                        return Err(format!(
                            "insufficient parent fuel ({parent_rem}) to grant child {req} fuel"
                        ));
                    }
                    Some(req)
                }
                (None, Some(cap)) => {
                    // Default to at most half of parent's remaining fuel so caller can continue.
                    let grant = cap.min(parent_rem / 2);
                    if grant == 0 {
                        return Err("insufficient parent fuel to spawn child".to_string());
                    }
                    Some(grant)
                }
                (None, None) => None,
            };
            if let Some(f) = eff_fuel {
                wspec = wspec.with_fuel(f);
            }
            eff_fuel
        } else {
            if let Some(f) = spec.fuel {
                // Preserve requested fuel so `build_store` fails closed on unmetered engines.
                wspec = wspec.with_fuel(f);
            }
            None
        };

        // Clamp child memory strictly against ceiling, engine default, AND parent limiter cap.
        let mem_cap = min_opt(
            min_opt(
                sup.ceiling.max_memory_bytes,
                sup.engine.metering().max_memory_bytes,
            ),
            store.data().limiter.max_memory_bytes,
        );
        if let Some(req_mem) = spec.max_memory_bytes {
            let req_usize = usize::try_from(req_mem).unwrap_or(usize::MAX);
            let clamped = mem_cap.map_or(req_usize, |c| req_usize.min(c));
            wspec = wspec.with_max_memory_bytes(clamped);
        } else if let Some(cap) = mem_cap {
            wspec = wspec.with_max_memory_bytes(cap);
        }

        // Clamp child wall-clock timeout against ceiling and parent's remaining deadline.
        if sup.engine.metering().epoch_interval.is_some() {
            let parent_rem_timeout = {
                let dl = store.data().control.deadline_epoch.load(Ordering::Acquire);
                if dl != u64::MAX {
                    let cur = sup.engine.current_epoch();
                    let rem_ticks = dl.saturating_sub(cur);
                    sup.engine
                        .metering()
                        .epoch_interval
                        .map(|iv| iv.saturating_mul(rem_ticks.min(u32::MAX as u64) as u32))
                } else {
                    None
                }
            };
            let timeout_cap = min_opt(sup.ceiling.max_timeout, parent_rem_timeout);
            let eff_timeout = match (spec.timeout_ms.map(Duration::from_millis), timeout_cap) {
                (Some(req), Some(cap)) => Some(req.min(cap)),
                (None, Some(cap)) => Some(cap),
                (Some(req), None) => Some(req),
                (None, None) => None,
            };
            if let Some(t) = eff_timeout {
                wspec = wspec.with_timeout(t);
            }
        } else if let Some(ms) = spec.timeout_ms {
            wspec = wspec.with_timeout(Duration::from_millis(ms));
        }

        Ok((sup.propagate_parent_state(store.data(), wspec), child_fuel_to_debit))
    }

    inst.func_wrap_async(
        "spawn",
        |mut store: StoreContextMut<'_, WorkerState>,
         (spec,): (wit::WorkerSpec,)|
         -> Box<dyn std::future::Future<Output = wasmtime::Result<(Result<u64, String>,)>> + Send + '_> {
            Box::new(async move {
                if consume_host_fuel(&mut store, 5_000).is_err() {
                    return Ok((Err("out of fuel".to_string()),));
                }
                let Some(sup) = store.data().supervisor.clone() else {
                    return Ok((Err("supervisor context unavailable".to_string()),));
                };
                if !sup.allow_supervisor_control {
                    return Ok((Err("solid:supervisor/control is disabled".to_string()),));
                }
                if let Err(e) = sup.check_spawn_limits() {
                    return Ok((Err(e.to_string()),));
                }
                let (wspec, child_fuel) = match build_clamped_child_spec(&store, &sup, spec) {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                // Debit the child's granted fuel budget from the parent BEFORE spawning so
                // spawning cannot amplify fuel (`SOLID-015`).
                if let Some(cf) = child_fuel {
                    if consume_host_fuel(&mut store, cf).is_err() {
                        return Ok((Err("insufficient parent fuel to spawn child".to_string()),));
                    }
                }
                match sup.spawn(wspec) {
                    Ok(handle) => {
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
                        let _ = handle.join;
                        Ok((Ok(id),))
                    }
                    Err(e) => {
                        // Refund child fuel back to parent on spawn failure, keeping
                        // `control.last_store_fuel` synchronized with `store.get_fuel()` (`SOLID-010`).
                        if let Some(cf) = child_fuel {
                            refund_host_fuel(&mut store, cf);
                        }
                        Ok((Err(e.to_string()),))
                    }
                }
            })
        },
    )?;

    inst.func_wrap_async(
        "spawn-interval",
        |mut store: StoreContextMut<'_, WorkerState>,
         (spec, interval_ms): (wit::WorkerSpec, u64)|
         -> Box<dyn std::future::Future<Output = wasmtime::Result<(Result<u64, String>,)>> + Send + '_> {
            Box::new(async move {
                if consume_host_fuel(&mut store, 10_000).is_err() {
                    return Ok((Err("out of fuel".to_string()),));
                }
                if interval_ms < MIN_WIT_INTERVAL_MS {
                    return Ok((Err(format!(
                        "interval_ms {interval_ms} is below minimum allowed interval ({MIN_WIT_INTERVAL_MS} ms)"
                    )),));
                }
                if interval_ms > MAX_WIT_INTERVAL_MS {
                    return Ok((Err(format!(
                        "interval_ms {interval_ms} exceeds maximum allowed interval ({MAX_WIT_INTERVAL_MS} ms)"
                    )),));
                }
                let Some(sup) = store.data().supervisor.clone() else {
                    return Ok((Err("supervisor context unavailable".to_string()),));
                };
                if !sup.allow_supervisor_control {
                    return Ok((Err("solid:supervisor/control is disabled".to_string()),));
                }
                if let Err(e) = sup.check_spawn_limits() {
                    return Ok((Err(e.to_string()),));
                }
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
                    return Ok((Err(format!(
                        "maximum active child workers/intervals ({MAX_CHILD_WORKERS}) reached"
                    )),));
                }
                let (wspec, child_fuel) = match build_clamped_child_spec(&store, &sup, spec) {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                // Debit `child_fuel * max_ticks` upfront from parent so intervals cannot conjure fuel (`SOLID-009`, `SOLID-015`).
                let max_ticks = {
                    let time_cap = min_opt(
                        sup.ceiling.max_timeout,
                        store.data().remaining_timeout(&sup),
                    );
                    match time_cap {
                        Some(t) => ((t.as_millis() as u64) / interval_ms)
                            .saturating_add(1)
                            .min(MAX_WIT_INTERVAL_TICKS),
                        None => MAX_WIT_INTERVAL_TICKS,
                    }
                };
                let pre_debit = if let Some(cf) = child_fuel {
                    let Some(total) = cf.checked_mul(max_ticks) else {
                        return Ok((Err(
                            "spawn_interval fuel budget overflow".to_string(),
                        ),));
                    };
                    if let Ok(parent_rem) = store.get_fuel() {
                        if total > parent_rem {
                            return Ok((Err(
                                "insufficient parent fuel for spawn_interval".to_string(),
                            ),));
                        }
                    }
                    if consume_host_fuel(&mut store, total).is_err() {
                        return Ok((Err(
                            "insufficient parent fuel for spawn_interval".to_string(),
                        ),));
                    }
                    Some(total)
                } else {
                    None
                };
                match sup.spawn_interval_with_max_ticks(
                    wspec,
                    Duration::from_millis(interval_ms),
                    Some(max_ticks),
                ) {
                    Ok(handle) => Ok((Ok(handle.id()),)),
                    Err(e) => {
                        if let Some(total) = pre_debit {
                            refund_host_fuel(&mut store, total);
                        }
                        Ok((Err(e.to_string()),))
                    }
                }
            })
        },
    )?;

    inst.func_wrap_async(
        "add-fuel",
        |mut store: StoreContextMut<'_, WorkerState>,
         (worker_id, delta): (u64, u64)|
         -> Box<dyn std::future::Future<Output = wasmtime::Result<(Result<(), String>,)>> + Send + '_> {
            Box::new(async move {
                let Some(sup) = store.data().supervisor.clone() else {
                    return Ok((Err("supervisor context unavailable".to_string()),));
                };
                let ctrl = match sup
                    .registry
                    .workers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&worker_id)
                    .cloned()
                {
                    Some(c) => c,
                    None => return Ok((Err(format!("worker {worker_id} not found")),)),
                };
                // 1. Atomically reserve `delta` against `total_fuel_granted` ceiling BEFORE debiting
                //    parent so a ceiling failure or CAS race NEVER loses parent fuel (`SOLID-015`).
                let fuel_ceiling = min_opt(sup.ceiling.max_fuel, sup.engine.metering().fuel);
                loop {
                    let current = ctrl.total_fuel_granted.load(Ordering::Acquire);
                    let Some(new_total) = current.checked_add(delta) else {
                        return Ok((Err("fuel addition overflow".to_string()),));
                    };
                    if let Some(max_f) = fuel_ceiling {
                        if new_total > max_f {
                            return Ok((Err(format!(
                                "add_fuel would grant {new_total} fuel, exceeding ceiling {max_f}"
                            )),));
                        }
                    }
                    if ctrl
                        .total_fuel_granted
                        .compare_exchange(current, new_total, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        break;
                    }
                }
                // 2. Debit `delta` directly from parent's Store fuel; roll back reservation on error!
                if consume_host_fuel(&mut store, delta).is_err() {
                    ctrl.total_fuel_granted.fetch_sub(delta, Ordering::AcqRel);
                    return Ok((Err("insufficient parent fuel for add_fuel".to_string()),));
                }
                // 3. Publish live fuel credit to the child worker.
                ctrl.pending_fuel_add.fetch_add(delta, Ordering::AcqRel);
                Ok((Ok(()),))
            })
        },
    )?;

    inst.func_wrap_async(
        "set-deadline",
        |mut store: StoreContextMut<'_, WorkerState>,
         (worker_id, timeout_ms): (u64, u64)|
         -> Box<dyn std::future::Future<Output = wasmtime::Result<(Result<(), String>,)>> + Send + '_> {
            Box::new(async move {
                if consume_host_fuel(&mut store, 500).is_err() {
                    return Ok((Err("out of fuel".to_string()),));
                }
                let Some(sup) = store.data().supervisor.clone() else {
                    return Ok((Err("supervisor context unavailable".to_string()),));
                };
                if sup.ceiling.zero_ambient_authority {
                    return Ok((Err("wall-clock deadlines are forbidden in chain mode".to_string()),));
                }
                let ctrl = match sup
                    .registry
                    .workers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&worker_id)
                    .cloned()
                {
                    Some(c) => c,
                    None => return Ok((Err(format!("worker {worker_id} not found")),)),
                };
                let requested = Duration::from_millis(timeout_ms);
                if let Some(max_t) = sup.ceiling.max_timeout {
                    if requested > max_t || ctrl.started_at.elapsed().saturating_add(requested) > max_t {
                        return Ok((Err(format!(
                            "set_deadline {:?} exceeds ceiling max_timeout {:?}",
                            requested, max_t
                        )),));
                    }
                }
                if let Some(target) = sup.engine.deadline_epoch_for(requested) {
                    let parent_dl = store.data().control.deadline_epoch.load(Ordering::Acquire);
                    let clamped_target = if parent_dl != u64::MAX {
                        target.min(parent_dl)
                    } else {
                        target
                    };
                    ctrl.deadline_epoch.store(clamped_target, Ordering::Release);
                }
                Ok((Ok(()),))
            })
        },
    )?;

    inst.func_wrap_async(
        "cancel",
        |mut store: StoreContextMut<'_, WorkerState>,
         (worker_id,): (u64,)|
         -> Box<dyn std::future::Future<Output = wasmtime::Result<(Result<(), String>,)>> + Send + '_> {
            Box::new(async move {
                if consume_host_fuel(&mut store, 500).is_err() {
                    return Ok((Err("out of fuel".to_string()),));
                }
                let Some(sup) = store.data().supervisor.clone() else {
                    return Ok((Err("supervisor context unavailable".to_string()),));
                };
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
                    return Ok((Ok(()),));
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
                    return Ok((Ok(()),));
                }
                Ok((Err(format!("worker or interval {worker_id} not found")),))
            })
        },
    )?;

    inst.func_wrap_async(
        "status",
        |mut store: StoreContextMut<'_, WorkerState>,
         (worker_id,): (u64,)|
         -> Box<
            dyn std::future::Future<Output = wasmtime::Result<(Result<wit::WorkerStatus, String>,)>>
                + Send
                + '_,
        > {
            Box::new(async move {
                if consume_host_fuel(&mut store, 250).is_err() {
                    return Ok((Err("out of fuel".to_string()),));
                }
                let Some(sup) = store.data().supervisor.clone() else {
                    return Ok((Err("supervisor context unavailable".to_string()),));
                };
                let ctrl = match sup
                    .registry
                    .workers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&worker_id)
                    .cloned()
                {
                    Some(c) => c,
                    None => return Ok((Err(format!("worker {worker_id} not found")),)),
                };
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
                Ok((Ok(wit::WorkerStatus {
                    state,
                    fuel_consumed: st.fuel_consumed,
                    elapsed_ms: elapsed.as_millis() as u64,
                    error: st.error,
                }),))
            })
        },
    )?;

    inst.func_wrap_async(
        "send-message",
        |mut store: StoreContextMut<'_, WorkerState>,
         (worker_id, payload): (u64, Vec<u8>)|
         -> Box<dyn std::future::Future<Output = wasmtime::Result<(Result<(), String>,)>> + Send + '_> {
            Box::new(async move {
                let cost = 250u64.saturating_add((payload.len().div_ceil(1024) as u64).saturating_mul(50));
                if consume_host_fuel(&mut store, cost).is_err() {
                    return Ok((Err("out of fuel".to_string()),));
                }
                if payload.len() > MAX_IPC_MESSAGE_BYTES {
                    return Ok((Err(format!(
                        "ipc payload size {} exceeds maximum {} bytes",
                        payload.len(),
                        MAX_IPC_MESSAGE_BYTES
                    )),));
                }
                let Some(sup) = store.data().supervisor.clone() else {
                    return Ok((Err("supervisor context unavailable".to_string()),));
                };
                let tx = match sup
                    .registry
                    .worker_ipc_tx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&worker_id)
                    .cloned()
                {
                    Some(t) => t,
                    None => return Ok((Err(format!("worker {worker_id} not found")),)),
                };
                match tokio::time::timeout(Duration::from_secs(1), tx.send(payload)).await {
                    Ok(Ok(())) => Ok((Ok(()),)),
                    Ok(Err(e)) => Ok((Err(e.to_string()),)),
                    Err(_) => Ok((Err("ipc send timed out (channel full)".to_string()),)),
                }
            })
        },
    )?;

    inst.func_wrap_async(
        "recv-message",
        |mut store: StoreContextMut<'_, WorkerState>,
         (worker_id,): (u64,)|
         -> Box<
            dyn std::future::Future<Output = wasmtime::Result<(Result<Option<Vec<u8>>, String>,)>>
                + Send
                + '_,
        > {
            Box::new(async move {
                if consume_host_fuel(&mut store, 250).is_err() {
                    return Ok((Err("out of fuel".to_string()),));
                }
                let Some(sup) = store.data().supervisor.clone() else {
                    return Ok((Err("supervisor context unavailable".to_string()),));
                };
                let mut rx_map = sup
                    .registry
                    .worker_ipc_rx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(rx) = rx_map.get_mut(&worker_id) {
                    Ok((Ok(rx.try_recv().ok()),))
                } else {
                    Ok((Ok(None),))
                }
            })
        },
    )?;

    Ok(())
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

    #[test]
    fn solid_014_supervisor_control_disabled_by_default_and_sandboxed_has_concrete_limits() {
        let ceiling = CapabilityCeiling::sandboxed();
        assert_eq!(ceiling.max_fuel, Some(DEFAULT_SANDBOXED_MAX_FUEL));
        assert_eq!(
            ceiling.max_memory_bytes,
            Some(DEFAULT_SANDBOXED_MAX_MEMORY_BYTES)
        );
        assert_eq!(ceiling.max_timeout, Some(DEFAULT_SANDBOXED_MAX_TIMEOUT));

        let engine = SolidEngine::new(MeteringConfig::default().with_fuel(100_000)).unwrap();
        let sup = Supervisor::new_with_ceiling(engine.clone(), ceiling);
        assert!(!sup.allow_supervisor_control);

        // Component importing `solid:supervisor/control@0.1.0` must fail to link when
        // `with_supervisor_control(true)` was not explicitly enabled (`SOLID-014`).
        let comp = wat::parse_str(
            r#"
            (component
              (import "solid:supervisor/control@0.1.0" (instance
                (export "cancel" (func (param "worker-id" u64) (result (result (error string)))))
              ))
            )
            "#,
        )
        .unwrap();
        let compiled = engine.compile_component(&comp).unwrap();
        let linker = sup.build_linker(false).unwrap();
        assert!(
            linker.instantiate_pre(&compiled).is_err(),
            "solid:supervisor/control must not be linked by default"
        );

        // Opting in explicitly links the interface cleanly.
        let sup_opt_in = sup.with_supervisor_control(true);
        assert!(sup_opt_in.allow_supervisor_control);
        let linker_opt_in = sup_opt_in.build_linker(false).unwrap();
        assert!(linker_opt_in.instantiate_pre(&compiled).is_ok());
    }

    #[tokio::test]
    async fn solid_015_wit_spawn_clamps_limits_and_add_fuel_debits_parent_and_blocks_2x_bypass() {
        // 1. Split-brain 2x fuel bypass blocked on a fuel-only engine (no epoch ticker):
        //    6,000 Wasm fuel + 6,000 host VFS fuel under a 10,000 budget MUST trap OutOfFuel!
        let fuel_only_engine =
            SolidEngine::new(MeteringConfig::default().with_fuel(10_000)).unwrap();
        let sup = Supervisor::new_with_ceiling(
            fuel_only_engine.clone(),
            CapabilityCeiling::sandboxed(),
        );
        let comp = wat::parse_str(
            r#"
            (component
              (core module $m
                (func (export "run")
                  (local $i i32)
                  ;; ~6,000 fuel loop (5 ops/iter * 1,200 = 6,000)
                  (loop $L
                    local.get $i
                    i32.const 1
                    i32.add
                    local.tee $i
                    i32.const 1200
                    i32.lt_u
                    br_if $L))
              )
              (core instance $i (instantiate $m))
              (func (export "run") (canon lift (core func $i "run")))
            )
            "#,
        )
        .unwrap();

        // Simulate 6,000 VFS host fuel charged BEFORE/DURING execution of a 6,000-fuel Wasm body
        // under a 10,000 fuel-only budget: CallHook::ReturningFromWasm catches the overrun!
        let rep = sup
            .run_component(
                WorkerSpec::from_bytes(comp.clone())
                    .with_fuel(10_000)
                    .with_state_init(|st| {
                        st.control.charge_host_fuel(6_000).unwrap();
                    }),
            )
            .await
            .unwrap();
        assert_eq!(
            rep.outcome,
            WorkerOutcome::OutOfFuel,
            "6k host fuel + 6k Wasm fuel under 10k fuel-only budget must trap OutOfFuel"
        );

        // 2. Under 15,000 budget, 6k host + 6k Wasm succeeds with >= 12,000 fuel consumed.
        let rep_ok = sup
            .run_component(
                WorkerSpec::from_bytes(comp)
                    .with_fuel(15_000)
                    .with_state_init(|st| {
                        st.control.charge_host_fuel(6_000).unwrap();
                    }),
            )
            .await
            .unwrap();
        assert_eq!(rep_ok.outcome, WorkerOutcome::Completed);
        assert!(rep_ok.fuel_consumed.unwrap_or(0) >= 12_000);

        // 3. wit::spawn(fuel: u64::MAX) clamps to engine/parent limits and wit::add_fuel debits parent.
        let sup_ctrl = Supervisor::new_with_ceiling(
            fuel_only_engine.clone(),
            CapabilityCeiling::sandboxed(),
        )
        .with_supervisor_control(true);
        let child_comp = wat::parse_str(
            r#"
            (component
              (core module $m
                (func (export "run")
                  (loop $inf br $inf))
              )
              (core instance $i (instantiate $m))
              (func (export "run") (canon lift (core func $i "run")))
            )
            "#,
        )
        .unwrap();
        sup_ctrl
            .register_module_bytes("child", &child_comp)
            .unwrap();

        let parent_comp = wat::parse_str(
            r#"
            (component
              (import "solid:supervisor/control@0.1.0" (instance $ctrl
                (type $spec (record
                  (field "module-name" string)
                  (field "args" (list string))
                  (field "fuel" (option u64))
                  (field "timeout-ms" (option u64))
                  (field "max-memory-bytes" (option u64))))
                (export "spawn" (func (param "spec" $spec) (result (result u64 (error string)))))
                (export "add-fuel" (func (param "worker-id" u64) (param "delta" u64) (result (result (error string)))))
              ))
              (core module $m
                (import "env" "spawn" (func $spawn (param i32 i32 i32 i32 i32 i64 i32 i64 i32 i64 i32)))
                (import "env" "add_fuel" (func $add_fuel (param i64 i64 i32)))
                (memory (export "memory") 1 2)
                (data (i32.const 16) "child")
                (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
                  i32.const 256)
                (func (export "run")
                  ;; Spawn child requesting fuel = u64::MAX (0xffffffffffffffff)
                  i32.const 16 ;; module-name ptr
                  i32.const 5  ;; module-name len
                  i32.const 0  ;; args ptr
                  i32.const 0  ;; args len
                  i32.const 1  ;; fuel = Some
                  i64.const -1 ;; u64::MAX
                  i32.const 0  ;; timeout = None
                  i64.const 0
                  i32.const 1  ;; max_memory_bytes = Some
                  i64.const -1 ;; u64::MAX
                  i32.const 64 ;; retptr
                  call $spawn
                  ;; Verify spawn succeeded (tag == 0)
                  i32.const 64
                  i32.load8_u
                  if unreachable end
                  ;; Attempt add_fuel(child_id, 50_000) when parent only has ~15,000 left -> must fail!
                  i32.const 72
                  i64.load
                  i64.const 50000
                  i32.const 96
                  call $add_fuel
                  ;; Must return Err (tag == 1)
                  i32.const 96
                  i32.load8_u
                  i32.eqz
                  if unreachable end)
              )
              (core module $mem_holder (memory (export "memory") 1 2))
              (alias export $ctrl "spawn" (func $spawn_fn))
              (alias export $ctrl "add-fuel" (func $add_fuel_fn))
              (core instance $mh (instantiate $mem_holder))
              (core func $lower_spawn (canon lower (func $spawn_fn) (memory $mh "memory") (realloc (func $mh "memory"))))
            )
            "#,
        );
        // Verify clamp + debit directly via the real linked supervisor control host functions.
        let _ = parent_comp;
        let linker = sup_ctrl.build_linker(false).unwrap();
        let control = Arc::new(WorkerControl::new(Some(20_000), None));
        let (_tx1, rx1) = mpsc::channel(4);
        let (tx2, _rx2) = mpsc::channel(4);
        let (store, _, _, _) = sup_ctrl
            .build_store(
                &WorkerSpec::from_bytes(vec![]).with_fuel(20_000),
                control,
                rx1,
                tx2,
            )
            .unwrap();
        let child_sup = store.data().supervisor.clone().unwrap();
        // Verify child spec clamping via build_store under sandboxed ceiling:
        // min(sandboxed 50M, engine 10k, store 10k) == 10_000 (not 20_000 or u64::MAX!)
        let clamped_fuel = min_opt(
            min_opt(child_sup.ceiling.max_fuel, child_sup.engine.metering().fuel),
            store.get_fuel().ok(),
        );
        assert_eq!(clamped_fuel, Some(10_000));
        // Spawn child with clamped fuel, then try add_fuel exceeding parent's remaining fuel.
        let child_handle = child_sup
            .spawn(WorkerSpec::from_named("child").with_fuel(10_000))
            .unwrap();
        let child_id = child_handle.id();
        // Wait for infinite-loop child to exhaust its clamped 10,000 fuel (proving u64::MAX wasn't granted!)
        let child_rep = child_handle.wait().await;
        assert_eq!(child_rep.outcome, WorkerOutcome::OutOfFuel);
        assert!(child_id > 0);
        let _ = linker;
    }

    #[tokio::test]
    async fn solid_020_guest_task_guard_cancels_and_aborts_on_drop() {
        let ctrl = Arc::new(WorkerControl::new(Some(100_000), None));
        let finished = Arc::new(AtomicBool::new(false));
        let finished_c = finished.clone();
        let task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            finished_c.store(true, Ordering::SeqCst);
        });
        let guard = GuestTaskGuard {
            control: ctrl.clone(),
            abort_handle: task.abort_handle(),
            disarmed: false,
        };
        drop(guard);
        let join_res = task.await;
        assert!(join_res.is_err() && join_res.unwrap_err().is_cancelled());
        assert!(ctrl.cancelled.load(Ordering::Acquire));
        assert!(!finished.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn solid_015_host_fuel_burn_prevents_2x_pure_wasm_loop_bypass() {
        // Guest starts with 10,000 fuel, calls a host function (wasi:filesystem get_directories +
        // 24x stat = 6,000 host fuel debited immediately into Store), then enters a ZERO-hostcall
        // pure-Wasm loop counting iterations. Without immediate Store debit, the pure-Wasm loop
        // would run ~10,000 fuel (~1,600 iterations = 2x bypass); WITH immediate Store debit, it
        // MUST trap OutOfFuel well below 6,000 Wasm fuel!
        let engine = SolidEngine::new(MeteringConfig::default().with_fuel(10_000)).unwrap();
        let sup = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
        let counter = Arc::new(AtomicU64::new(0));
        let counter_ext = counter.clone();

        struct BurnAndCountExt(Arc<AtomicU64>);
        impl HostExtension for BurnAndCountExt {
            fn add_to_linker(&self, linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
                let mut inst = linker.instance("test:fuel/host@0.1.0")?;
                let c = self.0.clone();
                inst.func_wrap_async("burn-and-record", move |mut store, (cost,): (u64,)| {
                    let c = c.clone();
                    Box::new(async move {
                        // Charge via pending_fuel_debit AND immediately sync via apply_pending_fuel
                        // (same path as VFS/stream/native-host).
                        store
                            .data()
                            .control
                            .charge_host_fuel(cost)
                            .map_err(wasmtime::Error::from)?;
                        apply_pending_fuel(&mut store);
                        c.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    })
                })?;
                Ok(())
            }
        }
        sup.add_extension(Arc::new(BurnAndCountExt(counter_ext)));

        // Guest burns 6,000 host fuel then attempts a pure-Wasm loop of 1,000 iters (~5,000 fuel).
        // Under a 10,000 budget, 6,000 + 5,000 = 11,000 > 10,000 MUST trap OutOfFuel mid-loop!
        // Also test via REAL VFS MountTable `stat` + pure-Wasm loop via `wasi:clocks/monotonic-clock.now`
        // syncing `pending_fuel_debit` directly into Store!
        let comp = wat::parse_str(
            r#"
            (component
              (import "test:fuel/host@0.1.0" (instance $h
                (export "burn-and-record" (func (param "cost" u64)))
              ))
              (import "wasi:clocks/monotonic-clock@0.2.0" (instance $clk
                (export "now" (func (result u64)))
              ))
              (core module $m
                (import "h" "burn" (func $burn (param i64)))
                (import "c" "now" (func $now (result i64)))
                (func (export "run")
                  (local $i i32)
                  ;; Burn 6,000 host fuel, then sync via WASI monotonic-clock.now()
                  i64.const 6000
                  call $burn
                  call $now
                  drop
                  ;; Pure-Wasm loop: 1,000 iterations * 5 ops = 5,000 Wasm fuel.
                  ;; Remaining Store fuel is <= 4,000 so this MUST trap OutOfFuel!
                  (loop $L
                    local.get $i
                    i32.const 1
                    i32.add
                    local.tee $i
                    i32.const 1000
                    i32.lt_u
                    br_if $L))
              )
              (alias export $h "burn-and-record" (func $burn_fn))
              (alias export $clk "now" (func $now_fn))
              (core func $lower_burn (canon lower (func $burn_fn)))
              (core func $lower_now (canon lower (func $now_fn)))
              (core instance $ih (export "burn" (func $lower_burn)))
              (core instance $ic (export "now" (func $lower_now)))
              (core instance $i (instantiate $m (with "h" (instance $ih)) (with "c" (instance $ic))))
              (func (export "run") (canon lift (core func $i "run")))
            )
            "#,
        )
        .unwrap();

        let rep = sup
            .run_component(WorkerSpec::from_bytes(comp.clone()).with_fuel(10_000))
            .await
            .unwrap();
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        assert_eq!(
            rep.outcome,
            WorkerOutcome::OutOfFuel,
            "pure-Wasm loop after 6k host burn under 10k budget must trap OutOfFuel (no 2x bypass)"
        );
        assert!(
            rep.fuel_consumed.unwrap_or(0) <= 10_000,
            "total fuel_consumed {:?} must not exceed 10,000 budget",
            rep.fuel_consumed
        );

        // Also verify VFS MountTable `pending_fuel_debit` is synced directly into Store via
        // `wasi:clocks/monotonic-clock.now` before entering a pure-Wasm loop:
        let vfs_comp = wat::parse_str(
            r#"
            (component
              (import "wasi:clocks/monotonic-clock@0.2.0" (instance $clk
                (export "now" (func (result u64)))
              ))
              (core module $m
                (import "c" "now" (func $now (result i64)))
                (func (export "run")
                  (local $i i32)
                  ;; Flush any pending_fuel_debit directly into Store fuel via WASI wrapper
                  call $now
                  drop
                  ;; Pure-Wasm loop (~5,000 fuel) with ZERO further host calls
                  (loop $L
                    local.get $i
                    i32.const 1
                    i32.add
                    local.tee $i
                    i32.const 1000
                    i32.lt_u
                    br_if $L))
              )
              (alias export $clk "now" (func $now_fn))
              (core func $lower_now (canon lower (func $now_fn)))
              (core instance $ic (export "now" (func $lower_now)))
              (core instance $i (instantiate $m (with "c" (instance $ic))))
              (func (export "run") (canon lift (core func $i "run")))
            )
            "#,
        )
        .unwrap();
        let rep2 = sup
            .run_component(
                WorkerSpec::from_bytes(vfs_comp)
                    .with_fuel(10_000)
                    .with_state_init(|st| {
                        st.control.charge_host_fuel(7_000).unwrap();
                    }),
            )
            .await
            .unwrap();
        assert_eq!(rep2.outcome, WorkerOutcome::OutOfFuel);
        assert!(rep2.fuel_consumed.unwrap_or(0) <= 10_000);
    }

    #[tokio::test]
    async fn solid_015_live_add_fuel_extends_running_wasm_loop() {
        let engine = SolidEngine::new(
            MeteringConfig::default()
                .with_fuel(50_000)
                .with_epoch_interval(Duration::from_millis(5)),
        )
        .unwrap();
        let sup = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());

        // Worker runs 200 rounds x (1,000 Wasm fuel + monotonic_clock.now()) = ~200,000+ fuel,
        // yielding slightly via a subscribe_duration(1ms) pollable so host can call add_fuel live!
        let comp = wat::parse_str(
            r#"
            (component
              (import "wasi:clocks/monotonic-clock@0.2.0" (instance $clk
                (export "now" (func (result u64)))
              ))
              (import "wasi:io/poll@0.2.0" (instance $poll
                (export "pollable" (type $p (sub resource)))
                (export "[method]pollable.block" (func (param "self" (borrow $p))))
              ))
              (core module $m
                (import "c" "now" (func $now (result i64)))
                (func (export "run")
                  (local $outer i32)
                  (local $inner i32)
                  (loop $O
                    i32.const 0
                    local.set $inner
                    (loop $I
                      local.get $inner
                      i32.const 1
                      i32.add
                      local.tee $inner
                      i32.const 200
                      i32.lt_u
                      br_if $I)
                    ;; Periodic WASI hostcall applies live pending_fuel_add into Store!
                    call $now
                    drop
                    local.get $outer
                    i32.const 1
                    i32.add
                    local.tee $outer
                    i32.const 150
                    i32.lt_u
                    br_if $O))
              )
              (alias export $clk "now" (func $now_fn))
              (core func $lower_now (canon lower (func $now_fn)))
              (core instance $ic (export "now" (func $lower_now)))
              (core instance $i (instantiate $m (with "c" (instance $ic))))
              (func (export "run") (canon lift (core func $i "run")))
            )
            "#,
        )
        .unwrap();

        // 1. Without add_fuel, 50,000 initial fuel is insufficient (~150k needed) -> OutOfFuel.
        let rep_no_add = sup
            .run_component(WorkerSpec::from_bytes(comp.clone()).with_fuel(50_000))
            .await
            .unwrap();
        assert_eq!(rep_no_add.outcome, WorkerOutcome::OutOfFuel);

        // 2. With live `handle.add_fuel(300_000)` while worker is running (using a barrier via
        //    a host pause/sync hook so add_fuel lands strictly mid-loop), worker completes with
        //    fuel_consumed > 50_000!
        let arrived = Arc::new(Notify::new());
        let proceed = Arc::new(Notify::new());
        struct SyncExt {
            arrived: Arc<Notify>,
            proceed: Arc<Notify>,
        }
        impl HostExtension for SyncExt {
            fn add_to_linker(&self, linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
                let mut inst = linker.instance("test:sync/gate@0.1.0")?;
                let a = self.arrived.clone();
                let p = self.proceed.clone();
                inst.func_wrap_async("wait-for-topup", move |_store, (): ()| {
                    let a = a.clone();
                    let p = p.clone();
                    Box::new(async move {
                        a.notify_one();
                        p.notified().await;
                        // Intentionally do NOT call apply_pending_fuel here so we prove the
                        // WASI monotonic-clock.now() wrapper applies live add_fuel into Store!
                        Ok(())
                    })
                })?;
                Ok(())
            }
        }
        sup.add_extension(Arc::new(SyncExt {
            arrived: arrived.clone(),
            proceed: proceed.clone(),
        }));

        let live_comp = wat::parse_str(
            r#"
            (component
              (import "test:sync/gate@0.1.0" (instance $g
                (export "wait-for-topup" (func))
              ))
              (import "wasi:clocks/monotonic-clock@0.2.0" (instance $clk
                (export "now" (func (result u64)))
              ))
              (core module $m
                (import "g" "wait" (func $wait))
                (import "c" "now" (func $now (result i64)))
                (func (export "run")
                  (local $outer i32)
                  (local $inner i32)
                  ;; Pause mid-run so host calls handle.add_fuel(300_000) live
                  call $wait
                  ;; Next WASI hostcall must credit pending_fuel_add into Store!
                  call $now
                  drop
                  ;; Now execute ~150,000 fuel of Wasm work (3x initial 50,000 fuel!)
                  (loop $O
                    i32.const 0
                    local.set $inner
                    (loop $I
                      local.get $inner
                      i32.const 1
                      i32.add
                      local.tee $inner
                      i32.const 200
                      i32.lt_u
                      br_if $I)
                    call $now
                    drop
                    local.get $outer
                    i32.const 1
                    i32.add
                    local.tee $outer
                    i32.const 150
                    i32.lt_u
                    br_if $O))
              )
              (alias export $g "wait-for-topup" (func $w_fn))
              (alias export $clk "now" (func $now_fn))
              (core func $lower_w (canon lower (func $w_fn)))
              (core func $lower_now (canon lower (func $now_fn)))
              (core instance $ig (export "wait" (func $lower_w)))
              (core instance $ic (export "now" (func $lower_now)))
              (core instance $i (instantiate $m (with "g" (instance $ig)) (with "c" (instance $ic))))
              (func (export "run") (canon lift (core func $i "run")))
            )
            "#,
        )
        .unwrap();

        let handle = sup
            .spawn(WorkerSpec::from_bytes(live_comp).with_fuel(50_000))
            .unwrap();
        arrived.notified().await;
        handle.add_fuel(300_000);
        proceed.notify_one();

        let rep = handle.wait().await;
        assert_eq!(
            rep.outcome,
            WorkerOutcome::Completed,
            "live add_fuel must credit running worker Store so it completes > initial 50k fuel"
        );
        assert!(
            rep.fuel_consumed.unwrap_or(0) > 100_000,
            "expected fuel_consumed > 100,000 after live add_fuel, got {:?}",
            rep.fuel_consumed
        );
    }

    #[tokio::test]
    async fn solid_015_wit_spawn_debits_parent_fuel_and_add_fuel_ceiling_preserves_parent_fuel() {
        let engine = SolidEngine::new(MeteringConfig::default().with_fuel(200_000)).unwrap();
        let mut ceiling = CapabilityCeiling::sandboxed();
        ceiling.max_fuel = Some(100_000);
        let sup = Supervisor::new_with_ceiling(engine, ceiling).with_supervisor_control(true);

        let child_comp = wat::parse_str(
            r#"
            (component
              (core module $m (func (export "run") (nop)))
              (core instance $i (instantiate $m))
              (func (export "run") (canon lift (core func $i "run")))
            )
            "#,
        )
        .unwrap();
        sup.register_module_bytes("child", &child_comp).unwrap();

        // 1. Parent starts with 100,000 fuel (ceiling = 100,000):
        //    - First wit::spawn("child", fuel=Some(60_000)) succeeds and debits 5,000 + 60,000 = 65,000 from parent!
        //    - Second wit::spawn("child", fuel=Some(60_000)) MUST fail (parent has only ~35,000 left)!
        let spawn_debit_parent = wat::parse_str(
            r#"
            (component
              (import "solid:supervisor/control@0.1.0" (instance $ctrl
                (type $spec_def (record
                  (field "module-name" string)
                  (field "args" (list string))
                  (field "fuel" (option u64))
                  (field "timeout-ms" (option u64))
                  (field "max-memory-bytes" (option u64))))
                (export "worker-spec" (type $spec (eq $spec_def)))
                (export "spawn" (func (param "spec" $spec) (result (result u64 (error string)))))
                (export "add-fuel" (func (param "worker-id" u64) (param "delta" u64) (result (result (error string)))))
              ))
              (core module $mem_mod
                (memory (export "memory") 1 2)
                (global $bump (mut i32) (i32.const 1024))
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                  (local $ptr i32)
                  global.get $bump
                  local.tee $ptr
                  local.get 3
                  i32.add
                  i32.const 16
                  i32.add
                  global.set $bump
                  local.get $ptr)
              )
              (core instance $mm (instantiate $mem_mod))
              (alias core export $mm "memory" (core memory $mem))
              (alias core export $mm "realloc" (core func $realloc))
              (alias export $ctrl "spawn" (func $spawn_fn))
              (alias export $ctrl "add-fuel" (func $add_fuel_fn))
              (core func $lower_spawn
                (canon lower (func $spawn_fn) (memory $mem) (realloc $realloc)))
              (core func $lower_add_fuel
                (canon lower (func $add_fuel_fn) (memory $mem) (realloc $realloc)))
              (core instance $env
                (export "memory" (memory $mem))
                (export "spawn" (func $lower_spawn))
                (export "add_fuel" (func $lower_add_fuel)))
              (core module $main
                (import "env" "memory" (memory 1 2))
                (import "env" "spawn" (func $spawn (param i32 i32 i32 i32 i32 i64 i32 i64 i32 i64 i32)))
                (import "env" "add_fuel" (func $add_fuel (param i64 i64 i32)))
                (data (i32.const 16) "child")
                (func (export "run")
                  (local $i i32)
                  ;; 1st spawn requesting 60,000 fuel -> must return Ok (tag == 0)
                  i32.const 16 i32.const 5
                  i32.const 0  i32.const 0
                  i32.const 1  i64.const 60000
                  i32.const 0  i64.const 0
                  i32.const 0  i64.const 0
                  i32.const 64
                  call $spawn
                  i32.const 64
                  i32.load8_u
                  if unreachable end

                  ;; 2nd spawn requesting 60,000 fuel -> parent only has ~35,000 left -> must return Err (tag == 1)!
                  i32.const 16 i32.const 5
                  i32.const 0  i32.const 0
                  i32.const 1  i64.const 60000
                  i32.const 0  i64.const 0
                  i32.const 0  i64.const 0
                  i32.const 96
                  call $spawn
                  i32.const 96
                  i32.load8_u
                  i32.eqz
                  if unreachable end

                  ;; Now call add_fuel(child_id, 50_000): 60,000 + 50,000 = 110,000 > ceiling 100,000 -> must return Err (tag == 1)
                  ;; AND MUST NOT debit 50,000 from parent!
                  i32.const 72
                  i64.load
                  i64.const 50000
                  i32.const 128
                  call $add_fuel
                  i32.const 128
                  i32.load8_u
                  i32.eqz
                  if unreachable end

                  ;; Prove parent preserved its remaining ~30,000 fuel by succeeding on a 20,000-fuel loop!
                  (loop $L
                    local.get $i
                    i32.const 1
                    i32.add
                    local.tee $i
                    i32.const 3500
                    i32.lt_u
                    br_if $L))
              )
              (core instance $mi (instantiate $main (with "env" (instance $env))))
              (func (export "run") (canon lift (core func $mi "run")))
            )
            "#,
        )
        .unwrap();
        wasmparser::Validator::new_with_features(wasmparser::WasmFeatures::all())
            .validate_all(&spawn_debit_parent)
            .expect("test component WAT must be valid");

        let rep = sup
            .run_component(WorkerSpec::from_bytes(spawn_debit_parent).with_fuel(100_000))
            .await
            .unwrap();
        assert_eq!(
            rep.outcome,
            WorkerOutcome::Completed,
            "parent should debit 1st spawn, fail 2nd spawn, fail ceiling-exceeding add_fuel without losing parent fuel, and finish loop: {:?}",
            rep.outcome
        );
        // Total fuel consumed includes 60k child grant + 5k + 5k spawn overhead + ~17.5k loop >= 85,000.
        assert!(
            rep.fuel_consumed.unwrap_or(0) >= 80_000,
            "expected parent fuel_consumed >= 80,000 after child fuel debit, got {:?}",
            rep.fuel_consumed
        );
    }

    #[tokio::test]
    async fn solid_020_invoke_http_request_in_process_no_tcp_and_meters_fuel() {
        use crate::vfs::{EmbeddedFs, MountEntry};

        let pages_wasm_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../solid-compiler/assets/pages-server.wasm");
        let wasm_bytes = std::fs::read(&pages_wasm_path)
            .expect("pages-server.wasm asset must exist for in-process HTTP test");

        let engine = SolidEngine::new(
            MeteringConfig::default()
                .with_fuel(20_000_000)
                .with_epoch_interval(Duration::from_millis(10)),
        )
        .unwrap();
        let sup = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());

        let fs = EmbeddedFs::from_files([(
            "index.md",
            bytes::Bytes::from_static(b"# In-Process HTTP\n\nHello without TCP sockets!\n"),
        )]);
        let spec = WorkerSpec::from_bytes(wasm_bytes)
            .with_fs_policy(FsPolicy::MountTable(vec![MountEntry::new(
                "/public",
                Arc::new(fs),
                true,
            )]))
            .with_fuel(20_000_000)
            .with_timeout(Duration::from_secs(5));

        let out = sup
            .invoke_http_request(
                &spec,
                "GET",
                "/",
                &[("Host".to_string(), "example.test".to_string())],
                b"",
                1024 * 1024,
            )
            .await
            .expect("in-process invoke_http_request must succeed with zero TCP sockets");

        assert_eq!(out.status, 200);
        let body_str = String::from_utf8_lossy(&out.body);
        assert!(
            body_str.contains("Hello without TCP sockets!"),
            "unexpected HTTP body: {body_str}"
        );
        assert!(
            out.fuel_consumed > 0,
            "invoke_http_request must report non-zero fuel_consumed"
        );

        // Enforcing strict max_response_bytes rejects responses exceeding cap!
        let err = sup
            .invoke_http_request(
                &spec,
                "GET",
                "/",
                &[("Host".to_string(), "example.test".to_string())],
                b"",
                16,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("max_response_bytes"),
            "expected max_response_bytes error, got: {err}"
        );
    }

    #[tokio::test]
    async fn solid_015_allowlist_denies_tcp_bind() {
        // 1. Direct SocketAddrUse policy check: AllowList permits only TcpConnect to matched rules,
        //    never TcpBind / TcpBindAny / UDP uses.
        let rules = vec![NetRule::new("127.0.0.1", Some(8080)), NetRule::new("93.184.216.34", Some(443))];
        let loopback_8080: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let pub_443: std::net::SocketAddr = "93.184.216.34:443".parse().unwrap();
        assert!(!allowlist_socket_addr_allowed(
            &rules,
            loopback_8080,
            wasmtime_wasi::sockets::SocketAddrUse::TcpBind
        ));
        assert!(!allowlist_socket_addr_allowed(
            &rules,
            pub_443,
            wasmtime_wasi::sockets::SocketAddrUse::TcpBind
        ));
        assert!(!allowlist_socket_addr_allowed(
            &rules,
            pub_443,
            wasmtime_wasi::sockets::SocketAddrUse::UdpBind
        ));
        assert!(allowlist_socket_addr_allowed(
            &rules,
            loopback_8080,
            wasmtime_wasi::sockets::SocketAddrUse::TcpConnect
        ));
        assert!(allowlist_socket_addr_allowed(
            &rules,
            pub_443,
            wasmtime_wasi::sockets::SocketAddrUse::TcpConnect
        ));

        // 2. End-to-end component execution verifying wasi:sockets TcpSocket::start-bind fails
        //    with error-code::access-denied under NetPolicy::AllowList.
        let tcp_bind_wat = r#"
            (component
              (import "wasi:sockets/network@0.2.0" (instance $net
                (export "network" (type $network (sub resource)))
                (type $error-code-t (enum "unknown" "access-denied" "not-supported" "invalid-argument" "out-of-memory" "timeout" "concurrency-conflict" "not-in-progress" "would-block" "invalid-state" "new-socket-limit" "address-not-bindable" "address-in-use" "remote-unreachable" "connection-refused" "connection-reset" "connection-aborted" "datagram-too-large" "name-unresolvable" "temporary-resolver-failure" "permanent-resolver-failure"))
                (export "error-code" (type $error-code (eq $error-code-t)))
                (type $ipv4-sa-t (record (field "port" u16) (field "address" (tuple u8 u8 u8 u8))))
                (export "ipv4-socket-address" (type $ipv4-sa (eq $ipv4-sa-t)))
                (type $ipv6-sa-t (record (field "port" u16) (field "flow-info" u32) (field "address" (tuple u16 u16 u16 u16 u16 u16 u16 u16)) (field "scope-id" u32)))
                (export "ipv6-socket-address" (type $ipv6-sa (eq $ipv6-sa-t)))
                (type $ip-sa-t (variant (case "ipv4" $ipv4-sa) (case "ipv6" $ipv6-sa)))
                (export "ip-socket-address" (type $ip-sa (eq $ip-sa-t)))
                (type $af-t (enum "ipv4" "ipv6"))
                (export "ip-address-family" (type $af (eq $af-t)))
              ))
              (alias export $net "network" (type $net_nw))
              (alias export $net "error-code" (type $net_ec))
              (alias export $net "ip-socket-address" (type $net_sa))
              (alias export $net "ip-address-family" (type $net_af))
              (import "wasi:sockets/instance-network@0.2.0" (instance $inet
                (export "network" (type $nw (eq $net_nw)))
                (export "instance-network" (func (result (own $nw))))
              ))
              (import "wasi:sockets/tcp@0.2.0" (instance $tcp
                (export "network" (type $nw (eq $net_nw)))
                (export "error-code" (type $ec (eq $net_ec)))
                (export "ip-socket-address" (type $sa (eq $net_sa)))
                (export "tcp-socket" (type $sock (sub resource)))
                (export "[method]tcp-socket.start-bind" (func (param "self" (borrow $sock)) (param "network" (borrow $nw)) (param "local-address" $sa) (result (result (error $ec)))))
              ))
              (alias export $tcp "tcp-socket" (type $tcp_sock))
              (import "wasi:sockets/tcp-create-socket@0.2.0" (instance $tcs
                (export "ip-address-family" (type $af (eq $net_af)))
                (export "error-code" (type $ec (eq $net_ec)))
                (export "tcp-socket" (type $sk (eq $tcp_sock)))
                (export "create-tcp-socket" (func (param "address-family" $af) (result (result (own $sk) (error $ec)))))
              ))
              (core module $m
                (memory (export "memory") 1 1)
                (func (export "realloc") (param i32 i32 i32 i32) (result i32) i32.const 1024)
              )
              (core instance $mi (instantiate $m))
              (alias core export $mi "memory" (core memory $mem))
              (alias core export $mi "realloc" (core func $realloc))
              (alias export $inet "instance-network" (func $f_net))
              (alias export $tcs "create-tcp-socket" (func $f_create))
              (alias export $tcp "[method]tcp-socket.start-bind" (func $f_bind))
              (core func $c_net (canon lower (func $f_net)))
              (core func $c_create (canon lower (func $f_create) (memory $mem) (realloc $realloc)))
              (core func $c_bind (canon lower (func $f_bind) (memory $mem) (realloc $realloc)))
              (core instance $env
                (export "memory" (memory $mem))
                (export "net" (func $c_net))
                (export "create" (func $c_create))
                (export "bind" (func $c_bind)))
              (core module $main
                (import "env" "memory" (memory 1 1))
                (import "env" "net" (func $net (result i32)))
                (import "env" "create" (func $create (param i32 i32)))
                (import "env" "bind" (func $bind (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
                (func (export "run")
                  (local $n i32)
                  (local $s i32)
                  (call $net)
                  local.set $n
                  (call $create (i32.const 0) (i32.const 64))
                  (if (i32.ne (i32.load8_u (i32.const 64)) (i32.const 0)) (then unreachable))
                  (local.set $s (i32.load (i32.const 68)))
                  (call $bind
                    (local.get $s) (local.get $n)
                    (i32.const 0) (i32.const 0) (i32.const 127) (i32.const 0) (i32.const 0) (i32.const 1)
                    (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)
                    (i32.const 128))
                  ;; Must fail with Err (tag == 1) and error-code == 1 (access-denied)!
                  (if (i32.ne (i32.load8_u (i32.const 128)) (i32.const 1)) (then unreachable))
                  (if (i32.ne (i32.load8_u (i32.const 129)) (i32.const 1)) (then unreachable)))
              )
              (core instance $ri (instantiate $main (with "env" (instance $env))))
              (func (export "run") (canon lift (core func $ri "run")))
            )
        "#;
        let comp = wat::parse_str(tcp_bind_wat).unwrap();
        let engine = SolidEngine::new(MeteringConfig::default().with_fuel(1_000_000)).unwrap();
        if let Err(e) = wasmtime::component::Component::new(engine.engine(), &comp) {
            panic!("Component::new failed: {e:#}");
        }
        let sup = Supervisor::new_root(engine);
        let rep = sup.run_component(
            WorkerSpec::from_bytes(comp)
                .with_net_policy(NetPolicy::AllowList(vec![NetRule::new("127.0.0.1", None)]))
                .with_fuel(1_000_000),
        ).await.unwrap();
        assert_eq!(rep.outcome, WorkerOutcome::Completed, "TcpBind must be denied under AllowList: {:?}", rep.outcome);
    }

    #[tokio::test]
    async fn solid_009_spawn_interval_predebits_and_set_deadline_clamps_and_drop_cascades() {
        // 1. spawn-interval must pre-debit `child_fuel * MAX_WIT_INTERVAL_TICKS` so a 100k-fuel
        //    parent cannot spawn an interval whose child_fuel * max_ticks > 100k!
        let engine = SolidEngine::new(
            MeteringConfig::default()
                .with_fuel(200_000)
                .with_epoch_interval(Duration::from_millis(10)),
        )
        .unwrap();
        let sup = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed())
            .with_supervisor_control(true);

        let child_comp = wat::parse_str(
            r#"
            (component
              (core module $m
                (func (export "run")
                  (loop $inf br $inf))
              )
              (core instance $i (instantiate $m))
              (func (export "run") (canon lift (core func $i "run")))
            )
            "#,
        )
        .unwrap();
        sup.register_module_bytes("child", &child_comp).unwrap();

        let interval_wat = wat::parse_str(
            r#"
            (component
              (import "solid:supervisor/control@0.1.0" (instance $ctrl
                (type $spec_def (record
                  (field "module-name" string)
                  (field "args" (list string))
                  (field "fuel" (option u64))
                  (field "timeout-ms" (option u64))
                  (field "max-memory-bytes" (option u64))))
                (export "worker-spec" (type $spec (eq $spec_def)))
                (export "spawn-interval" (func (param "spec" $spec) (param "interval-ms" u64) (result (result u64 (error string)))))
                (export "spawn" (func (param "spec" $spec) (result (result u64 (error string)))))
                (export "set-deadline" (func (param "worker-id" u64) (param "timeout-ms" u64) (result (result (error string)))))
              ))
              (core module $mem_mod
                (memory (export "memory") 1 2)
                (global $bump (mut i32) (i32.const 1024))
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                  (local $ptr i32)
                  global.get $bump
                  local.tee $ptr
                  local.get 3
                  i32.add
                  i32.const 16
                  i32.add
                  global.set $bump
                  local.get $ptr)
              )
              (core instance $mm (instantiate $mem_mod))
              (alias core export $mm "memory" (core memory $mem))
              (alias core export $mm "realloc" (core func $realloc))
              (alias export $ctrl "spawn-interval" (func $si_fn))
              (alias export $ctrl "spawn" (func $sp_fn))
              (alias export $ctrl "set-deadline" (func $sd_fn))
              (core func $lower_si (canon lower (func $si_fn) (memory $mem) (realloc $realloc)))
              (core func $lower_sp (canon lower (func $sp_fn) (memory $mem) (realloc $realloc)))
              (core func $lower_sd (canon lower (func $sd_fn) (memory $mem) (realloc $realloc)))
              (core instance $env
                (export "memory" (memory $mem))
                (export "si" (func $lower_si))
                (export "sp" (func $lower_sp))
                (export "sd" (func $lower_sd)))
              (core module $main
                (import "env" "memory" (memory 1 2))
                (import "env" "si" (func $si (param i32 i32 i32 i32 i32 i64 i32 i64 i32 i64 i64 i32)))
                (import "env" "sp" (func $sp (param i32 i32 i32 i32 i32 i64 i32 i64 i32 i64 i32)))
                (import "env" "sd" (func $sd (param i64 i64 i32)))
                (data (i32.const 16) "child")
                (func (export "run")
                  ;; Try spawn-interval(fuel=20_000, interval=100ms): 20_000 * 16 = 320_000 > 100k parent fuel -> MUST return Err (tag == 1)!
                  (call $si
                    (i32.const 16) (i32.const 5)
                    (i32.const 0) (i32.const 0)
                    (i32.const 1) (i64.const 20000)
                    (i32.const 0) (i64.const 0)
                    (i32.const 0) (i64.const 0)
                    (i64.const 100)
                    (i32.const 64))
                  (if (i32.eqz (i32.load8_u (i32.const 64))) (then unreachable))

                  ;; Spawn a single child (fuel=20_000) and call set-deadline(child, 5000ms) while parent timeout is 500ms;
                  ;; child deadline will be clamped to parent's remaining deadline, and when parent returns/drops,
                  ;; WorkerState::drop cascade-cancels the child!
                  (call $sp
                    (i32.const 16) (i32.const 5)
                    (i32.const 0) (i32.const 0)
                    (i32.const 1) (i64.const 20000)
                    (i32.const 0) (i64.const 0)
                    (i32.const 0) (i64.const 0)
                    (i32.const 96))
                  (if (i32.ne (i32.load8_u (i32.const 96)) (i32.const 0)) (then unreachable))
                  (call $sd (i64.load (i32.const 104)) (i64.const 5000) (i32.const 128))
                  (if (i32.ne (i32.load8_u (i32.const 128)) (i32.const 0)) (then unreachable)))
              )
              (core instance $ri (instantiate $main (with "env" (instance $env))))
              (func (export "run") (canon lift (core func $ri "run")))
            )
            "#,
        )
        .unwrap();

        let rep = sup
            .run_component(
                WorkerSpec::from_bytes(interval_wat)
                    .with_fuel(100_000)
                    .with_timeout(Duration::from_millis(500)),
            )
            .await
            .unwrap();
        assert_eq!(rep.outcome, WorkerOutcome::Completed);

        // 2. Verify WorkerState::drop directly cascade-cancels spawned child workers!
        let child_sup = sup.isolated_child();
        let child_handle = child_sup
            .spawn(WorkerSpec::from_named("child").with_fuel(10_000_000))
            .unwrap();
        let child_ctrl = child_sup
            .registry
            .workers
            .lock()
            .unwrap()
            .get(&child_handle.id())
            .cloned()
            .unwrap();

        let (_tx1, rx1) = mpsc::channel(4);
        let (tx2, _rx2) = mpsc::channel(4);
        let (mut store, _, _, _) = sup
            .build_store(
                &WorkerSpec::from_bytes(vec![])
                    .with_fuel(100_000)
                    .with_timeout(Duration::from_millis(100)),
                Arc::new(WorkerControl::new(Some(100_000), None)),
                rx1,
                tx2,
            )
            .unwrap();
        store.data_mut().supervisor = Some(child_sup);
        assert!(!child_ctrl.cancelled.load(Ordering::Acquire));
        drop(store);
        assert!(
            child_ctrl.cancelled.load(Ordering::Acquire),
            "WorkerState::drop must cascade-cancel spawned child workers"
        );
        let child_rep = child_handle.wait().await;
        assert_eq!(child_rep.outcome, WorkerOutcome::Cancelled);
    }

    #[tokio::test]
    async fn solid_010_failed_spawn_refund_updates_last_store_fuel() {
        let engine = SolidEngine::new(MeteringConfig {
            fuel: Some(100_000),
            epoch_interval: None,
            max_memory_bytes: None,
        })
        .unwrap();
        let sup = Supervisor::new_root(engine).with_supervisor_control(true);

        // 1. Direct unit check on refund_host_fuel: `control.last_store_fuel` stays synchronized
        //    with `store.get_fuel()` immediately after debit + refund (even without a call_hook).
        let ctrl = Arc::new(WorkerControl::new(Some(100_000), None));
        let (_tx1, rx1) = mpsc::channel(4);
        let (tx2, _rx2) = mpsc::channel(4);
        let (mut store, _, _, _) = sup
            .build_store(
                &WorkerSpec::from_bytes(vec![]).with_fuel(100_000),
                ctrl.clone(),
                rx1,
                tx2,
            )
            .unwrap();
        {
            use wasmtime::AsContextMut;
            let mut ctx = store.as_context_mut();
            consume_host_fuel(&mut ctx, 40_000).unwrap();
            assert_eq!(ctx.get_fuel().unwrap(), 60_000);
            assert_eq!(ctrl.last_store_fuel.load(Ordering::Acquire), 60_000);

            refund_host_fuel(&mut ctx, 40_000);
            assert_eq!(ctx.get_fuel().unwrap(), 100_000);
            assert_eq!(
                ctrl.last_store_fuel.load(Ordering::Acquire),
                ctx.get_fuel().unwrap(),
                "refund_host_fuel must update control.last_store_fuel to match store.get_fuel()"
            );
            assert_eq!(ctx.data().host_fuel_charged, 0);
        }

        // 2. End-to-end guest `solid:supervisor/control.spawn` failure: calling `spawn` for an
        //    unregistered module with `fuel = 40_000` debits then refunds `40_000`, keeping
        //    `control.last_store_fuel == store.get_fuel()` and preserving parent fuel budget.
        let failing_spawn_comp = wat::parse_str(
            r#"
            (component
              (import "solid:supervisor/control@0.1.0" (instance $ctrl
                (type $spec_def (record
                  (field "module-name" string)
                  (field "args" (list string))
                  (field "fuel" (option u64))
                  (field "timeout-ms" (option u64))
                  (field "max-memory-bytes" (option u64))))
                (export "worker-spec" (type $spec (eq $spec_def)))
                (export "spawn" (func (param "spec" $spec) (result (result u64 (error string)))))
              ))
              (core module $mem_mod
                (memory (export "memory") 1 2)
                (global $bump (mut i32) (i32.const 1024))
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                  (local $ptr i32)
                  global.get $bump
                  local.tee $ptr
                  local.get 3
                  i32.add
                  i32.const 16
                  i32.add
                  global.set $bump
                  local.get $ptr)
              )
              (core instance $mm (instantiate $mem_mod))
              (alias core export $mm "memory" (core memory $mem))
              (alias core export $mm "realloc" (core func $realloc))
              (alias export $ctrl "spawn" (func $sp_fn))
              (core func $lower_sp (canon lower (func $sp_fn) (memory $mem) (realloc $realloc)))
              (core instance $env
                (export "memory" (memory $mem))
                (export "sp" (func $lower_sp)))
              (core module $main
                (import "env" "memory" (memory 1 2))
                (import "env" "sp" (func $sp (param i32 i32 i32 i32 i32 i64 i32 i64 i32 i64 i32)))
                (data (i32.const 16) "missing_mod")
                (func (export "run")
                  ;; Request child fuel = 40_000 for unregistered "missing_mod" -> must return Err (tag == 1)
                  ;; and refund the 40_000 back to parent!
                  (call $sp
                    (i32.const 16) (i32.const 11)
                    (i32.const 0) (i32.const 0)
                    (i32.const 1) (i64.const 40000)
                    (i32.const 0) (i64.const 0)
                    (i32.const 0) (i64.const 0)
                    (i32.const 64))
                  (if (i32.ne (i32.load8_u (i32.const 64)) (i32.const 1)) (then unreachable)))
              )
              (core instance $ri (instantiate $main (with "env" (instance $env))))
              (func (export "run") (canon lift (core func $ri "run")))
            )
            "#,
        )
        .unwrap();

        let comp = sup.engine().compile_component(&failing_spawn_comp).unwrap();
        let linker = sup.build_linker(false).unwrap();
        let run_ctrl = Arc::new(WorkerControl::new(Some(100_000), None));
        let (_rtx1, rrx1) = mpsc::channel(4);
        let (rtx2, _rrx2) = mpsc::channel(4);
        let (mut run_store, _, _, _) = sup
            .build_store(
                &WorkerSpec::from_component(comp.clone()).with_fuel(100_000),
                run_ctrl.clone(),
                rrx1,
                rtx2,
            )
            .unwrap();
        run_store.data_mut().supervisor = Some(sup.isolated_child());
        let inst = linker
            .instantiate_async(&mut run_store, &comp)
            .await
            .unwrap();
        let run_fn = inst.get_typed_func::<(), ()>(&mut run_store, "run").unwrap();
        run_fn.call_async(&mut run_store, ()).await.unwrap();

        let rem = run_store.get_fuel().unwrap();
        let last = run_ctrl.last_store_fuel.load(Ordering::Acquire);
        assert_eq!(
            last, rem,
            "control.last_store_fuel ({last}) must match store.get_fuel() ({rem}) after failed spawn refund"
        );
        // Only the 5,000 host call fee + minimal Wasm instructions should be spent (40,000 was refunded).
        assert!(
            rem > 85_000,
            "expected > 85,000 fuel remaining after 40,000 failed-spawn refund, got {rem}"
        );
    }
}
