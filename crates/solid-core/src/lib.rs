//! Core Solid WASI Preview 2 (`wasip2`) runtime engine, supervisor/worker spawner,
//! metering, pluggable virtual filesystem (`VirtualFs` + `MountTable`), and network layer (`NetworkTunnel`).

pub mod chain;
pub mod debug;
pub mod engine;
pub mod error;
pub mod metering;
pub mod net;
pub mod supervisor;
pub mod vfs;

pub use chain::{
    instrument_chain_wasm, validate_chain_wasm, ChainConfig, PoolingConfig, MAX_CHAIN_CALL_DEPTH,
    MAX_CHAIN_LOCALS_PER_FUNC, MAX_CHAIN_OPERAND_STACK_DEPTH, MAX_CHAIN_PARAMS_PER_FUNC,
};

pub use debug::{
    generate_debug_token, start_debug_server, DebugEvent, DebugHub, DebugServerHandle,
    RuntimeMetrics, WorkerDebugSnapshot,
};

pub use engine::SolidEngine;
pub use error::{SolidError, SolidResult};
pub use metering::{ExecutionReport, MemoryLimiter, MeteringConfig, WorkerOutcome};
pub use net::{
    is_blocked_ipv6, is_blocked_ssrf_ip, NetPolicy, NetRule, NetworkTunnel, TunnelHttpRequest,
    TunnelHttpResponse, TunnelStream,
};
pub use supervisor::{
    apply_pending_fuel, consume_host_fuel, refund_host_fuel, CapabilityCeiling, ComponentSource,
    HostExtension, HttpInvokeOutput, HttpServerHandle, IntervalHandle, Supervisor, WorkerControl,
    WorkerHandle, WorkerSpec, WorkerState, WorkerStateKind, WorkerStatus,
};
pub use vfs::{
    DenyFs, DirEntry, EmbeddedFs, FileStat, FileType, FsError, FsPolicy, FsResult, HostDirFs,
    MemFs, MountEntry, MountTable, OpenFlags, VfsHandle, VirtualFs,
};
