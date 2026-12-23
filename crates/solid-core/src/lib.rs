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

pub use chain::{validate_chain_wasm, ChainConfig, PoolingConfig};

pub use debug::{
    generate_debug_token, start_debug_server, DebugEvent, DebugHub, DebugServerHandle,
    RuntimeMetrics, WorkerDebugSnapshot,
};

pub use engine::SolidEngine;
pub use error::{SolidError, SolidResult};
pub use metering::{ExecutionReport, MemoryLimiter, MeteringConfig, WorkerOutcome};
pub use net::{NetPolicy, NetRule, NetworkTunnel, TunnelHttpRequest, TunnelHttpResponse, TunnelStream};
pub use supervisor::{
    consume_host_fuel, CapabilityCeiling, ComponentSource, HostExtension, HttpServerHandle,
    IntervalHandle, Supervisor, WorkerHandle, WorkerSpec, WorkerState, WorkerStateKind,
    WorkerStatus,
};
pub use vfs::{
    DenyFs, DirEntry, EmbeddedFs, FileStat, FileType, FsError, FsPolicy, FsResult, HostDirFs,
    MemFs, MountEntry, MountTable, OpenFlags, VfsHandle, VirtualFs,
};
