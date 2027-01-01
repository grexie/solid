//! Stable C-ABI vtable (`abi_version = 1`) bridging `solid-rt-core` with whichever
//! optional capability `.a`/`.lib` pieces `solid pkg` linked into this native executable.
//!
//! Contains ZERO `tokio` or networking types so `solid-rt-core` has zero network dependencies.

use crate::bundle::RuntimeBundle;
use crate::engine::{RuntimeEngine, RuntimeWorkerState};
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::Arc;
use wasmtime::component::{Component, Linker};

pub const SOLID_RT_ABI_VERSION: u32 = 1;

pub const CAP_CORE: u64 = 1 << 0;
pub const CAP_NET_TCP_TLS: u64 = 1 << 1;
pub const CAP_OUTBOUND_HTTP: u64 = 1 << 2;
pub const CAP_INBOUND_HTTP: u64 = 1 << 3;
pub const CAP_VFS: u64 = 1 << 4;
pub const CAP_S3: u64 = 1 << 5;
pub const CAP_CRYPTO: u64 = 1 << 6;
pub const CAP_ML_ONNX: u64 = 1 << 7;
pub const CAP_UI: u64 = 1 << 8;

/// Arguments passed across the C-ABI boundary from `solid-rt-core` to `solid-rt-net`
/// when running a CLI component that requires Tokio networking (`outbound-http` / `s3`).
#[repr(C)]
pub struct CliRunContext {
    pub engine: *const RuntimeEngine,
    pub linker: *const Linker<RuntimeWorkerState>,
    pub component: *const Component,
    pub state: *mut Option<RuntimeWorkerState>,
    pub exit_code_out: *mut i32,
    pub error_out: *mut Option<String>,
}

/// Arguments passed across the C-ABI boundary from `solid-rt-core` to `solid-rt-inbound-http`
/// when the entry component exports `wasi:http/incoming-handler`.
#[repr(C)]
pub struct InboundServeContext {
    pub engine: *const RuntimeEngine,
    pub component: *const Component,
    pub linker: *const Linker<RuntimeWorkerState>,
    pub bundle: *const RuntimeBundle,
    pub hooks: *const SolidRuntimeHooks,
    pub sandbox: bool,
    pub error_out: *mut Option<String>,
}

/// Shared capability-extension registry attached to the process so capability pieces
/// (e.g., `solid-rt-s3` registering an S3 mount backend into `solid-rt-vfs`) can interoperate
/// without `solid-rt-core` importing any networking or storage types.
#[derive(Default)]
pub struct GlobalServices {
    map: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
}

impl GlobalServices {
    pub fn insert<T: Send + Sync + 'static>(&mut self, val: Arc<T>) {
        self.map.insert(TypeId::of::<T>(), val);
    }

    pub fn get<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.map
            .get(&TypeId::of::<T>())
            .and_then(|v| v.clone().downcast::<T>().ok())
    }
}

/// C-ABI registration table populated by `solid_rt_link_manifest(hooks)` inside the
/// linker-synthesized `solid_app_glue.o` object file.
///
/// Unused capabilities leave their function pointers as `None`, ensuring the linker
/// never pulls their archives or transitive dependencies into the executable.
#[repr(C)]
pub struct SolidRuntimeHooks {
    pub abi_version: u32,
    pub capability_mask: u64,
    pub http_types_registered: bool,
    pub run_cli_with_net: Option<extern "C" fn(*const CliRunContext) -> i32>,
    pub init_net_state: Option<extern "C" fn(*mut RuntimeWorkerState)>,
    pub register_outbound_http:
        Option<extern "C" fn(*mut Linker<RuntimeWorkerState>, *mut SolidRuntimeHooks) -> i32>,
    pub register_inbound_http:
        Option<extern "C" fn(*mut Linker<RuntimeWorkerState>, *mut SolidRuntimeHooks) -> i32>,
    pub serve_inbound_http: Option<extern "C" fn(*const InboundServeContext) -> i32>,
    pub init_vfs_mounts: Option<extern "C" fn(*const RuntimeBundle, *mut GlobalServices, bool) -> i32>,
    pub register_vfs: Option<extern "C" fn(*mut Linker<RuntimeWorkerState>) -> i32>,
    pub init_vfs_state: Option<extern "C" fn(*mut RuntimeWorkerState, *const GlobalServices)>,
    pub mount_s3_storage: Option<extern "C" fn(*const RuntimeBundle, *mut GlobalServices) -> i32>,
    pub register_crypto: Option<extern "C" fn(*mut Linker<RuntimeWorkerState>) -> i32>,
    pub register_ml_onnx: Option<extern "C" fn(*mut Linker<RuntimeWorkerState>) -> i32>,
    pub register_ui: Option<extern "C" fn(*mut Linker<RuntimeWorkerState>) -> i32>,
    pub reserved: [*mut c_void; 4],
}

impl Default for SolidRuntimeHooks {
    fn default() -> Self {
        Self {
            abi_version: SOLID_RT_ABI_VERSION,
            capability_mask: CAP_CORE,
            http_types_registered: false,
            run_cli_with_net: None,
            init_net_state: None,
            register_outbound_http: None,
            register_inbound_http: None,
            serve_inbound_http: None,
            init_vfs_mounts: None,
            register_vfs: None,
            init_vfs_state: None,
            mount_s3_storage: None,
            register_crypto: None,
            register_ml_onnx: None,
            register_ui: None,
            reserved: [std::ptr::null_mut(); 4],
        }
    }
}
