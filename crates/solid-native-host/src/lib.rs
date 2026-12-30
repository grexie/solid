//! Dynamic native host plugin loader (`.dylib` / `.so` / `.dll`) and Wasmtime Component Model
//! WIT bridge for Solid.
//!
//! Enables native shared libraries (e.g. `solid-gpu`, `solid-onnx`, `solid-ui`, `solid-db`,
//! `solid-pinot`) to expose standard WIT host interfaces to sandboxed `.solid` Wasm components
//! without recompiling `solid-core` or `solid-cli`:
//!
//! - **Verification before `dlopen`**: optional SHA-256 pinning or Ed25519 signature verification
//!   of the raw shared library bytes before calling the OS dynamic loader.
//! - **Dynamic WIT binding**: parses each plugin's embedded `.wit` definition with `wit-parser`
//!   and binds every interface function onto Wasmtime's `Linker<WorkerState>` via `func_new_async`.
//! - **Privilege attenuation**: per-worker `NativePolicy` (`Deny`, `AllowInterfaces`, `AllowAll`)
//!   attenuates cleanly across child supervisors via `intersect()` + `capture_child_init`.
//! - **Live fuel metering**: native calls debit fuel mid-call via `SolidHostApiV1::debit_fuel`
//!   and immediately reconcile against the worker's Wasmtime `Store`.
//! - **Automatic resource reclamation**: RAII `WorkerNativeCleanupGuard` inside `WorkerState`
//!   invokes `solid_native_worker_drop` on every exit path (completion, cancel, timeout, OOF, trap).

use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use libloading::Library;
use sha2::{Digest, Sha256};
use solid_core::{apply_pending_fuel, HostExtension, WorkerControl, WorkerState};
use solid_native_abi::{
    decode_values, encode_values, NativePluginManifest, SolidHostApiV1, SolidOwnedBuf, SolidValue,
    SOLID_ERR_DENIED, SOLID_ERR_INVALID_ARGS, SOLID_ERR_NOT_FOUND, SOLID_ERR_OUT_OF_FUEL,
    SOLID_ERR_TRAP, SOLID_ERR_UNKNOWN_FUNC, SOLID_LOG_DEBUG, SOLID_LOG_ERROR, SOLID_LOG_INFO,
    SOLID_LOG_TRACE, SOLID_LOG_WARN, SOLID_NATIVE_ABI_VERSION, SOLID_OK,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use wasmtime::component::{types, Linker, Type, Val};
use wasmtime::Trap;

type AbiVersionFn = unsafe extern "C" fn() -> u32;
type ManifestFn = unsafe extern "C" fn() -> SolidOwnedBuf;
type InitFn = unsafe extern "C" fn(
    *const SolidHostApiV1,
    *const u8,
    usize,
    *mut SolidOwnedBuf,
) -> *mut c_void;
type InvokeFn = unsafe extern "C" fn(
    *mut c_void,
    u64,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut SolidOwnedBuf,
    *mut SolidOwnedBuf,
) -> i32;
type WorkerDropFn = unsafe extern "C" fn(*mut c_void, u64);
type RunMainThreadFn = unsafe extern "C" fn(
    *mut c_void,
    extern "C" fn(*mut c_void),
    *mut c_void,
    *mut SolidOwnedBuf,
) -> i32;
type CliFn = unsafe extern "C" fn(
    *mut c_void,
    *const u8,
    usize,
    *mut SolidOwnedBuf,
    *mut SolidOwnedBuf,
) -> i32;
type ShutdownFn = unsafe extern "C" fn(*mut c_void);

/// Supervisor-registered binary asset (e.g. quantized model weights, Pinot bottles, ONNX graphs,
/// or verified WGSL shaders) verified by SHA-256.
#[derive(Debug, Clone)]
pub struct RegisteredAsset {
    pub id: String,
    pub sha256: [u8; 32],
    pub sha256_hex: String,
    pub bytes: Arc<[u8]>,
}

/// Thread-safe registry of SHA-256-verified binary assets shared across all native plugins via
/// `SolidHostApiV1::get_registered_asset` without passing gigabytes through Wasm linear memory.
#[derive(Clone, Default)]
pub struct NativeAssetRegistry {
    assets: Arc<RwLock<HashMap<String, RegisteredAsset>>>,
}

impl NativeAssetRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a binary asset after verifying its SHA-256 digest matches `expected_sha256_hex`.
    pub fn register_verified(
        &self,
        id: impl Into<String>,
        bytes: impl Into<Vec<u8>>,
        expected_sha256_hex: &str,
    ) -> Result<String> {
        let raw = bytes.into();
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        let actual_hex = hex::encode(digest);
        if !actual_hex.eq_ignore_ascii_case(expected_sha256_hex.trim()) {
            bail!(
                "SHA-256 mismatch for native asset: expected {expected_sha256_hex}, got {actual_hex}"
            );
        }
        let id = id.into();
        self.assets.write().unwrap().insert(
            id.clone(),
            RegisteredAsset {
                id,
                sha256: digest,
                sha256_hex: actual_hex.clone(),
                bytes: Arc::from(raw.into_boxed_slice()),
            },
        );
        Ok(actual_hex)
    }

    /// Registers a binary asset and computes its SHA-256 digest automatically.
    pub fn register(&self, id: impl Into<String>, bytes: impl Into<Vec<u8>>) -> String {
        let raw = bytes.into();
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        let hex_str = hex::encode(digest);
        let id = id.into();
        self.assets.write().unwrap().insert(
            id.clone(),
            RegisteredAsset {
                id,
                sha256: digest,
                sha256_hex: hex_str.clone(),
                bytes: Arc::from(raw.into_boxed_slice()),
            },
        );
        hex_str
    }

    /// Looks up a registered asset by ID.
    pub fn get(&self, id: &str) -> Option<RegisteredAsset> {
        self.assets.read().unwrap().get(id).cloned()
    }

    /// Lists all registered asset IDs.
    pub fn list_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.assets.read().unwrap().keys().cloned().collect();
        ids.sort();
        ids
    }
}

/// Per-worker capability policy controlling which native WIT interfaces may be invoked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum NativePolicy {
    /// Deny all native host plugin calls (default for untrusted workers).
    #[default]
    Deny,
    /// Allow only the listed canonical WIT interface identifiers (e.g. `"solid:gpu/compute@0.1.0"`).
    AllowInterfaces(HashSet<String>),
    /// Allow all host-loaded native plugin interfaces (trusted root supervisor / local CLI).
    AllowAll,
}

impl NativePolicy {
    pub fn allow<I, S>(interfaces: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::AllowInterfaces(interfaces.into_iter().map(Into::into).collect())
    }

    pub fn is_allowed(&self, interface: &str) -> bool {
        match self {
            Self::Deny => false,
            Self::AllowAll => true,
            Self::AllowInterfaces(set) => set.contains(interface),
        }
    }

    /// Strictly attenuates (intersects) two policies so child workers can never escalate
    /// native interface access beyond their parent.
    pub fn intersect(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            (Self::AllowAll, x) | (x, Self::AllowAll) => x.clone(),
            (Self::AllowInterfaces(a), Self::AllowInterfaces(b)) => {
                let kept: HashSet<String> = a.intersection(b).cloned().collect();
                if kept.is_empty() {
                    Self::Deny
                } else {
                    Self::AllowInterfaces(kept)
                }
            }
        }
    }
}

/// Per-worker `NativePolicy` attachment stored in `WorkerState`.
#[derive(Debug, Clone)]
pub struct WorkerNativePolicy {
    pub policy: NativePolicy,
}

impl WorkerNativePolicy {
    pub fn new(policy: NativePolicy) -> Self {
        Self { policy }
    }
}

/// Cryptographic verification policy enforced BEFORE calling `dlopen` / `LoadLibrary` on a native plugin.
#[derive(Clone)]
pub enum NativeVerificationPolicy {
    /// Permit unsigned local native libraries (explicit opt-in only).
    AllowUnsigned,
    /// Require the library's SHA-256 digest to match an entry keyed by filename or plugin stem.
    RequireSha256(HashMap<String, String>),
    /// Require a valid Ed25519 signature over the exact library file bytes in `<lib>.sig`
    /// (64 raw bytes or 128 hex chars) verifiable by at least one trusted public key.
    RequireEd25519(Vec<VerifyingKey>),
}

impl Default for NativeVerificationPolicy {
    fn default() -> Self {
        Self::RequireEd25519(Vec::new())
    }
}

impl NativeVerificationPolicy {
    /// Reads and cryptographically verifies raw shared library bytes prior to loading them
    /// into host memory. Returns `(sha256_hex, verified_bytes)` so the caller can stage the
    /// exact verified bytes without a TOCTOU file-swap window (`SOLID-005`).
    pub fn verify_and_read(&self, path: &Path) -> Result<(String, Vec<u8>)> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("failed to read native plugin '{}'", path.display()))?;
        let sha256_hex = hex::encode(Sha256::digest(&bytes));
        match self {
            Self::AllowUnsigned => Ok((sha256_hex, bytes)),
            Self::RequireSha256(pins) => {
                let file_name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                let expected = pins
                    .get(file_name)
                    .or_else(|| pins.get(stem))
                    .or_else(|| pins.get(&path.display().to_string()));
                match expected {
                    Some(exp) if exp.trim().eq_ignore_ascii_case(&sha256_hex) => {
                        Ok((sha256_hex, bytes))
                    }
                    Some(exp) => bail!(
                        "native plugin '{}' SHA-256 mismatch: expected {}, got {}",
                        path.display(),
                        exp,
                        sha256_hex
                    ),
                    None => bail!(
                        "native plugin '{}' (sha256={}) is not in the SHA-256 allow-list",
                        path.display(),
                        sha256_hex
                    ),
                }
            }
            Self::RequireEd25519(keys) => {
                if keys.is_empty() {
                    bail!("RequireEd25519 verification policy has no trusted keys");
                }
                let sig_path = PathBuf::from(format!("{}.sig", path.display()));
                let sig_raw = std::fs::read(&sig_path).with_context(|| {
                    format!(
                        "missing Ed25519 signature sidecar '{}' required for native plugin '{}'",
                        sig_path.display(),
                        path.display()
                    )
                })?;
                let sig_bytes: [u8; 64] = if sig_raw.len() == 64 {
                    sig_raw.try_into().unwrap()
                } else {
                    let s = std::str::from_utf8(&sig_raw)
                        .map_err(|_| {
                            anyhow!("invalid UTF-8 in signature file '{}'", sig_path.display())
                        })?
                        .trim();
                    let decoded = hex::decode(s).with_context(|| {
                        format!("invalid hex Ed25519 signature in '{}'", sig_path.display())
                    })?;
                    decoded
                        .try_into()
                        .map_err(|_| anyhow!("Ed25519 signature must be 64 bytes"))?
                };
                let sig = Signature::from_bytes(&sig_bytes);
                // Use strict Ed25519 verification (`verify_strict`, `SOLID-005` / `PQ-006`) to
                // reject malleable, non-canonical, and small-order signatures/keys.
                if keys.iter().any(|k| k.verify_strict(&bytes, &sig).is_ok()) {
                    Ok((sha256_hex, bytes))
                } else {
                    bail!(
                        "Ed25519 signature verification failed for native plugin '{}'",
                        path.display()
                    )
                }
            }
        }
    }

    /// Verifies raw shared library bytes prior to loading them into host memory.
    pub fn verify_file(&self, path: &Path) -> Result<String> {
        let (sha256_hex, _) = self.verify_and_read(path)?;
        Ok(sha256_hex)
    }
}

/// Active worker entry in `HostRuntimeState::active_workers`.
#[derive(Clone)]
enum ActiveWorkerControl {
    /// Live Wasm guest worker with real `WorkerControl` fuel accounting.
    Metered(Arc<WorkerControl>),
    /// Scoped direct Rust host invocation via `LoadedNativePlugin::invoke_raw`.
    DirectHostCall,
}

/// Shared runtime state backing `SolidHostApiV1` callbacks across all loaded native plugins.
struct HostRuntimeState {
    active_workers: RwLock<HashMap<u64, ActiveWorkerControl>>,
    assets: NativeAssetRegistry,
}

struct HostCallbackBox {
    runtime: Arc<HostRuntimeState>,
}

extern "C" fn host_debit_fuel(host_ctx: *mut c_void, worker_id: u64, fuel: u64) -> i32 {
    if host_ctx.is_null() {
        return SOLID_ERR_TRAP;
    }
    let state = unsafe { &*(host_ctx as *const HostCallbackBox) };
    let control = {
        let map = state
            .runtime
            .active_workers
            .read()
            .unwrap_or_else(|e| e.into_inner());
        map.get(&worker_id).cloned()
    };
    // Fail closed on unknown worker_id (`SOLID-005`).
    match control {
        None => SOLID_ERR_TRAP,
        Some(ActiveWorkerControl::DirectHostCall) => SOLID_OK,
        Some(ActiveWorkerControl::Metered(ctrl)) => match ctrl.charge_host_fuel(fuel) {
            Ok(()) => SOLID_OK,
            Err(_) => SOLID_ERR_OUT_OF_FUEL,
        },
    }
}

extern "C" fn host_log(_host_ctx: *mut c_void, level: u8, msg_ptr: *const u8, msg_len: usize) {
    let msg = if msg_ptr.is_null() || msg_len == 0 {
        ""
    } else {
        let slice = unsafe { std::slice::from_raw_parts(msg_ptr, msg_len) };
        std::str::from_utf8(slice).unwrap_or("<non-utf8>")
    };
    match level {
        SOLID_LOG_TRACE => tracing::trace!(target: "solid_native", "{msg}"),
        SOLID_LOG_DEBUG => tracing::debug!(target: "solid_native", "{msg}"),
        SOLID_LOG_INFO => tracing::info!(target: "solid_native", "{msg}"),
        SOLID_LOG_WARN => tracing::warn!(target: "solid_native", "{msg}"),
        SOLID_LOG_ERROR => tracing::error!(target: "solid_native", "{msg}"),
        _ => tracing::info!(target: "solid_native", "{msg}"),
    }
}

extern "C" fn host_get_registered_asset(
    host_ctx: *mut c_void,
    asset_id_ptr: *const u8,
    asset_id_len: usize,
    out_buf: *mut SolidOwnedBuf,
    out_sha256: *mut u8,
) -> i32 {
    if host_ctx.is_null() || asset_id_ptr.is_null() || out_buf.is_null() {
        return SOLID_ERR_INVALID_ARGS;
    }
    let id_slice = unsafe { std::slice::from_raw_parts(asset_id_ptr, asset_id_len) };
    let Ok(id) = std::str::from_utf8(id_slice) else {
        return SOLID_ERR_INVALID_ARGS;
    };
    let state = unsafe { &*(host_ctx as *const HostCallbackBox) };
    let Some(asset) = state.runtime.assets.get(id) else {
        return SOLID_ERR_NOT_FOUND;
    };
    unsafe {
        *out_buf = SolidOwnedBuf::from_vec(asset.bytes.to_vec());
        if !out_sha256.is_null() {
            std::ptr::copy_nonoverlapping(asset.sha256.as_ptr(), out_sha256, 32);
        }
    }
    SOLID_OK
}

/// Lightweight metadata descriptor for a discovered native plugin (can be loaded from a
/// `<lib>.solid-native.json` sidecar without calling `dlopen`).
#[derive(Debug, Clone)]
pub struct NativePluginDescriptor {
    pub name: String,
    pub path: PathBuf,
    pub sha256_hex: String,
    pub file_bytes: u64,
    pub manifest: NativePluginManifest,
}

/// RAII guard for a private `0700` temporary directory holding the verified shared library copy
/// so `dlopen` loads the exact verified bytes without a TOCTOU swap window (`SOLID-005`).
struct StagedLibraryTemp {
    dir: PathBuf,
    file: PathBuf,
}

impl StagedLibraryTemp {
    fn stage(orig_path: &Path, verified_bytes: &[u8]) -> Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "solid-native-{}-{}-{:x}",
            std::process::id(),
            nonce,
            nanos
        ));

        let mut db = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            db.mode(0o700);
        }
        db.create(&dir)
            .with_context(|| format!("failed to create private staging dir '{}'", dir.display()))?;

        let file_name = orig_path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\\') && *s != "." && *s != "..")
            .unwrap_or("plugin");
        let file = dir.join(file_name);

        let mut open_opts = std::fs::OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Owner-only rwx (0o700) prevents any other user from reading or tampering while
            // allowing the OS dynamic loader to map the executable segment.
            open_opts.mode(0o700);
        }
        {
            use std::io::Write;
            let mut f = open_opts
                .open(&file)
                .with_context(|| format!("failed to create staged plugin '{}'", file.display()))?;
            f.write_all(verified_bytes)?;
            f.sync_all()?;
        }

        Ok(Self { dir, file })
    }
}

impl Drop for StagedLibraryTemp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Live dynamically loaded native Solid plugin (`dlopen` / `LoadLibrary`).
///
/// Drop order guarantees `solid_native_shutdown(ctx)` executes while BOTH the library code
/// and the `HostCallbackBox` are still valid and mapped, and `_library` unloads BEFORE
/// `_staged_temp` removes the isolated verified file.
pub struct LoadedNativePlugin {
    pub descriptor: NativePluginDescriptor,
    /// Parsed canonical WIT interface -> list of exported function names.
    pub wit_interfaces: BTreeMap<String, Vec<String>>,
    ctx: *mut c_void,
    invoke_fn: InvokeFn,
    worker_drop_fn: WorkerDropFn,
    run_main_thread_fn: Option<RunMainThreadFn>,
    cli_fn: Option<CliFn>,
    shutdown_fn: ShutdownFn,
    host_cb_ptr: *mut HostCallbackBox,
    _library: Library,
    _staged_temp: Option<StagedLibraryTemp>,
}

unsafe impl Send for LoadedNativePlugin {}
unsafe impl Sync for LoadedNativePlugin {}

impl LoadedNativePlugin {
    /// Invokes a WIT function exposed by this plugin synchronously.
    pub fn invoke_raw(
        &self,
        worker_id: u64,
        interface: &str,
        func: &str,
        args: &[SolidValue],
    ) -> Result<Vec<SolidValue>, NativeInvokeError> {
        // If invoked directly from Rust host code outside a Wasmtime worker call, register a
        // scoped `DirectHostCall` entry for `worker_id` for the duration of this call only.
        // Unknown/forged `worker_id`s still fail closed in `host_debit_fuel` (`SOLID-005`).
        let _direct_reg = if !self.host_cb_ptr.is_null() {
            let runtime = unsafe { &*self.host_cb_ptr }.runtime.clone();
            let inserted = {
                let mut map = runtime
                    .active_workers
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                if let std::collections::hash_map::Entry::Vacant(e) = map.entry(worker_id) {
                    e.insert(ActiveWorkerControl::DirectHostCall);
                    true
                } else {
                    false
                }
            };
            if inserted {
                Some(ActiveWorkerRegistration { runtime, worker_id })
            } else {
                None
            }
        } else {
            None
        };

        let args_bytes = encode_values(args);
        let mut out_res = SolidOwnedBuf::empty();
        let mut out_err = SolidOwnedBuf::empty();
        let code = unsafe {
            (self.invoke_fn)(
                self.ctx,
                worker_id,
                interface.as_ptr(),
                interface.len(),
                func.as_ptr(),
                func.len(),
                args_bytes.as_ptr(),
                args_bytes.len(),
                &mut out_res as *mut SolidOwnedBuf,
                &mut out_err as *mut SolidOwnedBuf,
            )
        };
        match code {
            SOLID_OK => {
                let res_bytes = out_res.into_vec();
                decode_values(&res_bytes).map_err(NativeInvokeError::Trap)
            }
            SOLID_ERR_OUT_OF_FUEL => Err(NativeInvokeError::OutOfFuel),
            SOLID_ERR_DENIED => Err(NativeInvokeError::Denied(out_err.into_string_lossy())),
            SOLID_ERR_UNKNOWN_FUNC => {
                Err(NativeInvokeError::UnknownFunc(out_err.into_string_lossy()))
            }
            SOLID_ERR_INVALID_ARGS => {
                Err(NativeInvokeError::InvalidArgs(out_err.into_string_lossy()))
            }
            _ => Err(NativeInvokeError::Trap(out_err.into_string_lossy())),
        }
    }

    /// Notifies the plugin that `worker_id` has exited and its resources must be released.
    pub fn on_worker_drop(&self, worker_id: u64) {
        unsafe {
            (self.worker_drop_fn)(self.ctx, worker_id);
        }
    }

    /// Executes the plugin's optional OS main-thread event loop (e.g. native desktop GUI plugins).
    pub fn run_main_thread(&self, on_ready: Box<dyn FnOnce() + Send>) -> Result<()> {
        let Some(run_fn) = self.run_main_thread_fn else {
            bail!(
                "native plugin '{}' does not export solid_native_run_main_thread",
                self.descriptor.name
            );
        };
        // Host owns the one-shot callback slot across `run_fn`, eliminating both double-free UB
        // (if a buggy plugin invokes the trampoline twice) and memory leaks (if `run_fn` returns
        // without invoking the trampoline) (`SOLID-005`).
        struct MainThreadCallbackSlot {
            cb: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        }
        extern "C" fn trampoline(user_data: *mut c_void) {
            if user_data.is_null() {
                return;
            }
            let slot = unsafe { &*(user_data as *const MainThreadCallbackSlot) };
            let maybe_cb = slot.cb.lock().ok().and_then(|mut guard| guard.take());
            if let Some(cb) = maybe_cb {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(cb));
            }
        }
        let slot = Box::new(MainThreadCallbackSlot {
            cb: Mutex::new(Some(on_ready)),
        });
        let slot_ptr = &*slot as *const MainThreadCallbackSlot as *mut c_void;
        let mut out_err = SolidOwnedBuf::empty();
        let code = unsafe { (run_fn)(self.ctx, trampoline, slot_ptr, &mut out_err) };
        drop(slot);
        if code == SOLID_OK {
            Ok(())
        } else {
            bail!(
                "native plugin '{}' main-thread loop failed: {}",
                self.descriptor.name,
                out_err.into_string_lossy()
            )
        }
    }

    /// Executes the plugin's optional CLI command entrypoint.
    pub fn run_cli(&self, args: &[String]) -> Result<String> {
        let Some(cli_fn) = self.cli_fn else {
            bail!(
                "native plugin '{}' does not expose CLI commands",
                self.descriptor.name
            );
        };
        let args_json = serde_json::to_vec(args)?;
        let mut out_stdout = SolidOwnedBuf::empty();
        let mut out_stderr = SolidOwnedBuf::empty();
        let code = unsafe {
            (cli_fn)(
                self.ctx,
                args_json.as_ptr(),
                args_json.len(),
                &mut out_stdout,
                &mut out_stderr,
            )
        };
        if code == SOLID_OK {
            Ok(out_stdout.into_string_lossy())
        } else {
            bail!("{}", out_stderr.into_string_lossy())
        }
    }
}

impl Drop for LoadedNativePlugin {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            unsafe {
                (self.shutdown_fn)(self.ctx);
            }
            self.ctx = std::ptr::null_mut();
        }
        if !self.host_cb_ptr.is_null() {
            unsafe {
                let _ = Box::from_raw(self.host_cb_ptr);
            }
            self.host_cb_ptr = std::ptr::null_mut();
        }
        // `_library` is dropped automatically right after `Drop::drop` finishes.
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NativeInvokeError {
    #[error("worker fuel exhausted")]
    OutOfFuel,
    #[error("native interface denied: {0}")]
    Denied(String),
    #[error("unknown native function: {0}")]
    UnknownFunc(String),
    #[error("invalid native arguments: {0}")]
    InvalidArgs(String),
    #[error("native plugin trap: {0}")]
    Trap(String),
}

/// Parses embedded `.wit` source into canonical WIT interface ID -> function names map.
pub fn parse_wit_interfaces(wit_source: &str) -> Result<BTreeMap<String, Vec<String>>> {
    let group = wit_parser::UnresolvedPackageGroup::parse("plugin.wit", wit_source)
        .context("failed to parse native plugin embedded WIT source")?;
    let mut resolve = wit_parser::Resolve::new();
    resolve
        .push_group(group)
        .context("failed to resolve native plugin embedded WIT package")?;

    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (_iface_id, iface) in resolve.interfaces.iter() {
        let Some(iface_name) = &iface.name else {
            continue;
        };
        let Some(pkg_id) = iface.package else {
            continue;
        };
        let pkg = &resolve.packages[pkg_id];
        let canonical = match &pkg.name.version {
            Some(ver) => format!(
                "{}:{}/{}@{}",
                pkg.name.namespace, pkg.name.name, iface_name, ver
            ),
            None => format!("{}:{}/{}", pkg.name.namespace, pkg.name.name, iface_name),
        };
        let funcs: Vec<String> = iface.functions.keys().cloned().collect();
        out.insert(canonical, funcs);
    }
    Ok(out)
}

/// Returns the platform's dynamic library file extension (`dylib`, `so`, or `dll`).
pub fn native_dylib_extension() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "dylib"
    }
    #[cfg(target_os = "windows")]
    {
        "dll"
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        "so"
    }
}

/// Returns true if a filename looks like a Solid native plugin shared library
/// (`libsolid_*.dylib` / `libsolid_*.so` / `solid_*.dll` / `solid-*.dylib` etc.).
pub fn is_candidate_native_plugin_path(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if !ext.eq_ignore_ascii_case(native_dylib_extension()) {
        return false;
    }
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    stem.starts_with("libsolid_")
        || stem.starts_with("libsolid-")
        || stem.starts_with("solid_")
        || stem.starts_with("solid-")
}

/// Central host manager for native `.dylib` / `.so` / `.dll` Solid plugins.
pub struct NativePluginHost {
    runtime: Arc<HostRuntimeState>,
    verification: NativeVerificationPolicy,
    search_dirs: Vec<PathBuf>,
    discovered: RwLock<BTreeMap<String, NativePluginDescriptor>>,
    loaded: RwLock<BTreeMap<String, Arc<LoadedNativePlugin>>>,
    next_worker_id: Arc<AtomicU64>,
}

impl NativePluginHost {
    /// Creates an empty `NativePluginHost` with the given asset registry and verification policy.
    pub fn new(assets: NativeAssetRegistry, verification: NativeVerificationPolicy) -> Self {
        Self {
            runtime: Arc::new(HostRuntimeState {
                active_workers: RwLock::new(HashMap::new()),
                assets,
            }),
            verification,
            search_dirs: Vec::new(),
            discovered: RwLock::new(BTreeMap::new()),
            loaded: RwLock::new(BTreeMap::new()),
            next_worker_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Discovers candidate native plugins in `SOLID_NATIVE_PLUGIN_DIR`, `<exe_dir>`,
    /// `<exe_dir>/native`, and `~/.solid/native` without eagerly initializing or calling `dlopen`.
    ///
    /// Defaults to fail-closed `NativeVerificationPolicy::RequireEd25519` (reading optional
    /// trusted keys from `SOLID_NATIVE_TRUSTED_KEYS` / `SOLID_TRUSTED_KEY`, `SOLID-015`) and
    /// requires `<lib>.solid-native.json` sidecar manifests without ever invoking `dlopen` during
    /// discovery.
    pub fn discover_default(assets: NativeAssetRegistry) -> Result<Self> {
        let mut dirs = Vec::new();
        if let Ok(custom) = std::env::var("SOLID_NATIVE_PLUGIN_DIR") {
            let p = PathBuf::from(custom);
            if p.is_dir() {
                dirs.push(p);
            }
        }
        if let Ok(exe) = std::fs::canonicalize(std::env::current_exe().unwrap_or_default()) {
            if let Some(dir) = exe.parent() {
                if !dirs.contains(&dir.to_path_buf()) {
                    dirs.push(dir.to_path_buf());
                }
                let native_sub = dir.join("native");
                if native_sub.is_dir() && !dirs.contains(&native_sub) {
                    dirs.push(native_sub);
                }
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
                if !dirs.contains(&canon) {
                    dirs.push(canon.clone());
                }
                let native_sub = canon.join("native");
                if native_sub.is_dir() && !dirs.contains(&native_sub) {
                    dirs.push(native_sub);
                }
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            for rel in [".solid/native", ".solid"] {
                let p = PathBuf::from(&home).join(rel);
                if p.is_dir() {
                    let canon = std::fs::canonicalize(&p).unwrap_or(p);
                    if !dirs.contains(&canon) {
                        dirs.push(canon);
                    }
                }
            }
        }
        let mut trusted_keys = Vec::new();
        for env_name in ["SOLID_NATIVE_TRUSTED_KEYS", "SOLID_TRUSTED_KEY"] {
            if let Ok(raw) = std::env::var(env_name) {
                for tok in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if let Ok(vk) = parse_ed25519_key_str(tok) {
                        trusted_keys.push(vk);
                    }
                }
            }
        }
        Self::discover_in_dirs(
            dirs,
            assets,
            NativeVerificationPolicy::RequireEd25519(trusted_keys),
        )
    }

    /// Scans `dirs` for candidate native plugins.
    pub fn discover_in_dirs(
        dirs: Vec<PathBuf>,
        assets: NativeAssetRegistry,
        verification: NativeVerificationPolicy,
    ) -> Result<Self> {
        let mut host = Self::new(assets, verification);
        host.search_dirs = dirs.clone();

        let mut candidates = Vec::new();
        for dir in &dirs {
            let Ok(rd) = std::fs::read_dir(dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if is_candidate_native_plugin_path(&p) {
                    candidates.push(p);
                }
            }
        }
        candidates.sort();

        for path in candidates {
            // Verify signature / SHA-256 BEFORE any sidecar or dlopen probe (`SOLID-005`).
            let Ok((sha256_hex, verified_bytes)) = host.verification.verify_and_read(&path) else {
                tracing::debug!(
                    "solid-native: skipping unverified plugin during discovery: '{}'",
                    path.display()
                );
                continue;
            };
            if let Ok(desc) = probe_descriptor(&path, sha256_hex, &verified_bytes) {
                host.discovered
                    .write()
                    .unwrap()
                    .entry(desc.name.clone())
                    .or_insert(desc);
            }
        }
        Ok(host)
    }

    pub fn search_dirs(&self) -> &[PathBuf] {
        &self.search_dirs
    }

    pub fn assets(&self) -> &NativeAssetRegistry {
        &self.runtime.assets
    }

    pub fn list_discovered(&self) -> Vec<NativePluginDescriptor> {
        self.discovered.read().unwrap().values().cloned().collect()
    }

    pub fn list_loaded(&self) -> Vec<Arc<LoadedNativePlugin>> {
        self.loaded.read().unwrap().values().cloned().collect()
    }

    /// Loads, verifies, parses WIT, and initializes a native plugin shared library from `path`.
    ///
    /// Reads and cryptographically verifies the exact library bytes in memory FIRST, then stages
    /// those verified bytes into a private `0700` temp file before calling `dlopen` so a concurrent
    /// attacker cannot swap the file between verification and loading (`SOLID-005`).
    pub fn load_library(
        &self,
        path: impl AsRef<Path>,
        config_json: &str,
    ) -> Result<Arc<LoadedNativePlugin>> {
        let path = path.as_ref();
        let (sha256_hex, verified_bytes) = self.verification.verify_and_read(path)?;
        let file_bytes = verified_bytes.len() as u64;
        let staged = StagedLibraryTemp::stage(path, &verified_bytes)?;

        let library = unsafe { Library::new(&staged.file) }
            .with_context(|| format!("failed to dlopen native plugin '{}'", path.display()))?;

        let (abi_version, manifest, invoke_fn, worker_drop_fn, run_main_thread_fn, cli_fn, shutdown_fn, init_fn) = unsafe {
            let abi_sym: libloading::Symbol<'_, AbiVersionFn> = library
                .get(b"solid_native_abi_version\0")
                .with_context(|| format!("missing solid_native_abi_version in '{}'", path.display()))?;
            let ver = abi_sym();
            if ver != SOLID_NATIVE_ABI_VERSION {
                bail!(
                    "native plugin '{}' uses ABI v{ver}, host requires v{SOLID_NATIVE_ABI_VERSION}",
                    path.display()
                );
            }

            let manifest_sym: libloading::Symbol<'_, ManifestFn> = library
                .get(b"solid_native_manifest\0")
                .with_context(|| format!("missing solid_native_manifest in '{}'", path.display()))?;
            let manifest_buf = manifest_sym();
            let manifest_bytes = manifest_buf.into_vec();
            let manifest: NativePluginManifest = serde_json::from_slice(&manifest_bytes)
                .with_context(|| format!("invalid manifest JSON from '{}'", path.display()))?;

            let init_sym: libloading::Symbol<'_, InitFn> = library
                .get(b"solid_native_init\0")
                .with_context(|| format!("missing solid_native_init in '{}'", path.display()))?;
            let invoke_sym: libloading::Symbol<'_, InvokeFn> = library
                .get(b"solid_native_invoke\0")
                .with_context(|| format!("missing solid_native_invoke in '{}'", path.display()))?;
            let drop_sym: libloading::Symbol<'_, WorkerDropFn> = library
                .get(b"solid_native_worker_drop\0")
                .with_context(|| format!("missing solid_native_worker_drop in '{}'", path.display()))?;
            let shutdown_sym: libloading::Symbol<'_, ShutdownFn> = library
                .get(b"solid_native_shutdown\0")
                .with_context(|| format!("missing solid_native_shutdown in '{}'", path.display()))?;
            let main_thread_fn = library
                .get::<RunMainThreadFn>(b"solid_native_run_main_thread\0")
                .ok()
                .map(|s| *s);
            let cli_fn = library
                .get::<CliFn>(b"solid_native_cli\0")
                .ok()
                .map(|s| *s);

            (
                ver,
                manifest,
                *invoke_sym,
                *drop_sym,
                main_thread_fn,
                cli_fn,
                *shutdown_sym,
                *init_sym,
            )
        };

        let _ = abi_version;
        let wit_interfaces = parse_wit_interfaces(&manifest.wit_source)?;
        for declared in &manifest.interfaces {
            if !wit_interfaces.contains_key(declared) {
                bail!(
                    "native plugin '{}' declares interface '{}' which is absent from its embedded WIT source",
                    manifest.name,
                    declared
                );
            }
        }

        let host_cb_ptr = Box::into_raw(Box::new(HostCallbackBox {
            runtime: self.runtime.clone(),
        }));
        let host_api = SolidHostApiV1 {
            abi_version: SOLID_NATIVE_ABI_VERSION,
            host_ctx: host_cb_ptr as *mut c_void,
            debit_fuel: host_debit_fuel,
            log: host_log,
            get_registered_asset: host_get_registered_asset,
        };

        let mut init_err = SolidOwnedBuf::empty();
        let ctx = unsafe {
            (init_fn)(
                &host_api as *const SolidHostApiV1,
                config_json.as_ptr(),
                config_json.len(),
                &mut init_err as *mut SolidOwnedBuf,
            )
        };
        if ctx.is_null() {
            unsafe {
                let _ = Box::from_raw(host_cb_ptr);
            }
            bail!(
                "solid_native_init failed for '{}': {}",
                manifest.name,
                init_err.into_string_lossy()
            );
        }

        let descriptor = NativePluginDescriptor {
            name: manifest.name.clone(),
            path: path.to_path_buf(),
            sha256_hex,
            file_bytes,
            manifest,
        };
        let plugin = Arc::new(LoadedNativePlugin {
            descriptor: descriptor.clone(),
            wit_interfaces,
            ctx,
            invoke_fn,
            worker_drop_fn,
            run_main_thread_fn,
            cli_fn,
            shutdown_fn,
            host_cb_ptr,
            _library: library,
            _staged_temp: Some(staged),
        });

        self.discovered
            .write()
            .unwrap()
            .insert(descriptor.name.clone(), descriptor);
        self.loaded
            .write()
            .unwrap()
            .insert(plugin.descriptor.name.clone(), plugin.clone());
        Ok(plugin)
    }

    /// Ensures a discovered plugin by name (or CLI command name) is loaded and initialized.
    pub fn ensure_loaded(
        &self,
        name_or_cmd: &str,
        config_json: &str,
    ) -> Result<Arc<LoadedNativePlugin>> {
        if let Some(p) = self.loaded.read().unwrap().get(name_or_cmd).cloned() {
            return Ok(p);
        }
        let found = {
            let map = self.discovered.read().unwrap();
            map.get(name_or_cmd).cloned().or_else(|| {
                map.values()
                    .find(|d| d.manifest.cli_commands.iter().any(|c| c == name_or_cmd))
                    .cloned()
            })
        };
        let Some(desc) = found else {
            bail!("native plugin '{name_or_cmd}' not found");
        };
        if let Some(p) = self.loaded.read().unwrap().get(&desc.name).cloned() {
            return Ok(p);
        }
        self.load_library(&desc.path, config_json)
    }

    /// Loads all discovered plugins whose WIT interfaces are not in `skip_interfaces`.
    pub fn load_all_discovered(
        &self,
        per_plugin_config: &HashMap<String, String>,
        skip_interfaces: &HashSet<String>,
    ) -> Vec<Arc<LoadedNativePlugin>> {
        let descriptors = self.list_discovered();
        let mut out = Vec::new();
        for desc in descriptors {
            let all_skipped = !desc.manifest.interfaces.is_empty()
                && desc
                    .manifest
                    .interfaces
                    .iter()
                    .all(|i| skip_interfaces.contains(i));
            if all_skipped {
                continue;
            }
            let cfg = per_plugin_config
                .get(&desc.name)
                .map(|s| s.as_str())
                .unwrap_or("{}");
            match self.ensure_loaded(&desc.name, cfg) {
                Ok(p) => out.push(p),
                Err(e) => {
                    tracing::warn!(
                        "solid-native: failed to initialize '{}': {e}",
                        desc.path.display()
                    );
                }
            }
        }
        out
    }

    /// Builds a `NativeHostExtension` that dynamically binds all currently loaded plugins onto
    /// a `Supervisor`'s Wasmtime `Linker`.
    pub fn extension(
        &self,
        default_policy: NativePolicy,
        skip_interfaces: HashSet<String>,
    ) -> NativeHostExtension {
        NativeHostExtension {
            runtime: self.runtime.clone(),
            plugins: self.list_loaded(),
            default_policy,
            skip_interfaces,
            next_worker_id: self.next_worker_id.clone(),
        }
    }
}

/// Probes a native plugin descriptor after cryptographic verification has already passed:
/// strictly requires a zero-`dlopen` `<lib>.solid-native.json` sidecar manifest (`RequireManifest`, `SOLID-015`).
fn probe_descriptor(
    path: &Path,
    sha256_hex: String,
    verified_bytes: &[u8],
) -> Result<NativePluginDescriptor> {
    let file_bytes = verified_bytes.len() as u64;

    let sidecar = PathBuf::from(format!("{}.solid-native.json", path.display()));
    if sidecar.is_file() {
        let raw = std::fs::read(&sidecar)?;
        let manifest: NativePluginManifest = serde_json::from_slice(&raw)?;
        if manifest.abi_version == SOLID_NATIVE_ABI_VERSION {
            return Ok(NativePluginDescriptor {
                name: manifest.name.clone(),
                path: path.to_path_buf(),
                sha256_hex,
                file_bytes,
                manifest,
            });
        }
    }

    bail!(
        "refusing to dlopen '{}' during discovery without a valid .solid-native.json sidecar",
        path.display()
    )
}

fn parse_ed25519_key_str(s: &str) -> Result<VerifyingKey> {
    let raw = s.strip_prefix("ed25519:").unwrap_or(s).trim();
    let bytes = hex::decode(raw).context("expected hex-encoded 32-byte Ed25519 verifying key")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("Ed25519 verifying key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&arr).context("invalid Ed25519 verifying key")
}

/// Writes a `<lib>.solid-native.json` sidecar manifest next to `lib_path` so future startup
/// discovery enumerates the plugin instantaneously without calling `dlopen`.
pub fn write_sidecar_manifest(lib_path: &Path, manifest: &NativePluginManifest) -> Result<PathBuf> {
    let sidecar = PathBuf::from(format!("{}.solid-native.json", lib_path.display()));
    std::fs::write(&sidecar, serde_json::to_vec_pretty(manifest)?)?;
    Ok(sidecar)
}

/// Per-worker RAII cleanup guard stored in `WorkerState::extensions`.
/// Guarantees `solid_native_worker_drop` runs on EVERY worker exit path.
struct WorkerNativeCleanupGuard {
    worker_id: u64,
    touched_plugins: Mutex<Vec<Arc<LoadedNativePlugin>>>,
}

impl WorkerNativeCleanupGuard {
    fn new(worker_id: u64) -> Self {
        Self {
            worker_id,
            touched_plugins: Mutex::new(Vec::new()),
        }
    }

    fn record_plugin(&self, plugin: &Arc<LoadedNativePlugin>) {
        let mut list = self.touched_plugins.lock().unwrap();
        if !list.iter().any(|p| Arc::ptr_eq(p, plugin)) {
            list.push(plugin.clone());
        }
    }
}

impl Drop for WorkerNativeCleanupGuard {
    fn drop(&mut self) {
        let plugins = self.touched_plugins.lock().unwrap();
        for p in plugins.iter() {
            p.on_worker_drop(self.worker_id);
        }
    }
}

struct ActiveWorkerRegistration {
    runtime: Arc<HostRuntimeState>,
    worker_id: u64,
}

impl Drop for ActiveWorkerRegistration {
    fn drop(&mut self) {
        self.runtime
            .active_workers
            .write()
            .unwrap()
            .remove(&self.worker_id);
    }
}

/// `HostExtension` that dynamically registers all loaded native DLL plugins onto a Wasmtime `Linker`.
#[derive(Clone)]
pub struct NativeHostExtension {
    runtime: Arc<HostRuntimeState>,
    plugins: Vec<Arc<LoadedNativePlugin>>,
    default_policy: NativePolicy,
    skip_interfaces: HashSet<String>,
    next_worker_id: Arc<AtomicU64>,
}

impl NativeHostExtension {
    fn effective_policy(&self, state: &WorkerState) -> NativePolicy {
        match state.get_extension::<WorkerNativePolicy>() {
            Some(wp) => self.default_policy.intersect(&wp.policy),
            None => self.default_policy.clone(),
        }
    }
}

impl HostExtension for NativeHostExtension {
    fn add_to_linker(&self, linker: &mut Linker<WorkerState>) -> Result<()> {
        let mut bound_interfaces: HashSet<String> = self.skip_interfaces.clone();

        for plugin in &self.plugins {
            for (iface_name, funcs) in &plugin.wit_interfaces {
                if !plugin.descriptor.manifest.interfaces.is_empty()
                    && !plugin
                        .descriptor
                        .manifest
                        .interfaces
                        .iter()
                        .any(|i| i == iface_name)
                {
                    continue;
                }
                if !bound_interfaces.insert(iface_name.clone()) {
                    continue;
                }

                let mut inst = linker.instance(iface_name).map_err(|e| {
                    anyhow!(
                        "failed to register native WIT interface '{}' from '{}': {e}",
                        iface_name, plugin.descriptor.name
                    )
                })?;

                for func_name in funcs {
                    let ext = self.clone();
                    let plugin = plugin.clone();
                    let iface_owned = iface_name.clone();
                    let func_owned = func_name.clone();

                    inst.func_new_async(
                        func_name,
                        move |mut store, func_ty: types::ComponentFunc, params: &[Val], results: &mut [Val]| {
                            let ext = ext.clone();
                            let plugin = plugin.clone();
                            let iface_owned = iface_owned.clone();
                            let func_owned = func_owned.clone();

                            // 1. Enforce per-worker NativePolicy BEFORE lifting guest arguments
                            //    so denied guests cannot trigger unbounded host allocations (`SOLID-005`).
                            let result_types: Vec<Type> = func_ty.results().collect();
                            let policy = ext.effective_policy(store.data());
                            if !policy.is_allowed(&iface_owned) {
                                return Box::new(async move {
                                    if results.len() == 1 {
                                        if let Some(Type::Result(rt)) = result_types.first() {
                                            if matches!(rt.err(), Some(Type::String)) {
                                                results[0] = Val::Result(Err(Some(Box::new(
                                                    Val::String(format!(
                                                        "native interface '{iface_owned}' denied by NativePolicy"
                                                    )),
                                                ))));
                                                return Ok(());
                                            }
                                        }
                                    }
                                    Err(wasmtime::Error::msg(format!(
                                        "native interface '{iface_owned}' denied by NativePolicy"
                                    )))
                                });
                            }

                            // 2. Lift arguments only after NativePolicy permits this interface.
                            let param_types: Vec<Type> =
                                func_ty.params().map(|(_, ty)| ty).collect();
                            let encoded_args_res: Result<Vec<SolidValue>> = params
                                .iter()
                                .enumerate()
                                .map(|(idx, v)| {
                                    let ty = param_types.get(idx);
                                    wasmtime_val_to_solid(v, ty)
                                })
                                .collect();

                            Box::new(async move {
                                // 3. Ensure per-worker cleanup guard & unique worker_id.
                                let worker_id = if let Some(guard) =
                                    store.data().get_extension::<WorkerNativeCleanupGuard>()
                                {
                                    guard.record_plugin(&plugin);
                                    guard.worker_id
                                } else {
                                    let id = ext.next_worker_id.fetch_add(1, Ordering::Relaxed);
                                    let guard = WorkerNativeCleanupGuard::new(id);
                                    guard.record_plugin(&plugin);
                                    store.data_mut().insert_extension(guard);
                                    id
                                };

                                // 4. Unwrap converted input arguments.
                                let args = encoded_args_res
                                    .map_err(|e| wasmtime::Error::msg(e.to_string()))?;

                                // 4. Register active WorkerControl so plugin can debit fuel mid-call.
                                let control = store.data().control.clone();
                                ext.runtime
                                    .active_workers
                                    .write()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(worker_id, ActiveWorkerControl::Metered(control));
                                let _active_guard = ActiveWorkerRegistration {
                                    runtime: ext.runtime.clone(),
                                    worker_id,
                                };

                                // 5. Invoke plugin on Tokio blocking pool so heavy GPU/ML/DB work
                                //    never stalls the async executor.
                                let invoke_res = tokio::task::spawn_blocking(move || {
                                    plugin.invoke_raw(worker_id, &iface_owned, &func_owned, &args)
                                })
                                .await
                                .map_err(|e| {
                                    wasmtime::Error::msg(format!("native plugin join error: {e}"))
                                })?;

                                // 6. Immediately reconcile any fuel debits against Wasmtime Store.
                                apply_pending_fuel(&mut store);
                                if store.data().out_of_fuel {
                                    return Err(wasmtime::Error::from(Trap::OutOfFuel));
                                }

                                let solid_outputs = match invoke_res {
                                    Ok(v) => v,
                                    Err(NativeInvokeError::OutOfFuel) => {
                                        store.data_mut().out_of_fuel = true;
                                        return Err(wasmtime::Error::from(Trap::OutOfFuel));
                                    }
                                    Err(e) => return Err(wasmtime::Error::msg(e.to_string())),
                                };

                                // 7. Lower SolidValues back into Wasmtime `Val`s.
                                if solid_outputs.len() != results.len() {
                                    return Err(wasmtime::Error::msg(format!(
                                        "native plugin returned {} result(s), WIT expects {}",
                                        solid_outputs.len(),
                                        results.len()
                                    )));
                                }
                                for (idx, (sv, rty)) in
                                    solid_outputs.into_iter().zip(result_types.iter()).enumerate()
                                {
                                    results[idx] = solid_to_wasmtime_val(sv, rty)
                                        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
                                }
                                Ok(())
                            })
                        },
                    )
                    .map_err(|e| anyhow!("failed to bind native function '{iface_name}#{func_name}': {e}"))?;
                }
            }
        }
        Ok(())
    }

    fn capture_child_init(
        &self,
        parent: &WorkerState,
    ) -> Option<Arc<dyn Fn(&mut WorkerState) + Send + Sync>> {
        let effective = self.effective_policy(parent);
        Some(Arc::new(move |child: &mut WorkerState| {
            let next = match child.get_extension::<WorkerNativePolicy>() {
                Some(existing) => effective.intersect(&existing.policy),
                None => effective.clone(),
            };
            child.insert_extension(WorkerNativePolicy::new(next));
        }))
    }
}

/// Converts a Wasmtime Component Model `Val` into a `SolidValue` (converting `list<u8>`
/// into raw `SolidValue::Bytes` for fast zero-escape binary transfer).
pub fn wasmtime_val_to_solid(val: &Val, ty: Option<&Type>) -> Result<SolidValue> {
    match val {
        Val::Bool(v) => Ok(SolidValue::Bool(*v)),
        Val::S8(v) => Ok(SolidValue::S8(*v)),
        Val::U8(v) => Ok(SolidValue::U8(*v)),
        Val::S16(v) => Ok(SolidValue::S16(*v)),
        Val::U16(v) => Ok(SolidValue::U16(*v)),
        Val::S32(v) => Ok(SolidValue::S32(*v)),
        Val::U32(v) => Ok(SolidValue::U32(*v)),
        Val::S64(v) => Ok(SolidValue::S64(*v)),
        Val::U64(v) => Ok(SolidValue::U64(*v)),
        Val::Float32(v) => Ok(SolidValue::F32(*v)),
        Val::Float64(v) => Ok(SolidValue::F64(*v)),
        Val::Char(v) => Ok(SolidValue::Char(*v)),
        Val::String(s) => Ok(SolidValue::String(s.clone())),
        Val::List(items) => {
            let elem_ty = match ty {
                Some(Type::List(l)) => Some(l.ty()),
                _ => None,
            };
            if matches!(elem_ty, Some(Type::U8))
                || (!items.is_empty() && items.iter().all(|v| matches!(v, Val::U8(_))))
            {
                let mut bytes = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Val::U8(b) => bytes.push(*b),
                        other => bail!("expected u8 in list<u8>, got {other:?}"),
                    }
                }
                return Ok(SolidValue::Bytes(bytes));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(wasmtime_val_to_solid(item, elem_ty.as_ref())?);
            }
            Ok(SolidValue::List(out))
        }
        Val::Record(fields) => {
            let field_types: HashMap<String, Type> = match ty {
                Some(Type::Record(rec)) => rec
                    .fields()
                    .map(|f| (f.name.to_string(), f.ty))
                    .collect(),
                _ => HashMap::new(),
            };
            let mut out = Vec::with_capacity(fields.len());
            for (name, v) in fields {
                out.push((name.clone(), wasmtime_val_to_solid(v, field_types.get(name))?));
            }
            Ok(SolidValue::Record(out))
        }
        Val::Tuple(items) => {
            let elem_types: Vec<Type> = match ty {
                Some(Type::Tuple(t)) => t.types().collect(),
                _ => Vec::new(),
            };
            let mut out = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                out.push(wasmtime_val_to_solid(item, elem_types.get(i))?);
            }
            Ok(SolidValue::Tuple(out))
        }
        Val::Variant(name, payload) => {
            let payload_ty = match ty {
                Some(Type::Variant(var)) => var
                    .cases()
                    .find(|c| c.name == name.as_str())
                    .and_then(|c| c.ty),
                _ => None,
            };
            let p = match payload {
                Some(v) => Some(Box::new(wasmtime_val_to_solid(v, payload_ty.as_ref())?)),
                None => None,
            };
            Ok(SolidValue::Variant {
                name: name.clone(),
                payload: p,
            })
        }
        Val::Enum(name) => Ok(SolidValue::Enum(name.clone())),
        Val::Option(opt) => {
            let inner_ty = match ty {
                Some(Type::Option(o)) => Some(o.ty()),
                _ => None,
            };
            match opt {
                Some(v) => Ok(SolidValue::Option(Some(Box::new(wasmtime_val_to_solid(
                    v,
                    inner_ty.as_ref(),
                )?)))),
                None => Ok(SolidValue::Option(None)),
            }
        }
        Val::Result(res) => {
            let (ok_ty, err_ty) = match ty {
                Some(Type::Result(r)) => (r.ok(), r.err()),
                _ => (None, None),
            };
            match res {
                Ok(Some(v)) => Ok(SolidValue::Result(Ok(Some(Box::new(
                    wasmtime_val_to_solid(v, ok_ty.as_ref())?,
                ))))),
                Ok(None) => Ok(SolidValue::Result(Ok(None))),
                Err(Some(v)) => Ok(SolidValue::Result(Err(Some(Box::new(
                    wasmtime_val_to_solid(v, err_ty.as_ref())?,
                ))))),
                Err(None) => Ok(SolidValue::Result(Err(None))),
            }
        }
        Val::Flags(names) => Ok(SolidValue::Flags(names.clone())),
        other => bail!("unsupported Wasmtime Component Val for native ABI: {other:?}"),
    }
}

/// Converts a `SolidValue` returned from a native plugin into a Wasmtime Component Model `Val`
/// guided by the expected WIT `Type`.
pub fn solid_to_wasmtime_val(val: SolidValue, ty: &Type) -> Result<Val> {
    match (val, ty) {
        (SolidValue::Bool(v), Type::Bool) => Ok(Val::Bool(v)),
        (SolidValue::S8(v), Type::S8) => Ok(Val::S8(v)),
        (SolidValue::U8(v), Type::U8) => Ok(Val::U8(v)),
        (SolidValue::S16(v), Type::S16) => Ok(Val::S16(v)),
        (SolidValue::U16(v), Type::U16) => Ok(Val::U16(v)),
        (SolidValue::S32(v), Type::S32) => Ok(Val::S32(v)),
        (SolidValue::U32(v), Type::U32) => Ok(Val::U32(v)),
        (SolidValue::S64(v), Type::S64) => Ok(Val::S64(v)),
        (SolidValue::U64(v), Type::U64) => Ok(Val::U64(v)),
        (SolidValue::F32(v), Type::Float32) => Ok(Val::Float32(v)),
        (SolidValue::F64(v), Type::Float64) => Ok(Val::Float64(v)),
        (SolidValue::Char(v), Type::Char) => Ok(Val::Char(v)),
        (SolidValue::String(s), Type::String) => Ok(Val::String(s)),
        (SolidValue::Bytes(bytes), Type::List(list_ty)) => {
            if !matches!(list_ty.ty(), Type::U8) {
                bail!("native plugin returned Bytes for non-u8 list {:?}", list_ty.ty());
            }
            Ok(Val::List(bytes.into_iter().map(Val::U8).collect()))
        }
        (SolidValue::List(items), Type::List(list_ty)) => {
            let elem_ty = list_ty.ty();
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(solid_to_wasmtime_val(item, &elem_ty)?);
            }
            Ok(Val::List(out))
        }
        (SolidValue::Record(fields), Type::Record(rec_ty)) => {
            let mut map: HashMap<String, SolidValue> = fields.into_iter().collect();
            let mut ordered = Vec::new();
            for field in rec_ty.fields() {
                let v = map
                    .remove(field.name)
                    .ok_or_else(|| anyhow!("missing field '{}' in native record", field.name))?;
                ordered.push((
                    field.name.to_string(),
                    solid_to_wasmtime_val(v, &field.ty)?,
                ));
            }
            Ok(Val::Record(ordered))
        }
        (SolidValue::Tuple(items), Type::Tuple(tup_ty)) => {
            let types: Vec<Type> = tup_ty.types().collect();
            if items.len() != types.len() {
                bail!("tuple length mismatch");
            }
            let mut out = Vec::with_capacity(items.len());
            for (v, t) in items.into_iter().zip(types.iter()) {
                out.push(solid_to_wasmtime_val(v, t)?);
            }
            Ok(Val::Tuple(out))
        }
        (SolidValue::Variant { name, payload }, Type::Variant(var_ty)) => {
            let case = var_ty
                .cases()
                .find(|c| c.name == name.as_str())
                .ok_or_else(|| anyhow!("unknown variant case '{name}'"))?;
            let converted = match (payload, case.ty) {
                (Some(v), Some(cty)) => Some(Box::new(solid_to_wasmtime_val(*v, &cty)?)),
                (None, None) => None,
                _ => bail!("variant '{name}' payload presence mismatch"),
            };
            Ok(Val::Variant(name, converted))
        }
        (SolidValue::Enum(name), Type::Enum(_)) => Ok(Val::Enum(name)),
        (SolidValue::Option(opt), Type::Option(opt_ty)) => {
            let inner = opt_ty.ty();
            match opt {
                Some(v) => Ok(Val::Option(Some(Box::new(solid_to_wasmtime_val(*v, &inner)?)))),
                None => Ok(Val::Option(None)),
            }
        }
        (SolidValue::Result(res), Type::Result(res_ty)) => match res {
            Ok(v) => match (v, res_ty.ok()) {
                (Some(sv), Some(ot)) => {
                    Ok(Val::Result(Ok(Some(Box::new(solid_to_wasmtime_val(*sv, &ot)?)))))
                }
                (None, None) => Ok(Val::Result(Ok(None))),
                _ => bail!("result ok payload presence mismatch"),
            },
            Err(v) => match (v, res_ty.err()) {
                (Some(sv), Some(et)) => {
                    Ok(Val::Result(Err(Some(Box::new(solid_to_wasmtime_val(*sv, &et)?)))))
                }
                (None, None) => Ok(Val::Result(Err(None))),
                _ => bail!("result err payload presence mismatch"),
            },
        },
        (SolidValue::Flags(names), Type::Flags(_)) => Ok(Val::Flags(names)),
        (other, expected) => bail!("native value {other:?} does not match WIT type {expected:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_policy_attenuation_works() {
        let parent = NativePolicy::allow(["solid:gpu/compute@0.1.0", "solid:db/store@0.1.0"]);
        let child = NativePolicy::allow(["solid:gpu/compute@0.1.0", "solid:ml/inference@0.1.0"]);
        let eff = parent.intersect(&child);
        assert!(eff.is_allowed("solid:gpu/compute@0.1.0"));
        assert!(!eff.is_allowed("solid:db/store@0.1.0"));
        assert!(!eff.is_allowed("solid:ml/inference@0.1.0"));
        assert_eq!(eff.intersect(&NativePolicy::Deny), NativePolicy::Deny);
    }

    #[test]
    fn parse_wit_extracts_canonical_interfaces() {
        let wit = r#"
            package solid:example@0.1.0;
            interface math {
                add: func(a: u32, b: u32) -> u32;
            }
        "#;
        let map = parse_wit_interfaces(wit).unwrap();
        assert_eq!(
            map.get("solid:example/math@0.1.0"),
            Some(&vec!["add".to_string()])
        );
    }

    #[test]
    fn solid_005_discover_rejects_unsigned_plugin_before_dlopen_and_debit_fuel_fails_closed() {
        use ed25519_dalek::{Signer, SigningKey};

        let dir = std::env::temp_dir().join(format!(
            "solid-native-host-sec-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let ext = native_dylib_extension();
        let fake_lib = dir.join(format!("libsolid_evil.{ext}"));
        std::fs::write(&fake_lib, b"not-a-valid-dylib-but-unsigned").unwrap();

        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();

        // 1. discover_in_dirs under RequireEd25519 MUST reject unsigned library without dlopen.
        let host = NativePluginHost::discover_in_dirs(
            vec![dir.clone()],
            NativeAssetRegistry::new(),
            NativeVerificationPolicy::RequireEd25519(vec![vk]),
        )
        .unwrap();
        assert!(host.list_discovered().is_empty());

        // 2. Even with a valid Ed25519 signature but NO sidecar JSON, discovery must NOT dlopen
        //    under RequireEd25519 (strict policy forbids dlopen fallback during discovery).
        let sig = sk.sign(b"not-a-valid-dylib-but-unsigned");
        std::fs::write(format!("{}.sig", fake_lib.display()), sig.to_bytes()).unwrap();
        let host_no_sidecar = NativePluginHost::discover_in_dirs(
            vec![dir.clone()],
            NativeAssetRegistry::new(),
            NativeVerificationPolicy::RequireEd25519(vec![vk]),
        )
        .unwrap();
        assert!(host_no_sidecar.list_discovered().is_empty());

        // 3. With valid Ed25519 signature AND valid sidecar JSON, discovery succeeds without dlopen!
        let manifest = NativePluginManifest {
            abi_version: SOLID_NATIVE_ABI_VERSION,
            name: "solid-signed-demo".to_string(),
            version: "0.1.0".to_string(),
            kind: "test".to_string(),
            description: "signed".to_string(),
            interfaces: vec![],
            cli_commands: vec![],
            wit_source: String::new(),
            requires_main_thread: false,
        };
        write_sidecar_manifest(&fake_lib, &manifest).unwrap();
        let host_signed = NativePluginHost::discover_in_dirs(
            vec![dir.clone()],
            NativeAssetRegistry::new(),
            NativeVerificationPolicy::RequireEd25519(vec![vk]),
        )
        .unwrap();
        assert_eq!(host_signed.list_discovered().len(), 1);

        // 4. Tampering the library invalidates verify_strict and discovery rejects it.
        std::fs::write(&fake_lib, b"tampered-dylib-bytes").unwrap();
        let host_tampered = NativePluginHost::discover_in_dirs(
            vec![dir.clone()],
            NativeAssetRegistry::new(),
            NativeVerificationPolicy::RequireEd25519(vec![vk]),
        )
        .unwrap();
        assert!(host_tampered.list_discovered().is_empty());

        // 5. host_debit_fuel MUST fail closed (SOLID_ERR_TRAP) on unknown worker_id.
        let runtime = Arc::new(HostRuntimeState {
            active_workers: RwLock::new(HashMap::new()),
            assets: NativeAssetRegistry::new(),
        });
        let cb_box = Box::new(HostCallbackBox { runtime });
        let rc = host_debit_fuel(
            &*cb_box as *const HostCallbackBox as *mut c_void,
            999_999,
            100,
        );
        assert_eq!(rc, SOLID_ERR_TRAP);

        // 6. NativePluginHost::discover_default skips unsigned .so/.dylib without dlopen (`SOLID-015`).
        std::env::set_var("SOLID_NATIVE_PLUGIN_DIR", &dir);
        let unsigned_lib = dir.join(format!("libsolid_unsigned_test.{ext}"));
        std::fs::write(&unsigned_lib, b"not-a-valid-dylib").unwrap();
        let default_host = NativePluginHost::discover_default(NativeAssetRegistry::new()).unwrap();
        assert!(
            default_host
                .list_discovered()
                .iter()
                .all(|d| d.path != unsigned_lib),
            "discover_default must skip unsigned plugins without dlopen"
        );
        std::env::remove_var("SOLID_NATIVE_PLUGIN_DIR");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
