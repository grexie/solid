//! Supervisor-level `.solid` file loader, inspector, and permission-controlled executor.
//!
//! Enables both Rust supervisors and Wasm supervisor components (`solid:supervisor/loader@0.1.0`)
//! to:
//! 1. Load a `.solid` artifact or portable multi-VFS `.solid` bundle from their filesystem
//!    (host filesystem or virtual `MountTable`),
//! 2. Inspect its exported entrypoints, `solid.toml` manifest, embedded VFS mounts, and signature,
//! 3. Execute it under attenuated permissions with explicit control over whether (and which)
//!    embedded VFS mounts declared in `solid.toml` are exposed to the entrypoint.

use crate::envelope::SolidArtifact;
use crate::manifest::SolidManifest;
use crate::packer::{
    is_solid_bundle, load_solid_bundle_bytes, resolve_confined_path, PackedBundle,
    SIG_FLAG_ED25519, SIG_FLAG_MLDSA65,
};
use anyhow::{bail, Context, Result};
use ed25519_dalek::VerifyingKey;
use solid_core::{
    consume_host_fuel, refund_host_fuel, ExecutionReport, FsPolicy, HostExtension, MountEntry,
    MountTable, NetPolicy, OpenFlags, Supervisor, WorkerHandle, WorkerSpec, WorkerState,
};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use wasmparser::{Parser, Payload};
use wasmtime::component::{ComponentType, Lift, Linker, Lower};

/// Maximum single `.solid` artifact/bundle size allowed when loading via `LoadedSolid`.
pub const MAX_SOLID_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of `.solid` handles retained concurrently per worker in `WorkerLoadedRegistry`.
pub const MAX_WORKER_LOADED_HANDLES: usize = 16;
/// Maximum cumulative bytes retained across all handles in `WorkerLoadedRegistry` (64 MiB).
pub const MAX_WORKER_LOADED_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Metadata describing an embedded virtual filesystem mount inside a `.solid` bundle.
#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct VfsMountInfo {
    pub target: String,
    pub readonly: bool,
    #[component(name = "file-count")]
    pub file_count: u32,
    pub files: Vec<String>,
}

/// Complete inspection summary of a loaded `.solid` component or multi-VFS bundle.
#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct SolidInspection {
    pub name: String,
    #[component(name = "is-bundle")]
    pub is_bundle: bool,
    pub entrypoints: Vec<String>,
    pub modules: Vec<String>,
    #[component(name = "manifest-toml")]
    pub manifest_toml: Option<String>,
    #[component(name = "vfs-mounts")]
    pub vfs_mounts: Vec<VfsMountInfo>,
    pub signed: bool,
}

/// Controls whether embedded VFS mounts inside a `.solid` bundle are exposed to its entrypoint.
#[derive(Debug, Clone, Default)]
pub enum EmbeddedVfsExposure {
    /// Do NOT expose any VFS mounts contained in the `.solid` bundle.
    #[default]
    None,
    /// Expose ALL VFS mounts declared in the bundle's `solid.toml`.
    All,
    /// Selectively expose ONLY the specified virtual target prefixes (e.g. `["/public"]`).
    OnlyTargets(Vec<String>),
}

/// Permission & resource options when a supervisor executes a `LoadedSolid`.
#[derive(Clone)]
pub struct ExecuteSolidOptions {
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub net_policy: NetPolicy,
    pub expose_embedded_vfs: EmbeddedVfsExposure,
    pub extra_mounts: Vec<MountEntry>,
    pub expose_child_modules: bool,
    pub fuel: Option<u64>,
    pub timeout: Option<Duration>,
    pub max_memory_bytes: Option<usize>,
    pub capture_stdio: bool,
    /// Optional pinned trusted Ed25519 key used to verify signed `.solid` bundles/artifacts.
    pub trusted_verifying_key: Option<VerifyingKey>,
    /// Optional pinned trusted NIST FIPS 204 ML-DSA-65 verifying key bytes (`PQ-006`).
    pub trusted_pq_verifying_key: Option<Vec<u8>>,
    /// Explicitly allow verifying a signed bundle against its own self-declared `[signing].public_key`.
    /// Defaults to `false` (fail-closed unless `trusted_verifying_key` is pinned or bundle is unsigned).
    pub allow_self_signed: bool,
    /// When `true`, unsigned `.solid` bundles/artifacts are rejected fail-closed (`SOLID-017`).
    pub require_signature: bool,
}

impl Default for ExecuteSolidOptions {
    fn default() -> Self {
        Self {
            args: Vec::new(),
            env: Vec::new(),
            net_policy: NetPolicy::Deny,
            expose_embedded_vfs: EmbeddedVfsExposure::None,
            extra_mounts: Vec::new(),
            expose_child_modules: true,
            fuel: None,
            timeout: None,
            max_memory_bytes: None,
            capture_stdio: false,
            trusted_verifying_key: None,
            trusted_pq_verifying_key: None,
            allow_self_signed: false,
            require_signature: false,
        }
    }
}

/// A `.solid` file (either a single-component envelope or a multi-VFS bundle) loaded into memory
/// by a supervisor for inspection and controlled execution.
#[derive(Debug, Clone)]
pub enum LoadedSolid {
    Single(SolidArtifact),
    Bundle(PackedBundle),
}

impl LoadedSolid {
    /// Loads a `.solid` file from the host filesystem (strictly capped at 64 MiB).
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let file = std::fs::File::open(p)
            .with_context(|| format!("failed to open '{}'", p.display()))?;
        let mut bytes = Vec::new();
        file.take((MAX_SOLID_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .with_context(|| format!("failed to read '{}'", p.display()))?;
        if bytes.len() > MAX_SOLID_FILE_BYTES {
            bail!(
                "solid artifact '{}' exceeds maximum load size ({MAX_SOLID_FILE_BYTES} bytes)",
                p.display()
            );
        }
        Self::from_bytes(&bytes)
    }

    /// Approximate in-memory size of this loaded `.solid` artifact or bundle.
    pub fn estimated_bytes(&self) -> usize {
        match self {
            Self::Single(art) => {
                art.component_bytes.len()
                    + art.cwasm_bytes.as_ref().map(|b| b.len()).unwrap_or(0)
                    + art.runtime_stub_bytes.as_ref().map(|b| b.len()).unwrap_or(0)
            }
            Self::Bundle(b) => {
                let mods: usize = b.modules.values().map(|v| v.len()).sum();
                let mounts: usize = b
                    .mounts
                    .iter()
                    .flat_map(|m| m.files.values())
                    .map(|v| v.len())
                    .sum();
                let rts: usize = b.runtimes.values().map(|v| v.len()).sum();
                b.manifest_raw.len()
                    .saturating_add(mods)
                    .saturating_add(mounts)
                    .saturating_add(rts)
            }
        }
    }

    /// Number of WebAssembly modules contained in this artifact/bundle.
    pub fn module_count(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Bundle(b) => b.modules.len().max(1),
        }
    }

    /// Loads a `.solid` file from a supervisor's virtual `MountTable` filesystem.
    pub async fn from_vfs(mount_table: &MountTable, virtual_path: &str) -> Result<Self> {
        let (entry, rel) = mount_table
            .resolve(virtual_path)
            .map_err(|e| anyhow::anyhow!("vfs resolve failed for '{virtual_path}': {e}"))?;
        let handle = entry
            .fs
            .open(&rel, OpenFlags::read_only())
            .await
            .map_err(|e| anyhow::anyhow!("vfs open failed for '{virtual_path}': {e}"))?;

        const MAX_VFS_SOLID_BYTES: usize = 64 * 1024 * 1024;
        let mut bytes = Vec::new();
        let mut offset = 0u64;
        loop {
            let chunk = entry
                .fs
                .read(handle, offset, 64 * 1024)
                .await
                .map_err(|e| anyhow::anyhow!("vfs read failed for '{virtual_path}': {e}"))?;
            if chunk.is_empty() {
                break;
            }
            if bytes.len().saturating_add(chunk.len()) > MAX_VFS_SOLID_BYTES {
                let _ = entry.fs.close(handle).await;
                anyhow::bail!(
                    "solid artifact '{virtual_path}' exceeds maximum VFS load size ({MAX_VFS_SOLID_BYTES} bytes)"
                );
            }
            offset += chunk.len() as u64;
            bytes.extend_from_slice(&chunk);
        }
        let _ = entry.fs.close(handle).await;
        Self::from_bytes(&bytes)
    }

    /// Parses either a single-component `.solid` envelope or a multi-VFS `.solid` bundle.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if is_solid_bundle(bytes) {
            let bundle = load_solid_bundle_bytes(bytes)?
                .ok_or_else(|| anyhow::anyhow!("corrupt .solid bundle"))?;
            return Ok(Self::Bundle(bundle));
        }
        if SolidArtifact::is_solid_envelope(bytes) {
            let art = SolidArtifact::from_bytes(bytes)?;
            return Ok(Self::Single(art));
        }
        bail!("file is neither a .solid artifact envelope nor a .solid bundle")
    }

    /// Returns the parsed `solid.toml` manifest if this is a `.solid` bundle.
    pub fn manifest(&self) -> Option<&SolidManifest> {
        match self {
            Self::Single(_) => None,
            Self::Bundle(b) => Some(&b.manifest),
        }
    }

    /// Verifies the Ed25519 signature against a pinned trusted `verifying_key`.
    /// Fails closed on signed bundles/artifacts when `verifying_key` is `None`.
    pub fn verify(&self, verifying_key: Option<&VerifyingKey>) -> Result<()> {
        self.verify_policy(verifying_key, false, verifying_key.is_none())
    }

    /// Strict fail-closed verification requiring a valid strict Ed25519 signature from
    /// `verifying_key` (rejects unsigned bundles/artifacts, `SOLID-017` / `PQ-006`).
    pub fn verify_required(&self, verifying_key: &VerifyingKey) -> Result<()> {
        self.verify_policy(Some(verifying_key), false, false)
    }

    /// Verifies the Ed25519 signature with explicit self-signed policy control.
    pub fn verify_with_options(
        &self,
        verifying_key: Option<&VerifyingKey>,
        allow_self_signed: bool,
    ) -> Result<()> {
        self.verify_policy(verifying_key, allow_self_signed, verifying_key.is_none())
    }

    /// Full fail-closed Ed25519 + ML-DSA-65 verification policy (`SOLID-017` / `PQ-006` / `SOLID-014`).
    pub fn verify_policy(
        &self,
        verifying_key: Option<&VerifyingKey>,
        allow_self_signed: bool,
        allow_unsigned: bool,
    ) -> Result<()> {
        self.verify_policy_with_pq(verifying_key, None, allow_self_signed, allow_unsigned)
    }

    /// Full fail-closed verification policy inspecting both Ed25519 and ML-DSA-65 keys/signatures (`SOLID-014`).
    pub fn verify_policy_with_pq(
        &self,
        verifying_key: Option<&VerifyingKey>,
        pq_verifying_key: Option<&[u8]>,
        allow_self_signed: bool,
        allow_unsigned: bool,
    ) -> Result<()> {
        match self {
            Self::Single(art) => {
                if let Some(vk) = verifying_key {
                    art.verify_signature(vk)?;
                }
                if let Some(pq_pk) = pq_verifying_key {
                    art.verify_mldsa65_signature(pq_pk)?;
                }
                let has_ed = art.signature.is_some();
                let has_pq = art.metadata.pq_signature.is_some();
                if verifying_key.is_none() && has_ed {
                    if pq_verifying_key.is_none() || allow_self_signed {
                        if !allow_self_signed {
                            bail!(
                                "signed .solid artifact '{}' requires a pinned trusted verifying key",
                                art.metadata.name
                            );
                        }
                        art.verify_payload_hashes()?;
                    }
                }
                if pq_verifying_key.is_none() && has_pq {
                    if verifying_key.is_none() {
                        bail!(
                            "ML-DSA-65 signed .solid artifact '{}' requires a pinned trusted PQ verifying key",
                            art.metadata.name
                        );
                    }
                }
                if !has_ed && !has_pq {
                    if verifying_key.is_some() || pq_verifying_key.is_some() {
                        bail!(
                            "unsigned .solid artifact '{}' rejected when trusted verifying key was specified",
                            art.metadata.name
                        );
                    }
                    if !allow_unsigned {
                        bail!(
                            "unsigned .solid artifact '{}' rejected by strict verification policy (allow_unsigned = false)",
                            art.metadata.name
                        );
                    }
                }
                Ok(())
            }
            Self::Bundle(bundle) => {
                bundle.verify_policy_with_pq(
                    verifying_key,
                    pq_verifying_key,
                    allow_self_signed,
                    allow_unsigned,
                )
            }
        }
    }

    /// Verifies the NIST FIPS 204 ML-DSA-65 post-quantum signature against `pq_public_key` (`PQ-006`).
    pub fn verify_mldsa65(&self, pq_public_key: &[u8]) -> Result<()> {
        match self {
            Self::Single(art) => art.verify_mldsa65_signature(pq_public_key),
            Self::Bundle(bundle) => bundle.verify_mldsa65(pq_public_key),
        }
    }

    /// Lists all `.solid` module names contained in this bundle (or `[name]` for a single artifact).
    pub fn module_names(&self) -> Vec<String> {
        match self {
            Self::Single(art) => vec![art.metadata.name.clone()],
            Self::Bundle(b) => b.modules.keys().cloned().collect(),
        }
    }

    /// Extracts and parses any bundled `.solid` sub-module by name as a `LoadedSolid`
    /// (supports nested multi-VFS `.solid` bundles as well as single-component `.solid` files!).
    pub fn sub_module(&self, name: &str) -> Result<LoadedSolid> {
        match self {
            Self::Single(art) if art.metadata.name == name => Ok(Self::Single(art.clone())),
            Self::Single(_) => bail!("module '{name}' not found in single .solid artifact"),
            Self::Bundle(b) => {
                let raw = b
                    .modules
                    .get(name)
                    .ok_or_else(|| anyhow::anyhow!("module '{name}' not found in .solid bundle"))?;
                Self::from_bytes(raw)
            }
        }
    }

    /// Inspects entrypoints, `solid.toml` manifest, embedded VFS mounts, and signature metadata.
    pub fn inspect(&self) -> Result<SolidInspection> {
        match self {
            Self::Single(art) => {
                let entrypoints = list_component_exports(&art.component_bytes);
                Ok(SolidInspection {
                    name: art.metadata.name.clone(),
                    is_bundle: false,
                    entrypoints,
                    modules: vec![art.metadata.name.clone()],
                    manifest_toml: None,
                    vfs_mounts: Vec::new(),
                    signed: art.signature.is_some() || art.metadata.pq_signature.is_some(),
                })
            }
            Self::Bundle(bundle) => {
                let entry_art = bundle.entry_artifact()?;
                let entrypoints = list_component_exports(&entry_art.component_bytes);
                let modules = bundle.modules.keys().cloned().collect();
                let vfs_mounts = bundle
                    .mounts
                    .iter()
                    .map(|m| VfsMountInfo {
                        target: m.target.clone(),
                        readonly: m.readonly,
                        file_count: m.files.len() as u32,
                        files: m.files.keys().cloned().collect(),
                    })
                    .collect();
                Ok(SolidInspection {
                    name: bundle.manifest.app.name.clone(),
                    is_bundle: true,
                    entrypoints,
                    modules,
                    manifest_toml: Some(bundle.manifest_raw.clone()),
                    vfs_mounts,
                    signed: (bundle.footer.sig_flags & (SIG_FLAG_ED25519 | SIG_FLAG_MLDSA65)) != 0,
                })
            }
        }
    }

    /// Spawns this loaded `.solid` artifact/bundle onto an isolated child of `supervisor`
    /// with explicit permission, signature verification, and VFS-exposure controls
    /// (strictly subject to `supervisor.ceiling()` privilege attenuation and isolated so
    /// untrusted bundles cannot overwrite parent modules).
    pub fn spawn_on(
        &self,
        supervisor: &Supervisor,
        opts: ExecuteSolidOptions,
    ) -> Result<WorkerHandle> {
        self.spawn_on_with_state_init(supervisor, opts, None)
    }

    /// Same as [`Self::spawn_on`], with an optional state initializer (used by
    /// `SolidLoaderExtension` to propagate parent `WorkerCryptoPolicy` and other inheritable
    /// policies into the spawned child worker).
    pub fn spawn_on_with_state_init(
        &self,
        supervisor: &Supervisor,
        opts: ExecuteSolidOptions,
        state_init: Option<Arc<dyn Fn(&mut WorkerState) + Send + Sync>>,
    ) -> Result<WorkerHandle> {
        let allow_unsigned = !opts.require_signature
            && opts.trusted_verifying_key.is_none()
            && opts.trusted_pq_verifying_key.is_none();
        self.verify_policy_with_pq(
            opts.trusted_verifying_key.as_ref(),
            opts.trusted_pq_verifying_key.as_deref(),
            opts.allow_self_signed,
            allow_unsigned,
        )?;

        // Always spawn on an isolated child supervisor so bundled sub-modules cannot pollute
        // or overwrite the parent supervisor's module registry.
        let child_sup = supervisor.isolated_child();

        let (name, entry_bytes, mut mounts) = match self {
            Self::Single(art) => (
                art.metadata.name.clone(),
                art.component_bytes.clone(),
                Vec::new(),
            ),
            Self::Bundle(bundle) => {
                if opts.expose_child_modules {
                    for (mod_name, raw) in &bundle.modules {
                        let comp_bytes = if SolidArtifact::is_solid_envelope(raw) {
                            SolidArtifact::from_bytes(raw)?.component_bytes
                        } else {
                            SolidArtifact::build_from_bytes(raw, mod_name, None, None)?
                                .component_bytes
                        };
                        child_sup.register_module_bytes(mod_name, &comp_bytes)?;
                    }
                }

                let exposed_mounts = match &opts.expose_embedded_vfs {
                    EmbeddedVfsExposure::None => Vec::new(),
                    EmbeddedVfsExposure::All => bundle.build_mount_entries(),
                    EmbeddedVfsExposure::OnlyTargets(allowed_targets) => {
                        let normalized: Vec<String> = allowed_targets
                            .iter()
                            .map(|t| solid_core::vfs::normalize_mount_path(t))
                            .collect();
                        bundle
                            .build_mount_entries()
                            .into_iter()
                            .filter(|m| normalized.iter().any(|t| t == &m.target))
                            .collect()
                    }
                };

                let entry_art = bundle.entry_artifact()?;
                (
                    bundle.manifest.app.name.clone(),
                    entry_art.component_bytes,
                    exposed_mounts,
                )
            }
        };

        mounts.extend(opts.extra_mounts);

        let fs_policy = if mounts.is_empty() {
            FsPolicy::Deny
        } else {
            FsPolicy::MountTable(mounts)
        };

        let mut guest_args = vec![name];
        guest_args.extend(opts.args);

        let mut spec = WorkerSpec::from_bytes(entry_bytes)
            .with_args(guest_args)
            .with_env(opts.env)
            .with_fs_policy(fs_policy)
            .with_net_policy(opts.net_policy)
            .with_capture_stdio(opts.capture_stdio);

        if let Some(f) = opts.fuel {
            spec = spec.with_fuel(f);
        }
        if let Some(t) = opts.timeout {
            spec = spec.with_timeout(t);
        }
        if let Some(m) = opts.max_memory_bytes {
            spec = spec.with_max_memory_bytes(m);
        }
        if let Some(init) = state_init {
            spec.init_state = Some(init);
        }

        Ok(child_sup.spawn(spec)?)
    }

    /// Runs this loaded `.solid` artifact/bundle to completion on `supervisor`.
    pub async fn run_on(
        &self,
        supervisor: &Supervisor,
        opts: ExecuteSolidOptions,
    ) -> Result<ExecutionReport> {
        let handle = self.spawn_on(supervisor, opts)?;
        Ok(handle.wait().await)
    }
}

fn list_component_exports(component_bytes: &[u8]) -> Vec<String> {
    let mut exports = Vec::new();
    for payload in Parser::new(0).parse_all(component_bytes) {
        if let Ok(Payload::ComponentExportSection(reader)) = payload {
            for exp in reader.into_iter().flatten() {
                exports.push(exp.name.0.to_string());
            }
        }
    }
    exports
}

/// WIT record matching `solid:supervisor/loader.execute-solid-options`.
#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WitExecuteSolidOptions {
    pub args: Vec<String>,
    pub fuel: Option<u64>,
    #[component(name = "timeout-ms")]
    pub timeout_ms: Option<u64>,
    #[component(name = "max-memory-bytes")]
    pub max_memory_bytes: Option<u64>,
    #[component(name = "allow-network")]
    pub allow_network: bool,
    #[component(name = "expose-embedded-vfs")]
    pub expose_embedded_vfs: bool,
    #[component(name = "expose-vfs-targets")]
    pub expose_vfs_targets: Option<Vec<String>>,
}

/// Per-worker handle registry stored inside `WorkerState` so workers can NEVER access or
/// execute `.solid` handles loaded by another sibling/parent worker, strictly bounded in both
/// handle count and cumulative byte footprint.
#[derive(Default)]
struct WorkerLoadedRegistry {
    next_id: u64,
    total_bytes: usize,
    items: HashMap<u64, LoadedSolid>,
}

impl WorkerLoadedRegistry {
    fn insert(&mut self, solid: LoadedSolid) -> Result<u64> {
        if self.items.len() >= MAX_WORKER_LOADED_HANDLES {
            bail!(
                "loaded solid handle limit ({MAX_WORKER_LOADED_HANDLES}) reached for this worker"
            );
        }
        let sz = solid.estimated_bytes();
        let new_total = self.total_bytes.saturating_add(sz);
        if new_total > MAX_WORKER_LOADED_TOTAL_BYTES {
            bail!(
                "loaded solid cumulative byte limit ({MAX_WORKER_LOADED_TOTAL_BYTES} bytes) exceeded"
            );
        }
        self.next_id += 1;
        let id = self.next_id;
        self.total_bytes = new_total;
        self.items.insert(id, solid);
        Ok(id)
    }

    fn get(&self, id: u64) -> Option<&LoadedSolid> {
        self.items.get(&id)
    }
}

/// `HostExtension` wiring `solid:supervisor/loader@0.1.0` so Wasm supervisor components can
/// load `.solid` files from their own filesystem (VFS or confined host dir), inspect
/// entrypoints/manifest/VFS, and execute them with attenuated permissions, optional
/// embedded VFS exposure, and fail-closed signature verification (`SOLID-017` / `PQ-006`)!
#[derive(Clone, Default)]
pub struct SolidLoaderExtension {
    /// Optional pinned trusted Ed25519 verifying key required on `execute-solid`.
    pub trusted_verifying_key: Option<VerifyingKey>,
    /// Optional pinned trusted ML-DSA-65 post-quantum verifying key required on `execute-solid`.
    pub trusted_pq_verifying_key: Option<Vec<u8>>,
    /// When `true` (or whenever a trusted key is pinned), unsigned `.solid` artifacts/bundles
    /// are rejected fail-closed (`SOLID-017`).
    pub require_signature: bool,
    /// Explicitly allow self-signed `.solid` verification when no pinned key is configured.
    pub allow_self_signed: bool,
}

impl SolidLoaderExtension {
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures a pinned trusted Ed25519 verifying key and enables `require_signature = true`
    /// so `execute-solid` enforces fail-closed `verify_required` (`SOLID-017` / `PQ-006`).
    pub fn with_trusted_key(mut self, verifying_key: VerifyingKey) -> Self {
        self.trusted_verifying_key = Some(verifying_key);
        self.require_signature = true;
        self
    }

    /// Configures a pinned trusted ML-DSA-65 post-quantum verifying key and enables
    /// `require_signature = true` (`PQ-006`).
    pub fn with_trusted_pq_key(mut self, pq_public_key: Vec<u8>) -> Self {
        self.trusted_pq_verifying_key = Some(pq_public_key);
        self.require_signature = true;
        self
    }

    /// Enforces or relaxes mandatory signature verification on `execute-solid` (`SOLID-017`).
    pub fn require_signed(mut self, require: bool) -> Self {
        self.require_signature = require;
        self
    }
}

impl HostExtension for SolidLoaderExtension {
    fn add_to_linker(&self, linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
        let mut inst = linker.instance("solid:supervisor/loader@0.1.0")?;

        // load-solid(path: string) -> result<u64, string>
        inst.func_wrap_async("load-solid", move |mut store, (path,): (String,)| {
            Box::new(async move {
                consume_host_fuel(&mut store, 5_000)?;
                let loaded = if let Some(mt) = store.data().mount_table.clone() {
                    LoadedSolid::from_vfs(&mt, &path).await
                } else {
                    // Check BOTH the worker's own FsPolicy AND the supervisor ceiling!
                    let ceiling_allows = store
                        .data()
                        .supervisor
                        .as_ref()
                        .map(|s| s.ceiling().allow_host_fs)
                        .unwrap_or(false);
                    let host_root = match &store.data().fs_policy {
                        FsPolicy::InheritHost { host_path, .. } if ceiling_allows => {
                            Some(host_path.clone())
                        }
                        _ => None,
                    };
                    let Some(root) = host_root else {
                        return Ok((Err(
                            "worker has no filesystem access to load .solid file".to_string()
                        ),));
                    };
                    resolve_confined_path(&root, &path).and_then(LoadedSolid::from_path)
                };

                match loaded {
                    Ok(solid) => {
                        let kib = solid.estimated_bytes().div_ceil(1024) as u64;
                        consume_host_fuel(&mut store, kib.saturating_mul(50))?;
                        let state = store.data_mut();
                        if state.get_extension::<WorkerLoadedRegistry>().is_none() {
                            state.insert_extension(WorkerLoadedRegistry::default());
                        }
                        match state
                            .get_extension_mut::<WorkerLoadedRegistry>()
                            .unwrap()
                            .insert(solid)
                        {
                            Ok(id) => Ok((Ok(id),)),
                            Err(e) => Ok((Err(e.to_string()),)),
                        }
                    }
                    Err(e) => Ok((Err(e.to_string()),)),
                }
            })
        })?;

        // inspect-solid(solid-id: u64) -> result<solid-inspection, string>
        inst.func_wrap(
            "inspect-solid",
            move |mut store, (solid_id,): (u64,)| -> wasmtime::Result<(Result<SolidInspection, String>,)> {
                consume_host_fuel(&mut store, 2_000)?;
                let Some(reg) = store.data().get_extension::<WorkerLoadedRegistry>() else {
                    return Ok((Err(format!("loaded solid handle {solid_id} not found")),));
                };
                let Some(solid) = reg.get(solid_id) else {
                    return Ok((Err(format!("loaded solid handle {solid_id} not found")),));
                };
                Ok((solid.inspect().map_err(|e| e.to_string()),))
            },
        )?;

        // execute-solid(solid-id: u64, opts: execute-solid-options) -> result<u64, string>
        let ext_trusted_vk = self.trusted_verifying_key;
        let ext_trusted_pq_pk = self.trusted_pq_verifying_key.clone();
        let ext_require_sig = self.require_signature;
        let ext_allow_self_signed = self.allow_self_signed;
        inst.func_wrap_async(
            "execute-solid",
            move |mut store, (solid_id, wit_opts): (u64, WitExecuteSolidOptions)| {
                let ext_trusted_pq_pk = ext_trusted_pq_pk.clone();
                Box::new(async move {
                    let Some(sup) = store.data().supervisor.clone() else {
                        return Ok((Err("supervisor context unavailable".to_string()),));
                    };
                    if let Err(e) = sup.check_spawn_limits() {
                        return Ok((Err(e.to_string()),));
                    }
                    let Some(solid) = store
                        .data()
                        .get_extension::<WorkerLoadedRegistry>()
                        .and_then(|r| r.get(solid_id))
                        .cloned()
                    else {
                        return Ok((Err(format!("loaded solid handle {solid_id} not found")),));
                    };

                    // Charge host fuel proportional to module count and total bytes BEFORE compiling.
                    let mod_count = solid.module_count() as u64;
                    let kib = solid.estimated_bytes().div_ceil(1024) as u64;
                    let compile_fuel = 10_000u64
                        .saturating_add(mod_count.saturating_mul(5_000))
                        .saturating_add(kib.saturating_mul(200));
                    consume_host_fuel(&mut store, compile_fuel)?;

                    // Capture inheritable parent extension policies (e.g. WorkerCryptoPolicy).
                    let probe_spec =
                        sup.propagate_parent_state(store.data(), WorkerSpec::from_bytes(vec![]));
                    let parent_state_init = probe_spec.init_state;

                    let expose_embedded_vfs = if let Some(targets) = wit_opts.expose_vfs_targets {
                        EmbeddedVfsExposure::OnlyTargets(targets)
                    } else if wit_opts.expose_embedded_vfs {
                        EmbeddedVfsExposure::All
                    } else {
                        EmbeddedVfsExposure::None
                    };

                    let net_policy = if wit_opts.allow_network {
                        if !matches!(store.data().http_hooks.policy, NetPolicy::InheritRaw)
                            || !sup.ceiling().allow_raw_net
                        {
                            return Ok((Err(
                                "cannot grant allow-network: parent worker does not hold NetPolicy::InheritRaw"
                                    .to_string(),
                            ),));
                        }
                        NetPolicy::InheritRaw
                    } else {
                        NetPolicy::Deny
                    };

                    // Enforce monotonic budget attenuation and debit child fuel upfront from parent (`SOLID-009`).
                    let min_opt_u64 = |a: Option<u64>, b: Option<u64>| match (a, b) {
                        (Some(x), Some(y)) => Some(x.min(y)),
                        (x, y) => x.or(y),
                    };
                    let min_opt_usize = |a: Option<usize>, b: Option<usize>| match (a, b) {
                        (Some(x), Some(y)) => Some(x.min(y)),
                        (x, y) => x.or(y),
                    };
                    let min_opt_dur = |a: Option<Duration>, b: Option<Duration>| match (a, b) {
                        (Some(x), Some(y)) => Some(x.min(y)),
                        (x, y) => x.or(y),
                    };

                    let child_fuel = if sup.engine().metering().fuel.is_some() {
                        let parent_rem = store.get_fuel().unwrap_or(0);
                        let policy_cap =
                            min_opt_u64(sup.ceiling().max_fuel, sup.engine().metering().fuel);
                        let eff_fuel = match (wit_opts.fuel, policy_cap) {
                            (Some(req), Some(cap)) => {
                                let clamped = req.min(cap);
                                if clamped > parent_rem {
                                    return Ok((Err(format!(
                                        "insufficient parent fuel ({parent_rem}) to grant child {clamped} fuel"
                                    )),));
                                }
                                Some(clamped)
                            }
                            (Some(req), None) => {
                                if req > parent_rem {
                                    return Ok((Err(format!(
                                        "insufficient parent fuel ({parent_rem}) to grant child {req} fuel"
                                    )),));
                                }
                                Some(req)
                            }
                            (None, Some(cap)) => {
                                let grant = cap.min(parent_rem / 2);
                                if grant == 0 {
                                    return Ok((Err(
                                        "insufficient parent fuel to execute solid".to_string(),
                                    ),));
                                }
                                Some(grant)
                            }
                            (None, None) => None,
                        };
                        if let Some(cf) = eff_fuel {
                            if consume_host_fuel(&mut store, cf).is_err() {
                                return Ok((Err(
                                    "insufficient parent fuel to execute solid".to_string(),
                                ),));
                            }
                        }
                        eff_fuel
                    } else {
                        wit_opts.fuel
                    };

                    let eff_mem = {
                        let mem_cap = min_opt_usize(
                            min_opt_usize(
                                sup.ceiling().max_memory_bytes,
                                sup.engine().metering().max_memory_bytes,
                            ),
                            store.data().limiter.max_memory_bytes,
                        );
                        match (
                            wit_opts
                                .max_memory_bytes
                                .map(|b| usize::try_from(b).unwrap_or(usize::MAX)),
                            mem_cap,
                        ) {
                            (Some(req), Some(cap)) => Some(req.min(cap)),
                            (None, Some(cap)) => Some(cap),
                            (Some(req), None) => Some(req),
                            (None, None) => None,
                        }
                    };

                    let eff_timeout = if sup.engine().metering().epoch_interval.is_some() {
                        let parent_rem_timeout = store.data().remaining_timeout(&sup);
                        let timeout_cap =
                            min_opt_dur(sup.ceiling().max_timeout, parent_rem_timeout);
                        match (wit_opts.timeout_ms.map(Duration::from_millis), timeout_cap) {
                            (Some(req), Some(cap)) => Some(req.min(cap)),
                            (None, Some(cap)) => Some(cap),
                            (Some(req), None) => Some(req),
                            (None, None) => None,
                        }
                    } else {
                        wit_opts.timeout_ms.map(Duration::from_millis)
                    };

                    let opts = ExecuteSolidOptions {
                        args: wit_opts.args,
                        env: Vec::new(),
                        net_policy,
                        expose_embedded_vfs,
                        extra_mounts: Vec::new(),
                        expose_child_modules: true,
                        fuel: child_fuel,
                        timeout: eff_timeout,
                        max_memory_bytes: eff_mem,
                        capture_stdio: false,
                        trusted_verifying_key: ext_trusted_vk,
                        trusted_pq_verifying_key: ext_trusted_pq_pk,
                        allow_self_signed: ext_allow_self_signed,
                        require_signature: ext_require_sig,
                    };

                    // Offload potentially expensive Wasmtime component compilation to spawn_blocking.
                    let sup_for_spawn = sup.clone();
                    let spawn_res = tokio::task::spawn_blocking(move || {
                        solid.spawn_on_with_state_init(&sup_for_spawn, opts, parent_state_init)
                    })
                    .await;

                    match spawn_res {
                        Ok(Ok(handle)) => {
                            // Register the spawned child in `sup.registry` with a unique ID from
                            // `sup.registry.next_id` so status/cancel/IPC/limits work seamlessly!
                            let id = sup.register_child_worker(handle);
                            Ok((Ok(id),))
                        }
                        Ok(Err(e)) => {
                            if let Some(cf) = child_fuel {
                                refund_host_fuel(&mut store, cf);
                            }
                            Ok((Err(e.to_string()),))
                        }
                        Err(e) => {
                            if let Some(cf) = child_fuel {
                                refund_host_fuel(&mut store, cf);
                            }
                            Ok((Err(format!("execute-solid compilation task failed: {e}")),))
                        }
                    }
                })
            },
        )?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::derive_mldsa65_public_key;
    use crate::packer::package_bundle_with_pq;
    use ed25519_dalek::SigningKey;
    use solid_core::{CapabilityCeiling, MeteringConfig, SolidEngine};

    #[tokio::test]
    async fn solid_017_and_pq_006_loader_strict_verification_and_mldsa65() {
        let tmp = std::env::temp_dir().join(format!("solid-loader-pq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let art = SolidArtifact::build_from_bytes(
            b"(module (func (export \"run\") (nop)))",
            "entry",
            None,
            None,
        )
        .unwrap();
        std::fs::write(tmp.join("entry.solid"), art.to_bytes().unwrap()).unwrap();
        let manifest_path = tmp.join("solid.toml");
        std::fs::write(
            &manifest_path,
            "[app]\nname = \"loader-test\"\nentry = \"entry.solid\"\n",
        )
        .unwrap();

        // 1. Unsigned bundle rejected when require_signature == true or allow_unsigned == false.
        let unsigned_path = tmp.join("unsigned.solid");
        package_bundle_with_pq(&manifest_path, &unsigned_path, None, None).unwrap();
        let unsigned = LoadedSolid::from_path(&unsigned_path).unwrap();
        assert!(unsigned.verify_policy(None, false, false).is_err());

        let engine = SolidEngine::new(MeteringConfig::default().with_fuel(1_000_000)).unwrap();
        let sup = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
        let strict_opts = ExecuteSolidOptions {
            require_signature: true,
            ..Default::default()
        };
        assert!(
            unsigned.spawn_on(&sup, strict_opts).is_err(),
            "unsigned bundle must be rejected when ExecuteSolidOptions.require_signature == true"
        );

        // 2. Hybrid Ed25519 + ML-DSA-65 signed bundle verified by LoadedSolid & ExecuteSolidOptions.
        let ed_sk = SigningKey::from_bytes(&[55u8; 32]);
        let pq_seed = [77u8; 32];
        let pq_pk = derive_mldsa65_public_key(&pq_seed);
        let wrong_pq_pk = derive_mldsa65_public_key(&[11u8; 32]);

        let signed_path = tmp.join("hybrid.solid");
        package_bundle_with_pq(&manifest_path, &signed_path, Some(&ed_sk), Some(&pq_seed))
            .unwrap();
        let signed = LoadedSolid::from_path(&signed_path).unwrap();
        assert!(signed.inspect().unwrap().signed);
        signed.verify_required(&ed_sk.verifying_key()).unwrap();
        signed.verify_mldsa65(&pq_pk).unwrap();
        assert!(signed.verify_mldsa65(&wrong_pq_pk).is_err());

        // Spawn succeeds with matching pinned Ed25519 + ML-DSA-65 keys.
        let good_opts = ExecuteSolidOptions {
            trusted_verifying_key: Some(ed_sk.verifying_key()),
            trusted_pq_verifying_key: Some(pq_pk.clone()),
            require_signature: true,
            ..Default::default()
        };
        let rep = signed.run_on(&sup, good_opts).await.unwrap();
        assert_eq!(rep.outcome, solid_core::WorkerOutcome::Completed);

        // Spawn fails closed with wrong PQ key!
        let bad_pq_opts = ExecuteSolidOptions {
            trusted_verifying_key: Some(ed_sk.verifying_key()),
            trusted_pq_verifying_key: Some(wrong_pq_pk),
            require_signature: true,
            ..Default::default()
        };
        assert!(signed.spawn_on(&sup, bad_pq_opts).is_err());

        // 3. SolidLoaderExtension builders enforce require_signature = true automatically.
        let ext = SolidLoaderExtension::new()
            .with_trusted_key(ed_sk.verifying_key())
            .with_trusted_pq_key(pq_pk);
        assert!(ext.require_signature);
        assert!(ext.trusted_verifying_key.is_some());
        assert!(ext.trusted_pq_verifying_key.is_some());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn solid_014_loaded_solid_pure_pq_corrupted_sig_fails_closed() {
        let tmp = std::env::temp_dir().join(format!("solid-loader-pure-pq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let art = SolidArtifact::build_from_bytes(
            b"(module (func (export \"run\") (nop)))",
            "entry",
            None,
            None,
        )
        .unwrap();
        std::fs::write(tmp.join("entry.solid"), art.to_bytes().unwrap()).unwrap();
        let manifest_path = tmp.join("solid.toml");
        std::fs::write(
            &manifest_path,
            "[app]\nname = \"loader-pure-pq\"\nentry = \"entry.solid\"\n",
        )
        .unwrap();

        let pq_seed = [44u8; 32];
        let pq_pk = derive_mldsa65_public_key(&pq_seed);
        let out_path = tmp.join("pure-pq.solid");
        package_bundle_with_pq(&manifest_path, &out_path, None, Some(&pq_seed)).unwrap();

        let bytes = std::fs::read(&out_path).unwrap();
        let loaded = LoadedSolid::from_bytes(&bytes).unwrap();
        assert!(loaded.verify(None).is_err());
        loaded
            .verify_policy_with_pq(None, Some(&pq_pk), false, false)
            .unwrap();

        let mut tampered = bytes;
        let pos = tampered.len() - crate::packer::FOOTER_SIZE - 4;
        tampered[pos] ^= 0x01;
        let loaded_tampered = LoadedSolid::from_bytes(&tampered).unwrap();
        assert!(loaded_tampered.verify(None).is_err());
        assert!(loaded_tampered.verify_policy(None, true, true).is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn solid_009_execute_solid_enforces_network_attenuation_and_fuel_debit() {
        use solid_core::{MountEntry, MemFs, FsPolicy};

        let tmp = std::env::temp_dir().join(format!("solid-loader-atten-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let child_art = SolidArtifact::build_from_bytes(
            b"(module (func (export \"run\") (nop)))",
            "child",
            None,
            None,
        )
        .unwrap();
        let child_solid_bytes = child_art.to_bytes().unwrap();

        let mem_fs = Arc::new(MemFs::new());
        mem_fs.insert_file("child.solid", child_solid_bytes);

        let engine = SolidEngine::new(
            MeteringConfig::default()
                .with_fuel(200_000)
                .with_epoch_interval(Duration::from_millis(10)),
        )
        .unwrap();
        let sup = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed())
            .with_supervisor_control(true);
        sup.add_extension(Arc::new(SolidLoaderExtension::new()));

        // Parent holds NetPolicy::Deny and 100k fuel:
        // 1. execute-solid(allow_network: true) MUST return Err!
        // 2. execute-solid(fuel: Some(90_000), allow_network: false) MUST fail (after ~15k load+compile fuel, parent has < 90k left)!
        // 3. execute-solid(fuel: Some(20_000), allow_network: false) MUST succeed and debit 20k from parent!
        let parent_wat = wat::parse_str(
            r#"
            (component
              (import "solid:supervisor/loader@0.1.0" (instance $ldr
                (type $opts_def (record
                  (field "args" (list string))
                  (field "fuel" (option u64))
                  (field "timeout-ms" (option u64))
                  (field "max-memory-bytes" (option u64))
                  (field "allow-network" bool)
                  (field "expose-embedded-vfs" bool)
                  (field "expose-vfs-targets" (option (list string)))))
                (export "execute-solid-options" (type $opts (eq $opts_def)))
                (export "load-solid" (func (param "path" string) (result (result u64 (error string)))))
                (export "execute-solid" (func (param "solid-id" u64) (param "opts" $opts) (result (result u64 (error string)))))
              ))
              (core module $mem_mod
                (memory (export "memory") 1 2)
                (global $bump (mut i32) (i32.const 1024))
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                  (local $p i32)
                  global.get $bump
                  local.tee $p
                  local.get 3
                  i32.add
                  i32.const 16
                  i32.add
                  global.set $bump
                  local.get $p)
              )
              (core instance $mm (instantiate $mem_mod))
              (alias core export $mm "memory" (core memory $mem))
              (alias core export $mm "realloc" (core func $realloc))
              (alias export $ldr "load-solid" (func $load_fn))
              (alias export $ldr "execute-solid" (func $exec_fn))
              (core func $c_load (canon lower (func $load_fn) (memory $mem) (realloc $realloc)))
              (core func $c_exec (canon lower (func $exec_fn) (memory $mem) (realloc $realloc)))
              (core instance $env
                (export "memory" (memory $mem))
                (export "load" (func $c_load))
                (export "exec" (func $c_exec)))
              (core module $main
                (import "env" "memory" (memory 1 2))
                (import "env" "load" (func $load (param i32 i32 i32)))
                (import "env" "exec" (func $exec (param i64 i32 i32 i32 i64 i32 i64 i32 i64 i32 i32 i32 i32 i32 i32)))
                (data (i32.const 16) "/child.solid")
                (func (export "run")
                  (local $sid i64)
                  ;; 1. load-solid("/child.solid") -> Ok
                  (call $load (i32.const 16) (i32.const 12) (i32.const 64))
                  (if (i32.ne (i32.load8_u (i32.const 64)) (i32.const 0)) (then unreachable))
                  (local.set $sid (i64.load (i32.const 72)))

                  ;; 2. execute-solid(allow_network = 1, fuel = 1000) -> MUST fail (tag == 1)!
                  (call $exec
                    (local.get $sid)
                    (i32.const 0) (i32.const 0)
                    (i32.const 1) (i64.const 1000)
                    (i32.const 0) (i64.const 0)
                    (i32.const 0) (i64.const 0)
                    (i32.const 1) ;; allow_network = true
                    (i32.const 0)
                    (i32.const 0) (i32.const 0) (i32.const 0)
                    (i32.const 128))
                  (if (i32.eqz (i32.load8_u (i32.const 128))) (then unreachable))

                  ;; 3. execute-solid(allow_network = 0, fuel = 90_000) -> MUST fail (insufficient parent fuel)!
                  (call $exec
                    (local.get $sid)
                    (i32.const 0) (i32.const 0)
                    (i32.const 1) (i64.const 90000)
                    (i32.const 0) (i64.const 0)
                    (i32.const 0) (i64.const 0)
                    (i32.const 0)
                    (i32.const 0)
                    (i32.const 0) (i32.const 0) (i32.const 0)
                    (i32.const 160))
                  (if (i32.eqz (i32.load8_u (i32.const 160))) (then unreachable))

                  ;; 4. execute-solid(allow_network = 0, fuel = 20_000) -> MUST succeed (tag == 0)!
                  (call $exec
                    (local.get $sid)
                    (i32.const 0) (i32.const 0)
                    (i32.const 1) (i64.const 20000)
                    (i32.const 0) (i64.const 0)
                    (i32.const 0) (i64.const 0)
                    (i32.const 0)
                    (i32.const 0)
                    (i32.const 0) (i32.const 0) (i32.const 0)
                    (i32.const 192))
                  (if (i32.ne (i32.load8_u (i32.const 192)) (i32.const 0)) (then unreachable)))
              )
              (core instance $ri (instantiate $main (with "env" (instance $env))))
              (func (export "run") (canon lift (core func $ri "run")))
            )
            "#,
        )
        .unwrap();

        let rep = sup
            .run_component(
                WorkerSpec::from_bytes(parent_wat)
                    .with_fs_policy(FsPolicy::MountTable(vec![MountEntry::new(
                        "/",
                        mem_fs,
                        true,
                    )]))
                    .with_net_policy(NetPolicy::Deny)
                    .with_fuel(100_000),
            )
            .await
            .unwrap();
        assert_eq!(rep.outcome, solid_core::WorkerOutcome::Completed);
        assert!(
            rep.fuel_consumed.unwrap_or(0) >= 60_000,
            "expected >= 60k fuel consumed (load + 3x compile + 20k child grant), got {:?}",
            rep.fuel_consumed
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
