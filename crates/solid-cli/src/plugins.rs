//! Extensible Solid Plugin Host (`.solid-plugin` -> lazy on-demand Wasmtime compile & `.csolid` cache in `tmp`).
//!
//! Two-phase lifecycle:
//! 1. **Fast Startup Discovery (`discover_at_startup`)**:
//!    Scans the directory containing the `solid` runtime binary (plus `SOLID_PLUGIN_DIR` if set)
//!    for `*.solid-plugin` files and reads ONLY each file's tiny JSON metadata header
//!    (`SolidArtifact::read_metadata_from_file`, ~300 bytes) — ZERO Wasm bytes read, ZERO Wasmtime
//!    engine initialization! Commands like `solid --help` and `solid plugins` execute instantaneously.
//! 2. **On-Demand Compilation / `.csolid` Cache Load & Wasmtime Execution (`ensure_loaded`)**:
//!    When `solid build --<lang>`, `solid run --<lang>` (watch mode), `solid plugins <name>`, or
//!    the playground actually invokes a plugin:
//!    - Lazily initializes the shared Wasmtime `SolidEngine` + `Supervisor` once (`OnceLock`).
//!    - Checks `tmp/solid-csolid-cache/<name>-<sha16>-<os>-<arch>-wt50.csolid`:
//!      - **Cache Hit**: verifies `CSOLID01` header + source SHA-256 + payload SHA-256 and
//!        deserializes instantaneously via Wasmtime (`deserialize_component`).
//!      - **Cache Miss**: reads ONLY that plugin's `.solid-plugin` Wasm bytes, compiles via
//!        Wasmtime, atomically writes `.csolid` into `tmp`, and keeps the `Component` resident in
//!        memory (so watch-mode incremental rebuilds reuse it in microseconds!).

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use solid_compiler::ir::{IrExport, WasiUsage};
use solid_compiler::types::{FnParam, FnSig, IrType};
use solid_compiler::{
    encode_wasip2_component, language_runtime_stub_bytes, manifest, pages_runtime_stub_bytes,
    BuildSummary, CompiledMemoryArtifact, CompiledPagesSite, Language, RUNTIME_STUB_VERSION,
};
use solid_core::{
    CapabilityCeiling, FsPolicy, HostDirFs, MemFs, MeteringConfig, MountEntry, NetPolicy,
    SolidEngine, Supervisor, WorkerOutcome, WorkerSpec,
};
use solid_pkg::{
    package_bundle_in_memory, package_bundle_with_mounts, resolve_confined_path, AppMode,
    AppSection, EmbedSection, MeteringSection, PackedMount, PluginManifestMeta, SolidArtifact,
    SolidManifest,
};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, SystemTime};
use subtle::ConstantTimeEq;
use wasmtime::component::Component;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Binary magic header for HMAC-authenticated precompiled `.csolid` plugin cache files.
pub const CSOLID_MAGIC: &[u8; 8] = b"CSOLID02";
const CSOLID_HEADER_LEN: usize = 8 + 32 + 32 + 32; // magic + src_sha256 + payload_sha256 + hmac_sha256
const CSOLID_HMAC_KEY_FILENAME: &str = ".csolid-hmac.key";
const WASMTIME_CACHE_ABI: &str = "wt50";

/// Extensible plugin classification — Language Hosts, Grexie Pages Host, Platform Runtime / Assemblers, or custom plugins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginKind {
    LanguageHost(Language),
    PagesHost,
    PlatformAssembler(String),
    Custom(String),
}

impl PluginKind {
    pub fn label(&self) -> String {
        match self {
            PluginKind::LanguageHost(lang) => format!("language-host({})", lang.display_name()),
            PluginKind::PagesHost => "pages-host".to_string(),
            PluginKind::PlatformAssembler(plat) => format!("platform-runtime({plat})"),
            PluginKind::Custom(k) => k.clone(),
        }
    }
}

/// Summary returned by a `platform-assembler` `.solid-plugin` (`pkg-<platform>.solid-plugin`).
#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct PlatformAssembleOutput {
    pub platform: String,
    pub arch: String,
    pub format: String,
    pub optimizer: String,
    pub entry_vaddr: u64,
    pub text_bytes: usize,
    pub total_bytes: usize,
    pub functions_compiled: usize,
    pub sha256: String,
    #[serde(skip)]
    pub binary_bytes: Vec<u8>,
    #[serde(skip)]
    pub plugin_name: String,
    #[serde(skip)]
    pub cache_hit: bool,
}

/// Lightweight metadata descriptor read from the `.solid-plugin` header during startup discovery
/// (without reading the Wasm payload or touching Wasmtime).
#[derive(Debug, Clone)]
pub struct PluginDescriptor {
    pub name: String,
    pub kind: PluginKind,
    pub manifest: Option<PluginManifestMeta>,
    pub plugin_path: PathBuf,
    pub cache_path: PathBuf,
    pub source_sha256: String,
    pub plugin_file_bytes: u64,
    pub csolid_cached_on_disk: bool,
}

/// Instantiated Wasmtime component handle loaded on demand for a specific plugin.
#[derive(Clone)]
pub struct LoadedPlugin {
    pub descriptor: PluginDescriptor,
    pub component: Component,
    pub cache_hit: bool,
    pub csolid_bytes_len: usize,
}

/// Parsed `.csolid` header info (used by `solid inspect`).
#[derive(Debug, Clone)]
pub struct CsolidInfo {
    pub source_sha256: String,
    pub payload_sha256: String,
    pub payload_len: usize,
    pub integrity_ok: bool,
}

/// Inspects a raw `.csolid` file on disk.
pub fn inspect_csolid_bytes(raw: &[u8]) -> Option<CsolidInfo> {
    if raw.len() < CSOLID_HEADER_LEN || &raw[..8] != CSOLID_MAGIC {
        return None;
    }
    let src_sha = &raw[8..40];
    let pay_sha = &raw[40..72];
    let payload = &raw[CSOLID_HEADER_LEN..];
    let actual_pay_sha: [u8; 32] = Sha256::digest(payload).into();
    Some(CsolidInfo {
        source_sha256: hex::encode(src_sha),
        payload_sha256: hex::encode(pay_sha),
        payload_len: payload.len(),
        integrity_ok: bool::from(actual_pay_sha.ct_eq(pay_sha)),
    })
}

struct LazyWasmtime {
    engine: SolidEngine,
    supervisor: Supervisor,
}

/// Central runtime registry of `.solid-plugin` manifests + lazy on-demand Wasmtime `.csolid` host.
pub struct PluginHost {
    wasmtime: OnceLock<LazyWasmtime>,
    metered_wasmtime: OnceLock<LazyWasmtime>,
    plugin_dirs: Vec<PathBuf>,
    cache_dir: PathBuf,
    descriptors: BTreeMap<String, PluginDescriptor>,
    lang_hosts: HashMap<Language, String>,
    platform_assemblers: HashMap<String, String>,
    pages_host: Option<String>,
    loaded: RwLock<HashMap<String, LoadedPlugin>>,
    /// In-memory cache of metered compiled plugin components keyed by plugin path + (len, mtime)
    /// so untrusted playground requests never re-read and Cranelift-recompile plugins per request.
    metered_loaded: RwLock<HashMap<PathBuf, (u64, Option<SystemTime>, Component)>>,
}

/// Builds a `MeteringConfig` matching the runtime engine flags (`consume_fuel`,
/// `epoch_interruption`) that `boot_embedded_bundle` / `solid pkg` will use when loading
/// the precompiled `.cwasm` slice, preventing silent fallback to JIT compilation.
pub(crate) fn precompile_metering_for_manifest(
    manifest: Option<&SolidManifest>,
) -> MeteringConfig {
    if let Some(m) = manifest {
        let epoch_ms = m
            .metering
            .epoch_interval_ms
            .or_else(|| m.metering.timeout_ms.map(|_| 10))
            .unwrap_or(10);
        MeteringConfig {
            fuel: Some(m.metering.fuel_default.unwrap_or(10_000_000)),
            epoch_interval: Some(Duration::from_millis(epoch_ms)),
            max_memory_bytes: m.metering.max_memory_bytes,
        }
    } else {
        // Standalone `.solid` artifacts packaged with `solid pkg app.solid` default to
        // both fuel and epoch metering (`packer.rs`).
        MeteringConfig {
            fuel: Some(10_000_000),
            epoch_interval: Some(Duration::from_millis(10)),
            max_memory_bytes: Some(33_554_432),
        }
    }
}

impl PluginHost {
    /// Phase 1 (Startup Discovery):
    /// Scans `SOLID_PLUGIN_DIR` and the directory containing the `solid` runtime binary for
    /// `*.solid-plugin` files and reads ONLY their small JSON metadata headers.
    /// Does NOT initialize Wasmtime or read Wasm payloads!
    pub fn discover_at_startup() -> Result<Self> {
        let mut dirs = Vec::new();
        if let Ok(custom) = std::env::var("SOLID_PLUGIN_DIR") {
            let p = PathBuf::from(custom);
            if p.is_dir() {
                dirs.push(p);
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            // Follow symlinks (e.g. `~/.local/bin/solid -> ~/.solid/solid`) so plugins
            // co-located with the real binary in `~/.solid/` are discovered automatically.
            let resolved_exe = std::fs::canonicalize(&exe).unwrap_or_else(|_| exe.clone());
            for candidate_exe in [&resolved_exe, &exe] {
                if let Some(exe_dir) = candidate_exe.parent() {
                    let canon =
                        std::fs::canonicalize(exe_dir).unwrap_or_else(|_| exe_dir.to_path_buf());
                    if !dirs.contains(&canon) {
                        dirs.push(canon);
                    }
                }
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let home_solid = PathBuf::from(home).join(".solid");
            if home_solid.is_dir() {
                let canon = std::fs::canonicalize(&home_solid).unwrap_or(home_solid);
                if !dirs.contains(&canon) {
                    dirs.push(canon);
                }
            }
        }
        let cache_dir = std::env::var("SOLID_PLUGIN_CACHE_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_user_csolid_cache_dir);

        Self::discover_in_dirs(dirs, cache_dir)
    }

    pub fn discover_in_dirs(plugin_dirs: Vec<PathBuf>, cache_dir: PathBuf) -> Result<Self> {
        let mut discovered = Vec::new();
        for dir in &plugin_dirs {
            let Ok(rd) = std::fs::read_dir(dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file()
                    && p.extension().and_then(|s| s.to_str()) == Some("solid-plugin")
                {
                    discovered.push(p);
                }
            }
        }
        discovered.sort();

        let mut descriptors = BTreeMap::new();
        let mut lang_hosts = HashMap::new();
        let mut platform_assemblers = HashMap::new();
        let mut pages_host = None;

        for path in discovered {
            match read_plugin_descriptor(&path, &cache_dir) {
                Ok(desc) => {
                    match &desc.kind {
                        PluginKind::LanguageHost(lang) => {
                            lang_hosts.entry(*lang).or_insert_with(|| desc.name.clone());
                        }
                        PluginKind::PagesHost => {
                            if pages_host.is_none() {
                                pages_host = Some(desc.name.clone());
                            }
                        }
                        PluginKind::PlatformAssembler(plat) => {
                            platform_assemblers
                                .entry(normalize_platform_key(plat))
                                .or_insert_with(|| desc.name.clone());
                        }
                        PluginKind::Custom(_) => {}
                    }
                    descriptors.entry(desc.name.clone()).or_insert(desc);
                }
                Err(e) => {
                    tracing::warn!("solid-plugin: skipping '{}': {e}", path.display());
                }
            }
        }

        Ok(Self {
            wasmtime: OnceLock::new(),
            metered_wasmtime: OnceLock::new(),
            plugin_dirs,
            cache_dir,
            descriptors,
            lang_hosts,
            platform_assemblers,
            pages_host,
            loaded: RwLock::new(HashMap::new()),
            metered_loaded: RwLock::new(HashMap::new()),
        })
    }

    fn wasmtime(&self) -> Result<&LazyWasmtime> {
        if let Some(wt) = self.wasmtime.get() {
            return Ok(wt);
        }
        let engine = SolidEngine::new(MeteringConfig::unmetered())?;
        let supervisor = Supervisor::new_root(engine.clone());
        let _ = self.wasmtime.set(LazyWasmtime { engine, supervisor });
        Ok(self.wasmtime.get().unwrap())
    }

    fn metered_wasmtime(&self) -> Result<&LazyWasmtime> {
        if let Some(wt) = self.metered_wasmtime.get() {
            return Ok(wt);
        }
        let engine = SolidEngine::new(MeteringConfig {
            fuel: Some(50_000_000),
            epoch_interval: Some(Duration::from_millis(10)),
            max_memory_bytes: Some(64 * 1024 * 1024),
        })?;
        let ceiling = CapabilityCeiling {
            allow_host_fs: false,
            allow_raw_net: false,
            allowed_net_rules: Some(Vec::new()),
            max_fuel: Some(50_000_000),
            max_memory_bytes: Some(64 * 1024 * 1024),
            max_timeout: Some(Duration::from_secs(5)),
            zero_ambient_authority: false,
        };
        let supervisor = Supervisor::new_with_ceiling(engine.clone(), ceiling);
        let _ = self.metered_wasmtime.set(LazyWasmtime { engine, supervisor });
        Ok(self.metered_wasmtime.get().unwrap())
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn plugin_dirs(&self) -> &[PathBuf] {
        &self.plugin_dirs
    }

    /// Fast header-only enumeration of all discovered `.solid-plugin` files (zero Wasmtime cost).
    pub fn list_descriptors(&self) -> Vec<PluginDescriptor> {
        self.descriptors.values().cloned().collect()
    }

    pub fn has_language_host(&self, lang: Language) -> bool {
        self.lang_hosts.contains_key(&lang)
    }

    pub fn has_pages_host(&self) -> bool {
        self.pages_host.is_some()
    }

    pub fn has_platform_assembler(&self, platform: &str) -> bool {
        self.platform_assemblers
            .contains_key(&normalize_platform_key(platform))
    }

    /// Locates `pkg-<slug>.solid-plugin` in the configured plugin search directories without
    /// skipping tampered or incompatible files (so the caller can report exact tamper,
    /// wrong-platform, or version-mismatch errors rather than a false "not installed" error).
    pub fn find_platform_plugin_path(&self, slug: &str) -> Option<PathBuf> {
        let normalized = normalize_platform_key(slug);
        let expected_fname = format!("pkg-{normalized}.solid-plugin");
        for dir in &self.plugin_dirs {
            let cand = dir.join(&expected_fname);
            if cand.is_file() {
                return Some(cand);
            }
        }
        if let Some(name) = self.platform_assemblers.get(&normalized) {
            if let Some(desc) = self.descriptors.get(name) {
                return Some(desc.plugin_path.clone());
            }
        }
        None
    }

    /// Runs the embedded bare-metal assembler component from a verified `SOLPPLG2` platform plugin
    /// (zero LLVM, zero network, cached in `.csolid` keyed by verified SHA-256).
    pub async fn assemble_bare_metal_from_verified_plugin(
        &self,
        verified_plugin: &solid_pkg::VerifiedPlatformPlugin,
        solid_bytes: &[u8],
        app_name: &str,
    ) -> Result<PlatformAssembleOutput> {
        let Some(ref bm_entry) = verified_plugin.manifest().bare_metal_assembler else {
            bail!("platform plugin does not embed a bare-metal assembler component");
        };
        let wt = self.wasmtime()?;
        let expected_sha_bytes: [u8; 32] = hex::decode(&bm_entry.sha256)
            .ok()
            .and_then(|v| v.try_into().ok())
            .unwrap_or([0u8; 32]);
        let slug = verified_plugin.manifest().slug.as_str();
        let sha_prefix = &bm_entry.sha256[..16.min(bm_entry.sha256.len())];
        let cache_path = self.cache_dir.join(format!(
            "pkg-{slug}-bm-{sha_prefix}-{}-{}-{WASMTIME_CACHE_ABI}.csolid",
            std::env::consts::OS,
            std::env::consts::ARCH
        ));

        let (component, cache_hit, csolid_bytes_len) =
            if let Some((comp, len)) =
                try_load_csolid_cache(&wt.engine, &cache_path, &expected_sha_bytes)
            {
                (comp, true, len)
            } else {
                let comp_bytes = verified_plugin.extract_verified_blob(bm_entry)?;
                let actual_sha: [u8; 32] = Sha256::digest(&comp_bytes).into();
                let comp = wt.engine.compile_component(&comp_bytes)?;
                let cwasm = wt.engine.serialize_component(&comp)?;
                let len = write_csolid_cache_atomic(&cache_path, &actual_sha, &cwasm)
                    .unwrap_or(CSOLID_HEADER_LEN + cwasm.len());
                (comp, false, len)
            };

        let loaded = LoadedPlugin {
            descriptor: PluginDescriptor {
                name: format!("pkg-{slug}"),
                kind: PluginKind::PlatformAssembler(slug.to_string()),
                manifest: None,
                plugin_path: verified_plugin.path.clone(),
                cache_path,
                source_sha256: bm_entry.sha256.clone(),
                plugin_file_bytes: verified_plugin.header.file_bytes,
                csolid_cached_on_disk: true,
            },
            component,
            cache_hit,
            csolid_bytes_len,
        };
        self.run_platform_assembler_loaded(&loaded, &verified_plugin.manifest().platform, solid_bytes, app_name)
            .await
    }

    pub fn ensure_platform_assembler(&self, platform: &str) -> Result<LoadedPlugin> {
        let key = normalize_platform_key(platform);
        let name = self.platform_assemblers.get(&key).cloned().ok_or_else(|| {
            anyhow!(
                "no platform assembler plugin discovered for '{platform}' (expected pkg-{key}.solid-plugin next to solid)"
            )
        })?;
        self.ensure_loaded(&name)
    }

    /// Invokes a sandboxed `platform-assembler` `.solid-plugin` (`pkg-<platform>.solid-plugin`)
    /// inside Solid's independent bootstrap WASI P2 host to compile a `.solid` artifact to
    /// optimized native machine code and assemble the target platform executable format
    /// (`ELF64` / `Mach-O 64-bit` / `PE32+`) with zero LLVM and zero external linkers.
    pub async fn assemble_native_via_plugin(
        &self,
        platform: &str,
        solid_bytes: &[u8],
        app_name: &str,
    ) -> Result<PlatformAssembleOutput> {
        let plugin = self.ensure_platform_assembler(platform)?;
        self.run_platform_assembler_loaded(&plugin, platform, solid_bytes, app_name)
            .await
    }

    async fn run_platform_assembler_loaded(
        &self,
        plugin: &LoadedPlugin,
        platform: &str,
        solid_bytes: &[u8],
        app_name: &str,
    ) -> Result<PlatformAssembleOutput> {
        let in_mem = Arc::new(MemFs::with_limits(128 * 1024 * 1024, 64 * 1024 * 1024));
        in_mem.insert_file("app.solid", Bytes::copy_from_slice(solid_bytes));
        let out_mem = Arc::new(MemFs::with_limits(128 * 1024 * 1024, 64 * 1024 * 1024));
        let fs_policy = FsPolicy::MountTable(vec![
            MountEntry::new("/in", in_mem, true),
            MountEntry::new("/out", out_mem.clone(), false),
        ]);
        let args = vec![
            plugin.descriptor.name.clone(),
            "assemble".to_string(),
            "--input".to_string(),
            "/in/app.solid".to_string(),
            "--output".to_string(),
            "/out/app".to_string(),
            "--name".to_string(),
            app_name.to_string(),
        ];
        let (outcome, stdout, stderr) = self.run_plugin_raw(&plugin, args, fs_policy).await?;
        if !matches!(outcome, WorkerOutcome::Completed) {
            bail!(
                "platform assembler plugin '{}' failed ({outcome:?}): {}",
                plugin.descriptor.name,
                String::from_utf8_lossy(&stderr)
            );
        }
        #[derive(Deserialize)]
        struct RawResp {
            ok: bool,
            error: Option<String>,
            platform: Option<String>,
            arch: Option<String>,
            format: Option<String>,
            optimizer: Option<String>,
            entry_vaddr: Option<u64>,
            text_bytes: Option<usize>,
            total_bytes: Option<usize>,
            functions_compiled: Option<usize>,
            sha256: Option<String>,
        }
        let resp: RawResp = serde_json::from_slice(&stdout).with_context(|| {
            format!(
                "invalid JSON from platform assembler '{}': stdout='{}' stderr='{}'",
                plugin.descriptor.name,
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr)
            )
        })?;
        if !resp.ok {
            bail!(
                "{}",
                resp.error
                    .unwrap_or_else(|| "platform assembly failed".to_string())
            );
        }
        let binary_bytes = out_mem
            .get_file("app")
            .ok_or_else(|| anyhow!("platform assembler '{}' did not emit /out/app", plugin.descriptor.name))?
            .to_vec();
        Ok(PlatformAssembleOutput {
            platform: resp.platform.unwrap_or_else(|| platform.to_string()),
            arch: resp.arch.unwrap_or_default(),
            format: resp.format.unwrap_or_default(),
            optimizer: resp.optimizer.unwrap_or_default(),
            entry_vaddr: resp.entry_vaddr.unwrap_or(0),
            text_bytes: resp.text_bytes.unwrap_or(0),
            total_bytes: resp.total_bytes.unwrap_or(binary_bytes.len()),
            functions_compiled: resp.functions_compiled.unwrap_or(0),
            sha256: resp.sha256.unwrap_or_default(),
            binary_bytes,
            plugin_name: plugin.descriptor.name.clone(),
            cache_hit: plugin.cache_hit,
        })
    }

    pub fn find_descriptor(&self, name_or_lang: &str) -> Option<&PluginDescriptor> {
        if let Some(d) = self.descriptors.get(name_or_lang) {
            return Some(d);
        }
        if name_or_lang.eq_ignore_ascii_case("pages")
            || name_or_lang.eq_ignore_ascii_case("grexie-pages")
        {
            if let Some(pname) = &self.pages_host {
                return self.descriptors.get(pname);
            }
        }
        if let Some(lang) = Language::parse_name(name_or_lang) {
            if let Some(pname) = self.lang_hosts.get(&lang) {
                return self.descriptors.get(pname);
            }
        }
        None
    }

    /// Phase 2 (On-Demand Load):
    /// Loads a single `.solid-plugin` into Wasmtime ONLY when actually needed:
    /// - Reuses resident `Component` in memory if already loaded (instant for watch-mode reloads!).
    /// - Otherwise checks `tmp/solid-csolid-cache/*.csolid` (instant deserialize on cache hit!).
    /// - Otherwise compiles via Wasmtime and atomically writes `.csolid` into `tmp`!
    pub fn ensure_loaded(&self, plugin_name: &str) -> Result<LoadedPlugin> {
        if let Some(hit) = self.loaded.read().unwrap().get(plugin_name).cloned() {
            return Ok(hit);
        }
        let desc = self
            .find_descriptor(plugin_name)
            .cloned()
            .ok_or_else(|| {
                anyhow!(
                    "plugin '{}' not found in {:?}",
                    plugin_name,
                    self.plugin_dirs
                )
            })?;

        let wt = self.wasmtime()?;
        let expected_sha_bytes: [u8; 32] = hex::decode(&desc.source_sha256)
            .ok()
            .and_then(|v| v.try_into().ok())
            .unwrap_or([0u8; 32]);

        // 1. Fast path: deserialize verified `.csolid` from `tmp` cache without reading `.solid-plugin` Wasm!
        if let Some((component, csolid_len)) =
            try_load_csolid_cache(&wt.engine, &desc.cache_path, &expected_sha_bytes)
        {
            let loaded = LoadedPlugin {
                descriptor: desc.clone(),
                component,
                cache_hit: true,
                csolid_bytes_len: csolid_len,
            };
            self.loaded
                .write()
                .unwrap()
                .insert(desc.name.clone(), loaded.clone());
            return Ok(loaded);
        }

        // 2. Cache miss: read THIS plugin's `.solid-plugin`, compile via Wasmtime, write `.csolid` in `tmp`!
        if solid_pkg::is_platform_plugin_file(&desc.plugin_path) {
            bail!(
                "platform runtime plugin '{}' is invoked automatically by `solid pkg --platform <target>`",
                desc.name
            );
        }
        let raw = std::fs::read(&desc.plugin_path)
            .with_context(|| format!("failed to read plugin '{}'", desc.plugin_path.display()))?;
        let comp_bytes = if SolidArtifact::is_solid_envelope(&raw) {
            SolidArtifact::from_bytes(&raw)?.component_bytes
        } else {
            raw
        };
        let actual_sha: [u8; 32] = Sha256::digest(&comp_bytes).into();
        let component = wt.engine.compile_component(&comp_bytes)?;
        let cwasm = wt.engine.serialize_component(&component)?;
        let csolid_len = write_csolid_cache_atomic(&desc.cache_path, &actual_sha, &cwasm)
            .unwrap_or(CSOLID_HEADER_LEN + cwasm.len());

        let mut updated_desc = desc.clone();
        updated_desc.csolid_cached_on_disk = true;
        let loaded = LoadedPlugin {
            descriptor: updated_desc,
            component,
            cache_hit: false,
            csolid_bytes_len: csolid_len,
        };
        self.loaded
            .write()
            .unwrap()
            .insert(desc.name.clone(), loaded.clone());
        Ok(loaded)
    }

    pub fn ensure_language_host(&self, lang: Language) -> Result<LoadedPlugin> {
        let name = self
            .lang_hosts
            .get(&lang)
            .cloned()
            .ok_or_else(|| {
                anyhow!(
                    "no language host plugin discovered for '{}' (expected {}.solid-plugin next to solid)",
                    lang.display_name(),
                    lang.display_name()
                )
            })?;
        self.ensure_loaded(&name)
    }

    pub fn ensure_pages_host(&self) -> Result<LoadedPlugin> {
        let name = self.pages_host.clone().ok_or_else(|| {
            anyhow!(
                "no Grexie Pages plugin discovered (expected pages.solid-plugin next to solid)"
            )
        })?;
        self.ensure_loaded(&name)
    }

    /// Pre-warms all discovered plugins into `.csolid` files in `tmp` (`solid plugins --warm`).
    pub fn warm_all(&self) -> Result<Vec<LoadedPlugin>> {
        let mut out = Vec::new();
        for (name, desc) in &self.descriptors {
            if solid_pkg::is_platform_plugin_file(&desc.plugin_path) {
                continue;
            }
            out.push(self.ensure_loaded(name)?);
        }
        Ok(out)
    }

    /// Executes any `.solid-plugin` component via Wasmtime (`solid-core::Supervisor`) with
    /// explicit `FsPolicy` and `NetPolicy::Deny`.
    pub async fn run_plugin_raw(
        &self,
        plugin: &LoadedPlugin,
        args: Vec<String>,
        fs_policy: FsPolicy,
    ) -> Result<(WorkerOutcome, Vec<u8>, Vec<u8>)> {
        let wt = self.wasmtime()?;
        let spec = WorkerSpec::from_component(plugin.component.clone())
            .with_args(args)
            .with_fs_policy(fs_policy)
            .with_net_policy(NetPolicy::Deny)
            .with_capture_stdio(true);
        let report = wt.supervisor.run_component(spec).await?;
        Ok((report.outcome, report.stdout, report.stderr))
    }

    /// Compiles a project directory or file on demand by loading/invoking ONLY that language's
    /// `.solid-plugin` via Wasmtime (cached as `.csolid` in `tmp`).
    pub async fn compile_project_to_memory(
        &self,
        lang: Language,
        input: &Path,
        name_override: Option<&str>,
    ) -> Result<(CompiledMemoryArtifact, LoadedPlugin)> {
        let plugin = self.ensure_language_host(lang)?;

        let abs_input = std::fs::canonicalize(input)
            .with_context(|| format!("input path '{}' does not exist", input.display()))?;

        let (mount_host_dir, guest_input) = if abs_input.is_dir() {
            (abs_input.clone(), "/workspace".to_string())
        } else {
            let parent = abs_input
                .parent()
                .ok_or_else(|| {
                    anyhow!(
                        "cannot determine parent directory of {}",
                        abs_input.display()
                    )
                })?
                .to_path_buf();
            let fname = abs_input
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("main");
            (parent, format!("/workspace/{fname}"))
        };

        let mut args = vec![
            plugin.descriptor.name.clone(),
            "compile-project".to_string(),
            "--lang".to_string(),
            lang.display_name().to_string(),
            "--input".to_string(),
            guest_input,
        ];
        if let Some(n) = name_override {
            args.push("--name".to_string());
            args.push(n.to_string());
        }

        // Mount `/workspace` STRICTLY READ-ONLY via HostDirFs so untrusted/buggy plugins cannot
        // modify project files or traverse symlinks outside `mount_host_dir`.
        let ro_workspace = Arc::new(HostDirFs::new(&mount_host_dir, true)?);
        let fs_policy = FsPolicy::MountTable(vec![MountEntry::new("/workspace", ro_workspace, true)]);

        let (outcome, stdout, stderr) = self.run_plugin_raw(&plugin, args, fs_policy).await?;
        if !matches!(outcome, WorkerOutcome::Completed) {
            bail!(
                "language host plugin '{}' failed ({outcome:?}): {}",
                plugin.descriptor.name,
                String::from_utf8_lossy(&stderr)
            );
        }

        let resp: PluginCompileResponse = serde_json::from_slice(&stdout).with_context(|| {
            format!(
                "invalid JSON from language host plugin '{}': stdout={}, stderr={}",
                plugin.descriptor.name,
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr)
            )
        })?;
        if !resp.ok {
            bail!(
                "{}",
                resp.error
                    .unwrap_or_else(|| format!("plugin '{}' returned error", plugin.descriptor.name))
            );
        }

        let core_wasm = hex::decode(resp.core_wasm_hex.as_deref().unwrap_or_default())
            .context("invalid core_wasm_hex from language host plugin")?;
        let wasi_usage = resp.wasi_usage.unwrap_or_default();
        let ir_exports = dto_to_ir_exports(&resp.wit_exports);
        let component_bytes = encode_wasip2_component(core_wasm, &wasi_usage, &ir_exports)?;

        let artifact_name = resp.artifact_name.unwrap_or_else(|| "app".to_string());
        // Always ignore plugin-supplied `project_root` and confine strictly to `mount_host_dir`.
        let project_root = mount_host_dir.clone();
        let watched_files = resp
            .watched_files
            .into_iter()
            .filter_map(|p| map_guest_path_to_host_confined(&p, &mount_host_dir))
            .collect();

        let manifest = reconstruct_manifest(
            resp.manifest_json.as_ref(),
            resp.manifest_toml.as_deref(),
            &artifact_name,
        )?;

        Ok((
            CompiledMemoryArtifact {
                language: lang,
                artifact_name,
                project_root,
                manifest,
                component_bytes,
                watched_files,
            },
            plugin,
        ))
    }

    /// Compiles a project on demand via the language's `.solid-plugin` and writes the `.solid`
    /// artifact (with language runtime stub) or portable `.solid` bundle to disk.
    pub async fn build_project_to_disk(
        &self,
        lang: Language,
        input: &Path,
        output: Option<PathBuf>,
        name: Option<&str>,
        precompile: bool,
        signing_key: Option<&ed25519_dalek::SigningKey>,
    ) -> Result<(BuildSummary, LoadedPlugin)> {
        let (compiled, plugin) = self.compile_project_to_memory(lang, input, name).await?;

        let precompile_engine = if precompile {
            Some(SolidEngine::new(precompile_metering_for_manifest(
                compiled.manifest.as_ref(),
            ))?)
        } else {
            None
        };

        let stub_bytes = language_runtime_stub_bytes(lang);
        let artifact = SolidArtifact::build_from_bytes(
            &compiled.component_bytes,
            &compiled.artifact_name,
            precompile_engine.as_ref(),
            signing_key,
        )?
        .with_runtime_stub(
            lang.display_name(),
            RUNTIME_STUB_VERSION,
            stub_bytes,
            signing_key,
        )?;

        let output_path = output.unwrap_or_else(|| {
            PathBuf::from(format!(
                "{}.solid",
                manifest::sanitize_artifact_name(&compiled.artifact_name)
            ))
        });

        let summary = if let Some(m) = compiled.manifest {
            let entry_bytes = artifact.to_bytes()?;
            let mut modules = BTreeMap::new();
            modules.insert(m.app.entry.clone(), entry_bytes);

            let footer = package_bundle_in_memory(
                &m,
                &compiled.project_root,
                modules,
                &output_path,
                signing_key,
            )?;
            let file_len = std::fs::metadata(&output_path)
                .map(|md| md.len() as usize)
                .unwrap_or(footer.archive_len as usize);

            BuildSummary {
                language: lang,
                output_path,
                artifact_name: m.app.name,
                bytes_written: file_len,
                is_bundle: true,
                sha256_prefix: hex::encode(footer.archive_sha256)[..12].to_string(),
                entry: artifact.metadata.entry,
                signed: footer.sig_flags == 1,
                watched_files: compiled.watched_files,
            }
        } else {
            let encoded = artifact.to_bytes()?;
            if let Some(parent) = output_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&output_path, &encoded)?;
            BuildSummary {
                language: lang,
                output_path,
                artifact_name: compiled.artifact_name,
                bytes_written: encoded.len(),
                is_bundle: false,
                sha256_prefix: artifact.metadata.component_sha256[..12].to_string(),
                entry: artifact.metadata.entry,
                signed: artifact.signature.is_some(),
                watched_files: compiled.watched_files,
            }
        };
        Ok((summary, plugin))
    }

    /// Compiles an in-memory source snippet on demand via the language's `.solid-plugin`
    /// using an ephemeral `MemFs` (zero host filesystem access, `NetPolicy::Deny`).
    #[allow(dead_code)]
    pub async fn compile_snippet_to_component(
        &self,
        lang: Language,
        source: &str,
        name: &str,
    ) -> Result<Vec<u8>> {
        let plugin = self.ensure_language_host(lang)?;
        let mem = Arc::new(MemFs::new());
        let ext = lang.extensions().first().copied().unwrap_or("txt");
        let fname = format!("snippet.{ext}");
        mem.insert_file(&fname, Bytes::from(source.as_bytes().to_vec()));

        let args = vec![
            plugin.descriptor.name.clone(),
            "compile-snippet".to_string(),
            "--lang".to_string(),
            lang.display_name().to_string(),
            "--name".to_string(),
            name.to_string(),
            "--file".to_string(),
            format!("/src/{fname}"),
        ];
        let fs_policy = FsPolicy::MountTable(vec![MountEntry::new("/src", mem, true)]);
        let (outcome, stdout, stderr) = self.run_plugin_raw(&plugin, args, fs_policy).await?;
        if !matches!(outcome, WorkerOutcome::Completed) {
            bail!(
                "language host plugin '{}' failed ({outcome:?}): {}",
                plugin.descriptor.name,
                String::from_utf8_lossy(&stderr)
            );
        }
        let resp: PluginCompileResponse = serde_json::from_slice(&stdout)?;
        if !resp.ok {
            bail!(
                "{}",
                resp.error
                    .unwrap_or_else(|| "plugin compilation failed".to_string())
            );
        }
        let core_wasm = hex::decode(resp.core_wasm_hex.as_deref().unwrap_or_default())?;
        let wasi_usage = resp.wasi_usage.unwrap_or_default();
        let ir_exports = dto_to_ir_exports(&resp.wit_exports);
        Ok(encode_wasip2_component(core_wasm, &wasi_usage, &ir_exports)?)
    }

    /// Compiles an in-memory source snippet on demand via the language's `.solid-plugin`
    /// inside a strictly metered sandbox (fuel, epoch timeout, memory cap, ephemeral `MemFs`,
    /// `NetPolicy::Deny`). Used by untrusted callers such as `PlaygroundHost`.
    pub async fn compile_snippet_to_component_metered(
        &self,
        lang: Language,
        source: &str,
        name: &str,
        fuel: u64,
        timeout: Duration,
        max_memory_bytes: usize,
    ) -> Result<Vec<u8>> {
        let desc = self
            .lang_hosts
            .get(&lang)
            .and_then(|pname| self.descriptors.get(pname))
            .cloned()
            .ok_or_else(|| {
                anyhow!(
                    "no language host plugin discovered for '{}'",
                    lang.display_name()
                )
            })?;
        let mwt = self.metered_wasmtime()?;
        let plugin_path = desc.plugin_path.clone();
        let meta = std::fs::metadata(&plugin_path)
            .with_context(|| format!("failed to stat plugin '{}'", plugin_path.display()))?;
        let file_len = meta.len();
        let file_mtime = meta.modified().ok();

        let cached_component = self
            .metered_loaded
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&plugin_path)
            .and_then(|(len, mtime, comp)| {
                if *len == file_len && *mtime == file_mtime {
                    Some(comp.clone())
                } else {
                    None
                }
            });

        let component = if let Some(comp) = cached_component {
            comp
        } else {
            let engine = mwt.engine.clone();
            let path_for_task = plugin_path.clone();
            let compiled = tokio::task::spawn_blocking(move || -> Result<Component> {
                let raw = std::fs::read(&path_for_task).with_context(|| {
                    format!("failed to read plugin '{}'", path_for_task.display())
                })?;
                let comp_bytes = if SolidArtifact::is_solid_envelope(&raw) {
                    SolidArtifact::from_bytes(&raw)?.component_bytes
                } else {
                    raw
                };
                Ok(engine.compile_component(&comp_bytes)?)
            })
            .await
            .context("metered plugin compilation task failed")??;
            self.metered_loaded
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(plugin_path, (file_len, file_mtime, compiled.clone()));
            compiled
        };

        let mem = Arc::new(MemFs::with_limits(4 * 1024 * 1024, 1024 * 1024));
        let ext = lang.extensions().first().copied().unwrap_or("txt");
        let fname = format!("snippet.{ext}");
        mem.insert_file(&fname, Bytes::from(source.as_bytes().to_vec()));

        let args = vec![
            desc.name.clone(),
            "compile-snippet".to_string(),
            "--lang".to_string(),
            lang.display_name().to_string(),
            "--name".to_string(),
            name.to_string(),
            "--file".to_string(),
            format!("/src/{fname}"),
        ];
        let spec = WorkerSpec::from_component(component)
            .with_args(args)
            .with_fs_policy(FsPolicy::MountTable(vec![MountEntry::new("/src", mem, true)]))
            .with_net_policy(NetPolicy::Deny)
            .with_fuel(fuel)
            .with_timeout(timeout)
            .with_max_memory_bytes(max_memory_bytes)
            .with_capture_stdio(true);
        let report = mwt.supervisor.run_component(spec).await?;
        if !matches!(report.outcome, WorkerOutcome::Completed) {
            bail!(
                "metered language host plugin '{}' failed ({:?}): {}",
                desc.name,
                report.outcome,
                String::from_utf8_lossy(&report.stderr)
            );
        }
        let resp: PluginCompileResponse = serde_json::from_slice(&report.stdout)?;
        if !resp.ok {
            bail!(
                "{}",
                resp.error
                    .unwrap_or_else(|| "plugin compilation failed".to_string())
            );
        }
        let core_wasm = hex::decode(resp.core_wasm_hex.as_deref().unwrap_or_default())?;
        let wasi_usage = resp.wasi_usage.unwrap_or_default();
        let ir_exports = dto_to_ir_exports(&resp.wit_exports);
        Ok(encode_wasip2_component(core_wasm, &wasi_usage, &ir_exports)?)
    }

    /// Compiles a Grexie Pages site directory (or single `.md` file) through `pages.solid-plugin`
    /// running on Wasmtime (cached as `.csolid` in `tmp`), returning the compiled site, the
    /// plugin-supplied `pages-server.wasm` runtime component bytes, and the loaded plugin handle.
    pub async fn compile_pages_tree_via_plugin(
        &self,
        input: &Path,
        name_override: Option<&str>,
    ) -> Result<(CompiledPagesSite, Vec<u8>, LoadedPlugin)> {
        if !input.exists() {
            bail!("Grexie Pages input path '{}' does not exist", input.display());
        }
        let plugin = self.ensure_pages_host()?;
        let abs = std::fs::canonicalize(input).unwrap_or_else(|_| input.to_path_buf());
        let (mount_host_dir, guest_input) = if abs.is_dir() {
            (abs.clone(), "/workspace".to_string())
        } else {
            let parent = abs
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .to_path_buf();
            let fname = abs
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("index.md");
            (parent, format!("/workspace/{fname}"))
        };

        let host_fs = Arc::new(HostDirFs::new(&mount_host_dir, true)?);
        let out_mem = Arc::new(MemFs::with_limits(256 * 1024 * 1024, 64 * 1024 * 1024));
        let fs_policy = FsPolicy::MountTable(vec![
            MountEntry::new("/workspace", host_fs, true),
            MountEntry::new("/out", out_mem.clone(), false),
        ]);

        let mut args = vec![
            plugin.descriptor.name.clone(),
            "compile-pages".to_string(),
            "--input".to_string(),
            guest_input,
            "--out".to_string(),
            "/out".to_string(),
        ];
        if let Some(n) = name_override {
            args.push("--name".to_string());
            args.push(n.to_string());
        } else if let Some(dir_name) = mount_host_dir.file_name().and_then(|s| s.to_str()) {
            // Preserve the real host folder name (since guest sees `/workspace`).
            args.push("--name".to_string());
            args.push(dir_name.to_string());
        }

        let (outcome, stdout, stderr) = self.run_plugin_raw(&plugin, args, fs_policy).await?;
        if !matches!(outcome, WorkerOutcome::Completed) {
            bail!(
                "Grexie Pages plugin '{}' failed ({outcome:?}): {}",
                plugin.descriptor.name,
                String::from_utf8_lossy(&stderr)
            );
        }

        let resp: PagesPluginCompileResponse = serde_json::from_slice(&stdout).with_context(|| {
            format!(
                "invalid JSON from pages plugin '{}': stdout='{}' stderr='{}'",
                plugin.descriptor.name,
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr)
            )
        })?;
        if !resp.ok {
            bail!(
                "{}",
                resp.error
                    .unwrap_or_else(|| "Grexie Pages plugin compilation failed".to_string())
            );
        }

        let artifact_name = resp
            .artifact_name
            .unwrap_or_else(|| "pages-site".to_string());
        let manifest =
            reconstruct_manifest(None, resp.manifest_toml.as_deref(), &artifact_name)?;
        let pages_server_wasm = out_mem
            .get_file("pages-server.wasm")
            .ok_or_else(|| anyhow!("pages.solid-plugin did not emit /out/pages-server.wasm"))?;

        let mut vfs_files = BTreeMap::new();
        for rel in resp.vfs_paths {
            if let Some(bytes) = out_mem.get_file(&format!("public/{rel}")) {
                vfs_files.insert(rel, bytes);
            }
        }
        let watched_files: Vec<PathBuf> = resp
            .watched_files
            .iter()
            .filter_map(|p| map_guest_path_to_host_confined(p, &mount_host_dir))
            .collect();

        Ok((
            CompiledPagesSite {
                artifact_name,
                project_root: mount_host_dir,
                manifest,
                vfs_files,
                watched_files,
                page_count: resp.page_count,
            },
            pages_server_wasm,
            plugin,
        ))
    }

    /// Packages a Grexie Pages directory into a portable `.solid` HTTP server bundle via `pages.solid-plugin`.
    pub async fn build_pages_bundle_via_plugin(
        &self,
        input: &Path,
        output: Option<PathBuf>,
        name_override: Option<&str>,
        precompile: bool,
        signing_key: Option<&ed25519_dalek::SigningKey>,
    ) -> Result<(BuildSummary, LoadedPlugin)> {
        let (site, pages_server_wasm, plugin) =
            self.compile_pages_tree_via_plugin(input, name_override).await?;

        let entry_name = format!("{}.solid", manifest::sanitize_artifact_name(&site.artifact_name));
        let mut solid_manifest = site.manifest.unwrap_or_else(|| SolidManifest {
            app: AppSection {
                name: site.artifact_name.clone(),
                entry: entry_name.clone(),
                mode: AppMode::Auto,
                http_bind: Some("0.0.0.0:8080".to_string()),
            },
            metering: MeteringSection::default(),
            embed: EmbedSection::default(),
            signing: None,
            playground: None,
            storage: None,
            build_meta: None,
        });
        if solid_manifest.app.entry.is_empty() {
            solid_manifest.app.entry = entry_name.clone();
        }
        if solid_manifest.app.http_bind.is_none() {
            solid_manifest.app.http_bind = Some("0.0.0.0:8080".to_string());
        }

        let engine = if precompile {
            Some(SolidEngine::new(precompile_metering_for_manifest(Some(
                &solid_manifest,
            )))?)
        } else {
            None
        };

        let stub_bytes = pages_runtime_stub_bytes();
        let entry_art = SolidArtifact::build_from_bytes(
            &pages_server_wasm,
            &site.artifact_name,
            engine.as_ref(),
            signing_key,
        )?
        .with_runtime_stub("pages", RUNTIME_STUB_VERSION, stub_bytes, signing_key)?;

        let mut modules = BTreeMap::new();
        modules.insert(solid_manifest.app.entry.clone(), entry_art.to_bytes()?);

        let mut public_files = BTreeMap::new();
        for (k, v) in site.vfs_files {
            public_files.insert(k, Bytes::from(v));
        }
        let mounts = vec![PackedMount {
            target: "/public".to_string(),
            readonly: true,
            files: public_files,
        }];

        let output_path = output.unwrap_or_else(|| {
            PathBuf::from(format!(
                "{}.solid",
                manifest::sanitize_artifact_name(&site.artifact_name)
            ))
        });

        let footer = package_bundle_with_mounts(
            &solid_manifest,
            modules,
            mounts,
            &output_path,
            signing_key,
        )?;
        let bytes_written = std::fs::metadata(&output_path)
            .map(|m| m.len() as usize)
            .unwrap_or(footer.archive_len as usize);

        Ok((
            BuildSummary {
                language: Language::TypeScript,
                output_path,
                artifact_name: solid_manifest.app.name,
                bytes_written,
                is_bundle: true,
                sha256_prefix: hex::encode(footer.archive_sha256)[..12].to_string(),
                entry: "wasi:http/incoming-handler".to_string(),
                signed: footer.sig_flags == 1,
                watched_files: site.watched_files,
            },
            plugin,
        ))
    }
}

/// Fast header-only read of a `.solid-plugin` file (~300 bytes JSON, never reads Wasm payload!).
fn read_plugin_descriptor(plugin_path: &Path, cache_dir: &Path) -> Result<PluginDescriptor> {
    let file_len = std::fs::metadata(plugin_path)?.len();
    if solid_pkg::is_platform_plugin_file(plugin_path) {
        let hdr = solid_pkg::read_platform_plugin_header(plugin_path)?;
        let m = &hdr.manifest;
        let name = format!("pkg-{}", m.slug);
        let sha_prefix = &m.runtime_hash[..16.min(m.runtime_hash.len())];
        let cache_path = cache_dir.join(format!(
            "pkg-{}-{sha_prefix}-{}-{}-{WASMTIME_CACHE_ABI}.csolid",
            m.slug,
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
        let cap_names: Vec<&str> = m.capabilities.iter().map(|c| c.slug()).collect();
        let meta = PluginManifestMeta {
            protocol: "solid-plugin/2".to_string(),
            kind: "platform-runtime".to_string(),
            language: Some(m.platform.clone()),
            cli_flags: vec![format!("--platform {}", m.platform)],
            extensions: vec![],
            manifests: vec![],
            description: format!(
                "Composable signed native runtime (Solid {}, {}, {} pieces: {})",
                m.cli_version,
                m.target_triple,
                cap_names.len(),
                cap_names.join(",")
            ),
        };
        return Ok(PluginDescriptor {
            name,
            kind: PluginKind::PlatformAssembler(normalize_platform_key(&m.slug)),
            manifest: Some(meta),
            plugin_path: plugin_path.to_path_buf(),
            cache_path: cache_path.clone(),
            source_sha256: m.runtime_hash.clone(),
            plugin_file_bytes: file_len,
            csolid_cached_on_disk: cache_path.is_file(),
        });
    }

    let meta = SolidArtifact::read_metadata_from_file(plugin_path)?;
    let kind = detect_plugin_kind(&meta.name, meta.plugin.as_ref(), plugin_path);
    let safe_name = manifest::sanitize_artifact_name(&meta.name);
    let sha_prefix = &meta.component_sha256[..16.min(meta.component_sha256.len())];
    let cache_filename = format!(
        "{safe_name}-{sha_prefix}-{}-{}-{WASMTIME_CACHE_ABI}.csolid",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let cache_path = cache_dir.join(cache_filename);
    let csolid_cached_on_disk = cache_path.is_file();

    Ok(PluginDescriptor {
        name: meta.name,
        kind,
        manifest: meta.plugin,
        plugin_path: plugin_path.to_path_buf(),
        cache_path,
        source_sha256: meta.component_sha256,
        plugin_file_bytes: file_len,
        csolid_cached_on_disk,
    })
}

fn detect_plugin_kind(
    name: &str,
    plugin_meta: Option<&PluginManifestMeta>,
    path: &Path,
) -> PluginKind {
    if let Some(pm) = plugin_meta {
        if pm.kind == "pages-host"
            || pm
                .language
                .as_deref()
                .map(|l| l.eq_ignore_ascii_case("pages"))
                .unwrap_or(false)
        {
            return PluginKind::PagesHost;
        }
        if pm.kind == "language-host" {
            if let Some(lang) = pm.language.as_deref().and_then(Language::parse_name) {
                return PluginKind::LanguageHost(lang);
            }
        }
        if pm.kind == "platform-assembler" {
            if let Some(plat) = pm.language.as_deref() {
                return PluginKind::PlatformAssembler(normalize_platform_key(plat));
            }
        }
        if !pm.kind.is_empty() {
            return PluginKind::Custom(pm.kind.clone());
        }
    }
    if let Some(rest) = name
        .strip_prefix("solid-pkg-")
        .or_else(|| name.strip_prefix("pkg-"))
    {
        return PluginKind::PlatformAssembler(normalize_platform_key(rest));
    }
    if name.eq_ignore_ascii_case("solid-pages") || name.eq_ignore_ascii_case("pages") {
        return PluginKind::PagesHost;
    }
    let stripped = name
        .strip_prefix("solid-lang-")
        .or_else(|| name.strip_prefix("lang-"))
        .unwrap_or(name);
    if let Some(lang) = Language::parse_name(stripped) {
        return PluginKind::LanguageHost(lang);
    }
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
        if stem.eq_ignore_ascii_case("pages") || stem.eq_ignore_ascii_case("solid-pages") {
            return PluginKind::PagesHost;
        }
        let s2 = stem
            .strip_prefix("solid-lang-")
            .or_else(|| stem.strip_prefix("lang-"))
            .unwrap_or(stem);
        if let Some(lang) = Language::parse_name(s2) {
            return PluginKind::LanguageHost(lang);
        }
    }
    PluginKind::Custom("generic".to_string())
}

fn normalize_platform_key(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .replace('/', "-")
        .replace('_', "-")
}

fn default_user_csolid_cache_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(xdg).join("solid").join("csolid");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(home).join(".solid").join("cache").join("csolid");
    }
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        std::env::temp_dir().join(format!("solid-csolid-cache-{uid}"))
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir().join("solid-csolid-cache")
    }
}

/// Validates that `dir` is a real directory (not a symlink), owned by the current effective UID,
/// and not group- or world-writable (`mode & 0o022 == 0`).
fn verify_secure_cache_dir(dir: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(dir)
        .with_context(|| format!("cache dir '{}' does not exist", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!(
            "refusing insecure .csolid cache dir '{}' (symlink or non-directory)",
            dir.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            bail!(
                "refusing .csolid cache dir '{}' not owned by current effective UID ({})",
                dir.display(),
                euid
            );
        }
        let mode = meta.mode() & 0o777;
        if mode & 0o022 != 0 {
            bail!(
                "refusing group/world-writable .csolid cache dir '{}' (mode {:04o})",
                dir.display(),
                mode
            );
        }
    }
    Ok(())
}

/// Ensures `dir` exists with mode `0700` (on Unix) and passes all ownership/permission checks.
fn ensure_secure_cache_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(dir)?;
        }
    }
    verify_secure_cache_dir(dir)
}

/// Validates that a cache or key file is a regular file (not a symlink), owned by the current
/// effective UID, and obeys `max_forbidden_bits` (e.g. `0o022` for cache blobs, `0o077` for key).
fn verify_secure_file_meta(path: &Path, forbidden_mode_bits: u32) -> Result<std::fs::Metadata> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to stat '{}'", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "refusing symlink or non-regular file '{}'",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            bail!(
                "refusing file '{}' not owned by current effective UID ({})",
                path.display(),
                euid
            );
        }
        let mode = meta.mode() & 0o777;
        if mode & forbidden_mode_bits != 0 {
            bail!(
                "refusing file '{}' with overly permissive mode {:04o}",
                path.display(),
                mode
            );
        }
    }
    #[cfg(not(unix))]
    let _ = forbidden_mode_bits;
    Ok(meta)
}

fn open_secure_readonly(path: &Path, forbidden_mode_bits: u32) -> Result<std::fs::File> {
    verify_secure_file_meta(path, forbidden_mode_bits)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("failed to open '{}'", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        let euid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.uid() != euid || ((meta.mode() & 0o777) & forbidden_mode_bits != 0)
        {
            bail!("refusing insecure file descriptor for '{}'", path.display());
        }
    }
    Ok(file)
}

fn load_or_create_csolid_hmac_key(
    cache_dir: &Path,
    create_if_missing: bool,
) -> Result<Zeroizing<[u8; 32]>> {
    if create_if_missing {
        ensure_secure_cache_dir(cache_dir)?;
    } else {
        verify_secure_cache_dir(cache_dir)?;
    }
    let key_path = cache_dir.join(CSOLID_HMAC_KEY_FILENAME);
    if key_path.exists() || key_path.symlink_metadata().is_ok() {
        let mut f = open_secure_readonly(&key_path, 0o077)?;
        let mut key = Zeroizing::new([0u8; 32]);
        f.read_exact(&mut *key)
            .with_context(|| format!("invalid .csolid HMAC key file '{}'", key_path.display()))?;
        return Ok(key);
    }
    if !create_if_missing {
        bail!("missing .csolid HMAC key file '{}'", key_path.display());
    }

    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *key)
        .map_err(|e| anyhow!("OS CSPRNG unavailable while generating .csolid HMAC key: {e}"))?;

    // Write key atomically via randomized `0600` temp file + `sync_all` + `hard_link`/`rename`
    // so concurrent readers never observe a half-written key file!
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd)
        .map_err(|e| anyhow!("OS CSPRNG unavailable while generating key temp suffix: {e}"))?;
    let tmp_path = cache_dir.join(format!(
        "{}.{}.{}.tmp",
        CSOLID_HMAC_KEY_FILENAME,
        std::process::id(),
        hex::encode(rnd)
    ));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let write_res: Result<()> = (|| {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(&*key)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    // Prefer `hard_link` so we never overwrite a key created concurrently by a sibling process;
    // fall back to atomic `rename` if the filesystem does not support hard links.
    match std::fs::hard_link(&tmp_path, &key_path) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp_path);
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp_path);
            let mut f = open_secure_readonly(&key_path, 0o077)?;
            let mut existing = Zeroizing::new([0u8; 32]);
            f.read_exact(&mut *existing)?;
            Ok(existing)
        }
        Err(_) => {
            if let Err(e) = std::fs::rename(&tmp_path, &key_path) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e.into());
            }
            Ok(key)
        }
    }
}

fn compute_csolid_hmac(key: &[u8; 32], header_prefix: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts 32-byte key");
    mac.update(header_prefix);
    mac.update(payload);
    mac.finalize().into_bytes().into()
}

fn try_load_csolid_cache(
    engine: &SolidEngine,
    cache_path: &Path,
    expected_src_sha: &[u8; 32],
) -> Option<(Component, usize)> {
    let parent = cache_path.parent()?;
    verify_secure_cache_dir(parent).ok()?;
    let mut key = load_or_create_csolid_hmac_key(parent, false).ok()?;
    let mut f = match open_secure_readonly(cache_path, 0o022) {
        Ok(f) => f,
        Err(_) => {
            key.zeroize();
            return None;
        }
    };
    let mut bytes = Vec::new();
    if f.read_to_end(&mut bytes).is_err() {
        key.zeroize();
        return None;
    }
    if bytes.len() < CSOLID_HEADER_LEN || &bytes[..8] != CSOLID_MAGIC {
        key.zeroize();
        return None;
    }
    if !bool::from(bytes[8..40].ct_eq(expected_src_sha)) {
        key.zeroize();
        return None;
    }
    let stored_pay_sha = &bytes[40..72];
    let stored_hmac = &bytes[72..104];
    let payload = &bytes[CSOLID_HEADER_LEN..];

    let expected_hmac = compute_csolid_hmac(&key, &bytes[..72], payload);
    key.zeroize();
    if !bool::from(expected_hmac.ct_eq(stored_hmac)) {
        tracing::warn!(
            "solid-plugin: .csolid HMAC authentication failed for '{}'; recompiling",
            cache_path.display()
        );
        return None;
    }
    let actual_pay_sha: [u8; 32] = Sha256::digest(payload).into();
    if !bool::from(actual_pay_sha.ct_eq(stored_pay_sha)) {
        return None;
    }
    // SAFETY: Cache dir & file passed ownership/mode/no-symlink checks, HMAC-SHA256 verified
    // in constant time under the per-user 0600 key, and source/payload SHA-256 hashes match.
    let component = unsafe { engine.deserialize_component(payload).ok()? };
    Some((component, bytes.len()))
}

fn write_csolid_cache_atomic(
    cache_path: &Path,
    src_sha: &[u8; 32],
    cwasm: &[u8],
) -> Result<usize> {
    let parent = cache_path
        .parent()
        .ok_or_else(|| anyhow!("invalid .csolid cache path '{}'", cache_path.display()))?;
    ensure_secure_cache_dir(parent)?;
    if cache_path.symlink_metadata().is_ok() {
        verify_secure_file_meta(cache_path, 0o022)?;
    }

    let mut key = load_or_create_csolid_hmac_key(parent, true)?;
    let pay_sha: [u8; 32] = Sha256::digest(cwasm).into();
    let mut prefix = [0u8; 72];
    prefix[..8].copy_from_slice(CSOLID_MAGIC);
    prefix[8..40].copy_from_slice(src_sha);
    prefix[40..72].copy_from_slice(&pay_sha);
    let tag = compute_csolid_hmac(&key, &prefix, cwasm);
    key.zeroize();

    let mut buf = Vec::with_capacity(CSOLID_HEADER_LEN + cwasm.len());
    buf.extend_from_slice(&prefix);
    buf.extend_from_slice(&tag);
    buf.extend_from_slice(cwasm);

    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce)
        .map_err(|e| anyhow!("OS CSPRNG unavailable while generating temp cache name: {e}"))?;
    let tmp_name = format!(
        ".{}.{}.tmp",
        cache_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("plugin"),
        hex::encode(nonce)
    );
    let tmp_path = parent.join(tmp_name);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(&tmp_path)
        .with_context(|| format!("failed to create temp cache file '{}'", tmp_path.display()))?;
    if let Err(e) = f.write_all(&buf).and_then(|_| f.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    drop(f);
    if let Err(e) = std::fs::rename(&tmp_path, cache_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    Ok(buf.len())
}

/// Strictly maps a guest `/workspace/...` path back to a confined host path inside `mount_host_dir`.
/// Rejects any path outside `/workspace`, `..` traversal, symlinks, NUL bytes, or backslashes.
fn map_guest_path_to_host_confined(guest: &str, mount_host_dir: &Path) -> Option<PathBuf> {
    if guest == "/workspace" || guest == "/workspace/" || guest == "." {
        return Some(mount_host_dir.to_path_buf());
    }
    let rel = guest.strip_prefix("/workspace/")?;
    if rel.contains('\0') || rel.contains('\\') {
        return None;
    }
    resolve_confined_path(mount_host_dir, rel).ok()
}

fn reconstruct_manifest(
    manifest_json: Option<&serde_json::Value>,
    manifest_toml: Option<&str>,
    default_name: &str,
) -> Result<Option<SolidManifest>> {
    if let Some(j) = manifest_json {
        return Ok(manifest::manifest_from_json_value(j, default_name)?);
    }
    if let Some(t) = manifest_toml {
        let val: toml::Value = toml::from_str(t)
            .context("failed to parse manifest_toml returned by language host plugin")?;
        return Ok(Some(manifest::manifest_from_toml_value(&val, default_name)?));
    }
    Ok(None)
}

#[derive(Deserialize)]
struct WitExportDto {
    name: String,
    #[serde(default)]
    params: Vec<(String, String)>,
    #[serde(default)]
    ret: Option<String>,
}

#[derive(Deserialize)]
struct PagesPluginCompileResponse {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    artifact_name: Option<String>,
    #[serde(default)]
    page_count: usize,
    #[serde(default)]
    vfs_paths: Vec<String>,
    #[serde(default)]
    watched_files: Vec<String>,
    #[serde(default)]
    manifest_toml: Option<String>,
}

#[derive(Deserialize)]
struct PluginCompileResponse {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    artifact_name: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    project_root: Option<String>,
    #[serde(default)]
    manifest_json: Option<serde_json::Value>,
    #[serde(default)]
    manifest_toml: Option<String>,
    #[serde(default)]
    core_wasm_hex: Option<String>,
    #[serde(default)]
    wasi_usage: Option<WasiUsage>,
    #[serde(default)]
    wit_exports: Vec<WitExportDto>,
    #[serde(default)]
    watched_files: Vec<String>,
}

fn parse_wit_scalar(s: &str) -> IrType {
    match s {
        "f64" => IrType::Number,
        "s64" => IrType::BigInt,
        "s32" => IrType::Int32,
        "bool" => IrType::Boolean,
        _ => IrType::Number,
    }
}

fn dto_to_ir_exports(dtos: &[WitExportDto]) -> Vec<IrExport> {
    dtos.iter()
        .enumerate()
        .map(|(i, d)| IrExport {
            name: d.name.clone(),
            func_id: i,
            sig: FnSig {
                params: d
                    .params
                    .iter()
                    .map(|(n, t)| FnParam {
                        name: n.clone(),
                        ty: parse_wit_scalar(t),
                        optional: false,
                    })
                    .collect(),
                ret: Box::new(
                    d.ret
                        .as_deref()
                        .map(parse_wit_scalar)
                        .unwrap_or(IrType::Void),
                ),
            },
        })
        .collect()
}
