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
use serde::Deserialize;
use sha2::{Digest, Sha256};
use solid_compiler::ir::{IrExport, WasiUsage};
use solid_compiler::types::{FnParam, FnSig, IrType};
use solid_compiler::{
    encode_wasip2_component, language_runtime_stub_bytes, manifest, pages_runtime_stub_bytes,
    BuildSummary, CompiledMemoryArtifact, CompiledPagesSite, Language, RUNTIME_STUB_VERSION,
};
use solid_core::{
    FsPolicy, HostDirFs, MemFs, MeteringConfig, MountEntry, NetPolicy, SolidEngine, Supervisor,
    WorkerOutcome, WorkerSpec,
};
use solid_pkg::{
    package_bundle_in_memory, package_bundle_with_mounts, AppMode, AppSection, EmbedSection,
    MeteringSection, PackedMount, PluginManifestMeta, SolidArtifact, SolidManifest,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use wasmtime::component::Component;

/// Binary magic header for precompiled `.csolid` plugin cache files in `tmp`.
pub const CSOLID_MAGIC: &[u8; 8] = b"CSOLID01";
const CSOLID_HEADER_LEN: usize = 8 + 32 + 32; // magic + src_sha256 + payload_sha256
const WASMTIME_CACHE_ABI: &str = "wt50";

/// Extensible plugin classification — Language Hosts, Grexie Pages Host, or any future plugin kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginKind {
    LanguageHost(Language),
    PagesHost,
    Custom(String),
}

impl PluginKind {
    pub fn label(&self) -> String {
        match self {
            PluginKind::LanguageHost(lang) => format!("language-host({})", lang.display_name()),
            PluginKind::PagesHost => "pages-host".to_string(),
            PluginKind::Custom(k) => k.clone(),
        }
    }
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
    let payload = &raw[72..];
    let actual_pay_sha: [u8; 32] = Sha256::digest(payload).into();
    Some(CsolidInfo {
        source_sha256: hex::encode(src_sha),
        payload_sha256: hex::encode(pay_sha),
        payload_len: payload.len(),
        integrity_ok: actual_pay_sha.as_slice() == pay_sha,
    })
}

struct LazyWasmtime {
    engine: SolidEngine,
    supervisor: Supervisor,
}

/// Central runtime registry of `.solid-plugin` manifests + lazy on-demand Wasmtime `.csolid` host.
pub struct PluginHost {
    wasmtime: OnceLock<LazyWasmtime>,
    plugin_dirs: Vec<PathBuf>,
    cache_dir: PathBuf,
    descriptors: BTreeMap<String, PluginDescriptor>,
    lang_hosts: HashMap<Language, String>,
    pages_host: Option<String>,
    loaded: RwLock<HashMap<String, LoadedPlugin>>,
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
            .unwrap_or_else(|| std::env::temp_dir().join("solid-csolid-cache"));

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
        let mut pages_host = None;

        for path in discovered {
            match read_plugin_descriptor(&path, &cache_dir) {
                Ok(desc) => {
                    match desc.kind {
                        PluginKind::LanguageHost(lang) => {
                            lang_hosts.entry(lang).or_insert_with(|| desc.name.clone());
                        }
                        PluginKind::PagesHost => {
                            if pages_host.is_none() {
                                pages_host = Some(desc.name.clone());
                            }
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
            plugin_dirs,
            cache_dir,
            descriptors,
            lang_hosts,
            pages_host,
            loaded: RwLock::new(HashMap::new()),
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
        for name in self.descriptors.keys() {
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

        let fs_policy = FsPolicy::InheritHost {
            host_path: mount_host_dir.clone(),
            guest_path: "/workspace".to_string(),
        };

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
        let project_root = map_guest_path_to_host(
            resp.project_root.as_deref().unwrap_or("/workspace"),
            &mount_host_dir,
        );
        let watched_files = resp
            .watched_files
            .into_iter()
            .map(|p| map_guest_path_to_host(&p, &mount_host_dir))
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
            Some(SolidEngine::new(MeteringConfig::unmetered())?)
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
            .map(|p| map_guest_path_to_host(p, &mount_host_dir))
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

        let engine = if precompile {
            Some(SolidEngine::new(MeteringConfig::unmetered())?)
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
        });
        if solid_manifest.app.entry.is_empty() {
            solid_manifest.app.entry = entry_name.clone();
        }
        if solid_manifest.app.http_bind.is_none() {
            solid_manifest.app.http_bind = Some("0.0.0.0:8080".to_string());
        }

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
        if !pm.kind.is_empty() {
            return PluginKind::Custom(pm.kind.clone());
        }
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

fn try_load_csolid_cache(
    engine: &SolidEngine,
    cache_path: &Path,
    expected_src_sha: &[u8; 32],
) -> Option<(Component, usize)> {
    let bytes = std::fs::read(cache_path).ok()?;
    if bytes.len() < CSOLID_HEADER_LEN || &bytes[..8] != CSOLID_MAGIC {
        return None;
    }
    if &bytes[8..40] != expected_src_sha {
        return None;
    }
    let payload = &bytes[72..];
    let actual_pay_sha: [u8; 32] = Sha256::digest(payload).into();
    if actual_pay_sha.as_slice() != &bytes[40..72] {
        return None;
    }
    // SAFETY: Both source SHA-256 and payload SHA-256 match, and file was created by this
    // matching Wasmtime ABI + OS/Arch tuple.
    let component = unsafe { engine.deserialize_component(payload).ok()? };
    Some((component, bytes.len()))
}

fn write_csolid_cache_atomic(
    cache_path: &Path,
    src_sha: &[u8; 32],
    cwasm: &[u8],
) -> Result<usize> {
    if let Some(parent) = cache_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let pay_sha: [u8; 32] = Sha256::digest(cwasm).into();
    let mut buf = Vec::with_capacity(CSOLID_HEADER_LEN + cwasm.len());
    buf.extend_from_slice(CSOLID_MAGIC);
    buf.extend_from_slice(src_sha);
    buf.extend_from_slice(&pay_sha);
    buf.extend_from_slice(cwasm);

    let tmp_path = cache_path.with_extension(format!("csolid.{}.tmp", std::process::id()));
    std::fs::write(&tmp_path, &buf)?;
    let _ = std::fs::rename(&tmp_path, cache_path);
    Ok(buf.len())
}

fn map_guest_path_to_host(guest: &str, mount_host_dir: &Path) -> PathBuf {
    if guest == "/workspace" || guest == "/workspace/" || guest == "." {
        mount_host_dir.to_path_buf()
    } else if let Some(rel) = guest.strip_prefix("/workspace/") {
        mount_host_dir.join(rel)
    } else {
        PathBuf::from(guest)
    }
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
