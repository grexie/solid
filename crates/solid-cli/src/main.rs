mod deploy;
mod playground;
mod plugins;
mod stack_runner;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use sha2::{Digest, Sha256};
use solid_compiler::{
    build_with_pipeline, compile_to_memory, Language, PipelineOptions,
};
use solid_core::{
    generate_debug_token, FsPolicy, MeteringConfig, NetPolicy, SolidEngine, Supervisor,
    WorkerOutcome, WorkerSpec,
};
use solid_pkg::{
    bundle_solids, format_ed25519_public_key, is_solid_bundle, load_embedded_bundle,
    load_solid_bundle_bytes, package_bundle, package_executable, parse_ed25519_signing_key,
    AppMode, PackedBundle, SolidArtifact,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Args, Debug, Clone, Default)]
#[group(multiple = false)]
struct LangFlags {
    /// Compile/run a TypeScript project or file (npm package.json / tsconfig.json, strict no-any).
    #[arg(long, visible_alias = "ts")]
    typescript: bool,

    /// Compile/run a Solid-focused Rust project or file (Cargo.toml).
    #[arg(long)]
    rust: bool,

    /// Compile/run a Solid-focused Go project or file (go.mod).
    #[arg(long)]
    go: bool,

    /// Compile/run a Solid-focused C project or file (CMakeLists.txt / meson.build / Makefile).
    #[arg(long)]
    c: bool,

    /// Compile/run a Solid-focused C++ project or file (CMakeLists.txt / meson.build / vcpkg.json).
    #[arg(long)]
    cpp: bool,

    /// Compile/run a Solid-focused Swift project or file (Package.swift).
    #[arg(long)]
    swift: bool,

    /// Compile/run a Solid-focused Java project or file (Gradle build.gradle.kts / pom.xml).
    #[arg(long)]
    java: bool,

    /// Compile/run a Solid-focused Python project or file (PEP 621 pyproject.toml, strict no-Any).
    #[arg(long)]
    python: bool,

    /// Compile/run a Solid-focused C# project or file (SDK-style *.csproj).
    #[arg(long, visible_alias = "csharp")]
    cs: bool,

    /// Compile/run a Solid-focused Visual Basic project or file (SDK-style *.vbproj).
    #[arg(long, visible_alias = "visual-basic")]
    vb: bool,

    /// Compile/run a Solid-focused Ruby project or file (Bundler Gemfile / *.gemspec).
    #[arg(long)]
    ruby: bool,

    /// Compile/run a Solid-focused Fortran 90+ project or file (fpm.toml / *.f90).
    #[arg(long, visible_alias = "f90")]
    fortran: bool,

    /// Compile/run a Solid-focused Haskell project or file (*.cabal / package.yaml / *.hs).
    #[arg(long, visible_alias = "hs")]
    haskell: bool,

    /// Compile/run a Solid-focused APL ("A Programming Language") script or project (*.apl / *.aplf).
    #[arg(long)]
    apl: bool,

    /// Compile/run a Solid-focused COBOL program or copybook (*.cob / *.cbl).
    #[arg(long, visible_alias = "cob")]
    cobol: bool,

    /// Compile/run a Solid-focused Kotlin project or file (*.kt / build.gradle.kts).
    #[arg(long, visible_alias = "kt")]
    kotlin: bool,

    /// Compile/run a Solid-focused Zig project or file (*.zig / build.zig).
    #[arg(long)]
    zig: bool,

    /// Compile/run a Solid-focused Erlang module or escript (*.erl / rebar.config).
    #[arg(long, visible_alias = "erl")]
    erlang: bool,

    /// Compile/run a Solid-focused Lua script or module (*.lua).
    #[arg(long)]
    lua: bool,

    /// Compile/run a Solid-focused Pascal program (*.pas / *.pp).
    #[arg(long, visible_alias = "pas")]
    pascal: bool,

    /// Compile/run a Solid-focused Ada program (*.adb / *.ads).
    #[arg(long)]
    ada: bool,

    /// Compile/run a Solid-focused Prolog logic program (*.pl / *.pro).
    #[arg(long, visible_alias = "pro")]
    prolog: bool,

    /// Compile/serve a Grexie Pages Markdown site (https://pages.grexie.com: GFM, cascading CSS, header/sidebar/footer, social embeds, [login]).
    #[arg(long)]
    pages: bool,
}

impl LangFlags {
    fn selected(&self) -> Option<Language> {
        if self.typescript {
            Some(Language::TypeScript)
        } else if self.rust {
            Some(Language::Rust)
        } else if self.go {
            Some(Language::Go)
        } else if self.c {
            Some(Language::C)
        } else if self.cpp {
            Some(Language::Cpp)
        } else if self.swift {
            Some(Language::Swift)
        } else if self.java {
            Some(Language::Java)
        } else if self.python {
            Some(Language::Python)
        } else if self.cs {
            Some(Language::CSharp)
        } else if self.vb {
            Some(Language::VisualBasic)
        } else if self.ruby {
            Some(Language::Ruby)
        } else if self.fortran {
            Some(Language::Fortran)
        } else if self.haskell {
            Some(Language::Haskell)
        } else if self.apl {
            Some(Language::Apl)
        } else if self.cobol {
            Some(Language::Cobol)
        } else if self.kotlin {
            Some(Language::Kotlin)
        } else if self.zig {
            Some(Language::Zig)
        } else if self.erlang {
            Some(Language::Erlang)
        } else if self.lua {
            Some(Language::Lua)
        } else if self.pascal {
            Some(Language::Pascal)
        } else if self.ada {
            Some(Language::Ada)
        } else if self.prolog {
            Some(Language::Prolog)
        } else {
            None
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "solid",
    version,
    about = "Composable WASI Preview 2 (wasip2) runtime and self-packaging toolchain"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run a .solid artifact, .wasm component, .wat file, or watch-and-run a source project (--typescript, --rust, --go, ...).
    Run {
        /// Path to the .solid, .wasm, .wat, solid.toml, or source directory/file.
        input: PathBuf,

        #[command(flatten)]
        lang: LangFlags,

        /// Run source project once and exit without watching for file changes.
        #[arg(long, alias = "no-watch")]
        once: bool,

        /// Fuel instruction budget for execution (enables fuel metering).
        #[arg(long)]
        fuel: Option<u64>,

        /// Wall-clock timeout in milliseconds (enables epoch interruption).
        #[arg(long)]
        timeout_ms: Option<u64>,

        /// Epoch tick interval in milliseconds (defaults to 10ms when timeout is set).
        #[arg(long)]
        epoch_ms: Option<u64>,

        /// Maximum linear memory bytes per instance.
        #[arg(long)]
        max_memory: Option<usize>,

        /// Bind address when running a wasi:http/incoming-handler component.
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,

        /// Run with strict sandbox (Deny FS & Deny Net) instead of root supervisor host capabilities.
        #[arg(long)]
        sandbox: bool,

        /// UI backend mode (cli, dom, mock).
        #[arg(long, value_enum, default_value_t = UiModeArg::Cli)]
        ui: UiModeArg,

        /// Optional remote solid-debug bind address (e.g. 127.0.0.1:9229).
        #[arg(long)]
        debug_addr: Option<String>,

        /// Optional bearer token for solid-debug (auto-generated if omitted).
        #[arg(long)]
        debug_token: Option<String>,

        /// Arguments passed to the guest component.
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },

    /// Compile a .wat, .wasm, solid.toml, or source language project (--typescript, --rust, --go, --c, --cpp, --swift, --java, --python, --cs, --vb, --ruby, --fortran, --haskell, --apl) into a compact .solid artifact.
    Build {
        /// Input .wat, .wasm, solid.toml, or source project directory/file.
        input: PathBuf,

        #[command(flatten)]
        lang: LangFlags,

        /// Output .solid file path (defaults to `<name>.solid` when building a source project).
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Optional artifact name (defaults to package/manifest name or input file stem).
        #[arg(long)]
        name: Option<String>,

        /// Embed a target-specific precompiled Wasmtime .cwasm slice for fast cold starts.
        #[arg(long)]
        precompile: bool,

        /// Optional 32-byte hex Ed25519 signing seed to sign the .solid envelope.
        #[arg(long)]
        sign_key: Option<String>,

        /// Optional plugin kind metadata to embed in a `.solid-plugin` header (e.g. `language-host`, `linter`).
        #[arg(long)]
        plugin_kind: Option<String>,

        /// Optional language name when building a `language-host` `.solid-plugin`.
        #[arg(long)]
        plugin_lang: Option<String>,

        /// Optional one-line description stored in the `.solid-plugin` manifest header.
        #[arg(long)]
        plugin_desc: Option<String>,
    },

    /// Package a solid.toml manifest, .solid modules, and VFS mounts into a single executable
    /// or a portable runtime-less .solid bundle (--bundle or -o *.solid).
    Pkg {
        /// Path to solid.toml manifest.
        manifest: PathBuf,

        /// Output executable or .solid bundle path.
        #[arg(short, long)]
        output: PathBuf,

        /// Emit a portable runtime-less .solid bundle (no native executable stub).
        #[arg(long)]
        bundle: bool,

        /// Optional prebuilt solid runtime stub binary (defaults to current executable).
        #[arg(long)]
        stub: Option<PathBuf>,

        /// Target platform for packaged output (e.g. linux/arm64, linux/amd64, darwin/arm64, darwin/amd64, windows/amd64, windows/arm64, wasm).
        #[arg(long)]
        platform: Option<String>,

        /// Optional 32-byte hex Ed25519 signing seed to sign the embedded archive.
        #[arg(long)]
        sign_key: Option<String>,
    },

    /// Bundle multiple .solid files (and optional VFS mounts) into one portable .solid bundle.
    Bundle {
        /// Primary entry .solid file.
        entry: PathBuf,

        /// Additional .solid modules to include in the bundle.
        modules: Vec<PathBuf>,

        /// Output .solid bundle path.
        #[arg(short, long)]
        output: PathBuf,

        /// Optional bundle name (defaults to output file stem).
        #[arg(long)]
        name: Option<String>,

        /// Optional VFS mounts in `source:target` or `source:target:rw` format (repeatable).
        #[arg(long = "mount")]
        mounts: Vec<String>,

        /// Optional 32-byte hex Ed25519 signing seed to sign the bundle.
        #[arg(long)]
        sign_key: Option<String>,
    },

    /// Inspect a .solid artifact or packaged Solid executable.
    Inspect {
        /// Path to a .solid file or packaged executable.
        path: PathBuf,
    },

    /// Attach to a live Solid executable's remote solid-debug endpoint (workers, metrics, events, cancel).
    Debug {
        /// Remote solid-debug base URL (e.g. http://127.0.0.1:9229).
        url: String,

        /// Action: health | metrics | prometheus | workers | events | cancel:<id> | add-fuel:<id>:<delta>
        #[arg(default_value = "workers")]
        action: String,

        /// Bearer authentication token (or SOLID_DEBUG_TOKEN env var).
        #[arg(long)]
        token: Option<String>,
    },

    /// List discovered .solid-plugin extensions (fast header-only enumeration) or execute one via Wasmtime.
    Plugins {
        /// Optional plugin name (or language) to execute directly via Wasmtime (`solid plugins <name> [args...]`).
        name: Option<String>,

        /// Precompile all discovered plugins into `.csolid` cache files in tmp.
        #[arg(long)]
        warm: bool,

        /// Arguments passed to the plugin when executing directly.
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },

    /// Deploy a solid-stack.yml / solid-stack.yaml stack (atomically) or single app to Solid Hosted
    /// with browser WebAuthn Passkey authentication.
    Deploy {
        /// Path to solid-stack.yml, solid-stack.yaml, solid.toml, .solid file, or directory (defaults to '.').
        path: Option<PathBuf>,

        /// Solid Hosted endpoint URL (defaults to SOLID_HOSTED_URL or https://solid.grexie.com).
        #[arg(long)]
        endpoint: Option<String>,

        /// Optional stack or app name override.
        #[arg(long)]
        name: Option<String>,

        /// Optional explicit bearer token override (or SOLID_TOKEN env var).
        #[arg(long)]
        token: Option<String>,

        /// Force fresh browser Passkey authentication even if credentials are cached.
        #[arg(long)]
        login: bool,
    },

    /// Authenticate with Solid Hosted via WebAuthn Passkey in your browser.
    Login {
        /// Solid Hosted endpoint URL (defaults to SOLID_HOSTED_URL or https://solid.grexie.com).
        #[arg(long)]
        endpoint: Option<String>,
    },

    /// Clear cached Solid Hosted CLI credentials.
    Logout {
        /// Solid Hosted endpoint URL (defaults to SOLID_HOSTED_URL or https://solid.grexie.com).
        #[arg(long)]
        endpoint: Option<String>,
    },

    /// Generate a fresh Ed25519 keypair for signing .solid artifacts and packaged executables.
    Keygen,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub(crate) enum UiModeArg {
    Cli,
    Dom,
    Mock,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    // Auto-boot embedded application if current executable carries a Solid package footer.
    if let Ok(exe_path) = std::env::current_exe() {
        if let Ok(Some(bundle)) = load_embedded_bundle(&exe_path) {
            let cli_args: Vec<String> = std::env::args().skip(1).collect();
            return boot_embedded_bundle(bundle, true, cli_args).await;
        }
    }

    let cli = Cli::parse();
    // Phase 1: Fast header-only discovery of `*.solid-plugin` manifests next to the solid runtime
    // (does NOT read Wasm payloads or initialize Wasmtime; `solid --help` never even reaches here!).
    let plugin_host = Arc::new(plugins::PluginHost::discover_at_startup()?);

    match cli.command {
        Commands::Run {
            input,
            lang,
            once,
            fuel,
            timeout_ms,
            epoch_ms,
            max_memory,
            bind,
            sandbox,
            ui,
            debug_addr,
            debug_token,
            args,
        } => {
            if lang.pages {
                cmd_run_pages_watched(
                    plugin_host,
                    input,
                    once,
                    fuel,
                    timeout_ms,
                    epoch_ms,
                    max_memory,
                    bind,
                    debug_addr,
                    debug_token,
                )
                .await
            } else if let Some(language) = lang.selected() {
                cmd_run_source_watched(
                    plugin_host,
                    language,
                    input,
                    once,
                    fuel,
                    timeout_ms,
                    epoch_ms,
                    max_memory,
                    bind,
                    sandbox,
                    ui,
                    debug_addr,
                    debug_token,
                    args,
                )
                .await
            } else {
                cmd_run(
                    input,
                    fuel,
                    timeout_ms,
                    epoch_ms,
                    max_memory,
                    bind,
                    sandbox,
                    ui,
                    debug_addr,
                    debug_token,
                    args,
                )
                .await
            }
        }
        Commands::Build {
            input,
            lang,
            output,
            name,
            precompile,
            sign_key,
            plugin_kind,
            plugin_lang,
            plugin_desc,
        } => {
            cmd_build(
                plugin_host,
                input,
                lang.selected(),
                lang.pages,
                output,
                name,
                precompile,
                sign_key,
                plugin_kind,
                plugin_lang,
                plugin_desc,
            )
            .await
        }
        Commands::Pkg {
            manifest,
            output,
            bundle,
            stub,
            platform,
            sign_key,
        } => cmd_pkg(plugin_host, manifest, output, bundle, stub, platform, sign_key).await,
        Commands::Bundle {
            entry,
            modules,
            output,
            name,
            mounts,
            sign_key,
        } => cmd_bundle(entry, modules, output, name, mounts, sign_key),
        Commands::Inspect { path } => cmd_inspect(path),
        Commands::Debug { url, action, token } => cmd_debug(url, action, token).await,
        Commands::Plugins { name, warm, args } => cmd_plugins(&plugin_host, name, warm, args).await,
        Commands::Deploy {
            path,
            endpoint,
            name,
            token,
            login,
        } => {
            let ep = resolve_hosted_endpoint(endpoint);
            deploy::cmd_deploy(path, ep, name, token, login).await
        }
        Commands::Login { endpoint } => {
            let ep = resolve_hosted_endpoint(endpoint);
            deploy::browser_passkey_login(&ep).await?;
            Ok(())
        }
        Commands::Logout { endpoint } => {
            let ep = resolve_hosted_endpoint(endpoint);
            deploy::cmd_logout(&ep)
        }
        Commands::Keygen => cmd_keygen(),
    }
}

fn resolve_hosted_endpoint(explicit: Option<String>) -> String {
    explicit
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("SOLID_HOSTED_URL").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| deploy::DEFAULT_HOSTED_ENDPOINT.to_string())
}

pub(crate) fn attach_optional_extensions(supervisor: &Supervisor, ui_mode: UiModeArg) {
    supervisor.add_extension(Arc::new(solid_pkg::SolidLoaderExtension::new()));
    #[cfg(feature = "crypto")]
    {
        supervisor.add_extension(Arc::new(solid_crypto::CryptoExtension::default()));
    }
    #[cfg(feature = "db")]
    {
        let provider = match std::env::var("SOLID_DB_PATH").ok().filter(|s| !s.is_empty()) {
            Some(path) => solid_db::SqliteDbProvider::open(path)
                .expect("failed to open SOLID_DB_PATH sqlite database"),
            None => solid_db::SqliteDbProvider::in_memory()
                .expect("failed to initialize in-memory sqlite database"),
        };
        let guarded = solid_db::GuardedDb::new(Arc::new(provider), solid_db::DbPolicy::default());
        supervisor.add_extension(Arc::new(solid_db::DbExtension::new(guarded)));
    }
    #[cfg(feature = "ml")]
    {
        supervisor.add_extension(Arc::new(solid_onnx::MlExtension::with_mock_backend(
            solid_onnx::ModelRegistry::new(),
            solid_onnx::MlPolicy::Deny,
        )));
    }
    #[cfg(feature = "gui")]
    {
        let ext = match ui_mode {
            UiModeArg::Cli => solid_ui::UiExtension::cli_mode(),
            UiModeArg::Dom => {
                solid_ui::UiExtension::new(solid_ui::UiBroker::direct(Arc::new(
                    solid_ui::DomBackend::new(),
                )))
            }
            UiModeArg::Mock => {
                solid_ui::UiExtension::new(solid_ui::UiBroker::direct(Arc::new(
                    solid_ui::HeadlessMockBackend::default(),
                )))
            }
        };
        supervisor.add_extension(Arc::new(ext));
    }
    #[cfg(not(feature = "gui"))]
    let _ = ui_mode;
}

async fn boot_embedded_bundle(
    bundle: PackedBundle,
    verify_sig: bool,
    extra_args: Vec<String>,
) -> Result<()> {
    if verify_sig {
        if let Ok(trusted_str) = std::env::var("SOLID_TRUSTED_KEY") {
            if !trusted_str.trim().is_empty() {
                let vk = solid_pkg::parse_ed25519_public_key(&trusted_str)?;
                bundle.verify(Some(&vk))?;
            } else {
                bundle.verify_self_signed()?;
            }
        } else {
            bundle.verify_self_signed()?;
        }
    }

    let metering = bundle.manifest.metering_config();
    let engine = SolidEngine::new(metering)?;
    let supervisor = Supervisor::new_root(engine.clone());
    let _debug_srv = maybe_start_debug_server(&supervisor, None, None).await?;

    let ui_mode = match bundle.manifest.app.mode {
        AppMode::Cli => UiModeArg::Cli,
        AppMode::Dom => UiModeArg::Dom,
        AppMode::Gui => UiModeArg::Mock,
        AppMode::Auto => UiModeArg::Cli,
    };
    attach_optional_extensions(&supervisor, ui_mode);

    // Register all embedded child modules.
    for (name, raw) in &bundle.modules {
        let comp_bytes = if SolidArtifact::is_solid_envelope(raw) {
            SolidArtifact::from_bytes(raw)?.component_bytes
        } else {
            SolidArtifact::build_from_bytes(raw, name, None, None)?.component_bytes
        };
        supervisor.register_module_bytes(name, &comp_bytes)?;
    }

    let entry_art = bundle.entry_artifact()?;
    let component = engine.compile_component(&entry_art.component_bytes)?;

    let mounts = bundle.build_mount_entries();
    let fs_policy = if mounts.is_empty() {
        FsPolicy::inherit_cwd()?
    } else {
        FsPolicy::MountTable(mounts)
    };

    let mut guest_args = vec![bundle.manifest.app.name.clone()];
    guest_args.extend(extra_args);

    let env_vars: Vec<(String, String)> = std::env::vars().collect();

    let spec = WorkerSpec::from_component(component.clone())
        .with_args(guest_args)
        .with_env(env_vars)
        .with_fs_policy(fs_policy)
        .with_net_policy(NetPolicy::InheritRaw);

    if supervisor.component_exports_http(&component) {
        let bind_str = std::env::var("PORT")
            .ok()
            .map(|p| format!("0.0.0.0:{p}"))
            .or_else(|| bundle.manifest.app.http_bind.clone())
            .unwrap_or_else(|| "0.0.0.0:8080".to_string());
        let addr: SocketAddr = bind_str
            .parse()
            .with_context(|| format!("invalid HTTP bind address '{bind_str}'"))?;

        if let Some(pg_cfg) = bundle.manifest.playground.clone().filter(|p| p.enabled) {
            let pg = Arc::new(playground::PlaygroundHost::from_bundle(&bundle, pg_cfg)?);
            return playground::serve_http_with_playground(supervisor, spec, pg, addr).await;
        }

        let server = supervisor.serve_http(spec, addr).await?;
        eprintln!(
            "solid: '{}' serving HTTP on http://{}",
            bundle.manifest.app.name,
            server.local_addr()
        );
        tokio::signal::ctrl_c().await?;
        server.shutdown().await;
        return Ok(());
    }

    let report = supervisor.run_component(spec).await?;
    handle_outcome(&report.outcome)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_run(
    input: PathBuf,
    fuel: Option<u64>,
    timeout_ms: Option<u64>,
    epoch_ms: Option<u64>,
    max_memory: Option<usize>,
    bind: String,
    sandbox: bool,
    ui: UiModeArg,
    debug_addr: Option<String>,
    debug_token: Option<String>,
    args: Vec<String>,
) -> Result<()> {
    // Support running a solid-stack.yml / solid-stack.yaml stack locally!
    if let Some(stack_file) = solid_pkg::SolidStackManifest::find_in_path(&input) {
        return stack_runner::cmd_run_stack(
            stack_file,
            fuel,
            timeout_ms,
            epoch_ms,
            max_memory,
            bind,
            sandbox,
            ui,
        )
        .await;
    }

    // Support running a solid.toml manifest directly without a `solid pkg` step!
    if input.extension().and_then(|s| s.to_str()) == Some("toml") {
        let manifest_raw = std::fs::read_to_string(&input)
            .with_context(|| format!("failed to read '{}'", input.display()))?;
        let manifest = solid_pkg::SolidManifest::from_toml_str(&manifest_raw)?;
        let base_dir = input
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let mut modules = std::collections::BTreeMap::new();
        let mut mod_names = vec![manifest.app.entry.clone()];
        for m in &manifest.embed.modules {
            if !mod_names.contains(m) {
                mod_names.push(m.clone());
            }
        }
        for rel in &mod_names {
            let full = solid_pkg::resolve_confined_path(base_dir, rel)?;
            modules.insert(rel.clone(), std::fs::read(&full)?);
        }
        let mut mounts = Vec::new();
        for m in &manifest.embed.mounts {
            let src = solid_pkg::resolve_confined_path(base_dir, &m.source)?;
            let meta = std::fs::symlink_metadata(&src)
                .with_context(|| format!("mount source '{}' does not exist", src.display()))?;
            if meta.file_type().is_symlink() {
                bail!("symlinks are forbidden in manifest mounts: '{}'", src.display());
            }
            let mut files = std::collections::BTreeMap::new();
            if meta.is_dir() {
                collect_dir_for_run(&src, &src, &mut files)?;
                mounts.push(solid_pkg::PackedMount {
                    target: m.target.clone(),
                    readonly: m.readonly,
                    files,
                });
            } else if meta.is_file() {
                let data = std::fs::read(&src)?;
                let trimmed = m.target.trim_end_matches('/');
                let (dir, fname) = match trimmed.rfind('/') {
                    Some(0) => ("/".to_string(), trimmed[1..].to_string()),
                    Some(i) => (trimmed[..i].to_string(), trimmed[i + 1..].to_string()),
                    None => ("/".to_string(), trimmed.to_string()),
                };
                files.insert(fname, bytes::Bytes::from(data));
                mounts.push(solid_pkg::PackedMount {
                    target: dir,
                    readonly: m.readonly,
                    files,
                });
            }
        }
        let virtual_bundle = PackedBundle {
            manifest,
            manifest_raw,
            modules,
            runtimes: BTreeMap::new(),
            mounts,
            footer: solid_pkg::PackageFooter {
                version: 1,
                archive_offset: 0,
                archive_len: 0,
                archive_sha256: [0u8; 32],
                sig_flags: 0,
                signature: [0u8; 64],
            },
        };
        return boot_embedded_bundle(virtual_bundle, false, args).await;
    }

    let raw = std::fs::read(&input)
        .with_context(|| format!("failed to read '{}'", input.display()))?;

    // If `input` is a portable runtime-less .solid bundle (multi-VFS + modules + manifest),
    // load and boot the entire bundle in one go!
    if is_solid_bundle(&raw) {
        if let Some(bundle) = load_solid_bundle_bytes(&raw)? {
            return boot_embedded_bundle(bundle, true, args).await;
        }
    }

    let epoch_interval = epoch_ms
        .or_else(|| timeout_ms.map(|_| 10))
        .map(Duration::from_millis);
    let metering = MeteringConfig {
        fuel,
        epoch_interval,
        max_memory_bytes: max_memory,
    };
    let engine = SolidEngine::new(metering)?;
    let supervisor = Supervisor::new_root(engine.clone());
    let _debug_srv = maybe_start_debug_server(&supervisor, debug_addr, debug_token).await?;
    attach_optional_extensions(&supervisor, ui);

    let component_bytes = if SolidArtifact::is_solid_envelope(&raw) {
        SolidArtifact::from_bytes(&raw)?.component_bytes
    } else {
        let name = input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("module");
        SolidArtifact::build_from_bytes(&raw, name, None, None)?.component_bytes
    };

    let component = engine.compile_component(&component_bytes)?;
    let mut guest_args = vec![input.display().to_string()];
    guest_args.extend(args);

    let (fs_policy, net_policy) = if sandbox {
        (FsPolicy::Deny, NetPolicy::Deny)
    } else {
        (FsPolicy::inherit_cwd()?, NetPolicy::InheritRaw)
    };

    let mut spec = WorkerSpec::from_component(component.clone())
        .with_args(guest_args)
        .with_env(std::env::vars().collect())
        .with_fs_policy(fs_policy)
        .with_net_policy(net_policy);
    if let Some(f) = fuel {
        spec = spec.with_fuel(f);
    }
    if let Some(ms) = timeout_ms {
        spec = spec.with_timeout(Duration::from_millis(ms));
    }
    if let Some(mem) = max_memory {
        spec = spec.with_max_memory_bytes(mem);
    }

    if supervisor.component_exports_http(&component) {
        let addr: SocketAddr = bind
            .parse()
            .with_context(|| format!("invalid bind address '{bind}'"))?;
        let server = supervisor.serve_http(spec, addr).await?;
        eprintln!("solid: serving HTTP on http://{}", server.local_addr());
        tokio::signal::ctrl_c().await?;
        server.shutdown().await;
        return Ok(());
    }

    let report = supervisor.run_component(spec).await?;
    handle_outcome(&report.outcome)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_run_pages_watched(
    plugin_host: Arc<plugins::PluginHost>,
    input: PathBuf,
    once: bool,
    fuel: Option<u64>,
    timeout_ms: Option<u64>,
    epoch_ms: Option<u64>,
    max_memory: Option<usize>,
    bind: String,
    debug_addr: Option<String>,
    debug_token: Option<String>,
) -> Result<()> {
    let compile_pages = |ph: Arc<plugins::PluginHost>, inp: PathBuf| async move {
        if ph.has_pages_host() {
            ph.compile_pages_tree_via_plugin(&inp, None)
                .await
                .map(|(site, wasm, _)| (site, wasm))
        } else {
            solid_compiler::compile_pages_tree(&inp, None)
                .map(|site| (site, solid_compiler::PAGES_SERVER_WASM.to_vec()))
                .map_err(|e| anyhow::anyhow!("{e}"))
        }
    };

    let (mut last_good, pages_server_wasm) = compile_pages(plugin_host.clone(), input.clone())
        .await
        .with_context(|| format!("failed to compile Grexie Pages site '{}'", input.display()))?;
    let mut snapshot = snapshot_pages_dir(&last_good.project_root, &last_good.watched_files);

    let epoch_interval = epoch_ms
        .or_else(|| timeout_ms.map(|_| 10))
        .map(Duration::from_millis);
    let metering = MeteringConfig {
        fuel,
        epoch_interval,
        max_memory_bytes: max_memory,
    };
    let engine = SolidEngine::new(metering)?;
    let supervisor = Supervisor::new_root(engine.clone());
    let _debug_srv = maybe_start_debug_server(&supervisor, debug_addr, debug_token).await?;
    attach_optional_extensions(&supervisor, UiModeArg::Cli);

    let component = engine.compile_component(&pages_server_wasm)?;
    let addr: SocketAddr = bind
        .parse()
        .with_context(|| format!("invalid bind address '{bind}'"))?;

    let build_pages_spec = |site: &solid_compiler::CompiledPagesSite| -> Result<WorkerSpec> {
        let mut public_files = BTreeMap::new();
        for (k, v) in &site.vfs_files {
            public_files.insert(k.clone(), bytes::Bytes::from(v.clone()));
        }
        let mut mounts = vec![solid_core::MountEntry::new(
            "/public",
            Arc::new(solid_core::EmbeddedFs::from_files(public_files)),
            true,
        )];
        if let Ok(host_fs) = solid_core::HostDirFs::new(&site.project_root, false) {
            mounts.push(solid_core::MountEntry::new(
                "/content",
                Arc::new(host_fs),
                false,
            ));
        }
        let mut spec = WorkerSpec::from_component(component.clone())
            .with_args(vec![site.artifact_name.clone()])
            .with_env(std::env::vars().collect())
            .with_fs_policy(FsPolicy::MountTable(mounts))
            .with_net_policy(NetPolicy::Deny);
        if let Some(f) = fuel {
            spec = spec.with_fuel(f);
        }
        if let Some(ms) = timeout_ms {
            spec = spec.with_timeout(Duration::from_millis(ms));
        }
        if let Some(mem) = max_memory {
            spec = spec.with_max_memory_bytes(mem);
        }
        Ok(spec)
    };

    let spec = build_pages_spec(&last_good)?;
    let mut running_http = Some(supervisor.serve_http(spec, addr).await?);
    let local_addr = running_http.as_ref().unwrap().local_addr();
    eprintln!(
        "solid: serving Grexie Pages '{}' ({} page(s)) on http://{} (https://pages.grexie.com)",
        last_good.artifact_name, last_good.page_count, local_addr
    );

    if once {
        tokio::signal::ctrl_c().await?;
        if let Some(srv) = running_http.take() {
            srv.shutdown().await;
        }
        return Ok(());
    }

    eprintln!(
        "solid: watching '{}' ({} file(s); live admin edits write to local directory) — press Ctrl-C to stop",
        last_good.project_root.display(),
        snapshot.len()
    );

    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    let mut interval = tokio::time::interval(Duration::from_millis(250));
    interval.tick().await;

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                if let Some(srv) = running_http.take() {
                    srv.shutdown().await;
                }
                break;
            }
            _ = interval.tick() => {
                let current = snapshot_pages_dir(&last_good.project_root, &last_good.watched_files);
                if current == snapshot {
                    continue;
                }
                let changed: Vec<PathBuf> = current
                    .iter()
                    .filter(|(k, v)| snapshot.get(*k) != Some(*v))
                    .map(|(k, _)| k.clone())
                    .chain(
                        snapshot
                            .keys()
                            .filter(|k| !current.contains_key(*k))
                            .cloned(),
                    )
                    .collect();
                snapshot = current;
                eprintln!(
                    "solid: detected change in {} ({} file(s)); rebuilding Grexie Pages...",
                    changed.first().map(|p| p.display().to_string()).unwrap_or_else(|| "site".into()),
                    changed.len()
                );
                match compile_pages(plugin_host.clone(), input.clone()).await {
                    Ok((replacement, _)) => {
                        match build_pages_spec(&replacement) {
                            Ok(new_spec) => {
                                last_good = replacement;
                                snapshot = snapshot_pages_dir(&last_good.project_root, &last_good.watched_files);
                                if let Some(srv) = running_http.take() {
                                    srv.shutdown().await;
                                }
                                let srv = supervisor.serve_http(new_spec, addr).await?;
                                eprintln!(
                                    "solid: Grexie Pages reloaded ({} page(s)) on http://{}",
                                    last_good.page_count,
                                    srv.local_addr()
                                );
                                running_http = Some(srv);
                            }
                            Err(e) => {
                                eprintln!("solid: pages reload spec error (retaining last good build): {e}");
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("solid: pages rebuild failed (retaining last good build): {e}");
                    }
                }
            }
        }
    }
    Ok(())
}

fn snapshot_pages_dir(
    root: &std::path::Path,
    extra_watched: &[PathBuf],
) -> BTreeMap<PathBuf, (u64, u128)> {
    let mut out = BTreeMap::new();
    fn walk(dir: &std::path::Path, out: &mut BTreeMap<PathBuf, (u64, u128)>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let fname = ent.file_name().to_string_lossy().into_owned();
            if matches!(fname.as_str(), ".git" | "node_modules" | "target" | "dist" | ".DS_Store")
                || (fname.starts_with('.')
                    && !matches!(
                        fname.as_str(),
                        ".well-known" | ".categories.yml" | ".tags.yml" | ".authors.yml"
                    ))
            {
                continue;
            }
            if p.is_dir() {
                walk(&p, out);
            } else if let Ok(meta) = std::fs::metadata(&p) {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                out.insert(p, (meta.len(), mtime));
            }
        }
    }
    walk(root, &mut out);
    for p in extra_watched {
        if let Ok(meta) = std::fs::metadata(p) {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            out.insert(p.clone(), (meta.len(), mtime));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn cmd_run_source_watched(
    plugin_host: Arc<plugins::PluginHost>,
    language: Language,
    input: PathBuf,
    once: bool,
    fuel: Option<u64>,
    timeout_ms: Option<u64>,
    epoch_ms: Option<u64>,
    max_memory: Option<usize>,
    bind: String,
    sandbox: bool,
    ui: UiModeArg,
    debug_addr: Option<String>,
    debug_token: Option<String>,
    args: Vec<String>,
) -> Result<()> {
    let compile_once = |ph: Arc<plugins::PluginHost>, lang: Language, inp: PathBuf| async move {
        if ph.has_language_host(lang) {
            ph.compile_project_to_memory(lang, &inp, None)
                .await
                .map(|(art, _)| art)
        } else {
            compile_to_memory(lang, &inp, None).map_err(|e| anyhow::anyhow!("{e}"))
        }
    };

    let compiled = compile_once(plugin_host.clone(), language, input.clone())
        .await
        .with_context(|| format!("failed to compile {language} project '{}'", input.display()))?;

    let mut last_good = compiled;
    let mut snapshot = snapshot_watched_files(language, &last_good.project_root, &last_good.watched_files);

    let effective_fuel = fuel.or_else(|| {
        last_good
            .manifest
            .as_ref()
            .and_then(|m| m.metering.fuel_default)
    });
    let effective_timeout_ms = timeout_ms;
    let effective_max_memory = max_memory.or_else(|| {
        last_good
            .manifest
            .as_ref()
            .and_then(|m| m.metering.max_memory_bytes)
    });
    let epoch_interval = epoch_ms
        .or_else(|| {
            last_good
                .manifest
                .as_ref()
                .and_then(|m| m.metering.epoch_interval_ms)
        })
        .or_else(|| effective_timeout_ms.map(|_| 10))
        .map(Duration::from_millis);
    let metering = MeteringConfig {
        fuel: effective_fuel,
        epoch_interval,
        max_memory_bytes: effective_max_memory,
    };
    let engine = SolidEngine::new(metering)?;
    let supervisor = Supervisor::new_root(engine.clone());
    let _debug_srv = maybe_start_debug_server(&supervisor, debug_addr, debug_token).await?;
    attach_optional_extensions(&supervisor, ui);

    let mut active_component = engine.compile_component(&last_good.component_bytes)?;

    if once {
        let spec = build_watched_worker_spec(
            active_component.clone(),
            &last_good,
            &args,
            sandbox,
            effective_fuel,
            effective_timeout_ms,
            effective_max_memory,
        )?;
        if supervisor.component_exports_http(&active_component) {
            let addr: SocketAddr = bind
                .parse()
                .with_context(|| format!("invalid bind address '{bind}'"))?;
            let server = supervisor.serve_http(spec, addr).await?;
            eprintln!(
                "solid: running {} '{}' on http://{}",
                language,
                last_good.artifact_name,
                server.local_addr()
            );
            tokio::signal::ctrl_c().await?;
            server.shutdown().await;
            return Ok(());
        }
        let report = supervisor.run_component(spec).await?;
        return handle_outcome(&report.outcome);
    }

    eprintln!(
        "solid: watching {} project '{}' ({} files) — press Ctrl-C to stop",
        language,
        last_good.artifact_name,
        snapshot.len()
    );

    let mut running_http: Option<solid_core::HttpServerHandle> = None;

    // Initial launch of the validated build.
    {
        let spec = build_watched_worker_spec(
            active_component.clone(),
            &last_good,
            &args,
            sandbox,
            effective_fuel,
            effective_timeout_ms,
            effective_max_memory,
        )?;
        if supervisor.component_exports_http(&active_component) {
            let addr: SocketAddr = bind
                .parse()
                .with_context(|| format!("invalid bind address '{bind}'"))?;
            let srv = supervisor.serve_http(spec, addr).await?;
            eprintln!("solid: serving HTTP on http://{}", srv.local_addr());
            running_http = Some(srv);
        } else {
            let report = supervisor.run_component(spec).await?;
            if !matches!(report.outcome, WorkerOutcome::Completed) {
                eprintln!("solid: initial run ended with {:?}", report.outcome);
            }
        }
    }

    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    let mut interval = tokio::time::interval(Duration::from_millis(250));
    interval.tick().await; // consume immediate first tick

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                if let Some(srv) = running_http.take() {
                    srv.shutdown().await;
                }
                break;
            }
            _ = interval.tick() => {
                let current = snapshot_watched_files(language, &last_good.project_root, &last_good.watched_files);
                if current == snapshot {
                    continue;
                }
                let changed = diff_changed_paths(&snapshot, &current);
                snapshot = current;
                eprintln!(
                    "solid: detected change in {} ({} file(s)); recompiling incrementally...",
                    changed.first().map(|p| p.display().to_string()).unwrap_or_else(|| "project".into()),
                    changed.len()
                );

                // Compile replacement in memory BEFORE disturbing the active running artifact
                // (invoking the cached .csolid language host plugin via Wasmtime on demand!).
                match compile_once(plugin_host.clone(), language, input.clone()).await {
                    Ok(replacement) => {
                        match engine.compile_component(&replacement.component_bytes) {
                            Ok(new_comp) => {
                                // Only swap and restart once the replacement artifact is fully valid!
                                last_good = replacement;
                                active_component = new_comp;
                                snapshot = snapshot_watched_files(
                                    language,
                                    &last_good.project_root,
                                    &last_good.watched_files,
                                );

                                if let Some(srv) = running_http.take() {
                                    srv.shutdown().await;
                                }

                                let spec = match build_watched_worker_spec(
                                    active_component.clone(),
                                    &last_good,
                                    &args,
                                    sandbox,
                                    effective_fuel,
                                    effective_timeout_ms,
                                    effective_max_memory,
                                ) {
                                    Ok(s) => s,
                                    Err(e) => {
                                        eprintln!("solid: reload spec error (retaining last good build): {e}");
                                        continue;
                                    }
                                };

                                eprintln!(
                                    "solid: reload succeeded ({} bytes); restarting '{}'...",
                                    last_good.component_bytes.len(),
                                    last_good.artifact_name
                                );

                                if supervisor.component_exports_http(&active_component) {
                                    let addr: SocketAddr = bind.parse()?;
                                    let srv = supervisor.serve_http(spec, addr).await?;
                                    eprintln!("solid: serving HTTP on http://{}", srv.local_addr());
                                    running_http = Some(srv);
                                } else {
                                    match supervisor.run_component(spec).await {
                                        Ok(report) => {
                                            if !matches!(report.outcome, WorkerOutcome::Completed) {
                                                eprintln!("solid: run ended with {:?}", report.outcome);
                                            }
                                        }
                                        Err(e) => {
                                            eprintln!("solid: execution error: {e}");
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "solid: Wasm validation failed; retaining last successful build:\n  {e}"
                                );
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "solid: compilation failed; retaining last successful build:\n  {e}"
                        );
                    }
                }
            }
        }
    }

    Ok(())
}

fn build_watched_worker_spec(
    component: wasmtime::component::Component,
    compiled: &solid_compiler::CompiledMemoryArtifact,
    extra_args: &[String],
    sandbox: bool,
    fuel: Option<u64>,
    timeout_ms: Option<u64>,
    max_memory: Option<usize>,
) -> Result<WorkerSpec> {
    let mut guest_args = vec![compiled.artifact_name.clone()];
    guest_args.extend(extra_args.iter().cloned());

    let fs_policy = if sandbox {
        FsPolicy::Deny
    } else if let Some(manifest) = &compiled.manifest {
        if !manifest.embed.mounts.is_empty() {
            let mut mount_entries = Vec::new();
            for m in &manifest.embed.mounts {
                let src = compiled.project_root.join(&m.source);
                let mut files = BTreeMap::new();
                if src.is_dir() {
                    collect_dir_for_run(&src, &src, &mut files)?;
                    mount_entries.push(solid_core::MountEntry::new(
                        m.target.clone(),
                        Arc::new(solid_core::EmbeddedFs::from_files(files)),
                        m.readonly,
                    ));
                } else if src.is_file() {
                    let data = std::fs::read(&src)?;
                    let trimmed = m.target.trim_end_matches('/');
                    let (dir, fname) = match trimmed.rfind('/') {
                        Some(0) => ("/".to_string(), trimmed[1..].to_string()),
                        Some(i) => (trimmed[..i].to_string(), trimmed[i + 1..].to_string()),
                        None => ("/".to_string(), trimmed.to_string()),
                    };
                    files.insert(fname, bytes::Bytes::from(data));
                    mount_entries.push(solid_core::MountEntry::new(
                        dir,
                        Arc::new(solid_core::EmbeddedFs::from_files(files)),
                        m.readonly,
                    ));
                }
            }
            FsPolicy::MountTable(mount_entries)
        } else {
            FsPolicy::inherit_cwd()?
        }
    } else {
        FsPolicy::inherit_cwd()?
    };

    let net_policy = if sandbox {
        NetPolicy::Deny
    } else {
        NetPolicy::InheritRaw
    };

    let mut spec = WorkerSpec::from_component(component)
        .with_args(guest_args)
        .with_env(std::env::vars().collect())
        .with_fs_policy(fs_policy)
        .with_net_policy(net_policy);
    if let Some(f) = fuel {
        spec = spec.with_fuel(f);
    }
    if let Some(ms) = timeout_ms {
        spec = spec.with_timeout(Duration::from_millis(ms));
    }
    if let Some(mem) = max_memory {
        spec = spec.with_max_memory_bytes(mem);
    }
    Ok(spec)
}

fn snapshot_watched_files(
    language: Language,
    project_root: &Path,
    explicit_watched: &[PathBuf],
) -> BTreeMap<PathBuf, [u8; 32]> {
    let mut files = BTreeMap::new();
    for p in explicit_watched {
        if let Ok(bytes) = std::fs::read(p) {
            files.insert(p.clone(), sha256_bytes(&bytes));
        }
    }
    if project_root.is_dir() {
        scan_watch_dir(language, project_root, &mut files, 0);
    }
    files
}

fn scan_watch_dir(
    language: Language,
    dir: &Path,
    out: &mut BTreeMap<PathBuf, [u8; 32]>,
    depth: usize,
) {
    if depth > 8 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let fname = entry.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if matches!(
                fname.as_str(),
                ".git" | "node_modules" | "target" | "build" | "dist" | "bin" | "obj" | ".gradle"
            ) {
                continue;
            }
            scan_watch_dir(language, &p, out, depth + 1);
        } else if p.is_file() {
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            let is_manifest = matches!(
                fname.as_str(),
                "package.json"
                    | "tsconfig.json"
                    | "solid.toml"
                    | "Cargo.toml"
                    | "go.mod"
                    | "CMakeLists.txt"
                    | "meson.build"
                    | "vcpkg.json"
                    | "Makefile"
                    | "Package.swift"
                    | "build.gradle"
                    | "build.gradle.kts"
                    | "settings.gradle"
                    | "settings.gradle.kts"
                    | "pom.xml"
                    | "pyproject.toml"
                    | "Gemfile"
            ) || fname.ends_with(".csproj")
                || fname.ends_with(".vbproj")
                || fname.ends_with(".gemspec");

            if is_manifest || language.extensions().contains(&ext) {
                let canon = std::fs::canonicalize(&p).unwrap_or(p);
                if !out.contains_key(&canon) {
                    if let Ok(bytes) = std::fs::read(&canon) {
                        out.insert(canon, sha256_bytes(&bytes));
                    }
                }
            }
        }
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

fn diff_changed_paths(
    old: &BTreeMap<PathBuf, [u8; 32]>,
    new: &BTreeMap<PathBuf, [u8; 32]>,
) -> Vec<PathBuf> {
    let mut changed = Vec::new();
    for (p, hash) in new {
        if old.get(p) != Some(hash) {
            changed.push(p.clone());
        }
    }
    for p in old.keys() {
        if !new.contains_key(p) {
            changed.push(p.clone());
        }
    }
    changed
}

fn collect_dir_for_run(
    root: &std::path::Path,
    dir: &std::path::Path,
    out: &mut std::collections::BTreeMap<String, bytes::Bytes>,
) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            bail!("symlinks are forbidden in embedded mounts: '{}'", path.display());
        }
        if meta.is_dir() {
            collect_dir_for_run(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, bytes::Bytes::from(std::fs::read(&path)?));
        }
    }
    Ok(())
}

fn handle_outcome(outcome: &WorkerOutcome) -> Result<()> {
    match outcome {
        WorkerOutcome::Completed => Ok(()),
        WorkerOutcome::OutOfFuel => bail!("worker exhausted fuel budget (OutOfFuel)"),
        WorkerOutcome::TimedOut => bail!("worker exceeded wall-clock deadline (TimedOut)"),
        WorkerOutcome::Cancelled => bail!("worker was cancelled (Cancelled)"),
        WorkerOutcome::Trapped(msg) => bail!("worker trapped: {msg}"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_build(
    plugin_host: Arc<plugins::PluginHost>,
    input: PathBuf,
    language: Option<Language>,
    is_pages: bool,
    output: Option<PathBuf>,
    name: Option<String>,
    precompile: bool,
    sign_key: Option<String>,
    plugin_kind: Option<String>,
    plugin_lang: Option<String>,
    plugin_desc: Option<String>,
) -> Result<()> {
    // Grexie Pages (`solid build --pages <dir>`): compiled via `pages.solid-plugin` when installed
    // (loaded on demand, cached as `.csolid` in tmp, executed via Wasmtime), with embedded fallback.
    if is_pages {
        let sk = sign_key
            .as_deref()
            .map(parse_ed25519_signing_key)
            .transpose()?;
        let (summary, via_plugin) = if plugin_host.has_pages_host() {
            let (s, plug) = plugin_host
                .build_pages_bundle_via_plugin(&input, output, name.as_deref(), precompile, sk.as_ref())
                .await?;
            (s, Some(plug))
        } else {
            let s = solid_compiler::build_pages_bundle(
                &input,
                output,
                name.as_deref(),
                precompile,
                sk.as_ref(),
            )?;
            (s, None)
        };
        let host_note = match via_plugin {
            Some(p) => format!(
                ", host=pages.solid-plugin ({})",
                if p.cache_hit { "csolid-hit" } else { "csolid-compiled" }
            ),
            None => String::new(),
        };
        println!(
            "Built Grexie Pages .solid bundle {} ({} bytes, app={}, signed={}, sha256={}...{host_note})",
            summary.output_path.display(),
            summary.bytes_written,
            summary.artifact_name,
            summary.signed,
            summary.sha256_prefix,
        );
        return Ok(());
    }

    // Source-language compilation through Solid's .solid-plugin language host (loaded on demand,
    // cached as .csolid in tmp, and executed via Wasmtime), with embedded fallback if not installed.
    if let Some(lang) = language {
        let sk = sign_key
            .as_deref()
            .map(parse_ed25519_signing_key)
            .transpose()?;
        let (summary, via_plugin) = if plugin_host.has_language_host(lang) {
            let (s, plug) = plugin_host
                .build_project_to_disk(lang, &input, output, name.as_deref(), precompile, sk.as_ref())
                .await?;
            (s, Some(plug))
        } else {
            let s = build_with_pipeline(&PipelineOptions {
                language: lang,
                input,
                output,
                name,
                precompile,
                signing_key: sk,
            })?;
            (s, None)
        };
        let host_note = match via_plugin {
            Some(p) => format!(
                ", host={}.solid-plugin ({})",
                lang.display_name(),
                if p.cache_hit { "csolid-hit" } else { "csolid-compiled" }
            ),
            None => String::new(),
        };
        if summary.is_bundle {
            println!(
                "Built {} portable .solid bundle {} ({} bytes, app={}, signed={}, sha256={}...{host_note})",
                summary.language,
                summary.output_path.display(),
                summary.bytes_written,
                summary.artifact_name,
                summary.signed,
                summary.sha256_prefix,
            );
        } else {
            println!(
                "Built {} .solid artifact {} ({} bytes, entry={}, signed={}, sha256={}...{host_note})",
                summary.language,
                summary.output_path.display(),
                summary.bytes_written,
                summary.entry,
                summary.signed,
                summary.sha256_prefix,
            );
        }
        return Ok(());
    }

    let output = output.unwrap_or_else(|| {
        let stem = input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("module");
        PathBuf::from(format!("{stem}.solid"))
    });

    // Building from a solid.toml manifest produces a portable runtime-less .solid bundle
    // containing the manifest, entry/child modules, and all embedded VFS mounts!
    if input.extension().and_then(|s| s.to_str()) == Some("toml") {
        let sk = sign_key
            .as_deref()
            .map(parse_ed25519_signing_key)
            .transpose()?;
        let footer = package_bundle(&input, &output, sk.as_ref())?;
        println!(
            "Built portable .solid bundle {} (archive={} bytes, signed={}, sha256={}...)",
            output.display(),
            footer.archive_len,
            footer.sig_flags == 1,
            &hex::encode(footer.archive_sha256)[..12]
        );
        return Ok(());
    }

    let raw = std::fs::read(&input)
        .with_context(|| format!("failed to read '{}'", input.display()))?;
    let artifact_name = name.unwrap_or_else(|| {
        input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("module")
            .to_string()
    });
    let sk = sign_key
        .as_deref()
        .map(parse_ed25519_signing_key)
        .transpose()?;
    let engine = if precompile {
        Some(SolidEngine::new(MeteringConfig::unmetered())?)
    } else {
        None
    };

    let mut artifact =
        SolidArtifact::build_from_bytes(&raw, artifact_name, engine.as_ref(), sk.as_ref())?;
    if let Some(kind) = plugin_kind {
        let lang_parsed = plugin_lang.as_deref().and_then(Language::parse_name);
        let (cli_flags, extensions, manifests, default_desc) = match lang_parsed {
            Some(l) => language_plugin_manifest_fields(l),
            None if kind == "pages-host"
                || plugin_lang
                    .as_deref()
                    .map(|l| l.eq_ignore_ascii_case("pages"))
                    .unwrap_or(false) =>
            {
                (
                    vec!["--pages".to_string()],
                    vec!["md".to_string(), "css".to_string()],
                    vec![
                        "solid.toml".to_string(),
                        ".categories.yml".to_string(),
                        ".tags.yml".to_string(),
                        ".authors.yml".to_string(),
                    ],
                    "Grexie Pages Markdown site compiler & runtime (https://pages.grexie.com)"
                        .to_string(),
                )
            }
            None if kind == "platform-assembler" => {
                let plat = plugin_lang.as_deref().unwrap_or("native");
                (
                    vec![format!("--platform {plat}")],
                    vec!["solid".to_string(), "wasm".to_string()],
                    vec!["solid.toml".to_string()],
                    format!(
                        "Zero-LLVM native machine-code compiler & executable assembler for {plat} (solid-opt/v1 -> solid-isel-regalloc/v1 -> solid-link/v1)"
                    ),
                )
            }
            None => (vec![], vec![], vec![], format!("Solid {kind} plugin")),
        };
        artifact = artifact.with_plugin_metadata(
            solid_pkg::PluginManifestMeta {
                protocol: "solid-plugin/1".to_string(),
                kind,
                language: plugin_lang,
                cli_flags,
                extensions,
                manifests,
                description: plugin_desc.unwrap_or(default_desc),
            },
            sk.as_ref(),
        )?;
    }
    let encoded = artifact.to_bytes()?;
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&output, &encoded)
        .with_context(|| format!("failed to write '{}'", output.display()))?;
    println!(
        "Built {} ({} bytes, entry={}, sha256={}...)",
        output.display(),
        encoded.len(),
        artifact.metadata.entry,
        &artifact.metadata.component_sha256[..12]
    );
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetPlatform {
    DarwinArm64,
    DarwinAmd64,
    LinuxArm64,
    LinuxAmd64,
    WindowsAmd64,
    WindowsArm64,
    Wasm,
}

impl TargetPlatform {
    fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "darwin/arm64" | "darwin-arm64" | "macos/arm64" | "macos-arm64"
            | "aarch64-apple-darwin" => Ok(Self::DarwinArm64),
            "darwin/amd64" | "darwin-amd64" | "darwin/x86_64" | "macos/amd64"
            | "macos-amd64" | "macos/x86_64" | "x86_64-apple-darwin" => Ok(Self::DarwinAmd64),
            "linux/arm64" | "linux-arm64" | "linux/aarch64" | "aarch64-unknown-linux-gnu"
            | "aarch64-unknown-linux-musl" => Ok(Self::LinuxArm64),
            "linux/amd64" | "linux-amd64" | "linux/x86_64" | "x86_64-unknown-linux-gnu"
            | "x86_64-unknown-linux-musl" => Ok(Self::LinuxAmd64),
            "windows/amd64" | "windows-amd64" | "windows/x86_64" | "win/amd64" | "win-amd64"
            | "x86_64-pc-windows-msvc" | "x86_64-pc-windows-gnu" => Ok(Self::WindowsAmd64),
            "windows/arm64" | "windows-arm64" | "win/arm64" | "win-arm64"
            | "aarch64-pc-windows-msvc" => Ok(Self::WindowsArm64),
            "wasm" | "wasm32" | "wasip2" | "wasm/wasip2" | "wasm32/wasip2" | "wasm32-wasip2"
            | "browser" | "portable" => Ok(Self::Wasm),
            other => bail!(
                "unsupported platform '{other}'; supported platforms: \
                 darwin/arm64, darwin/amd64, linux/arm64, linux/amd64, \
                 windows/amd64, windows/arm64, wasm"
            ),
        }
    }

    fn host() -> Option<Self> {
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos", "aarch64") => Some(Self::DarwinArm64),
            ("macos", "x86_64") => Some(Self::DarwinAmd64),
            ("linux", "aarch64") => Some(Self::LinuxArm64),
            ("linux", "x86_64") => Some(Self::LinuxAmd64),
            ("windows", "x86_64") => Some(Self::WindowsAmd64),
            ("windows", "aarch64") => Some(Self::WindowsArm64),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::DarwinArm64 => "darwin/arm64",
            Self::DarwinAmd64 => "darwin/amd64",
            Self::LinuxArm64 => "linux/arm64",
            Self::LinuxAmd64 => "linux/amd64",
            Self::WindowsAmd64 => "windows/amd64",
            Self::WindowsArm64 => "windows/arm64",
            Self::Wasm => "wasm32/wasip2",
        }
    }

    fn slug(self) -> &'static str {
        match self {
            Self::DarwinArm64 => "darwin-arm64",
            Self::DarwinAmd64 => "darwin-amd64",
            Self::LinuxArm64 => "linux-arm64",
            Self::LinuxAmd64 => "linux-amd64",
            Self::WindowsAmd64 => "windows-amd64",
            Self::WindowsArm64 => "windows-arm64",
            Self::Wasm => "wasm32-wasip2",
        }
    }

    fn is_windows(self) -> bool {
        matches!(self, Self::WindowsAmd64 | Self::WindowsArm64)
    }

    fn verify_binary_magic(self, bytes: &[u8]) -> Result<()> {
        if bytes.len() < 4 {
            bail!("runtime stub for {} is truncated", self.label());
        }
        let ok = match self {
            Self::LinuxArm64 | Self::LinuxAmd64 => &bytes[..4] == b"\x7fELF",
            Self::DarwinArm64 | Self::DarwinAmd64 => {
                matches!(
                    &bytes[..4],
                    [0xCF, 0xFA, 0xED, 0xFE]
                        | [0xFE, 0xED, 0xFA, 0xCF]
                        | [0xCA, 0xFE, 0xBA, 0xBE]
                        | [0xBE, 0xBA, 0xFE, 0xCA]
                )
            }
            Self::WindowsAmd64 | Self::WindowsArm64 => &bytes[..2] == b"MZ",
            Self::Wasm => true,
        };
        if !ok {
            bail!(
                "runtime stub binary header does not match target platform {}",
                self.label()
            );
        }
        Ok(())
    }
}

fn resolve_target_stub(platform: TargetPlatform, explicit_stub: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = explicit_stub {
        let head = std::fs::read(&p)
            .with_context(|| format!("failed to read --stub '{}'", p.display()))?;
        platform.verify_binary_magic(&head)?;
        return Ok(p);
    }

    if TargetPlatform::host() == Some(platform) {
        return std::env::current_exe().context("could not resolve current executable as stub");
    }

    let ext = if platform.is_windows() { ".exe" } else { "" };
    let stub_filename = format!("solid-{}{}", platform.slug(), ext);

    let mut search_paths = Vec::new();
    if let Ok(dir) = std::env::var("SOLID_STUBS_DIR") {
        if !dir.trim().is_empty() {
            search_paths.push(PathBuf::from(dir).join(&stub_filename));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            search_paths.push(parent.join("stubs").join(&stub_filename));
            search_paths.push(parent.join(&stub_filename));
        }
    }
    let solid_home = std::env::var("SOLID_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            std::env::var("HOME")
                .map(|h| PathBuf::from(h).join(".solid"))
                .unwrap_or_else(|_| PathBuf::from(".solid"))
        });
    let cache_path = solid_home.join("stubs").join(&stub_filename);
    search_paths.push(cache_path.clone());

    for cand in &search_paths {
        if cand.is_file() {
            if let Ok(bytes) = std::fs::read(cand) {
                if platform.verify_binary_magic(&bytes).is_ok() {
                    return Ok(cand.clone());
                }
            }
        }
    }

    // Download official prebuilt runtime stub for the requested platform and cache it.
    let base_url = std::env::var("SOLID_BASE_URL")
        .unwrap_or_else(|_| "https://solid.grexie.com".to_string());
    let base_url = base_url.trim_end_matches('/');
    let url = format!("{base_url}/downloads/solid-{}.tar.gz", platform.slug());

    eprintln!(
        "solid pkg: downloading runtime stub for {} from {}...",
        platform.label(),
        url
    );
    let tmp_dir = std::env::temp_dir().join(format!(
        "solid-stub-{}-{}",
        platform.slug(),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir)?;
    let tgz_path = tmp_dir.join("stub.tar.gz");

    let mut curl = std::process::Command::new("curl");
    if base_url.starts_with("https://") {
        curl.args(["--proto", "=https", "--tlsv1.2"]);
    }
    let status = curl
        .args(["-fsSL", &url, "-o"])
        .arg(&tgz_path)
        .status()
        .context("failed to invoke curl to fetch target platform runtime stub")?;
    if !status.success() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        bail!(
            "no prebuilt runtime stub available for {} at {} (pass --stub <path> to supply one locally)",
            platform.label(),
            url
        );
    }

    let extract_dir = tmp_dir.join("extract");
    std::fs::create_dir_all(&extract_dir)?;
    let tar_ok = std::process::Command::new("tar")
        .args(["-xzf"])
        .arg(&tgz_path)
        .arg("-C")
        .arg(&extract_dir)
        .status()
        .context("failed to invoke tar to extract target platform runtime stub")?;
    if !tar_ok.success() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        bail!("failed to extract runtime stub archive from {}", url);
    }

    let bin_name = if platform.is_windows() { "solid.exe" } else { "solid" };
    let mut found: Option<PathBuf> = None;
    for candidate in [
        extract_dir.join(bin_name),
        extract_dir.join(&stub_filename),
    ] {
        if candidate.is_file() {
            found = Some(candidate);
            break;
        }
    }
    let Some(src_bin) = found else {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        bail!("downloaded archive {} did not contain '{}'", url, bin_name);
    };

    let bin_bytes = std::fs::read(&src_bin)?;
    platform.verify_binary_magic(&bin_bytes)?;
    if let Some(parent) = cache_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&cache_path, &bin_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&cache_path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&cache_path, perms)?;
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(cache_path)
}

async fn cmd_pkg(
    plugin_host: Arc<plugins::PluginHost>,
    manifest: PathBuf,
    output: PathBuf,
    bundle: bool,
    stub: Option<PathBuf>,
    platform: Option<String>,
    sign_key: Option<String>,
) -> Result<()> {
    let sk = sign_key
        .as_deref()
        .map(parse_ed25519_signing_key)
        .transpose()?;

    let target_platform = match platform.as_deref() {
        Some(p) => Some(TargetPlatform::parse(p)?),
        None => None,
    };

    let as_bundle = bundle
        || target_platform == Some(TargetPlatform::Wasm)
        || (target_platform.is_none()
            && stub.is_none()
            && output.extension().and_then(|s| s.to_str()) == Some("solid"));

    if as_bundle {
        let footer = package_bundle(&manifest, &output, sk.as_ref())?;
        println!(
            "Bundled {} (platform=wasm32/wasip2, portable .solid bundle, archive={} bytes, signed={}, sha256={}...)",
            output.display(),
            footer.archive_len,
            footer.sig_flags == 1,
            &hex::encode(footer.archive_sha256)[..12]
        );
        return Ok(());
    }

    let effective_platform = target_platform.or_else(TargetPlatform::host);

    // Path A: Native Machine-Code Executable Assembly via `pkg-<platform>.solid-plugin`!
    // Compiles `.solid` directly to optimized native machine instructions (zero LLVM, zero external linker)
    // and assembles the target platform executable format (ELF64 / Mach-O 64-bit / PE32+).
    if stub.is_none() {
        if let Some(tp) = effective_platform {
            if plugin_host.has_platform_assembler(tp.slug()) {
                let candidate = resolve_standalone_solid_input(&manifest)?;
                if let Some((solid_bytes, app_name)) = candidate {
                    match plugin_host
                        .assemble_native_via_plugin(tp.slug(), &solid_bytes, &app_name)
                        .await
                    {
                        Ok(assembled) => {
                            if let Some(parent) = output.parent() {
                                if !parent.as_os_str().is_empty() {
                                    std::fs::create_dir_all(parent)?;
                                }
                            }
                            std::fs::write(&output, &assembled.binary_bytes).with_context(|| {
                                format!("failed to write assembled executable '{}'", output.display())
                            })?;
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                let mut perms = std::fs::metadata(&output)?.permissions();
                                perms.set_mode(0o755);
                                std::fs::set_permissions(&output, perms)?;
                            }
                            println!(
                                "Assembled {} (platform={}, format={}, arch={}, {} bytes, {} text bytes, {} funcs, zero-LLVM, host={}.solid-plugin ({}), sha256={}...)",
                                output.display(),
                                assembled.platform,
                                assembled.format,
                                assembled.arch,
                                assembled.total_bytes,
                                assembled.text_bytes,
                                assembled.functions_compiled,
                                assembled.plugin_name,
                                if assembled.cache_hit { "csolid-hit" } else { "csolid-compiled" },
                                &assembled.sha256[..12.min(assembled.sha256.len())]
                            );
                            return Ok(());
                        }
                        Err(e) => {
                            // If input was a direct `.solid`/`.wasm` file (no solid.toml), surface error directly;
                            // if input was a solid.toml requiring full WASI P2 host (HTTP/VFS/DB/etc.), fall through cleanly.
                            if manifest.extension().and_then(|s| s.to_str()) != Some("toml") {
                                return Err(e);
                            }
                            eprintln!(
                                "solid pkg: app requires full WASI P2 host ({e}); falling back to host-linked packaging"
                            );
                        }
                    }
                }
            } else if manifest.extension().and_then(|s| s.to_str()) != Some("toml") {
                bail!(
                    "no platform assembler plugin discovered for {} (expected pkg-{}.solid-plugin next to solid)",
                    tp.label(),
                    tp.slug()
                );
            }
        }
    }

    let (stub_path, plat_label) = match target_platform {
        Some(tp) => (resolve_target_stub(tp, stub)?, tp.label().to_string()),
        None => {
            let p = match stub {
                Some(p) => p,
                None => {
                    std::env::current_exe().context("could not resolve current executable as stub")?
                }
            };
            let lbl = TargetPlatform::host()
                .map(|h| h.label().to_string())
                .unwrap_or_else(|| format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH));
            (p, lbl)
        }
    };

    let footer = package_executable(&manifest, &stub_path, &output, sk.as_ref())?;
    println!(
        "Packaged {} (platform={}, archive={} bytes, signed={}, sha256={}...)",
        output.display(),
        plat_label,
        footer.archive_len,
        footer.sig_flags == 1,
        &hex::encode(footer.archive_sha256)[..12]
    );
    Ok(())
}

/// Resolves a direct `.solid`/`.wasm` file or a single-module `solid.toml` (with no embedded VFS mounts
/// or extra worker modules) for zero-runtime native machine-code assembly.
fn resolve_standalone_solid_input(input: &Path) -> Result<Option<(Vec<u8>, String)>> {
    let ext = input
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ext == "solid" || ext == "wasm" {
        let raw = std::fs::read(input)
            .with_context(|| format!("failed to read '{}'", input.display()))?;
        let name = input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("solid-app")
            .to_string();
        return Ok(Some((raw, name)));
    }
    if ext == "toml" {
        let raw_toml = std::fs::read_to_string(input)
            .with_context(|| format!("failed to read '{}'", input.display()))?;
        let manifest = solid_pkg::SolidManifest::from_toml_str(&raw_toml)?;
        if !manifest.embed.mounts.is_empty()
            || !manifest.embed.modules.is_empty()
            || !matches!(manifest.app.mode, AppMode::Cli)
        {
            return Ok(None);
        }
        let base_dir = input
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let entry_path = solid_pkg::resolve_confined_path(base_dir, &manifest.app.entry)?;
        let raw = std::fs::read(&entry_path)
            .with_context(|| format!("failed to read entry module '{}'", entry_path.display()))?;
        return Ok(Some((raw, manifest.app.name)));
    }
    Ok(None)
}

fn cmd_bundle(
    entry: PathBuf,
    modules: Vec<PathBuf>,
    output: PathBuf,
    name: Option<String>,
    mounts: Vec<String>,
    sign_key: Option<String>,
) -> Result<()> {
    let bundle_name = name.unwrap_or_else(|| {
        output
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("bundle")
            .to_string()
    });
    let mut parsed_mounts = Vec::new();
    for spec in mounts {
        let parts: Vec<&str> = spec.split(':').collect();
        if parts.len() < 2 || parts.len() > 3 {
            bail!("invalid --mount '{spec}'; expected 'source:target' or 'source:target:rw'");
        }
        let readonly = parts.get(2).map(|&m| m != "rw").unwrap_or(true);
        parsed_mounts.push((PathBuf::from(parts[0]), parts[1].to_string(), readonly));
    }
    let sk = sign_key
        .as_deref()
        .map(parse_ed25519_signing_key)
        .transpose()?;
    let footer = bundle_solids(
        bundle_name,
        &entry,
        &modules,
        &parsed_mounts,
        &output,
        sk.as_ref(),
    )?;
    println!(
        "Bundled {} ({} .solid files, archive={} bytes, signed={}, sha256={}...)",
        output.display(),
        1 + modules.len(),
        footer.archive_len,
        footer.sig_flags == 1,
        &hex::encode(footer.archive_sha256)[..12]
    );
    Ok(())
}

fn cmd_inspect(path: PathBuf) -> Result<()> {
    let raw = std::fs::read(&path)?;
    if let Some(cinfo) = plugins::inspect_csolid_bytes(&raw) {
        println!("Type: .csolid precompiled plugin cache");
        println!("Source SHA-256: {}", cinfo.source_sha256);
        println!("Payload SHA-256: {}", cinfo.payload_sha256);
        println!("Precompiled bytes: {}", cinfo.payload_len);
        println!("Integrity OK: {}", cinfo.integrity_ok);
        return Ok(());
    }
    if SolidArtifact::is_solid_envelope(&raw) {
        let art = SolidArtifact::from_bytes(&raw)?;
        let is_plugin = path.extension().and_then(|s| s.to_str()) == Some("solid-plugin");
        println!("Type: {}", if is_plugin { ".solid-plugin" } else { ".solid artifact" });
        println!("Name: {}", art.metadata.name);
        println!("Version: {}", art.metadata.version);
        println!("Entry: {}", art.metadata.entry);
        println!("Component bytes: {}", art.component_bytes.len());
        println!("SHA-256: {}", art.metadata.component_sha256);
        println!("Precompiled (.cwasm): {}", art.cwasm_bytes.is_some());
        if let Some(rt) = &art.metadata.runtime_stub {
            println!(
                "Runtime stub: {}@{} ({} bytes, sha256={}..., embedded={})",
                rt.language,
                rt.version,
                rt.size,
                &rt.sha256[..12.min(rt.sha256.len())],
                art.runtime_stub_bytes.is_some()
            );
        }
        if let Some(pm) = &art.metadata.plugin {
            println!(
                "Plugin manifest: {} ({}{})",
                pm.kind,
                pm.protocol,
                pm.language
                    .as_deref()
                    .map(|l| format!(", lang={l}"))
                    .unwrap_or_default()
            );
            if !pm.cli_flags.is_empty() {
                println!("  Flags: {}", pm.cli_flags.join(", "));
            }
            if !pm.extensions.is_empty() {
                println!("  Extensions: {}", pm.extensions.join(", "));
            }
            if !pm.manifests.is_empty() {
                println!("  Project manifests: {}", pm.manifests.join(", "));
            }
            if !pm.description.is_empty() {
                println!("  Description: {}", pm.description);
            }
        }
        println!("Signed: {}", art.signature.is_some());
        return Ok(());
    }
    if let Some(bundle) = load_embedded_bundle(&path)? {
        if bundle.footer.archive_offset == 0 {
            println!("Type: portable .solid bundle (no runtime stub)");
        } else {
            println!("Type: packaged Solid executable");
        }
        println!("App: {}", bundle.manifest.app.name);
        println!("Entry: {}", bundle.manifest.app.entry);
        println!("Mode: {:?}", bundle.manifest.app.mode);
        println!("Modules: {}", bundle.modules.len());
        for (name, data) in &bundle.modules {
            println!("  - {} ({} bytes)", name, data.len());
        }
        if !bundle.runtimes.is_empty() {
            println!("Deduplicated runtimes: {}", bundle.runtimes.len());
            for (sha, data) in &bundle.runtimes {
                println!("  - sha256:{}... ({} bytes)", &sha[..12.min(sha.len())], data.len());
            }
        }
        println!("Mounts: {}", bundle.mounts.len());
        for m in &bundle.mounts {
            println!(
                "  - {} (readonly={}, {} files)",
                m.target,
                m.readonly,
                m.files.len()
            );
        }
        println!("Signed: {}", bundle.footer.sig_flags == 1);
        return Ok(());
    }
    bail!(
        "'{}' is neither a .solid artifact nor a packaged Solid executable",
        path.display()
    );
}

async fn maybe_start_debug_server(
    supervisor: &Supervisor,
    cli_addr: Option<String>,
    cli_token: Option<String>,
) -> Result<Option<solid_core::DebugServerHandle>> {
    let addr_str = cli_addr.or_else(|| std::env::var("SOLID_DEBUG_ADDR").ok());
    let Some(addr_str) = addr_str.filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    let addr: SocketAddr = addr_str
        .parse()
        .with_context(|| format!("invalid solid-debug address '{addr_str}'"))?;
    let token = cli_token
        .or_else(|| std::env::var("SOLID_DEBUG_TOKEN").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(generate_debug_token);
    let handle = supervisor.start_remote_debugger(addr, token).await?;
    eprintln!(
        "solid-debug: listening on http://{} (Authorization: Bearer {})",
        handle.local_addr(),
        handle.auth_token()
    );
    Ok(Some(handle))
}

async fn cmd_debug(url: String, action: String, token: Option<String>) -> Result<()> {
    let token = token
        .or_else(|| std::env::var("SOLID_DEBUG_TOKEN").ok())
        .ok_or_else(|| anyhow::anyhow!("missing --token or SOLID_DEBUG_TOKEN"))?;
    if token.contains('\r') || token.contains('\n') || token.contains('\0') {
        bail!("debug token contains forbidden CR/LF/NUL characters");
    }

    let stripped = url
        .trim_end_matches('/')
        .strip_prefix("http://")
        .ok_or_else(|| anyhow::anyhow!("solid debug expects an http://host:port URL"))?;
    if stripped.contains('\r') || stripped.contains('\n') || stripped.contains('\0') || stripped.contains('/') {
        bail!("invalid debug server host:port '{stripped}'");
    }
    let (method, path, body) = if action == "health" {
        ("GET", "/debug/v1/health".to_string(), None)
    } else if action == "metrics" {
        ("GET", "/debug/v1/metrics".to_string(), None)
    } else if action == "prometheus" {
        ("GET", "/debug/v1/metrics?format=prometheus".to_string(), None)
    } else if action == "workers" {
        ("GET", "/debug/v1/workers".to_string(), None)
    } else if action == "events" {
        ("GET", "/debug/v1/events".to_string(), None)
    } else if let Some(id_str) = action.strip_prefix("cancel:") {
        let id: u64 = id_str
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid worker id '{id_str}' (expected u64)"))?;
        ("POST", format!("/debug/v1/workers/{id}/cancel"), Some("{}".to_string()))
    } else if let Some(rest) = action.strip_prefix("add-fuel:") {
        let (id_str, delta_str) = rest
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("expected add-fuel:<worker-id>:<delta>"))?;
        let id: u64 = id_str
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid worker id '{id_str}' (expected u64)"))?;
        let delta: u64 = delta_str
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid fuel delta '{delta_str}' (expected u64)"))?;
        (
            "POST",
            format!("/debug/v1/workers/{id}/add-fuel"),
            Some(format!(r#"{{"delta":{delta}}}"#)),
        )
    } else {
        bail!("unknown debug action '{action}' (expected: health, metrics, prometheus, workers, events, cancel:<id>, add-fuel:<id>:<delta>)");
    };

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(stripped)
        .await
        .with_context(|| format!("failed to connect to solid-debug at {stripped}"))?;
    let body_str = body.unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {stripped}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
        body_str.len()
    );
    stream.write_all(req.as_bytes()).await?;
    let mut resp = Vec::new();
    (&mut stream)
        .take((16 * 1024 * 1024 + 1) as u64)
        .read_to_end(&mut resp)
        .await?;
    let text = String::from_utf8_lossy(&resp);
    let resp_body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or(text.as_ref());
    println!("{resp_body}");
    Ok(())
}

async fn cmd_plugins(
    plugin_host: &plugins::PluginHost,
    name: Option<String>,
    warm: bool,
    args: Vec<String>,
) -> Result<()> {
    if let Some(plugin_name) = name {
        let plugin = plugin_host.ensure_loaded(&plugin_name)?;
        let mut guest_args = vec![plugin.descriptor.name.clone()];
        guest_args.extend(args);
        let (outcome, stdout, stderr) = plugin_host
            .run_plugin_raw(&plugin, guest_args, FsPolicy::inherit_cwd()?)
            .await?;
        if !stdout.is_empty() {
            use std::io::Write;
            std::io::stdout().write_all(&stdout)?;
        }
        if !stderr.is_empty() {
            use std::io::Write;
            std::io::stderr().write_all(&stderr)?;
        }
        return handle_outcome(&outcome);
    }

    if warm {
        let loaded = plugin_host.warm_all()?;
        println!(
            "Warmed {} plugin(s) into {}",
            loaded.len(),
            plugin_host.cache_dir().display()
        );
        for p in loaded {
            println!(
                "  - {} [{}] {} ({}B csolid) -> {}",
                p.descriptor.name,
                p.descriptor.kind.label(),
                if p.cache_hit { "cache-hit" } else { "compiled" },
                p.csolid_bytes_len,
                p.descriptor.cache_path.display()
            );
        }
        return Ok(());
    }

    // Fast header-only enumeration — zero Wasmtime compilation or instantiation!
    let list = plugin_host.list_descriptors();
    println!("Plugin search dirs: {:?}", plugin_host.plugin_dirs());
    println!("Precompiled .csolid cache dir: {}", plugin_host.cache_dir().display());
    println!("Discovered plugins: {} (header-only enumeration; compiled on demand)", list.len());
    for d in list {
        let flags = d
            .manifest
            .as_ref()
            .filter(|m| !m.cli_flags.is_empty())
            .map(|m| format!(" flags=[{}]", m.cli_flags.join(", ")))
            .unwrap_or_default();
        let desc = d
            .manifest
            .as_ref()
            .filter(|m| !m.description.is_empty())
            .map(|m| format!(" — {}", m.description))
            .unwrap_or_default();
        println!(
            "  - {} [{}] sha256={}... plugin={}B csolid={}{}{}",
            d.name,
            d.kind.label(),
            &d.source_sha256[..12.min(d.source_sha256.len())],
            d.plugin_file_bytes,
            if d.csolid_cached_on_disk { "cached" } else { "lazy" },
            flags,
            desc
        );
    }
    Ok(())
}

fn language_plugin_manifest_fields(
    lang: Language,
) -> (Vec<String>, Vec<String>, Vec<String>, String) {
    let exts = lang.extensions().iter().map(|s| s.to_string()).collect();
    match lang {
        Language::TypeScript => (
            vec!["--typescript".into(), "--ts".into()],
            exts,
            vec!["package.json".into(), "tsconfig.json".into()],
            "Strict zero-any TypeScript language host (number -> f64, npm/package.json)".into(),
        ),
        Language::Rust => (
            vec!["--rust".into()],
            exts,
            vec!["Cargo.toml".into()],
            "Solid-focused Rust language host (Cargo.toml, zero LLVM)".into(),
        ),
        Language::Go => (
            vec!["--go".into()],
            exts,
            vec!["go.mod".into()],
            "Solid-focused Go language host (go.mod)".into(),
        ),
        Language::C => (
            vec!["--c".into()],
            exts,
            vec!["CMakeLists.txt".into(), "meson.build".into(), "Makefile".into()],
            "Solid-focused C language host (CMake/Meson/Make, zero LLVM)".into(),
        ),
        Language::Cpp => (
            vec!["--cpp".into()],
            exts,
            vec!["CMakeLists.txt".into(), "vcpkg.json".into(), "meson.build".into()],
            "Solid-focused C++ language host (CMake/vcpkg/Meson, zero LLVM)".into(),
        ),
        Language::Swift => (
            vec!["--swift".into()],
            exts,
            vec!["Package.swift".into()],
            "Solid-focused Swift language host (SwiftPM Package.swift)".into(),
        ),
        Language::Java => (
            vec!["--java".into()],
            exts,
            vec!["settings.gradle.kts".into(), "build.gradle.kts".into(), "pom.xml".into()],
            "Solid-focused Java language host (Gradle / Maven, zero JVM)".into(),
        ),
        Language::Python => (
            vec!["--python".into()],
            exts,
            vec!["pyproject.toml".into()],
            "Strict zero-Any Python language host (PEP 621 pyproject.toml)".into(),
        ),
        Language::CSharp => (
            vec!["--cs".into(), "--csharp".into()],
            exts,
            vec!["*.csproj".into()],
            "Solid-focused C# language host (SDK-style *.csproj, zero CLR)".into(),
        ),
        Language::VisualBasic => (
            vec!["--vb".into(), "--visual-basic".into()],
            exts,
            vec!["*.vbproj".into()],
            "Solid-focused Visual Basic language host (SDK-style *.vbproj, zero CLR)".into(),
        ),
        Language::Ruby => (
            vec!["--ruby".into()],
            exts,
            vec!["Gemfile".into(), "*.gemspec".into()],
            "Solid-focused Ruby language host (Bundler Gemfile / gemspec)".into(),
        ),
        Language::Fortran => (
            vec!["--fortran".into(), "--f90".into()],
            exts,
            vec!["fpm.toml".into()],
            "Solid-focused Fortran 90+ language host (fpm.toml, zero gfortran/LLVM)".into(),
        ),
        Language::Haskell => (
            vec!["--haskell".into(), "--hs".into()],
            exts,
            vec!["*.cabal".into(), "package.yaml".into()],
            "Solid-focused Haskell language host (Cabal / Stack, zero GHC)".into(),
        ),
        Language::Apl => (
            vec!["--apl".into()],
            exts,
            vec!["*.apl".into(), "*.aplf".into()],
            "Solid-focused APL (A Programming Language) host with Unicode glyphs & dfns".into(),
        ),
        Language::Cobol => (
            vec!["--cobol".into(), "--cob".into()],
            exts,
            vec!["*.cob".into(), "*.cbl".into()],
            "Solid-focused COBOL language host (DIVISIONS, WORKING-STORAGE, PERFORM, COMPUTE)".into(),
        ),
        Language::Kotlin => (
            vec!["--kotlin".into(), "--kt".into()],
            exts,
            vec!["build.gradle.kts".into(), "*.kt".into()],
            "Solid-focused Kotlin language host (data classes, when, string templates, zero JVM)".into(),
        ),
        Language::Zig => (
            vec!["--zig".into()],
            exts,
            vec!["build.zig".into(), "*.zig".into()],
            "Solid-focused Zig language host (comptime-friendly structs, std.debug.print, zero LLVM)".into(),
        ),
        Language::Erlang => (
            vec!["--erlang".into(), "--erl".into()],
            exts,
            vec!["rebar.config".into(), "*.erl".into()],
            "Solid-focused Erlang language host (pattern matching, when guards, lists, zero BEAM)".into(),
        ),
        Language::Lua => (
            vec!["--lua".into()],
            exts,
            vec!["*.lua".into()],
            "Solid-focused Lua 5.4 language host (1-based tables, loops, math/string stdlib)".into(),
        ),
        Language::Pascal => (
            vec!["--pascal".into(), "--pas".into()],
            exts,
            vec!["*.pas".into(), "*.pp".into()],
            "Solid-focused Pascal language host (programs, records, functions, zero FPC)".into(),
        ),
        Language::Ada => (
            vec!["--ada".into()],
            exts,
            vec!["*.adb".into(), "*.ads".into()],
            "Solid-focused Ada language host (procedures, nested functions, attributes, zero GNAT)".into(),
        ),
        Language::Prolog => (
            vec!["--prolog".into(), "--pro".into()],
            exts,
            vec!["*.pl".into(), "*.pro".into()],
            "Solid-focused Prolog language host (facts, rules, arithmetic is, recursion)".into(),
        ),
    }
}

fn cmd_keygen() -> Result<()> {
    use zeroize::Zeroize;
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| anyhow::anyhow!("OS CSPRNG unavailable while generating Ed25519 key: {e}"))?;
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    seed.zeroize();
    let vk = sk.verifying_key();
    println!("public_key = \"{}\"", format_ed25519_public_key(&vk));
    println!("signing_key_hex = \"{}\"", hex::encode(sk.to_bytes()));
    Ok(())
}
