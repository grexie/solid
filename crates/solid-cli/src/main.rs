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
    load_solid_bundle_bytes, package_bundle, parse_ed25519_signing_key,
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

        /// Additional language source files to cross-language link into canonical Solid IR
        /// (repeatable, format `<lang>:<path>`, e.g. `--link apl:calc.apl` or `--link prolog:rules.pl`).
        #[arg(long = "link")]
        links: Vec<String>,

        /// Optional 32-byte hex Ed25519 signing seed to sign the .solid envelope.
        #[arg(long)]
        sign_key: Option<String>,

        /// Path to a file containing the 32-byte hex Ed25519 signing seed (safer than --sign-key; keeps private keys out of shell history).
        #[arg(long)]
        sign_key_file: Option<PathBuf>,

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

    /// Package a .solid artifact or solid.toml manifest (with embedded modules and VFS mounts)
    /// into a native executable or a portable runtime-less .solid bundle (--bundle or -o *.solid).
    Pkg {
        /// Path to a .solid artifact or solid.toml manifest.
        #[arg(value_name = "INPUT")]
        manifest: PathBuf,

        /// Output executable or .solid bundle path.
        #[arg(short, long)]
        output: PathBuf,

        /// Emit a portable runtime-less .solid bundle (no native executable stub).
        #[arg(long)]
        bundle: bool,

        /// Optional local runtime stub binary override (must match target platform and required capabilities).
        #[arg(long)]
        stub: Option<PathBuf>,

        /// Target platform for packaged output (e.g. linux/arm64, linux/amd64, darwin/arm64, darwin/amd64, windows/amd64, windows/arm64, wasm).
        #[arg(long)]
        platform: Option<String>,

        /// Optional 32-byte hex Ed25519 signing seed to sign the embedded archive.
        #[arg(long)]
        sign_key: Option<String>,

        /// Path to a file containing the 32-byte hex Ed25519 signing seed (recommended; generated via `solid keygen -o .solid-signing.key`).
        #[arg(long)]
        sign_key_file: Option<PathBuf>,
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

        /// Path to a file containing the 32-byte hex Ed25519 signing seed (safer than --sign-key).
        #[arg(long)]
        sign_key_file: Option<PathBuf>,
    },

    /// Inspect a .solid artifact, .csolid cache, or packaged Solid executable.
    Inspect {
        /// Path to a .solid file, .csolid cache, or packaged executable.
        path: PathBuf,

        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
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
    /// Pass `--out .solid-signing.key` to write the private seed directly to a mode-0600 file
    /// without printing it to stdout.
    Keygen {
        /// Write the 32-byte hex signing seed directly to this file (0600 permissions on Unix)
        /// instead of printing the private key to stdout.
        #[arg(short, long)]
        out: Option<PathBuf>,

        /// Overwrite an existing file when used with `--out`.
        #[arg(long)]
        force: bool,
    },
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
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    // Auto-boot embedded application if current executable carries a Solid package footer.
    if let Ok(exe_path) = std::env::current_exe() {
        if let Ok(Some(bundle)) = load_embedded_bundle(&exe_path) {
            let cli_args: Vec<String> = std::env::args().skip(1).collect();
            return boot_embedded_bundle(bundle, true, cli_args, false, RunOverrides::default())
                .await;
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
                    sandbox,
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
            links,
            sign_key,
            sign_key_file,
            plugin_kind,
            plugin_lang,
            plugin_desc,
        } => {
            let resolved_sign_key = resolve_sign_key_opt(sign_key, sign_key_file)?;
            cmd_build(
                plugin_host,
                input,
                lang.selected(),
                lang.pages,
                output,
                name,
                precompile,
                links,
                resolved_sign_key,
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
            sign_key_file,
        } => {
            let resolved_sign_key = resolve_sign_key_opt(sign_key, sign_key_file)?;
            cmd_pkg(plugin_host, manifest, output, bundle, stub, platform, resolved_sign_key).await
        }
        Commands::Bundle {
            entry,
            modules,
            output,
            name,
            mounts,
            sign_key,
            sign_key_file,
        } => {
            let resolved_sign_key = resolve_sign_key_opt(sign_key, sign_key_file)?;
            cmd_bundle(entry, modules, output, name, mounts, resolved_sign_key)
        }
        Commands::Inspect { path, json } => cmd_inspect(path, json),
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
        Commands::Keygen { out, force } => cmd_keygen(out, force),
    }
}

fn resolve_hosted_endpoint(explicit: Option<String>) -> String {
    explicit
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("SOLID_HOSTED_URL").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| deploy::DEFAULT_HOSTED_ENDPOINT.to_string())
}

pub(crate) fn attach_optional_extensions(
    supervisor: &Supervisor,
    ui_mode: UiModeArg,
    sandbox: bool,
) {
    supervisor.add_extension(Arc::new(solid_pkg::SolidLoaderExtension::new()));
    #[cfg(feature = "crypto")]
    {
        supervisor.add_extension(Arc::new(solid_crypto::CryptoExtension::default()));
    }

    let prefer_native = !sandbox
        && std::env::var("SOLID_PREFER_NATIVE_PLUGINS")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false);

    // Discover & lazily initialize native DLL plugins (.dylib / .so / .dll) alongside static built-ins.
    let assets = solid_native_host::NativeAssetRegistry::new();
    if !sandbox {
        if let Ok(raw_assets) = std::env::var("SOLID_NATIVE_ASSETS") {
            for entry in raw_assets.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some((id, path)) = entry.split_once('=') {
                    if let Ok(bytes) = std::fs::read(path.trim()) {
                        assets.register(id.trim(), bytes);
                    }
                }
            }
        }
    }

    let mut native_configs: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    if !sandbox {
        if let Ok(db_path) = std::env::var("SOLID_DB_PATH") {
            if !db_path.trim().is_empty() {
                native_configs.insert(
                    "solid-db".to_string(),
                    serde_json::json!({ "path": db_path }).to_string(),
                );
            }
        }
        let ui_mode_str = match ui_mode {
            UiModeArg::Cli => "cli",
            UiModeArg::Dom => "dom",
            UiModeArg::Mock => "mock",
        };
        native_configs.insert(
            "solid-ui".to_string(),
            serde_json::json!({ "mode": ui_mode_str }).to_string(),
        );
        if let Ok(gpu_backend) = std::env::var("SOLID_GPU_BACKEND") {
            if !gpu_backend.trim().is_empty() {
                native_configs.insert(
                    "solid-gpu".to_string(),
                    serde_json::json!({ "backend": gpu_backend }).to_string(),
                );
            }
        }
        if let Ok(allow_models) = std::env::var("SOLID_ONNX_ALLOW_MODELS") {
            let models: Vec<String> = allow_models
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            if !models.is_empty() {
                native_configs.insert(
                    "solid-onnx".to_string(),
                    serde_json::json!({ "allow_models": models }).to_string(),
                );
            }
        }
    }

    let mut static_interfaces: std::collections::HashSet<String> = std::collections::HashSet::new();
    let native_host = if sandbox {
        None
    } else {
        solid_native_host::NativePluginHost::discover_default(assets).ok()
    };

    if let Some(ref nh) = native_host {
        if let Ok(explicit) = std::env::var("SOLID_NATIVE_PLUGINS") {
            for raw_path in explicit.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let p = Path::new(raw_path);
                let _ = nh.load_library(p, "{}");
            }
        }
    }

    // Track which interfaces native plugins will supply when `prefer_native` is enabled.
    let mut native_supplied: std::collections::HashSet<String> = std::collections::HashSet::new();
    if prefer_native {
        if let Some(ref nh) = native_host {
            let loaded = nh.load_all_discovered(&native_configs, &std::collections::HashSet::new());
            for p in &loaded {
                for iface in &p.descriptor.manifest.interfaces {
                    native_supplied.insert(iface.clone());
                }
            }
        }
    }

    #[cfg(feature = "db")]
    if !native_supplied.contains("solid:db/store@0.1.0") {
        // Under `--sandbox`, strictly ignore `SOLID_DB_PATH` and force an ephemeral in-memory
        // SQLite database so untrusted components can never open or mutate a host DB (`SOLID-007`).
        let provider = match resolve_cli_db_path(sandbox, std::env::var("SOLID_DB_PATH").ok()) {
            Some(path) => solid_db::SqliteDbProvider::open(path)
                .expect("failed to open SOLID_DB_PATH sqlite database"),
            None => solid_db::SqliteDbProvider::in_memory()
                .expect("failed to initialize in-memory sqlite database"),
        };
        let guarded = solid_db::GuardedDb::new(Arc::new(provider), solid_db::DbPolicy::default());
        supervisor.add_extension(Arc::new(solid_db::DbExtension::new(guarded)));
        static_interfaces.insert("solid:db/store@0.1.0".to_string());
    }
    #[cfg(feature = "ml")]
    if !native_supplied.contains("solid:ml/inference@0.1.0") {
        supervisor.add_extension(Arc::new(solid_onnx::MlExtension::with_mock_backend(
            solid_onnx::ModelRegistry::new(),
            solid_onnx::MlPolicy::Deny,
        )));
        static_interfaces.insert("solid:ml/inference@0.1.0".to_string());
    }
    #[cfg(feature = "gui")]
    if !native_supplied.contains("solid:ui/widgets@0.1.0") {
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
        static_interfaces.insert("solid:ui/widgets@0.1.0".to_string());
    }
    #[cfg(not(feature = "gui"))]
    let _ = ui_mode;

    if let Some(nh) = native_host {
        nh.load_all_discovered(&native_configs, &static_interfaces);
        if !nh.list_loaded().is_empty() {
            supervisor.add_extension(Arc::new(nh.extension(
                solid_native_host::NativePolicy::AllowAll,
                static_interfaces,
            )));
        }
    }
}

pub(crate) fn resolve_cli_db_path(sandbox: bool, env_db_path: Option<String>) -> Option<String> {
    if sandbox {
        None
    } else {
        env_db_path.filter(|s| !s.trim().is_empty())
    }
}

pub(crate) fn build_cli_supervisor(engine: SolidEngine, sandbox: bool) -> Supervisor {
    if sandbox {
        Supervisor::new_with_ceiling(engine, solid_core::CapabilityCeiling::sandboxed())
    } else {
        Supervisor::new_root(engine)
    }
}

pub(crate) fn build_cli_metering(
    fuel: Option<u64>,
    timeout_ms: Option<u64>,
    epoch_ms: Option<u64>,
    max_memory: Option<usize>,
    sandbox: bool,
) -> MeteringConfig {
    if sandbox {
        let ceiling = solid_core::CapabilityCeiling::sandboxed();
        MeteringConfig {
            fuel: Some(
                fuel.map(|f| f.min(ceiling.max_fuel.unwrap_or(f)))
                    .unwrap_or_else(|| {
                        ceiling
                            .max_fuel
                            .unwrap_or(solid_core::supervisor::DEFAULT_SANDBOXED_MAX_FUEL)
                    }),
            ),
            epoch_interval: Some(Duration::from_millis(epoch_ms.unwrap_or(10))),
            max_memory_bytes: Some(
                max_memory
                    .map(|m| m.min(ceiling.max_memory_bytes.unwrap_or(m)))
                    .unwrap_or_else(|| {
                        ceiling
                            .max_memory_bytes
                            .unwrap_or(solid_core::supervisor::DEFAULT_SANDBOXED_MAX_MEMORY_BYTES)
                    }),
            ),
        }
    } else {
        let epoch_interval = epoch_ms
            .or_else(|| timeout_ms.map(|_| 10))
            .map(Duration::from_millis);
        MeteringConfig {
            fuel,
            epoch_interval,
            max_memory_bytes: max_memory,
        }
    }
}

fn build_cli_run_spec(
    component: wasmtime::component::Component,
    guest_args: Vec<String>,
    sandbox: bool,
    fuel: Option<u64>,
    timeout_ms: Option<u64>,
    max_memory: Option<usize>,
) -> Result<WorkerSpec> {
    let (fs_policy, net_policy, env_vars) = if sandbox {
        (FsPolicy::Deny, NetPolicy::Deny, Vec::new())
    } else {
        (
            FsPolicy::inherit_cwd()?,
            NetPolicy::InheritRaw,
            std::env::vars().collect(),
        )
    };

    let mut spec = WorkerSpec::from_component(component)
        .with_args(guest_args)
        .with_env(env_vars)
        .with_fs_policy(fs_policy)
        .with_net_policy(net_policy);
    if sandbox {
        spec = spec.with_state_init(|st| {
            st.insert_extension(solid_native_host::WorkerNativePolicy::new(
                solid_native_host::NativePolicy::Deny,
            ));
        });
    }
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

#[derive(Debug, Clone, Default)]
struct RunOverrides {
    fuel: Option<u64>,
    timeout_ms: Option<u64>,
    epoch_ms: Option<u64>,
    max_memory: Option<usize>,
    bind: Option<String>,
    ui: Option<UiModeArg>,
    debug_addr: Option<String>,
    debug_token: Option<String>,
}

fn parse_env_u64(key: &str) -> Option<u64> {
    std::env::var(key).ok().and_then(|v| v.trim().parse().ok())
}

fn parse_env_usize(key: &str) -> Option<usize> {
    std::env::var(key).ok().and_then(|v| v.trim().parse().ok())
}

fn parse_runtime_host_mounts() -> Result<Vec<solid_core::MountEntry>> {
    let mut entries = Vec::new();
    let Ok(raw) = std::env::var("SOLID_MOUNT") else {
        return Ok(entries);
    };
    for spec in raw.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = spec.split(':').collect();
        if parts.len() < 2 || parts.len() > 3 {
            bail!(
                "invalid SOLID_MOUNT entry '{spec}' (expected '<host_dir>:<guest_path>[:ro|:rw]')"
            );
        }
        let host_dir = PathBuf::from(parts[0]);
        let guest_path = parts[1].to_string();
        let readonly = match parts.get(2).copied() {
            Some("ro") => true,
            Some("rw") | None => false,
            Some(other) => bail!("invalid SOLID_MOUNT mode '{other}' in '{spec}' (use 'ro' or 'rw')"),
        };
        if !host_dir.exists() {
            std::fs::create_dir_all(&host_dir).with_context(|| {
                format!("failed to create SOLID_MOUNT host dir '{}'", host_dir.display())
            })?;
        }
        let fs = Arc::new(
            solid_core::HostDirFs::new(&host_dir, readonly)
                .map_err(|e| anyhow::anyhow!("SOLID_MOUNT '{}': {e}", host_dir.display()))?,
        );
        entries.push(solid_core::MountEntry::new(guest_path, fs, readonly));
    }
    Ok(entries)
}

fn load_component_with_aot(
    engine: &SolidEngine,
    art: &SolidArtifact,
    trust_cwasm: bool,
) -> Result<(wasmtime::component::Component, bool)> {
    let host_target = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
    if trust_cwasm {
        if let Some(cwasm) = &art.cwasm_bytes {
            if art.metadata.cwasm_target.as_deref() == Some(host_target.as_str()) {
                if let Ok(comp) = unsafe { engine.deserialize_component(cwasm) } {
                    return Ok((comp, true));
                }
            }
        }
    }
    let comp = engine.compile_component(&art.component_bytes)?;
    Ok((comp, false))
}

async fn wait_for_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}

async fn boot_embedded_bundle(
    bundle: PackedBundle,
    verify_sig: bool,
    extra_args: Vec<String>,
    sandbox: bool,
    overrides: RunOverrides,
) -> Result<()> {
    let mut sig_verified = false;
    if verify_sig {
        let mut verified_any = false;
        if let Ok(trusted_str) = std::env::var("SOLID_TRUSTED_KEY") {
            if !trusted_str.trim().is_empty() {
                let vk = solid_pkg::parse_ed25519_public_key(&trusted_str)?;
                bundle.verify_required(&vk)?;
                verified_any = true;
            }
        }
        if let Ok(trusted_pq_str) = std::env::var("SOLID_TRUSTED_PQ_KEY") {
            if !trusted_pq_str.trim().is_empty() {
                let pq_pk = solid_pkg::parse_mldsa65_public_key(&trusted_pq_str)?;
                bundle.verify_mldsa65(&pq_pk)?;
                verified_any = true;
            }
        }
        if !verified_any {
            bundle.verify_self_signed()?;
        }
        sig_verified = true;
    }

    let fuel_eff = overrides
        .fuel
        .or_else(|| parse_env_u64("SOLID_FUEL_DEFAULT"))
        .or(bundle.manifest.metering.fuel_default);
    let timeout_ms_eff = overrides
        .timeout_ms
        .or_else(|| parse_env_u64("SOLID_TIMEOUT_MS"))
        .or(bundle.manifest.metering.timeout_ms);
    let epoch_ms_eff = overrides
        .epoch_ms
        .or_else(|| parse_env_u64("SOLID_EPOCH_INTERVAL_MS"))
        .or(bundle.manifest.metering.epoch_interval_ms)
        .or_else(|| timeout_ms_eff.map(|_| 10));
    let max_mem_eff = overrides
        .max_memory
        .or_else(|| parse_env_usize("SOLID_MAX_MEMORY_BYTES"))
        .or(bundle.manifest.metering.max_memory_bytes);

    let metering = if sandbox {
        build_cli_metering(fuel_eff, timeout_ms_eff, epoch_ms_eff, max_mem_eff, true)
    } else {
        MeteringConfig {
            // Always enable fuel + epoch hooks on the engine so precompiled native `.cwasm`
            // binaries deserialize cleanly with zero JIT regardless of whether SOLID_FUEL_DEFAULT
            // or SOLID_TIMEOUT_MS are overridden at runtime.
            fuel: Some(fuel_eff.unwrap_or(u64::MAX / 2)),
            epoch_interval: Some(Duration::from_millis(epoch_ms_eff.unwrap_or(10))),
            max_memory_bytes: max_mem_eff,
        }
    };
    let engine = SolidEngine::new(metering)?;
    let supervisor = build_cli_supervisor(engine.clone(), sandbox);
    let _debug_srv = maybe_start_debug_server(
        &supervisor,
        overrides.debug_addr.clone(),
        overrides.debug_token.clone(),
    )
    .await?;

    let ui_mode = overrides.ui.unwrap_or(match bundle.manifest.app.mode {
        AppMode::Cli => UiModeArg::Cli,
        AppMode::Dom => UiModeArg::Dom,
        AppMode::Gui => UiModeArg::Mock,
        AppMode::Auto => UiModeArg::Cli,
    });
    attach_optional_extensions(&supervisor, ui_mode, sandbox);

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
    let (component, used_aot) = load_component_with_aot(&engine, &entry_art, sig_verified || !verify_sig)?;

    let mut mounts = bundle.build_mount_entries();
    if !sandbox {
        let runtime_mounts = parse_runtime_host_mounts()?;
        mounts.extend(runtime_mounts);
    }
    let fs_policy = if mounts.is_empty() {
        if sandbox {
            FsPolicy::Deny
        } else {
            FsPolicy::inherit_cwd()?
        }
    } else {
        FsPolicy::MountTable(mounts)
    };

    let mut guest_args = vec![bundle.manifest.app.name.clone()];
    guest_args.extend(extra_args);

    let (env_vars, net_policy) = if sandbox {
        (Vec::new(), NetPolicy::Deny)
    } else {
        (std::env::vars().collect(), NetPolicy::InheritRaw)
    };

    let mut spec = WorkerSpec::from_component(component.clone())
        .with_args(guest_args)
        .with_env(env_vars)
        .with_fs_policy(fs_policy)
        .with_net_policy(net_policy);
    if let Some(f) = fuel_eff {
        spec = spec.with_fuel(f);
    }
    if let Some(t) = timeout_ms_eff {
        spec = spec.with_timeout(Duration::from_millis(t));
    }
    if let Some(m) = max_mem_eff {
        spec = spec.with_max_memory_bytes(m);
    }
    if sandbox {
        spec = spec.with_state_init(|st| {
            st.insert_extension(solid_native_host::WorkerNativePolicy::new(
                solid_native_host::NativePolicy::Deny,
            ));
        });
    }

    if supervisor.component_exports_http(&component) {
        let bind_str = overrides
            .bind
            .or_else(|| std::env::var("SOLID_BIND").ok())
            .or_else(|| std::env::var("PORT").ok().map(|p| format!("0.0.0.0:{p}")))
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
            "solid: '{}' serving HTTP on http://{} ({})",
            bundle.manifest.app.name,
            server.local_addr(),
            if used_aot { "precompiled .cwasm" } else { "jit" }
        );
        wait_for_shutdown_signal().await?;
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
            pq_signature: None,
        };
        return boot_embedded_bundle(
            virtual_bundle,
            false,
            args,
            sandbox,
            RunOverrides {
                fuel,
                timeout_ms,
                epoch_ms,
                max_memory,
                bind: Some(bind),
                ui: Some(ui),
                debug_addr,
                debug_token,
            },
        )
        .await;
    }

    let raw = std::fs::read(&input)
        .with_context(|| format!("failed to read '{}'", input.display()))?;

    // If `input` is a portable runtime-less .solid bundle (multi-VFS + modules + manifest),
    // load and boot the entire bundle in one go!
    if is_solid_bundle(&raw) {
        if let Some(bundle) = load_solid_bundle_bytes(&raw)? {
            return boot_embedded_bundle(
                bundle,
                true,
                args,
                sandbox,
                RunOverrides {
                    fuel,
                    timeout_ms,
                    epoch_ms,
                    max_memory,
                    bind: Some(bind),
                    ui: Some(ui),
                    debug_addr,
                    debug_token,
                },
            )
            .await;
        }
    }

    let artifact = if SolidArtifact::is_solid_envelope(&raw) {
        SolidArtifact::from_bytes(&raw)?
    } else {
        let name = input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("module");
        SolidArtifact::build_from_bytes(&raw, name, None, None)?
    };

    let mut metering = build_cli_metering(fuel, timeout_ms, epoch_ms, max_memory, sandbox);
    if !sandbox && artifact.cwasm_bytes.is_some() {
        metering.fuel = metering.fuel.or(Some(u64::MAX / 2));
        metering.epoch_interval = metering.epoch_interval.or(Some(Duration::from_millis(10)));
    }
    let engine = SolidEngine::new(metering)?;
    let supervisor = build_cli_supervisor(engine.clone(), sandbox);
    let _debug_srv = maybe_start_debug_server(&supervisor, debug_addr, debug_token).await?;
    attach_optional_extensions(&supervisor, ui, sandbox);

    let (component, used_aot) = load_component_with_aot(&engine, &artifact, !sandbox)?;
    let mut guest_args = vec![input.display().to_string()];
    guest_args.extend(args);

    let mut spec = build_cli_run_spec(
        component.clone(),
        guest_args,
        sandbox,
        fuel,
        timeout_ms,
        max_memory,
    )?;
    if !sandbox {
        let runtime_mounts = parse_runtime_host_mounts()?;
        if !runtime_mounts.is_empty() {
            spec = spec.with_fs_policy(FsPolicy::MountTable(runtime_mounts));
        }
    }

    if supervisor.component_exports_http(&component) {
        let addr: SocketAddr = bind
            .parse()
            .with_context(|| format!("invalid bind address '{bind}'"))?;
        let server = supervisor.serve_http(spec, addr).await?;
        eprintln!(
            "solid: serving HTTP on http://{} ({})",
            server.local_addr(),
            if used_aot { "precompiled .cwasm" } else { "jit" }
        );
        wait_for_shutdown_signal().await?;
        server.shutdown().await;
        return Ok(());
    }

    let report = supervisor.run_component(spec).await?;
    handle_outcome(&report.outcome)
}

fn build_pages_worker_spec(
    component: wasmtime::component::Component,
    site: &solid_compiler::CompiledPagesSite,
    sandbox: bool,
    fuel: Option<u64>,
    timeout_ms: Option<u64>,
    max_memory: Option<usize>,
) -> Result<WorkerSpec> {
    let mut public_files = BTreeMap::new();
    for (k, v) in &site.vfs_files {
        public_files.insert(k.clone(), bytes::Bytes::from(v.clone()));
    }
    let mut mounts = vec![solid_core::MountEntry::new(
        "/public",
        Arc::new(solid_core::EmbeddedFs::from_files(public_files)),
        true,
    )];
    // Under `--sandbox`, never mount host directories or expose host env vars (`SOLID-007`).
    if !sandbox {
        if let Ok(host_fs) = solid_core::HostDirFs::new(&site.project_root, false) {
            mounts.push(solid_core::MountEntry::new(
                "/content",
                Arc::new(host_fs),
                false,
            ));
        }
    }
    let env_vars = if sandbox {
        Vec::new()
    } else {
        std::env::vars().collect()
    };
    let mut spec = WorkerSpec::from_component(component)
        .with_args(vec![site.artifact_name.clone()])
        .with_env(env_vars)
        .with_fs_policy(FsPolicy::MountTable(mounts))
        .with_net_policy(NetPolicy::Deny);
    if sandbox {
        spec = spec.with_state_init(|st| {
            st.insert_extension(solid_native_host::WorkerNativePolicy::new(
                solid_native_host::NativePolicy::Deny,
            ));
        });
    }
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
    sandbox: bool,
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

    let metering = build_cli_metering(fuel, timeout_ms, epoch_ms, max_memory, sandbox);
    let engine = SolidEngine::new(metering)?;
    let supervisor = build_cli_supervisor(engine.clone(), sandbox);
    let _debug_srv = maybe_start_debug_server(&supervisor, debug_addr, debug_token).await?;
    attach_optional_extensions(&supervisor, UiModeArg::Cli, sandbox);

    let component = engine.compile_component(&pages_server_wasm)?;
    let addr: SocketAddr = bind
        .parse()
        .with_context(|| format!("invalid bind address '{bind}'"))?;

    let build_pages_spec = |site: &solid_compiler::CompiledPagesSite| -> Result<WorkerSpec> {
        build_pages_worker_spec(
            component.clone(),
            site,
            sandbox,
            fuel,
            timeout_ms,
            max_memory,
        )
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

    if sandbox {
        eprintln!(
            "solid: watching '{}' ({} file(s); sandboxed read-only mode) — press Ctrl-C to stop",
            last_good.project_root.display(),
            snapshot.len()
        );
    } else {
        eprintln!(
            "solid: watching '{}' ({} file(s); live admin edits write to local directory) — press Ctrl-C to stop",
            last_good.project_root.display(),
            snapshot.len()
        );
    }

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
    let metering = build_cli_metering(
        effective_fuel,
        effective_timeout_ms,
        epoch_ms,
        effective_max_memory,
        sandbox,
    );
    let engine = SolidEngine::new(metering)?;
    let supervisor = build_cli_supervisor(engine.clone(), sandbox);
    let _debug_srv = maybe_start_debug_server(&supervisor, debug_addr, debug_token).await?;
    attach_optional_extensions(&supervisor, ui, sandbox);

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

    let (net_policy, env_vars) = if sandbox {
        (NetPolicy::Deny, Vec::new())
    } else {
        (NetPolicy::InheritRaw, std::env::vars().collect())
    };

    let mut spec = WorkerSpec::from_component(component)
        .with_args(guest_args)
        .with_env(env_vars)
        .with_fs_policy(fs_policy)
        .with_net_policy(net_policy);
    if sandbox {
        spec = spec.with_state_init(|st| {
            st.insert_extension(solid_native_host::WorkerNativePolicy::new(
                solid_native_host::NativePolicy::Deny,
            ));
        });
    }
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
    links: Vec<String>,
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

        // Cross-language IR linking when `--link <lang:path>` inputs are supplied (e.g. APL/Prolog + TypeScript HTTP wrapper).
        if !links.is_empty() {
            let primary_frontend = solid_compiler::frontends::get_frontend(lang)?;
            let primary_res = primary_frontend.compile(&solid_compiler::BuildRequest {
                input: &input,
                name_override: name.as_deref(),
            })?;
            let mut programs = Vec::with_capacity(links.len() + 1);
            for spec in &links {
                let Some((l_str, l_path)) = spec.split_once(':') else {
                    bail!("invalid --link '{spec}': expected '<language>:<path>' (e.g. '--link apl:calc.apl')");
                };
                let link_lang = Language::parse_name(l_str)
                    .ok_or_else(|| anyhow::anyhow!("unknown --link language '{l_str}'"))?;
                let link_fe = solid_compiler::frontends::get_frontend(link_lang)?;
                let link_res = link_fe.compile(&solid_compiler::BuildRequest {
                    input: Path::new(l_path),
                    name_override: None,
                })?;
                programs.push(link_res.ir);
            }
            programs.push(primary_res.ir);
            let linked_ir = solid_compiler::link_ir_programs(programs);
            let core_wasm = solid_compiler::compile_ir_to_wasm(&linked_ir)?;
            let component_bytes = solid_compiler::encode_wasip2_component(
                core_wasm,
                &linked_ir.wasi_usage,
                &linked_ir.exports,
            )?;
            let engine = if precompile {
                Some(SolidEngine::new(plugins::precompile_metering_for_manifest(
                    None,
                ))?)
            } else {
                None
            };
            let artifact = SolidArtifact::build_from_bytes(
                &component_bytes,
                &primary_res.artifact_name,
                engine.as_ref(),
                sk.as_ref(),
            )?;
            let output_path = output.unwrap_or_else(|| {
                PathBuf::from(format!("{}.solid", primary_res.artifact_name))
            });
            let encoded = artifact.to_bytes()?;
            if let Some(parent) = output_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&output_path, &encoded)?;
            println!(
                "Built cross-language linked .solid artifact {} ({} bytes, entry={}, signed={}, sha256={}...)",
                output_path.display(),
                encoded.len(),
                artifact.metadata.entry,
                artifact.signature.is_some(),
                &artifact.metadata.component_sha256[..12],
            );
            return Ok(());
        }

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
    let (raw_wasm, existing_name) = match SolidArtifact::from_bytes(&raw) {
        Ok(existing) => (existing.component_bytes, Some(existing.metadata.name)),
        Err(_) => (raw, None),
    };
    let artifact_name = name.or(existing_name).unwrap_or_else(|| {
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
        Some(SolidEngine::new(plugins::precompile_metering_for_manifest(
            None,
        ))?)
    } else {
        None
    };

    let mut artifact =
        SolidArtifact::build_from_bytes(&raw_wasm, artifact_name, engine.as_ref(), sk.as_ref())?;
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

    fn wasmtime_target(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::DarwinArm64 => Some(("aarch64-apple-darwin", "aarch64-macos")),
            Self::DarwinAmd64 => Some(("x86_64-apple-darwin", "x86_64-macos")),
            Self::LinuxArm64 => Some(("aarch64-unknown-linux-gnu", "aarch64-linux")),
            Self::LinuxAmd64 => Some(("x86_64-unknown-linux-gnu", "x86_64-linux")),
            Self::WindowsAmd64 => Some(("x86_64-pc-windows-msvc", "x86_64-windows")),
            Self::WindowsArm64 => Some(("aarch64-pc-windows-msvc", "aarch64-windows")),
            Self::Wasm => None,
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

const MAX_STUB_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
const MAX_STUB_BINARY_BYTES: usize = 256 * 1024 * 1024;

/// Creates an isolated owner-only (`0700` on Unix) temporary directory with a CSPRNG suffix
/// so predictable `/tmp` paths cannot be pre-created or raced (`SOLID-017`).
fn create_isolated_temp_dir(prefix: &str) -> Result<PathBuf> {
    let mut rnd = [0u8; 16];
    getrandom::getrandom(&mut rnd)
        .map_err(|e| anyhow::anyhow!("OS CSPRNG unavailable while creating temp dir: {e}"))?;
    let name = format!("{prefix}-{}-{}", std::process::id(), hex::encode(rnd));
    let dir = std::env::temp_dir().join(name);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("failed to create isolated temp dir '{}'", dir.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(&dir)
            .with_context(|| format!("failed to create isolated temp dir '{}'", dir.display()))?;
    }
    Ok(dir)
}

/// Cryptographically verifies a downloaded runtime stub archive before extraction (`SOLID-017`).
///
/// Fails closed unless at least one of the following holds:
/// 1. `expected_sha256` matches the archive's SHA-256 digest (constant-time comparison).
/// 2. `verifying_key` + `sig_bytes` pass strict Ed25519 verification (`verify_strict`).
/// 3. `allow_unverified` is explicitly enabled (`SOLID_ALLOW_UNVERIFIED_STUB=1`).
fn verify_stub_archive_bytes(
    archive_bytes: &[u8],
    expected_sha256: Option<&str>,
    verifying_key: Option<&ed25519_dalek::VerifyingKey>,
    sig_bytes: Option<&[u8]>,
    allow_unverified: bool,
) -> Result<()> {
    use subtle::ConstantTimeEq;

    let actual_sha: [u8; 32] = Sha256::digest(archive_bytes).into();
    let actual_hex = hex::encode(actual_sha);
    let mut verified = false;

    if let Some(expected_hex) = expected_sha256 {
        let cleaned = expected_hex
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(expected_hex.trim());
        let expected_raw = hex::decode(cleaned)
            .with_context(|| format!("invalid hex in SOLID_STUB_SHA256 '{expected_hex}'"))?;
        if expected_raw.len() != 32 {
            bail!("SOLID_STUB_SHA256 must be a 32-byte (64-hex-char) SHA-256 digest");
        }
        if !bool::from(actual_sha.ct_eq(expected_raw.as_slice())) {
            bail!(
                "runtime stub archive SHA-256 mismatch: expected {cleaned}, got {actual_hex}"
            );
        }
        verified = true;
    }

    if let Some(vk) = verifying_key {
        let raw_sig = sig_bytes.ok_or_else(|| {
            anyhow::anyhow!(
                "SOLID_STUB_VERIFYING_KEY is set but runtime stub .sig signature is missing"
            )
        })?;
        let sig_arr: [u8; 64] = if raw_sig.len() == 64 {
            raw_sig.try_into().unwrap()
        } else {
            let s = std::str::from_utf8(raw_sig)
                .context("runtime stub signature must be 64 raw bytes or 128 hex chars")?
                .trim();
            let decoded = hex::decode(s).context("invalid hex in runtime stub signature")?;
            decoded
                .try_into()
                .map_err(|_| anyhow::anyhow!("Ed25519 signature must be 64 bytes"))?
        };
        let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        vk.verify_strict(archive_bytes, &sig)
            .context("runtime stub archive Ed25519 strict signature verification failed")?;
        verified = true;
    }

    if !verified {
        if allow_unverified {
            eprintln!(
                "WARNING: SOLID_ALLOW_UNVERIFIED_STUB=1 set — skipping cryptographic verification for downloaded stub (sha256={actual_hex})"
            );
            return Ok(());
        }
        bail!(
            "refusing to extract unverified remote runtime stub (sha256={actual_hex}). \
             Supply --stub <local-path>, pin SOLID_STUB_SHA256=<sha256>, pin SOLID_STUB_VERIFYING_KEY=ed25519:<key>, \
             or set SOLID_ALLOW_UNVERIFIED_STUB=1 to explicitly opt in."
        );
    }

    Ok(())
}

/// Safely extracts a single matching binary directly into memory from a `.tar.gz` archive
/// without writing untrusted paths to disk, rejecting Tar-Slip (`..`), absolute paths,
/// symlinks, hardlinks, device nodes, and decompression bombs (`SOLID-017`).
fn extract_stub_binary_from_targz(
    tgz_bytes: &[u8],
    candidate_names: &[&str],
    max_binary_bytes: usize,
) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::path::Component;

    let gz = flate2::read::GzDecoder::new(std::io::Cursor::new(tgz_bytes));
    let limited = gz.take((MAX_STUB_ARCHIVE_BYTES + 1) as u64);
    let mut archive = tar::Archive::new(limited);
    let entries = archive
        .entries()
        .context("failed to parse runtime stub tar.gz archive")?;

    let mut found: Option<Vec<u8>> = None;
    for entry_res in entries {
        let mut entry = entry_res.context("corrupt entry in runtime stub archive")?;
        let entry_type = entry.header().entry_type();
        // Reject symlinks, hardlinks, FIFOs, character/block devices, and GNU extensions!
        if !(entry_type.is_file() || entry_type.is_dir()) {
            bail!(
                "runtime stub archive contains disallowed non-regular entry type ({entry_type:?})"
            );
        }

        let path = entry
            .path()
            .context("invalid path in runtime stub archive")?
            .into_owned();
        let path_str = path.to_string_lossy();
        if path_str.contains('\0') || path_str.contains('\\') {
            bail!("runtime stub archive entry contains invalid characters: '{path_str}'");
        }
        let mut clean_components: Vec<String> = Vec::new();
        for comp in path.components() {
            match comp {
                Component::Normal(s) => clean_components.push(s.to_string_lossy().into_owned()),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    bail!(
                        "runtime stub archive entry escapes extraction root (Tar-Slip blocked): '{path_str}'"
                    );
                }
            }
        }

        if !entry_type.is_file() || clean_components.is_empty() {
            continue;
        }
        // Only match top-level or single-nested binary matching expected candidate filename.
        let file_name = clean_components.last().map(String::as_str).unwrap_or("");
        if found.is_none()
            && clean_components.len() <= 2
            && candidate_names.contains(&file_name)
        {
            let size = entry
                .header()
                .size()
                .context("failed to read tar entry size")?;
            if size as usize > max_binary_bytes {
                bail!(
                    "runtime stub binary '{file_name}' size {size} exceeds limit ({max_binary_bytes} bytes)"
                );
            }
            let mut buf = Vec::with_capacity((size as usize).min(1024 * 1024));
            (&mut entry)
                .take((max_binary_bytes + 1) as u64)
                .read_to_end(&mut buf)
                .context("failed to read runtime stub binary from archive")?;
            if buf.len() > max_binary_bytes {
                bail!(
                    "runtime stub binary '{file_name}' decompressed size exceeds limit ({max_binary_bytes} bytes)"
                );
            }
            found = Some(buf);
        }
    }

    found.ok_or_else(|| {
        anyhow::anyhow!(
            "downloaded runtime stub archive did not contain any of {:?}",
            candidate_names
        )
    })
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

    // Download official prebuilt runtime stub for the requested platform into an isolated `0700`
    // temp directory, cryptographically verify it BEFORE extraction, and unpack safely in-process (`SOLID-017`).
    let raw_base_url = std::env::var("SOLID_BASE_URL")
        .unwrap_or_else(|_| "https://solid.grexie.com".to_string());
    let base_url = validate_stub_base_url(&raw_base_url)?;
    let url = format!("{base_url}/downloads/solid-{}.tar.gz", platform.slug());

    let expected_sha256 = std::env::var("SOLID_STUB_SHA256")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let verifying_key = std::env::var("SOLID_STUB_VERIFYING_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| solid_pkg::parse_ed25519_public_key(&s))
        .transpose()?;
    let allow_unverified = std::env::var("SOLID_ALLOW_UNVERIFIED_STUB")
        .ok()
        .map(|v| matches!(v.trim(), "1" | "true" | "yes"))
        .unwrap_or(false);

    eprintln!(
        "solid pkg: downloading runtime stub for {} from {}...",
        platform.label(),
        url
    );
    let tmp_dir = create_isolated_temp_dir(&format!("solid-stub-{}", platform.slug()))?;
    let tgz_path = tmp_dir.join("stub.tar.gz");

    let mut curl = std::process::Command::new("curl");
    if base_url.starts_with("https://") {
        curl.args(["--proto", "=https", "--tlsv1.2"]);
    }
    let status = curl
        .args(["-fsSL", "-o"])
        .arg(&tgz_path)
        .arg("--")
        .arg(&url)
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

    let tgz_bytes = std::fs::read(&tgz_path)
        .context("failed to read downloaded runtime stub archive")?;

    let sig_bytes = if verifying_key.is_some() {
        let sig_url = format!("{url}.sig");
        let sig_path = tmp_dir.join("stub.tar.gz.sig");
        let mut sig_curl = std::process::Command::new("curl");
        if base_url.starts_with("https://") {
            sig_curl.args(["--proto", "=https", "--tlsv1.2"]);
        }
        let sig_ok = sig_curl
            .args(["-fsSL", "-o"])
            .arg(&sig_path)
            .arg("--")
            .arg(&sig_url)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !sig_ok {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            bail!(
                "failed to download Ed25519 signature for runtime stub from {}",
                sig_url
            );
        }
        Some(std::fs::read(&sig_path)?)
    } else {
        None
    };

    if let Err(e) = verify_stub_archive_bytes(
        &tgz_bytes,
        expected_sha256.as_deref(),
        verifying_key.as_ref(),
        sig_bytes.as_deref(),
        allow_unverified,
    ) {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(e);
    }

    let bin_name = if platform.is_windows() { "solid.exe" } else { "solid" };
    let bin_bytes = match extract_stub_binary_from_targz(
        &tgz_bytes,
        &[bin_name, stub_filename.as_str()],
        MAX_STUB_BINARY_BYTES,
    ) {
        Ok(b) => b,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(e);
        }
    };

    if let Err(e) = platform.verify_binary_magic(&bin_bytes) {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(e);
    }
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

    let is_solid_input = manifest
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("solid"))
        .unwrap_or(false);

    // Path A: Native Machine-Code Executable Assembly via `pkg-<platform>.solid-plugin`!
    // Compiles CLI-only `.solid` directly to optimized native machine instructions (zero LLVM, zero external linker)
    // and assembles the target platform executable format (ELF64 / Mach-O 64-bit / PE32+).
    // When `--sign-key` or `--stub` is specified, or when the app requires full WASI P2 host
    // capabilities (such as `wasi:http/incoming-handler` or embedded VFS mounts), fall through cleanly
    // to Path B (signed stub + trailer executable with precompiled `.cwasm`).
    if stub.is_none() && sk.is_none() {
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
                            if !is_solid_input && manifest.extension().and_then(|s| s.to_str()) != Some("toml") {
                                return Err(e);
                            }
                            eprintln!(
                                "solid pkg: compiling WASI P2 component to native {} machine code (with embedded runtime & VFS)...",
                                tp.label()
                            );
                        }
                    }
                }
            } else if !is_solid_input && manifest.extension().and_then(|s| s.to_str()) != Some("toml") {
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

    let native_target = effective_platform.and_then(|tp| tp.wasmtime_target());
    let footer = if is_solid_input {
        solid_pkg::package_executable_from_solid_for_target(
            &manifest,
            &stub_path,
            &output,
            sk.as_ref(),
            native_target,
        )?
    } else {
        solid_pkg::package_executable_for_target(
            &manifest,
            &stub_path,
            &output,
            sk.as_ref(),
            native_target,
        )?
    };
    let aot_desc = native_target
        .map(|(_, lbl)| format!("native-aot={lbl}"))
        .unwrap_or_else(|| "jit".to_string());
    println!(
        "Packaged {} (platform={}, {}, archive={} bytes, signed={}, sha256={}...)",
        output.display(),
        plat_label,
        aot_desc,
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
        // Unwrap single-entry portable `.solid` bundles (with no VFS mounts or child modules)
        // so `pkg-<platform>.solid-plugin` can inspect & natively assemble CLI-only bundles,
        // and HTTP/WASI-P2 apps fall back cleanly to Path B without a misleading parse error.
        if solid_pkg::is_solid_bundle(&raw) {
            if let Some(bundle) = solid_pkg::load_solid_bundle_bytes(&raw)? {
                if !bundle.mounts.is_empty() || bundle.modules.len() > 1 {
                    return Ok(None);
                }
                let entry_art = bundle.entry_artifact()?;
                let entry_bytes = entry_art.to_bytes()?;
                return Ok(Some((entry_bytes, bundle.manifest.app.name)));
            }
        }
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

fn cmd_inspect(path: PathBuf, json_out: bool) -> Result<()> {
    let raw = std::fs::read(&path)?;
    if let Some(cinfo) = plugins::inspect_csolid_bytes(&raw) {
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "type": "csolid-cache",
                    "source_sha256": cinfo.source_sha256,
                    "payload_sha256": cinfo.payload_sha256,
                    "precompiled_bytes": cinfo.payload_len,
                    "integrity_ok": cinfo.integrity_ok,
                }))?
            );
            return Ok(());
        }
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
        let aot_precompiled = art.cwasm_bytes.is_some();
        let cwasm_len = art.cwasm_bytes.as_ref().map(|b| b.len()).unwrap_or(0);
        let aot_status = if aot_precompiled {
            format!("precompiled (.cwasm, {cwasm_len} bytes)")
        } else {
            "portable Wasm (JIT on `solid run`; use `solid build --precompile` or `solid pkg` for native AOT)".to_string()
        };
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "type": if is_plugin { "solid-plugin" } else { "solid-artifact" },
                    "name": art.metadata.name,
                    "version": art.metadata.version,
                    "entry": art.metadata.entry,
                    "component_bytes": art.component_bytes.len(),
                    "component_sha256": art.metadata.component_sha256,
                    "precompiled_cwasm": aot_precompiled,
                    "cwasm_bytes": cwasm_len,
                    "aot_status": if aot_precompiled { "precompiled" } else { "portable-jit" },
                    "signed": art.signature.is_some(),
                    "plugin": art.metadata.plugin,
                }))?
            );
            return Ok(());
        }
        println!("Type: {}", if is_plugin { ".solid-plugin" } else { ".solid artifact" });
        println!("Name: {}", art.metadata.name);
        println!("Version: {}", art.metadata.version);
        println!("Entry: {}", art.metadata.entry);
        println!("Component bytes: {}", art.component_bytes.len());
        println!("SHA-256: {}", art.metadata.component_sha256);
        println!("Precompiled (.cwasm): {}", aot_precompiled);
        println!("AOT Status: {}", aot_status);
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
        let is_portable_bundle = bundle.footer.archive_offset == 0;
        let entry_precompiled = bundle
            .entry_artifact()
            .map(|a| a.cwasm_bytes.is_some())
            .unwrap_or(false);
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "type": if is_portable_bundle { "portable-solid-bundle" } else { "packaged-solid-executable" },
                    "app": bundle.manifest.app.name,
                    "entry": bundle.manifest.app.entry,
                    "mode": format!("{:?}", bundle.manifest.app.mode),
                    "precompiled_cwasm": entry_precompiled,
                    "modules": bundle.modules.iter().map(|(n, d)| serde_json::json!({"name": n, "bytes": d.len()})).collect::<Vec<_>>(),
                    "mounts": bundle.mounts.iter().map(|m| serde_json::json!({"target": m.target, "readonly": m.readonly, "files": m.files.len()})).collect::<Vec<_>>(),
                    "signed": (bundle.footer.sig_flags & 1) != 0,
                }))?
            );
            return Ok(());
        }
        if is_portable_bundle {
            println!("Type: portable .solid bundle (no runtime stub)");
        } else {
            println!("Type: packaged Solid executable");
        }
        println!("App: {}", bundle.manifest.app.name);
        println!("Entry: {}", bundle.manifest.app.entry);
        println!("Mode: {:?}", bundle.manifest.app.mode);
        println!("Precompiled (.cwasm): {}", entry_precompiled);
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
    let native_host = solid_native_host::NativePluginHost::discover_default(
        solid_native_host::NativeAssetRegistry::new(),
    )
    .ok();

    if let Some(plugin_name) = name {
        if let Ok(plugin) = plugin_host.ensure_loaded(&plugin_name) {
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
        if let Some(ref nh) = native_host {
            if let Ok(native) = nh.ensure_loaded(&plugin_name, "{}") {
                let out = native.run_cli(&args)?;
                print!("{out}");
                return Ok(());
            }
        }
        bail!("plugin '{plugin_name}' not found (checked Wasm .solid-plugin and native host plugins)");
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
    println!("Discovered Wasm plugins: {} (header-only enumeration; compiled on demand)", list.len());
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

    if let Some(ref nh) = native_host {
        let native_list = nh.list_discovered();
        println!("Native plugin search dirs: {:?}", nh.search_dirs());
        println!(
            "Discovered native DLL plugins: {} (.{})",
            native_list.len(),
            solid_native_host::native_dylib_extension()
        );
        for d in native_list {
            let ifaces = d.manifest.interfaces.join(", ");
            let cmds = if d.manifest.cli_commands.is_empty() {
                String::new()
            } else {
                format!(" cli=[{}]", d.manifest.cli_commands.join(", "))
            };
            let mt = if d.manifest.requires_main_thread {
                " [main-thread]"
            } else {
                ""
            };
            println!(
                "  - {} [native:{}] sha256={}... size={}B wit=[{}]{}{} — {}",
                d.name,
                d.manifest.kind,
                &d.sha256_hex[..12.min(d.sha256_hex.len())],
                d.file_bytes,
                ifaces,
                cmds,
                mt,
                d.manifest.description
            );
        }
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

fn resolve_sign_key_opt(
    sign_key: Option<String>,
    sign_key_file: Option<PathBuf>,
) -> Result<Option<String>> {
    if sign_key.is_some() && sign_key_file.is_some() {
        bail!("pass either --sign-key or --sign-key-file, not both");
    }
    if let Some(path) = sign_key_file {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read --sign-key-file '{}'", path.display()))?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            bail!("--sign-key-file '{}' is empty", path.display());
        }
        return Ok(Some(trimmed));
    }
    Ok(sign_key)
}

fn cmd_keygen(out: Option<PathBuf>, force: bool) -> Result<()> {
    use zeroize::Zeroize;
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| anyhow::anyhow!("OS CSPRNG unavailable while generating Ed25519 key: {e}"))?;
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    seed.zeroize();
    let vk = sk.verifying_key();
    let pub_formatted = format_ed25519_public_key(&vk);
    let mut seed_hex = hex::encode(sk.to_bytes());
    if let Some(out_path) = out {
        if out_path.exists() && !force {
            seed_hex.zeroize();
            bail!(
                "refusing to overwrite existing key file '{}' (pass --force to overwrite)",
                out_path.display()
            );
        }
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&out_path)
                .with_context(|| format!("failed to create key file '{}'", out_path.display()))?;
            f.write_all(seed_hex.as_bytes())?;
            f.write_all(b"\n")?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&out_path, format!("{seed_hex}\n"))
                .with_context(|| format!("failed to write key file '{}'", out_path.display()))?;
        }
        seed_hex.zeroize();
        println!("public_key = \"{}\"", pub_formatted);
        println!("signing_key_file = \"{}\"", out_path.display());
        println!(
            "Tip: keep '{}' out of Git (.gitignore) and pass `--sign-key-file {}` to `solid pkg`.",
            out_path.display(),
            out_path.display()
        );
    } else {
        println!("public_key = \"{}\"", pub_formatted);
        println!("signing_key_hex = \"{}\"", seed_hex);
        seed_hex.zeroize();
    }
    Ok(())
}

/// Validates `SOLID_BASE_URL` before passing it to `curl`, preventing option injection
/// (leading `-`), non-HTTP(S) schemes (`file://`, `ftp://`, `gopher://`), control characters,
/// whitespace, and empty authorities (`SOLID-017`).
fn validate_stub_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        bail!("SOLID_BASE_URL must not be empty");
    }
    if trimmed.starts_with('-') {
        bail!("SOLID_BASE_URL must not start with '-'");
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("SOLID_BASE_URL must not contain control characters or whitespace");
    }
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else {
        bail!("SOLID_BASE_URL must use https:// or http:// scheme");
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        bail!("SOLID_BASE_URL has invalid host/authority");
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn build_raw_targz(entry_name: &str, entry_type: tar::EntryType, data: &[u8]) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        {
            let mut tar_bytes = Vec::new();
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(entry_type);
            hdr.set_size(if entry_type.is_file() { data.len() as u64 } else { 0 });
            hdr.set_mode(0o755);
            // Write raw path directly into header name field so we can test `..` and `/` paths.
            let name_bytes = entry_name.as_bytes();
            let raw = hdr.as_gnu_mut().unwrap();
            raw.name[..name_bytes.len()].copy_from_slice(name_bytes);
            hdr.set_cksum();
            tar_bytes.extend_from_slice(hdr.as_bytes());
            if entry_type.is_file() {
                tar_bytes.extend_from_slice(data);
                let pad = (512 - (data.len() % 512)) % 512;
                tar_bytes.extend(std::iter::repeat_n(0u8, pad));
            }
            tar_bytes.extend(std::iter::repeat_n(0u8, 1024)); // EOF blocks
            use std::io::Write;
            gz.write_all(&tar_bytes).unwrap();
        }
        gz.finish().unwrap()
    }

    #[test]
    fn solid_017_stub_extractor_rejects_tar_slip_absolute_paths_and_symlinks() {
        // 1. Valid archive extracts cleanly into memory.
        let good = build_raw_targz("solid", tar::EntryType::Regular, b"\x7fELFstub");
        let extracted = extract_stub_binary_from_targz(&good, &["solid"], 1024 * 1024).unwrap();
        assert_eq!(extracted, b"\x7fELFstub");

        // 2. Tar-Slip `../` path MUST be rejected!
        let slip = build_raw_targz("../evil/solid", tar::EntryType::Regular, b"\x7fELF");
        assert!(
            extract_stub_binary_from_targz(&slip, &["solid"], 1024 * 1024).is_err(),
            "Tar-Slip '../' entry must be rejected"
        );

        // 3. Absolute path `/etc/solid` MUST be rejected!
        let abs = build_raw_targz("/etc/solid", tar::EntryType::Regular, b"\x7fELF");
        assert!(
            extract_stub_binary_from_targz(&abs, &["solid"], 1024 * 1024).is_err(),
            "absolute tar path must be rejected"
        );

        // 4. Symlink entry MUST be rejected!
        let sym = build_raw_targz("solid", tar::EntryType::Symlink, b"");
        assert!(
            extract_stub_binary_from_targz(&sym, &["solid"], 1024 * 1024).is_err(),
            "symlink entry in stub tar must be rejected"
        );

        // 5. Hardlink entry MUST be rejected!
        let hard = build_raw_targz("solid", tar::EntryType::Link, b"");
        assert!(
            extract_stub_binary_from_targz(&hard, &["solid"], 1024 * 1024).is_err(),
            "hardlink entry in stub tar must be rejected"
        );
    }

    #[test]
    fn solid_017_stub_verifier_fails_closed_and_enforces_sha256_and_ed25519_strict() {
        let payload = b"fake-stub-targz-bytes";
        let good_sha = hex::encode(Sha256::digest(payload));
        let bad_sha = "0".repeat(64);

        // 1. No digest, no verifying key, allow_unverified=false -> MUST fail closed!
        assert!(verify_stub_archive_bytes(payload, None, None, None, false).is_err());

        // 2. Wrong SHA-256 -> MUST fail!
        assert!(verify_stub_archive_bytes(payload, Some(&bad_sha), None, None, false).is_err());

        // 3. Correct SHA-256 -> succeeds!
        verify_stub_archive_bytes(payload, Some(&good_sha), None, None, false).unwrap();

        // 4. Ed25519 strict signature check: valid passes, tampered fails!
        let sk = SigningKey::from_bytes(&[33u8; 32]);
        let vk = sk.verifying_key();
        let sig = sk.sign(payload);
        verify_stub_archive_bytes(payload, None, Some(&vk), Some(&sig.to_bytes()), false).unwrap();
        assert!(
            verify_stub_archive_bytes(b"tampered", None, Some(&vk), Some(&sig.to_bytes()), false)
                .is_err()
        );
    }

    #[test]
    fn solid_017_stub_base_url_validation_blocks_injection_and_non_http_schemes() {
        assert_eq!(
            validate_stub_base_url("https://solid.grexie.com/").unwrap(),
            "https://solid.grexie.com"
        );
        assert_eq!(
            validate_stub_base_url("http://127.0.0.1:8080/mirror/").unwrap(),
            "http://127.0.0.1:8080/mirror"
        );
        // Option injection, file://, ftp://, control chars, whitespace, empty host, userinfo
        assert!(validate_stub_base_url("-K /etc/passwd").is_err());
        assert!(validate_stub_base_url("--config=evil").is_err());
        assert!(validate_stub_base_url("file:///etc/passwd").is_err());
        assert!(validate_stub_base_url("ftp://evil.example").is_err());
        assert!(validate_stub_base_url("https://evil.example\n-o /tmp/pwn").is_err());
        assert!(validate_stub_base_url("https://evil.example -o /tmp/pwn").is_err());
        assert!(validate_stub_base_url("https://").is_err());
        assert!(validate_stub_base_url("https://user@evil.example").is_err());
    }

    #[tokio::test]
    async fn solid_015_cli_sandbox_uses_sandboxed_ceiling_and_empty_env() {
        let metering = build_cli_metering(None, None, None, None, true);
        let engine = SolidEngine::new(metering).unwrap();
        let sup = build_cli_supervisor(engine.clone(), true);
        assert!(!sup.ceiling().allow_host_fs);
        assert!(!sup.ceiling().allow_raw_net);
        assert_eq!(
            sup.ceiling().max_fuel,
            Some(solid_core::supervisor::DEFAULT_SANDBOXED_MAX_FUEL)
        );
        assert_eq!(
            sup.ceiling().max_memory_bytes,
            Some(solid_core::supervisor::DEFAULT_SANDBOXED_MAX_MEMORY_BYTES)
        );
        assert_eq!(
            sup.ceiling().max_timeout,
            Some(solid_core::supervisor::DEFAULT_SANDBOXED_MAX_TIMEOUT)
        );

        let comp_bytes = SolidArtifact::build_from_bytes(
            br#"
            (component
              (import "wasi:cli/environment@0.2.0" (instance $env
                (export "get-environment" (func (result (list (tuple string string)))))
              ))
              (core module $mem_mod
                (memory (export "memory") 1 1)
                (func (export "realloc") (param i32 i32 i32 i32) (result i32) i32.const 1024)
              )
              (core instance $mm (instantiate $mem_mod))
              (alias core export $mm "memory" (core memory $mem))
              (alias core export $mm "realloc" (core func $realloc))
              (alias export $env "get-environment" (func $get_env))
              (core func $c_env (canon lower (func $get_env) (memory $mem) (realloc $realloc)))
              (core instance $ce (export "memory" (memory $mem)) (export "get_env" (func $c_env)))
              (core module $main
                (import "env" "memory" (memory 1 1))
                (import "env" "get_env" (func $get_env (param i32)))
                (func (export "run")
                  ;; Returns (ptr, len) at offset 64; assert len == 0 (0 host env vars exposed!)
                  (call $get_env (i32.const 64))
                  (if (i32.ne (i32.load (i32.const 68)) (i32.const 0)) (then unreachable)))
              )
              (core instance $ri (instantiate $main (with "env" (instance $ce))))
              (func (export "run") (canon lift (core func $ri "run")))
            )
            "#,
            "sandbox-env-test",
            None,
            None,
        )
        .unwrap()
        .component_bytes;
        let comp = engine.compile_component(&comp_bytes).unwrap();
        let spec = build_cli_run_spec(comp, vec!["test".into()], true, None, None, None).unwrap();
        assert!(spec.env.is_empty(), "sandboxed spec must have empty env");
        assert!(matches!(spec.fs_policy, FsPolicy::Deny));
        assert!(matches!(spec.net_policy, NetPolicy::Deny));
        let rep = sup.run_component(spec).await.unwrap();
        assert_eq!(rep.outcome, WorkerOutcome::Completed);
    }

    #[test]
    fn solid_007_sandbox_ignores_solid_db_path_and_forces_in_memory_db() {
        assert_eq!(
            resolve_cli_db_path(true, Some("/tmp/host-secret.sqlite".to_string())),
            None,
            "--sandbox must ignore SOLID_DB_PATH and force ephemeral in-memory SQLite"
        );
        assert_eq!(
            resolve_cli_db_path(false, Some("/tmp/host.sqlite".to_string())),
            Some("/tmp/host.sqlite".to_string())
        );
        assert_eq!(resolve_cli_db_path(false, Some("   ".to_string())), None);

        // Verify attach_optional_extensions(..., sandbox=true) does NOT open or create the file
        // pointed to by SOLID_DB_PATH (pointing to a non-existent directory guarantees SqliteDbProvider::open
        // would panic if sandbox failed to ignore SOLID_DB_PATH).
        let bogus_db = std::env::temp_dir()
            .join(format!("solid_007_nonexistent_dir_{}", std::process::id()))
            .join("never_opened.sqlite");
        let prev = std::env::var_os("SOLID_DB_PATH");
        std::env::set_var("SOLID_DB_PATH", &bogus_db);

        let metering = build_cli_metering(None, None, None, None, true);
        let engine = SolidEngine::new(metering).unwrap();
        let sup = build_cli_supervisor(engine, true);
        attach_optional_extensions(&sup, UiModeArg::Cli, true);

        match prev {
            Some(v) => std::env::set_var("SOLID_DB_PATH", v),
            None => std::env::remove_var("SOLID_DB_PATH"),
        }
        assert!(
            !bogus_db.exists(),
            "sandboxed attach_optional_extensions must never touch host SOLID_DB_PATH"
        );
    }

    #[test]
    fn solid_007_pages_sandbox_blocks_host_fs_and_host_env() {
        let tmp = std::env::temp_dir().join(format!("solid_007_pages_sb_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let metering = build_cli_metering(None, None, None, None, true);
        let engine = SolidEngine::new(metering).unwrap();
        let sup = build_cli_supervisor(engine.clone(), true);
        let min_comp: &[u8] = b"\x00asm\x0d\x00\x01\x00";
        let comp = engine.compile_component(min_comp).unwrap();

        let mut vfs_files = BTreeMap::new();
        vfs_files.insert("index.html".to_string(), b"<h1>hi</h1>".to_vec());
        let site = solid_compiler::CompiledPagesSite {
            artifact_name: "demo-pages".to_string(),
            project_root: tmp.clone(),
            manifest: None,
            page_count: 1,
            vfs_files,
            watched_files: Vec::new(),
        };

        // Under --sandbox: zero host env, zero host-backed mounts (only ro /public EmbeddedFs),
        // NetPolicy::Deny, and passes CapabilityCeiling::sandboxed() validation!
        let sb_spec = build_pages_worker_spec(comp.clone(), &site, true, None, None, None).unwrap();
        assert!(sb_spec.env.is_empty(), "--pages --sandbox must expose empty env");
        assert!(matches!(sb_spec.net_policy, NetPolicy::Deny));
        match &sb_spec.fs_policy {
            FsPolicy::MountTable(entries) => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].target, "/public");
                assert!(entries[0].readonly);
                assert!(
                    entries.iter().all(|e| !e.fs.is_host_backed()),
                    "--pages --sandbox must never mount HostDirFs"
                );
            }
            other => panic!("expected MountTable with only EmbeddedFs /public, got {other:?}"),
        }
        assert!(
            sup.ceiling().validate_worker(&sb_spec).is_ok(),
            "sandboxed pages spec must satisfy CapabilityCeiling::sandboxed()"
        );

        // Contrast: without --sandbox, /content HostDirFs is mounted (and would be rejected by sandboxed ceiling).
        let unsb_spec = build_pages_worker_spec(comp, &site, false, None, None, None).unwrap();
        match &unsb_spec.fs_policy {
            FsPolicy::MountTable(entries) => {
                assert!(entries.iter().any(|e| e.target == "/content" && e.fs.is_host_backed()));
            }
            other => panic!("expected MountTable, got {other:?}"),
        }
        assert!(
            sup.ceiling().validate_worker(&unsb_spec).is_err(),
            "unsandboxed pages spec with HostDirFs must be rejected by sandboxed ceiling"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
