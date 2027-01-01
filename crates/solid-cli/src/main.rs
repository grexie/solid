mod deploy;
mod playground;
mod plugin_installer;
mod plugins;
mod stack_runner;

/// Embedded capability marker so passing the `solid` binary itself as `--stub <local-path>`
/// verifies as supporting all runtime capabilities.
#[used]
static SOLID_CLI_STUB_CAPS: &[u8] =
    b"\0SOLID_STUB_CAPS_V1:core,net-tcp-tls,outbound-http,inbound-http,vfs,s3,crypto,ml-onnx,ui\0";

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
    /// Portable .solid components execute via Wasmtime JIT (`jit`) for fast local edit-compile-run iteration;
    /// artifacts built with `solid build --precompile` or packaged with `solid pkg` execute ahead-of-time native `.cwasm`.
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

    /// Compile a .wat, .wasm, solid.toml, Grexie Pages site (--pages), or source language project across all 22 languages (--typescript, --rust, --go, --c, --cpp, --swift, --java, --python, --cs, --vb, --ruby, --fortran, --haskell, --apl, --cobol, --kotlin, --zig, --erlang, --lua, --pascal, --ada, --prolog) into a compact .solid artifact.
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
    /// offline into a native ahead-of-time compiled executable using installed platform runtime
    /// plugins (`pkg-<platform>.solid-plugin`), or a portable runtime-less .solid bundle (--bundle / -o *.solid).
    Pkg {
        /// Path to a .solid artifact, portable .solid bundle, or solid.toml manifest.
        #[arg(value_name = "INPUT")]
        manifest: PathBuf,

        /// Output native executable or .solid bundle path (`.exe` is added automatically for Windows targets).
        #[arg(short, long)]
        output: PathBuf,

        /// Emit a portable runtime-less .solid bundle (no native executable runtime).
        #[arg(long)]
        bundle: bool,

        /// Explicit local runtime stub override (verified for target architecture and required capabilities).
        #[arg(long)]
        stub: Option<PathBuf>,

        /// Target platform (defaults to host): linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64, windows/arm64, or wasm.
        #[arg(long)]
        platform: Option<String>,

        /// Explicit comma-separated capability override (e.g. `outbound-http,vfs`); dependency pieces are added automatically.
        #[arg(long)]
        capabilities: Option<String>,

        /// Print detailed capability attribution showing which component and WIT import/manifest setting selected each piece.
        #[arg(short, long)]
        verbose: bool,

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

    /// List discovered .solid-plugin extensions, install platform/language plugins (`solid plugins install [--from <dir>] pkg-<platform>`), or execute a plugin via Wasmtime.
    Plugins {
        /// Subcommand (`install`) or plugin name/language to execute (`solid plugins <name> [args...]`).
        name: Option<String>,

        /// Precompile all discovered Wasm plugins into `.csolid` cache files.
        #[arg(long)]
        warm: bool,

        /// Local directory or archive path for offline `solid plugins install --from <path> <plugin...>`.
        #[arg(long)]
        from: Option<PathBuf>,

        /// Arguments passed to `install` (plugin names) or to the executed plugin.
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
            capabilities,
            verbose,
            sign_key,
            sign_key_file,
        } => {
            let resolved_sign_key = resolve_sign_key_opt(sign_key, sign_key_file)?;
            cmd_pkg(
                plugin_host,
                manifest,
                output,
                bundle,
                stub,
                platform,
                capabilities,
                verbose,
                resolved_sign_key,
            )
            .await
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
        Commands::Plugins {
            name,
            warm,
            from,
            args,
        } => cmd_plugins(&plugin_host, name, warm, from, args).await,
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

fn reject_obsolete_stub_env_vars() -> Result<()> {
    for var in [
        "SOLID_ALLOW_UNVERIFIED_STUB",
        "SOLID_STUB_SHA256",
        "SOLID_STUB_VERIFYING_KEY",
        "SOLID_STUBS_DIR",
    ] {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() {
                bail!(
                    "environment variable {var} is obsolete and no longer supported: \
                     `solid pkg` never downloads remote runtime stubs. \
                     Install platform runtime plugins explicitly with `solid plugins install pkg-<platform>` \
                     (or pass `--stub <local-path>` for an explicit verified local override)."
                );
            }
        }
    }
    Ok(())
}

fn is_wasm_platform_arg(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "wasm" | "wasm32" | "wasip2" | "wasm/wasip2" | "wasm32/wasip2" | "wasm32-wasip2"
            | "browser" | "portable"
    )
}

#[allow(clippy::too_many_arguments)]
async fn cmd_pkg(
    plugin_host: Arc<plugins::PluginHost>,
    manifest: PathBuf,
    output: PathBuf,
    bundle: bool,
    stub: Option<PathBuf>,
    platform: Option<String>,
    capabilities_flag: Option<String>,
    verbose: bool,
    sign_key: Option<String>,
) -> Result<()> {
    reject_obsolete_stub_env_vars()?;

    let sk = sign_key
        .as_deref()
        .map(parse_ed25519_signing_key)
        .transpose()?;

    let is_wasm_target = platform
        .as_deref()
        .map(is_wasm_platform_arg)
        .unwrap_or(false);

    let as_bundle = bundle
        || is_wasm_target
        || (platform.is_none()
            && stub.is_none()
            && capabilities_flag.is_none()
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

    let target = match platform.as_deref() {
        Some(p) => solid_pkg::NativeTarget::parse(p)?,
        None => solid_pkg::NativeTarget::host().ok_or_else(|| {
            anyhow::anyhow!(
                "unsupported host platform ({}/{}); specify --platform explicitly",
                std::env::consts::OS,
                std::env::consts::ARCH
            )
        })?,
    };

    // Ensure Windows executables always carry the `.exe` suffix.
    let output = if target.is_windows()
        && output
            .extension()
            .and_then(|s| s.to_str())
            .map(|e| !e.eq_ignore_ascii_case("exe"))
            .unwrap_or(true)
    {
        let mut os = output.into_os_string();
        os.push(".exe");
        PathBuf::from(os)
    } else {
        output
    };

    // 1. Inspect EVERY component (entry + embedded modules) and manifest settings.
    //    Fails closed if any component imports an unsupported WIT interface.
    let prepared = solid_pkg::prepare_package_inputs(&manifest)?;

    // 2. Compute selected capability set (automatic union + transitive closure, or validated override).
    let selected_caps = if let Some(ref raw_caps) = capabilities_flag {
        let requested = solid_pkg::parse_capabilities_flag(raw_caps)?;
        prepared
            .analysis
            .validate_against_allowed(&requested, "--capabilities override")?
    } else {
        prepared.analysis.required.clone()
    };

    let ordered_caps = solid_pkg::topological_order(&selected_caps);
    let cap_csv = ordered_caps
        .iter()
        .map(|c| c.slug())
        .collect::<Vec<_>>()
        .join(",");
    let tier = solid_pkg::tier_name(&selected_caps);

    if verbose {
        print!("{}", prepared.analysis.format_verbose_report(&selected_caps));
    }

    // 3. Explicit `--stub <local-path>` override (verified for target arch + required capabilities).
    if let Some(stub_path) = stub {
        eprintln!(
            "solid pkg: using explicit local --stub override '{}' (bypassing installed pkg-{}.solid-plugin)",
            stub_path.display(),
            target.slug()
        );
        let stub_caps = solid_pkg::inspect_override_stub(&stub_path, target)?;
        let stub_desc = format!("--stub '{}'", stub_path.display());
        prepared
            .analysis
            .validate_against_allowed(&stub_caps, &stub_desc)?;
        if capabilities_flag.is_some() {
            for cap in &selected_caps {
                if !stub_caps.contains(cap) {
                    bail!(
                        "refusing to package: {stub_desc} lacks explicitly requested capability '{}'",
                        cap.slug()
                    );
                }
            }
        }
        solid_pkg::package_native_with_stub(
            prepared,
            &stub_path,
            target,
            &stub_caps,
            &output,
            sk.as_ref(),
            None,
        )?;
        let stub_cap_csv = solid_pkg::topological_order(&stub_caps)
            .iter()
            .map(|c| c.slug())
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "Packaged {}: native AOT + embedded runtime (target={}, tier={}, capabilities={}, stub-override={})",
            output.display(),
            target.label(),
            solid_pkg::tier_name(&stub_caps),
            stub_cap_csv,
            stub_path.display()
        );
        return Ok(());
    }

    // 4. Offline installed `pkg-<platform>.solid-plugin` resolution — ZERO network calls!
    let cli_version = env!("CARGO_PKG_VERSION");
    let slug = target.slug();
    let Some(plugin_path) = plugin_host.find_platform_plugin_path(slug) else {
        eprintln!(
            "error: pkg-{slug}.solid-plugin for Solid {cli_version} is not installed in ~/.solid.\n\
             Install it with: solid plugins install pkg-{slug}\n\
             Offline alternative: solid plugins install --from <path> pkg-{slug}"
        );
        std::process::exit(1);
    };

    // 5. Strictly verify plugin Ed25519 signature, platform target, ABI, and CLI version lockstep
    //    BEFORE touching output (guarantees zero partial output on failure).
    let verified_plugin =
        solid_pkg::VerifiedPlatformPlugin::open_and_verify(&plugin_path, target, cli_version)?;

    // 6. Bare-metal zero-runtime fast path for simple CLI-only apps that only write to stdout
    //    and return an exit code (skipped if signing, explicit --capabilities, mounts, or >1 module).
    let eligible_bare_metal = sk.is_none()
        && capabilities_flag.is_none()
        && selected_caps.len() == 1
        && selected_caps.contains(&solid_pkg::Capability::Core)
        && prepared.mounts.is_empty()
        && prepared.modules.len() == 1
        && verified_plugin.manifest().bare_metal_assembler.is_some();

    if eligible_bare_metal {
        if let Some((entry_bytes, app_name)) = prepared
            .modules
            .get(&prepared.manifest.app.entry)
            .map(|b| (b.as_slice(), prepared.manifest.app.name.as_str()))
        {
            if let Ok(assembled) = plugin_host
                .assemble_bare_metal_from_verified_plugin(&verified_plugin, entry_bytes, app_name)
                .await
            {
                let mut final_bytes = assembled.binary_bytes;
                let bm_meta = solid_pkg::BareMetalMetadata {
                    app: app_name.to_string(),
                    format: assembled.format.clone(),
                    arch: assembled.arch.clone(),
                    text_bytes: assembled.text_bytes,
                    functions_compiled: assembled.functions_compiled,
                    sha256: assembled.sha256.clone(),
                    build_meta: solid_pkg::PackageBuildMeta {
                        target_triple: Some(verified_plugin.manifest().target_triple.clone()),
                        platform: Some(target.label().to_string()),
                        packaging_mode: Some("bare-metal".to_string()),
                        aot_status: Some("bare-metal-native".to_string()),
                        runtime_version: Some(verified_plugin.manifest().runtime_version.clone()),
                        runtime_hash: Some(verified_plugin.manifest().runtime_hash.clone()),
                        tier: Some("bare-metal".to_string()),
                        capabilities: Vec::new(),
                    },
                };
                if !target.is_darwin() {
                    if let Ok(footer_bytes) = solid_pkg::encode_bare_metal_footer(&bm_meta) {
                        final_bytes.extend_from_slice(&footer_bytes);
                    }
                }
                let tmp_path = std::env::temp_dir().join(format!(
                    ".solid-bm-{}-{}.tmp",
                    std::process::id(),
                    &assembled.sha256[..12.min(assembled.sha256.len())]
                ));
                std::fs::write(&tmp_path, &final_bytes)?;
                let res = solid_pkg::atomic_install_executable(
                    &tmp_path,
                    &output,
                    !target.is_windows(),
                );
                let _ = std::fs::remove_file(&tmp_path);
                res?;
                println!(
                    "Packaged {}: bare-metal (target={})",
                    output.display(),
                    target.label()
                );
                return Ok(());
            }
        }
    }

    // 7. Composed native AOT + embedded runtime linking via offline `lld` (NEVER JIT!).
    let (_footer, linked_objects) = solid_pkg::package_native_composed(
        prepared,
        &verified_plugin,
        target,
        &selected_caps,
        &output,
        sk.as_ref(),
        None,
    )?;

    if verbose {
        println!("Linked runtime objects ({}):", linked_objects.len());
        for obj in &linked_objects {
            println!("  - {obj}");
        }
    }

    println!(
        "Packaged {}: native AOT + embedded runtime (target={}, tier={}, capabilities={})",
        output.display(),
        target.label(),
        tier,
        cap_csv
    );
    Ok(())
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
    if solid_pkg::is_platform_plugin_file(&path) {
        let hdr = solid_pkg::read_platform_plugin_header(&path)?;
        let m = &hdr.manifest;
        let cap_names: Vec<&str> = m.capabilities.iter().map(|c| c.slug()).collect();
        let sig_ok = solid_pkg::VerifiedPlatformPlugin::open_and_verify(
            &path,
            solid_pkg::NativeTarget::parse(&m.slug)?,
            &m.cli_version,
        )
        .is_ok();
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "type": "solid-platform-plugin",
                    "format_version": m.format_version,
                    "cli_version": m.cli_version,
                    "runtime_version": m.runtime_version,
                    "runtime_hash": m.runtime_hash,
                    "platform": m.platform,
                    "slug": m.slug,
                    "target_triple": m.target_triple,
                    "wasmtime_version": m.wasmtime_version,
                    "abi_version": m.abi_version,
                    "capabilities": cap_names,
                    "has_bare_metal_assembler": m.bare_metal_assembler.is_some(),
                    "file_bytes": hdr.file_bytes,
                    "signature_valid": sig_ok,
                }))?
            );
            return Ok(());
        }
        println!("Type: signed platform runtime plugin (SOLPPLG2)");
        println!("Platform: {} ({})", m.platform, m.target_triple);
        println!("CLI version: {}", m.cli_version);
        println!("Runtime version: {}", m.runtime_version);
        println!("Runtime hash: {}", m.runtime_hash);
        println!("Wasmtime version: {}", m.wasmtime_version);
        println!("ABI version: {}", m.abi_version);
        println!("Capabilities: {}", cap_names.join(", "));
        println!("Bare-metal assembler embedded: {}", m.bare_metal_assembler.is_some());
        println!("File bytes: {}", hdr.file_bytes);
        println!("Release signature valid: {}", sig_ok);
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
        let entry_art = bundle.entry_artifact().ok();
        let entry_precompiled = entry_art
            .as_ref()
            .map(|a| a.cwasm_bytes.is_some())
            .unwrap_or(false);
        let bm = bundle.manifest.build_meta.as_ref();
        let target_triple = bm
            .and_then(|m| m.target_triple.as_deref())
            .unwrap_or("unknown");
        let platform = bm
            .and_then(|m| m.platform.as_deref())
            .unwrap_or("unknown");
        let packaging_mode = bm
            .and_then(|m| m.packaging_mode.as_deref())
            .unwrap_or(if is_portable_bundle {
                "portable-bundle"
            } else {
                "unknown"
            });
        let aot_status = bm
            .and_then(|m| m.aot_status.as_deref())
            .unwrap_or(if entry_precompiled {
                "precompiled-cwasm"
            } else {
                "unknown"
            });
        let runtime_version = bm
            .and_then(|m| m.runtime_version.as_deref())
            .unwrap_or("unknown");
        let runtime_hash = bm
            .and_then(|m| m.runtime_hash.as_deref())
            .unwrap_or("unknown");
        let tier = bm.and_then(|m| m.tier.as_deref()).unwrap_or("unknown");
        let capabilities: Vec<String> = bm
            .map(|m| m.capabilities.clone())
            .unwrap_or_default();
        let capabilities_display = if capabilities.is_empty() {
            "unknown".to_string()
        } else {
            capabilities.join(", ")
        };

        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "type": if is_portable_bundle { "portable-solid-bundle" } else { "packaged-solid-executable" },
                    "app": bundle.manifest.app.name,
                    "entry": bundle.manifest.app.entry,
                    "mode": format!("{:?}", bundle.manifest.app.mode),
                    "target_triple": target_triple,
                    "platform": platform,
                    "packaging_mode": packaging_mode,
                    "aot_status": aot_status,
                    "precompiled_cwasm": entry_precompiled,
                    "runtime_version": runtime_version,
                    "runtime_hash": runtime_hash,
                    "tier": tier,
                    "capabilities": if capabilities.is_empty() { serde_json::json!("unknown") } else { serde_json::json!(capabilities) },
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
        println!("Target triple: {}", target_triple);
        println!("Platform: {}", platform);
        println!("Packaging mode: {}", packaging_mode);
        println!("AOT status: {}", aot_status);
        println!("Precompiled (.cwasm): {}", entry_precompiled);
        println!("Runtime version: {}", runtime_version);
        println!("Runtime hash: {}", runtime_hash);
        println!("Tier: {}", tier);
        println!("Capabilities: {}", capabilities_display);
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
        println!("Signed: {}", (bundle.footer.sig_flags & 1) != 0);
        return Ok(());
    }
    if let Some(bm) = solid_pkg::read_bare_metal_footer(&raw) {
        let m = &bm.build_meta;
        let target_triple = m.target_triple.as_deref().unwrap_or("unknown");
        let platform = m.platform.as_deref().unwrap_or("unknown");
        let runtime_version = m.runtime_version.as_deref().unwrap_or("unknown");
        let runtime_hash = m.runtime_hash.as_deref().unwrap_or("unknown");
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "type": "packaged-solid-executable",
                    "app": bm.app,
                    "entry": "bare-metal",
                    "mode": "Cli",
                    "target_triple": target_triple,
                    "platform": platform,
                    "packaging_mode": "bare-metal",
                    "aot_status": "bare-metal-native",
                    "precompiled_cwasm": false,
                    "runtime_version": runtime_version,
                    "runtime_hash": runtime_hash,
                    "tier": "bare-metal",
                    "capabilities": [],
                    "format": bm.format,
                    "arch": bm.arch,
                    "text_bytes": bm.text_bytes,
                    "functions_compiled": bm.functions_compiled,
                    "modules": [],
                    "mounts": [],
                    "signed": false,
                }))?
            );
            return Ok(());
        }
        println!("Type: packaged Solid executable (bare-metal)");
        println!("App: {}", bm.app);
        println!("Target triple: {}", target_triple);
        println!("Platform: {}", platform);
        println!("Packaging mode: bare-metal");
        println!("AOT status: bare-metal-native");
        println!("Precompiled (.cwasm): false");
        println!("Runtime version: {}", runtime_version);
        println!("Runtime hash: {}", runtime_hash);
        println!("Tier: bare-metal");
        println!("Capabilities: none (zero runtime)");
        println!("Format: {} ({})", bm.format, bm.arch);
        println!("Signed: false");
        return Ok(());
    }
    // Fallback for bare-metal Mach-O executables (no trailing bytes after LC_CODE_SIGNATURE).
    if raw.len() >= 64 && &raw[..4] == &[0xCF, 0xFA, 0xED, 0xFE] {
        let cputype = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let (triple, plat) = match cputype {
            0x0100_000C => ("aarch64-apple-darwin", "darwin/arm64"),
            0x0100_0007 => ("x86_64-apple-darwin", "darwin/amd64"),
            _ => ("unknown", "unknown"),
        };
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "type": "packaged-solid-executable",
                    "app": path.file_stem().and_then(|s| s.to_str()).unwrap_or("unknown"),
                    "target_triple": triple,
                    "platform": plat,
                    "packaging_mode": "bare-metal",
                    "aot_status": "bare-metal-native",
                    "precompiled_cwasm": false,
                    "runtime_version": "unknown",
                    "runtime_hash": "unknown",
                    "tier": "bare-metal",
                    "capabilities": [],
                    "modules": [],
                    "mounts": [],
                    "signed": false,
                }))?
            );
            return Ok(());
        }
        println!("Type: packaged Solid executable (bare-metal Mach-O)");
        println!("Target triple: {}", triple);
        println!("Platform: {}", plat);
        println!("Packaging mode: bare-metal");
        println!("AOT status: bare-metal-native");
        println!("Runtime version: unknown");
        println!("Runtime hash: unknown");
        println!("Tier: bare-metal");
        println!("Capabilities: none (zero runtime)");
        println!("Signed: false");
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
    mut from: Option<PathBuf>,
    args: Vec<String>,
) -> Result<()> {
    if name.as_deref() == Some("install") {
        let mut install_targets = Vec::new();
        let mut i = 0;
        while i < args.len() {
            if args[i] == "--from" && i + 1 < args.len() {
                from = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            } else if let Some(val) = args[i].strip_prefix("--from=") {
                from = Some(PathBuf::from(val));
                i += 1;
            } else {
                install_targets.push(args[i].clone());
                i += 1;
            }
        }
        return plugin_installer::cmd_plugins_install(from, install_targets);
    }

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

#[cfg(test)]
mod tests {
    use super::*;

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
