mod playground;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use solid_core::{
    generate_debug_token, FsPolicy, MeteringConfig, NetPolicy, SolidEngine, Supervisor,
    WorkerOutcome, WorkerSpec,
};
use solid_pkg::{
    bundle_solids, format_ed25519_public_key, is_solid_bundle, load_embedded_bundle,
    load_solid_bundle_bytes, package_bundle, package_executable, parse_ed25519_signing_key,
    AppMode, PackedBundle, SolidArtifact,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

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
    /// Run a .solid artifact, .wasm component, or .wat source file.
    Run {
        /// Path to the .solid, .wasm, or .wat file.
        input: PathBuf,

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

    /// Compile a .wat or .wasm file into a portable .solid envelope artifact.
    Build {
        /// Input .wat or .wasm file.
        input: PathBuf,

        /// Output .solid file path.
        #[arg(short, long)]
        output: PathBuf,

        /// Optional artifact name (defaults to input file stem).
        #[arg(long)]
        name: Option<String>,

        /// Embed a target-specific precompiled Wasmtime .cwasm slice for fast cold starts.
        #[arg(long)]
        precompile: bool,

        /// Optional 32-byte hex Ed25519 signing seed to sign the .solid envelope.
        #[arg(long)]
        sign_key: Option<String>,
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

    /// Generate a fresh Ed25519 keypair for signing .solid artifacts and packaged executables.
    Keygen,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum UiModeArg {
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
    match cli.command {
        Commands::Run {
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
        } => {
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
        Commands::Build {
            input,
            output,
            name,
            precompile,
            sign_key,
        } => cmd_build(input, output, name, precompile, sign_key),
        Commands::Pkg {
            manifest,
            output,
            bundle,
            stub,
            sign_key,
        } => cmd_pkg(manifest, output, bundle, stub, sign_key),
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
        Commands::Keygen => cmd_keygen(),
    }
}

fn attach_optional_extensions(supervisor: &Supervisor, ui_mode: UiModeArg) {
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
        bundle.verify(None)?;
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
            let full = base_dir.join(rel);
            modules.insert(rel.clone(), std::fs::read(&full)?);
        }
        let mut mounts = Vec::new();
        for m in &manifest.embed.mounts {
            let src = base_dir.join(&m.source);
            let mut files = std::collections::BTreeMap::new();
            if src.is_dir() {
                collect_dir_for_run(&src, &src, &mut files)?;
                mounts.push(solid_pkg::PackedMount {
                    target: m.target.clone(),
                    readonly: m.readonly,
                    files,
                });
            } else if src.is_file() {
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

fn collect_dir_for_run(
    root: &std::path::Path,
    dir: &std::path::Path,
    out: &mut std::collections::BTreeMap<String, bytes::Bytes>,
) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_dir_for_run(root, &path, out)?;
        } else if path.is_file() {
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

fn cmd_build(
    input: PathBuf,
    output: PathBuf,
    name: Option<String>,
    precompile: bool,
    sign_key: Option<String>,
) -> Result<()> {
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

    let artifact =
        SolidArtifact::build_from_bytes(&raw, artifact_name, engine.as_ref(), sk.as_ref())?;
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

fn cmd_pkg(
    manifest: PathBuf,
    output: PathBuf,
    bundle: bool,
    stub: Option<PathBuf>,
    sign_key: Option<String>,
) -> Result<()> {
    let sk = sign_key
        .as_deref()
        .map(parse_ed25519_signing_key)
        .transpose()?;

    let as_bundle = bundle
        || (stub.is_none() && output.extension().and_then(|s| s.to_str()) == Some("solid"));

    if as_bundle {
        let footer = package_bundle(&manifest, &output, sk.as_ref())?;
        println!(
            "Bundled {} (portable .solid bundle, archive={} bytes, signed={}, sha256={}...)",
            output.display(),
            footer.archive_len,
            footer.sig_flags == 1,
            &hex::encode(footer.archive_sha256)[..12]
        );
        return Ok(());
    }

    let stub_path = match stub {
        Some(p) => p,
        None => std::env::current_exe().context("could not resolve current executable as stub")?,
    };

    let footer = package_executable(&manifest, &stub_path, &output, sk.as_ref())?;
    println!(
        "Packaged {} (archive={} bytes, signed={}, sha256={}...)",
        output.display(),
        footer.archive_len,
        footer.sig_flags == 1,
        &hex::encode(footer.archive_sha256)[..12]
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

fn cmd_inspect(path: PathBuf) -> Result<()> {
    let raw = std::fs::read(&path)?;
    if SolidArtifact::is_solid_envelope(&raw) {
        let art = SolidArtifact::from_bytes(&raw)?;
        println!("Type: .solid artifact");
        println!("Name: {}", art.metadata.name);
        println!("Version: {}", art.metadata.version);
        println!("Entry: {}", art.metadata.entry);
        println!("Component bytes: {}", art.component_bytes.len());
        println!("SHA-256: {}", art.metadata.component_sha256);
        println!("Precompiled (.cwasm): {}", art.cwasm_bytes.is_some());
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

    let stripped = url
        .trim_end_matches('/')
        .strip_prefix("http://")
        .ok_or_else(|| anyhow::anyhow!("solid debug expects an http://host:port URL"))?;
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
    } else if let Some(id) = action.strip_prefix("cancel:") {
        ("POST", format!("/debug/v1/workers/{id}/cancel"), Some("{}".to_string()))
    } else if let Some(rest) = action.strip_prefix("add-fuel:") {
        let (id, delta) = rest
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("expected add-fuel:<worker-id>:<delta>"))?;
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
    stream.read_to_end(&mut resp).await?;
    let text = String::from_utf8_lossy(&resp);
    let resp_body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or(text.as_ref());
    println!("{resp_body}");
    Ok(())
}

fn cmd_keygen() -> Result<()> {
    let mut seed = [0u8; 32];
    let mut idx = 0usize;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    // Use OS randomness via /dev/urandom or fallback hash if unavailable.
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut seed);
    } else {
        for b in now.to_le_bytes() {
            seed[idx % 32] ^= b;
            idx += 1;
        }
    }
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    println!("public_key = \"{}\"", format_ed25519_public_key(&vk));
    println!("signing_key_hex = \"{}\"", hex::encode(sk.to_bytes()));
    Ok(())
}
