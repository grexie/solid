//! Local multi-service `solid-stack.yml` / `solid-stack.yaml` runtime (`solid run solid-stack.yml`).
//!
//! Provides local parity with `solid-hosted`:
//! - Automatically loads `.solid` files OR builds services from `solid.toml` manifests
//! - Expands `env_files` (first = least precedence) and `environment` (`env_files` first, then system env)
//! - Mounts persistent local stack volumes under `.solid-volumes/<stack>/<volume>` (or bind paths)
//!   via `HostDirFs`, strictly enforcing the Docker-style `:ro` read-only flag
//! - Runs an in-process virtual network (`LocalStackVnetTunnel`) with exact network isolation and
//!   naming precedence (first network = least precedence, plus `<hostname>.<network>` qualification)
//! - Exposes services connected to the `default` network on `--bind` (e.g. `127.0.0.1:8080`) and
//!   keeps services on internal-only networks private to the virtual network!

use crate::{attach_optional_extensions, build_cli_metering, build_cli_supervisor, UiModeArg};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use solid_core::{
    FsPolicy, HostDirFs, HttpServerHandle, MountEntry, NetPolicy, NetworkTunnel, SolidEngine,
    Supervisor, TunnelHttpRequest, TunnelHttpResponse, WorkerSpec,
};
use solid_pkg::{
    is_solid_bundle, load_solid_bundle_bytes, package_bundle, parse_bind_spec,
    resolve_confined_path, validate_bind_socket_addr, PackedBundle, SolidArtifact,
    SolidStackManifest, StackVnetTopology,
};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Hard cap on raw HTTP response bytes read by local stack vnet / gateway forwarders (64 MiB).
pub(crate) const MAX_RAW_HTTP_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

fn validate_no_crlf(label: &str, val: &str) -> Result<()> {
    if val.contains('\r') || val.contains('\n') || val.contains('\0') {
        bail!("forbidden CR/LF/NUL character in HTTP {label}");
    }
    Ok(())
}

/// Builds or loads a service's `.solid` artifact bytes from its `solid` or `build` path in
/// `solid-stack.yml`. Supports:
/// - Existing `.solid` artifact or multi-VFS `.solid` bundle
/// - Existing `.wasm` / `.wat` component (wrapped in a `.solid` envelope)
/// - `solid.toml` file (or directory containing `solid.toml`) -> auto-built into a `.solid` bundle!
pub fn build_or_load_service_solid(
    service_name: &str,
    source_path: &str,
    base_dir: &Path,
) -> Result<Vec<u8>> {
    let resolved = resolve_confined_path(base_dir, source_path).with_context(|| {
        format!(
            "service '{service_name}' source path '{source_path}' escapes stack directory '{}'",
            base_dir.display()
        )
    })?;
    let manifest_path = if resolved.is_dir() {
        let m = resolved.join("solid.toml");
        if m.is_file() {
            Some(m)
        } else {
            None
        }
    } else if resolved.file_name().and_then(|s| s.to_str()) == Some("solid.toml")
        || resolved.extension().and_then(|s| s.to_str()) == Some("toml")
    {
        Some(resolved.clone())
    } else {
        None
    };

    if let Some(mpath) = manifest_path {
        let mut nonce = [0u8; 6];
        let _ = getrandom::getrandom(&mut nonce);
        let tmp_out = std::env::temp_dir().join(format!(
            "solid_stack_build_{}_{}.solid",
            service_name,
            hex::encode(nonce)
        ));
        package_bundle(&mpath, &tmp_out, None).with_context(|| {
            format!(
                "failed to auto-build service '{service_name}' from '{}'",
                mpath.display()
            )
        })?;
        let bundle_bytes = std::fs::read(&tmp_out)?;
        let _ = std::fs::remove_file(&tmp_out);
        return Ok(bundle_bytes);
    }

    let raw = std::fs::read(&resolved).with_context(|| {
        format!(
            "failed to read service '{service_name}' artifact '{}'",
            resolved.display()
        )
    })?;

    if is_solid_bundle(&raw) || SolidArtifact::is_solid_envelope(&raw) {
        return Ok(raw);
    }

    // Wrap raw `.wasm` / `.wat` component in a `.solid` envelope.
    let art = SolidArtifact::build_from_bytes(&raw, service_name, None, None)
        .with_context(|| format!("failed to build .solid artifact for service '{service_name}'"))?;
    art.to_bytes()
}

/// Shared local virtual network table mapping `service_name -> local loopback SocketAddr`.
#[derive(Clone, Default)]
pub struct LocalVnetRegistry {
    addrs: Arc<RwLock<HashMap<String, SocketAddr>>>,
}

impl LocalVnetRegistry {
    pub fn register(&self, service_name: impl Into<String>, addr: SocketAddr) {
        self.addrs.write().unwrap().insert(service_name.into(), addr);
    }

    pub fn get(&self, service_name: &str) -> Option<SocketAddr> {
        self.addrs.read().unwrap().get(service_name).copied()
    }
}

/// Local `NetworkTunnel` implementing stack virtual network routing (isolation + precedence)
/// for `solid run solid-stack.yml`.
pub struct LocalStackVnetTunnel {
    pub topology: StackVnetTopology,
    pub source_service: String,
    pub registry: LocalVnetRegistry,
    pub allow_external: bool,
}

#[async_trait]
impl NetworkTunnel for LocalStackVnetTunnel {
    async fn send_http(&self, req: TunnelHttpRequest) -> Result<TunnelHttpResponse> {
        let uri: http::Uri = req.uri.parse().context("invalid outbound URI")?;
        let host = uri
            .host()
            .ok_or_else(|| anyhow::anyhow!("outbound URI missing host"))?
            .to_ascii_lowercase();
        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");

        if let Some(target_svc) = self.topology.resolve_target(&self.source_service, &host) {
            let Some(addr) = self.registry.get(&target_svc) else {
                bail!("stack service '{target_svc}' (resolved from '{host}') is not serving HTTP");
            };
            return forward_http_raw(addr, &req.method, path_and_query, &host, &req.headers, &req.body)
                .await;
        }

        if !self.allow_external {
            bail!(
                "host '{host}' is not reachable on stack virtual network for service '{}' (external egress disabled)",
                self.source_service
            );
        }

        // External HTTP/HTTPS fallback in local mode (enforces SSRF IP blocklist & pinned IP!).
        let scheme = uri.scheme_str().unwrap_or("http");
        let port = uri
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let norm_host = solid_core::net::normalize_host(&host);
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((norm_host.as_str(), port))
            .await
            .with_context(|| format!("failed to resolve external host '{host}'"))?
            .collect();
        if addrs.is_empty() {
            bail!("external host '{host}' resolved to no addresses");
        }
        for addr in &addrs {
            if solid_core::net::is_blocked_ssrf_ip(addr.ip()) {
                bail!(
                    "external egress to blocked private/internal IP {} (host '{host}') is forbidden",
                    addr.ip()
                );
            }
        }
        crate::deploy::http_request_raw_pinned(
            scheme,
            &host,
            port,
            addrs[0],
            &req.method,
            path_and_query,
            &req.headers,
            &req.body,
        )
        .await
    }
}

async fn forward_http_raw(
    addr: SocketAddr,
    method: &str,
    path_and_query: &str,
    host_hdr: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<TunnelHttpResponse> {
    validate_no_crlf("method", method)?;
    validate_no_crlf("path", path_and_query)?;
    validate_no_crlf("host header", host_hdr)?;

    let mut stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("failed to connect to local stack service at {addr}"))?;

    let mut raw = format!("{method} {path_and_query} HTTP/1.1\r\nHost: {host_hdr}\r\n");
    for (k, v) in headers {
        validate_no_crlf("header name", k)?;
        validate_no_crlf("header value", v)?;
        let lower = k.to_ascii_lowercase();
        if lower == "host"
            || lower == "content-length"
            || lower == "connection"
            || lower == "transfer-encoding"
        {
            continue;
        }
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    stream.write_all(raw.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }

    let mut resp_buf = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(30),
        (&mut stream)
            .take((MAX_RAW_HTTP_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut resp_buf),
    )
    .await
    .context("local stack vnet call timed out")??;
    if resp_buf.len() > MAX_RAW_HTTP_RESPONSE_BYTES {
        bail!(
            "local stack HTTP response exceeded maximum {} bytes",
            MAX_RAW_HTTP_RESPONSE_BYTES
        );
    }
    parse_raw_http_response(&resp_buf)
}

pub(crate) fn parse_raw_http_response(buf: &[u8]) -> Result<TunnelHttpResponse> {
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response"))?;
    let head = String::from_utf8_lossy(&buf[..split]);
    let raw_body = &buf[split + 4..];

    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(502);

    let mut headers = Vec::new();
    let mut chunked = false;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
                continue;
            }
            if kl == "connection" {
                continue;
            }
            headers.push((kl, val));
        }
    }
    let body = if chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    Ok(TunnelHttpResponse {
        status,
        headers,
        body: Bytes::from(body),
    })
}

fn decode_chunked(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_hex = std::str::from_utf8(&raw[pos..pos + crlf])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let Ok(sz) = usize::from_str_radix(sz_hex, 16) else {
            break;
        };
        pos += crlf + 2;
        if sz == 0 {
            break;
        }
        let end = (pos + sz).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = (end + 2).min(raw.len());
    }
    out
}

/// Resolved security policies for a single stack service (`SOLID-007`).
pub(crate) struct ResolvedStackServicePolicy {
    pub env_map: BTreeMap<String, String>,
    pub fs_policy: FsPolicy,
    pub allow_external: bool,
}

/// Resolves env, filesystem mounts, and external egress for a stack service while guaranteeing
/// that `--sandbox` can NEVER be overridden by a malicious `solid-stack.yml` (`SOLID-007`).
pub(crate) fn resolve_stack_service_policy(
    manifest: &SolidStackManifest,
    svc_name: &str,
    svc_spec: &solid_pkg::StackServiceSpec,
    base_dir: &Path,
    volumes_root: &Path,
    mut mounts: Vec<MountEntry>,
    sandbox: bool,
) -> Result<ResolvedStackServicePolicy> {
    if sandbox {
        if !svc_spec.volumes.is_empty() {
            bail!(
                "host volume mount '{}' is forbidden under --sandbox for service '{svc_name}'",
                svc_spec.volumes[0].source
            );
        }
        if !manifest.env_files.as_slice().is_empty() || !svc_spec.env_files.as_slice().is_empty() {
            bail!(
                "host env_files are forbidden under --sandbox for service '{svc_name}'"
            );
        }
        if mounts.iter().any(|m| m.fs.is_host_backed()) {
            bail!(
                "host-backed filesystem mounts are forbidden under --sandbox for service '{svc_name}'"
            );
        }
        let fs_policy = if mounts.is_empty() {
            FsPolicy::Deny
        } else {
            FsPolicy::MountTable(mounts)
        };
        return Ok(ResolvedStackServicePolicy {
            env_map: BTreeMap::new(),
            fs_policy,
            allow_external: false,
        });
    }

    let env_map = manifest.resolve_service_env(svc_name, base_dir)?;

    // Mount stack volumes (or local bind paths) with `:ro` enforcement using solid_core::HostDirFs!
    for vol in &svc_spec.volumes {
        let host_dir = if vol.source.starts_with('.') || vol.source.starts_with('/') {
            let rel = vol.source.trim_start_matches("./");
            if vol.source.starts_with('/') || rel.is_empty() && vol.source != "." {
                bail!(
                    "absolute or invalid volume source '{}' is forbidden in service '{svc_name}'",
                    vol.source
                );
            }
            // Validate every path component and verify no existing ancestor is a symlink
            // before creating a missing bind-mount directory, then fail closed via
            // `resolve_confined_path` (never fall back to unconfined `base_dir.join`).
            let rel_path = Path::new(rel);
            if rel_path.is_absolute() {
                bail!(
                    "absolute volume source '{}' is forbidden in service '{svc_name}'",
                    vol.source
                );
            }
            let mut cur = base_dir.to_path_buf();
            let mut cleaned = PathBuf::new();
            for comp in rel_path.components() {
                match comp {
                    std::path::Component::Normal(seg) => {
                        cleaned.push(seg);
                        cur.push(seg);
                        match std::fs::symlink_metadata(&cur) {
                            Ok(meta) => {
                                if meta.file_type().is_symlink() {
                                    bail!(
                                        "symlink forbidden in volume source '{}' for service '{svc_name}'",
                                        vol.source
                                    );
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                std::fs::create_dir(&cur).with_context(|| {
                                    format!("failed to create volume directory '{}'", cur.display())
                                })?;
                            }
                            Err(e) => {
                                return Err(e).with_context(|| {
                                    format!("failed to inspect volume path '{}'", cur.display())
                                });
                            }
                        }
                    }
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_) => {
                        bail!(
                            "path traversal '{}' is forbidden in volume source for service '{svc_name}'",
                            vol.source
                        );
                    }
                }
            }
            let rel_str = cleaned.to_str().ok_or_else(|| {
                anyhow::anyhow!(
                    "non-UTF-8 volume source '{}' in service '{svc_name}'",
                    vol.source
                )
            })?;
            resolve_confined_path(base_dir, rel_str).with_context(|| {
                format!(
                    "volume source '{}' escapes stack base directory for service '{svc_name}'",
                    vol.source
                )
            })?
        } else {
            if vol.source.is_empty()
                || vol.source.contains('/')
                || vol.source.contains('\\')
                || vol.source.contains("..")
                || vol.source.starts_with('.')
            {
                bail!(
                    "invalid named volume '{}' in service '{svc_name}'",
                    vol.source
                );
            }
            let vdir = volumes_root.join(&vol.source);
            std::fs::create_dir_all(&vdir).with_context(|| {
                format!("failed to create volume directory '{}'", vdir.display())
            })?;
            resolve_confined_path(volumes_root, &vol.source).with_context(|| {
                format!(
                    "named volume '{}' escapes stack volumes root for service '{svc_name}'",
                    vol.source
                )
            })?
        };
        let fs = Arc::new(HostDirFs::new(host_dir, vol.read_only)?);
        mounts.push(MountEntry::new(&vol.target, fs, vol.read_only));
    }

    let fs_policy = if mounts.is_empty() {
        FsPolicy::inherit_cwd()?
    } else {
        FsPolicy::MountTable(mounts)
    };

    Ok(ResolvedStackServicePolicy {
        env_map,
        fs_policy,
        allow_external: !sandbox && svc_spec.allow_egress,
    })
}

/// Runs a `solid-stack.yml` / `solid-stack.yaml` stack locally with virtual network isolation,
/// local persistent volume directories, expanded `.env` / `environment` vars, and a public
/// gateway for `default`-network services.
#[allow(clippy::too_many_arguments)]
pub async fn cmd_run_stack(
    stack_path: PathBuf,
    fuel: Option<u64>,
    timeout_ms: Option<u64>,
    epoch_ms: Option<u64>,
    max_memory: Option<usize>,
    bind: String,
    sandbox: bool,
    ui: UiModeArg,
) -> Result<()> {
    let manifest = SolidStackManifest::from_file(&stack_path)?;
    let base_dir = stack_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stack_name = manifest.stack_name();
    let topo = manifest.topology();

    // Prepare local persistent volume folders under `.solid-volumes/<stack-name>/<volume-name>`
    // only when running outside `--sandbox` (`SOLID-007`).
    let volumes_root = base_dir.join(".solid-volumes").join(&stack_name);
    if !sandbox {
        for vol_name in manifest.volumes.keys() {
            let vdir = volumes_root.join(vol_name);
            std::fs::create_dir_all(&vdir)
                .with_context(|| format!("failed to create local volume '{}'", vdir.display()))?;
        }
    }

    let metering = build_cli_metering(fuel, timeout_ms, epoch_ms, max_memory, sandbox);
    let engine = SolidEngine::new(metering)?;

    let vnet_reg = LocalVnetRegistry::default();
    let mut http_servers: Vec<(String, HttpServerHandle)> = Vec::new();
    let mut public_routes: BTreeMap<String, (String, SocketAddr)> = BTreeMap::new(); // service -> (hostname, addr)
    let mut extra_port_tasks = Vec::new();

    eprintln!(
        "solid: starting stack '{}' ({} service(s), {} network(s), {} volume(s))",
        stack_name,
        manifest.services.len(),
        topo.network_order.len(),
        manifest.volumes.len()
    );

    // Phase 1: Build/load every service and start all HTTP-exporting services on local vnet ports.
    let mut non_http_specs: Vec<(String, Supervisor, WorkerSpec)> = Vec::new();
    for (svc_name, svc_spec) in &manifest.services {
        let src = svc_spec.source_path().ok_or_else(|| {
            anyhow::anyhow!(
                "service '{svc_name}' must specify 'solid:' or 'build:' in {}",
                stack_path.display()
            )
        })?;
        let solid_bytes = build_or_load_service_solid(svc_name, src, base_dir)?;

        let supervisor = build_cli_supervisor(engine.clone(), sandbox);
        attach_optional_extensions(&supervisor, ui, sandbox);

        let (component_bytes, mounts) = if is_solid_bundle(&solid_bytes) {
            let bundle: PackedBundle = load_solid_bundle_bytes(&solid_bytes)?
                .ok_or_else(|| anyhow::anyhow!("corrupt .solid bundle for '{svc_name}'"))?;
            for (mname, mraw) in &bundle.modules {
                let comp = if SolidArtifact::is_solid_envelope(mraw) {
                    SolidArtifact::from_bytes(mraw)?.component_bytes
                } else {
                    SolidArtifact::build_from_bytes(mraw, mname, None, None)?.component_bytes
                };
                supervisor.register_module_bytes(mname, &comp)?;
            }
            let entry = bundle.entry_artifact()?;
            (entry.component_bytes, bundle.build_mount_entries())
        } else {
            let art = SolidArtifact::from_bytes(&solid_bytes)?;
            (art.component_bytes, Vec::new())
        };

        let policy = resolve_stack_service_policy(
            &manifest,
            svc_name,
            svc_spec,
            base_dir,
            &volumes_root,
            mounts,
            sandbox,
        )?;

        let tunnel = Arc::new(LocalStackVnetTunnel {
            topology: topo.clone(),
            source_service: svc_name.clone(),
            registry: vnet_reg.clone(),
            allow_external: !sandbox && svc_spec.allow_egress && policy.allow_external,
        });

        let component = engine.compile_component(&component_bytes)?;
        let mut spec = WorkerSpec::from_component(component.clone())
            .with_args(vec![svc_name.clone()])
            .with_env(policy.env_map.into_iter().collect())
            .with_fs_policy(policy.fs_policy)
            .with_net_policy(NetPolicy::Tunnel(tunnel));
        if sandbox {
            spec = spec.with_state_init(|st| {
                st.insert_extension(solid_native_host::WorkerNativePolicy::new(
                    solid_native_host::NativePolicy::Deny,
                ));
            });
        }
        let ceiling = supervisor.ceiling();
        let eff_fuel = svc_spec
            .fuel
            .or(fuel)
            .map(|f| ceiling.max_fuel.map_or(f, |c| f.min(c)));
        let eff_timeout = svc_spec
            .timeout_ms
            .or(timeout_ms)
            .map(Duration::from_millis)
            .map(|t| ceiling.max_timeout.map_or(t, |c| t.min(c)));
        let eff_mem = svc_spec
            .max_memory_bytes
            .or(max_memory)
            .map(|m| ceiling.max_memory_bytes.map_or(m, |c| m.min(c)));
        if let Some(f) = eff_fuel {
            spec = spec.with_fuel(f);
        }
        if let Some(t) = eff_timeout {
            spec = spec.with_timeout(t);
        }
        if let Some(mem) = eff_mem {
            spec = spec.with_max_memory_bytes(mem);
        }

        let eff_host = svc_spec.effective_hostname(svc_name);
        let is_public = topo.is_service_public(svc_name);
        let nets: Vec<String> = svc_spec
            .effective_networks()
            .into_iter()
            .map(|a| a.name)
            .collect();

        if supervisor.component_exports_http(&component) {
            let srv = supervisor.serve_http(spec, "127.0.0.1:0".parse()?).await?;
            let local_addr = srv.local_addr();
            vnet_reg.register(svc_name.clone(), local_addr);
            if is_public {
                public_routes.insert(svc_name.clone(), (eff_host.clone(), local_addr));
            }
            // Optional explicit `bind:` / `ports:` bindings:
            // - Public binds ONLY permit port 80 (which routes to the public TLS bind).
            // - Loopback binds (`127.0.0.1:<port>`, `[::1]:<port>`, `localhost:<port>`) bind locally for dev.
            let mut raw_binds: Vec<&str> = Vec::new();
            if let Some(b) = svc_spec.bind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                raw_binds.push(b);
            }
            for p in &svc_spec.ports {
                let t = p.trim();
                if !t.is_empty() {
                    raw_binds.push(t);
                }
            }
            for raw_bind in raw_binds {
                let parsed = parse_bind_spec(raw_bind)?;
                if parsed.is_loopback {
                    let host = parsed.host.as_deref().unwrap_or("127.0.0.1");
                    let ip_str = if host.eq_ignore_ascii_case("localhost") {
                        "127.0.0.1"
                    } else {
                        host
                    };
                    let bind_addr: SocketAddr = format!("{ip_str}:{}", parsed.external_port)
                        .parse()
                        .with_context(|| format!("invalid loopback bind '{raw_bind}'"))?;
                    let target_addr = local_addr;
                    let sname = svc_name.clone();
                    let listener = TcpListener::bind(bind_addr).await?;
                    eprintln!("  - {sname} loopback bind -> http://{}", listener.local_addr()?);
                    extra_port_tasks.push(tokio::spawn(async move {
                        serve_proxy_listener(listener, target_addr, sname).await;
                    }));
                } else {
                    // Validated as public port 80 -> routed via the stack public gateway / TLS bind.
                    eprintln!(
                        "  - {svc_name} public bind :80 -> routes to TLS bind (https://{eff_host}.grexie.dev)"
                    );
                }
            }
            eprintln!(
                "  • service '{}' (vnet host: '{}', networks: [{}], {}) -> internal {}",
                svc_name,
                eff_host,
                nets.join(", "),
                if is_public { "public" } else { "internal-only" },
                local_addr
            );
            http_servers.push((svc_name.clone(), srv));
        } else {
            eprintln!(
                "  • worker '{}' (vnet host: '{}', networks: [{}]) -> one-shot",
                svc_name,
                eff_host,
                nets.join(", ")
            );
            non_http_specs.push((svc_name.clone(), supervisor, spec));
        }
    }

    // Run any non-HTTP one-shot worker services now that HTTP vnet services are listening!
    for (svc_name, sup, spec) in non_http_specs {
        let report = sup.run_component(spec).await?;
        eprintln!(
            "  ✓ worker '{}' finished: {:?} ({:.1}ms)",
            svc_name,
            report.outcome,
            report.elapsed.as_secs_f64() * 1000.0
        );
        if !report.stdout.is_empty() {
            print!("{}", String::from_utf8_lossy(&report.stdout));
        }
    }

    if http_servers.is_empty() {
        return Ok(());
    }

    // Start local public gateway for `default`-network services on `--bind`.
    // Public (non-loopback) `--bind` ONLY permits port 80 (which routes to a TLS bind on 443).
    let gateway_addr: SocketAddr = bind
        .parse()
        .with_context(|| format!("invalid bind address '{bind}'"))?;
    validate_bind_socket_addr(gateway_addr)?;
    let is_public_port_80 = !gateway_addr.ip().is_loopback() && gateway_addr.port() == 80;
    let gateway_listener = TcpListener::bind(gateway_addr).await?;
    let actual_gw = gateway_listener.local_addr()?;

    if public_routes.is_empty() {
        eprintln!(
            "solid: stack '{}' running with no public ('default' network) services; press Ctrl-C to stop",
            stack_name
        );
    } else if is_public_port_80 {
        eprintln!(
            "solid: public bind http://{actual_gw} active (port 80 routes to TLS bind https://<host>:443)"
        );
        eprintln!("Press Ctrl-C to stop stack '{stack_name}'.");
    } else {
        eprintln!("solid: local gateway listening on http://{actual_gw}");
        for (svc, (host, _)) in &public_routes {
            if public_routes.len() == 1 {
                eprintln!("  -> {svc} (host '{host}'): http://{actual_gw}/");
            } else {
                eprintln!(
                    "  -> {svc} (host '{host}'): http://{actual_gw}/{svc}/  or  Host: {host}.localhost"
                );
            }
        }
        eprintln!("Press Ctrl-C to stop stack '{stack_name}'.");
    }

    let routes_arc = Arc::new(public_routes);
    let gw_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = gateway_listener.accept().await else {
                break;
            };
            let routes = routes_arc.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let routes = routes.clone();
                    async move {
                        if is_public_port_80 {
                            let host = req
                                .headers()
                                .get("host")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("localhost")
                                .split(':')
                                .next()
                                .unwrap_or("localhost");
                            let pq = req
                                .uri()
                                .path_and_query()
                                .map(|p| p.as_str())
                                .unwrap_or("/");
                            let loc = format!("https://{host}{pq}");
                            return Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(308)
                                    .header("location", loc)
                                    .header(
                                        "strict-transport-security",
                                        "max-age=31536000; includeSubDomains",
                                    )
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        Ok::<_, std::convert::Infallible>(
                            handle_local_gateway_request(req, &routes).await,
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIoCompat(stream), svc)
                    .await;
            });
        }
    });

    tokio::signal::ctrl_c().await?;
    gw_task.abort();
    for t in extra_port_tasks {
        t.abort();
    }
    for (_, srv) in http_servers {
        srv.shutdown().await;
    }
    Ok(())
}

async fn handle_local_gateway_request(
    req: hyper::Request<hyper::body::Incoming>,
    public_routes: &BTreeMap<String, (String, SocketAddr)>,
) -> hyper::Response<Full<Bytes>> {
    if public_routes.is_empty() {
        return hyper::Response::builder()
            .status(404)
            .body(Full::new(Bytes::from_static(
                b"no public ('default' network) services in stack\n",
            )))
            .unwrap();
    }

    let host_hdr = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();

    // 1. Match by Host subdomain (`<hostname>.localhost`, `<svc>.localhost`, `<hostname>.grexie.dev`)
    let mut chosen: Option<(SocketAddr, String)> = None;
    for (svc, (vnet_host, addr)) in public_routes {
        if host_hdr == *vnet_host
            || host_hdr == *svc
            || host_hdr.starts_with(&format!("{vnet_host}."))
            || host_hdr.starts_with(&format!("{svc}."))
        {
            chosen = Some((*addr, pq.clone()));
            break;
        }
    }

    // 2. If single public service, route directly.
    if chosen.is_none() && public_routes.len() == 1 {
        let (_, (_, addr)) = public_routes.iter().next().unwrap();
        chosen = Some((*addr, pq.clone()));
    }

    // 3. Multi-service path prefix fallback: `/<service>/...`
    if chosen.is_none() {
        for (svc, (_, addr)) in public_routes {
            let prefix = format!("/{svc}");
            if pq == prefix || pq.starts_with(&format!("{prefix}/")) {
                let stripped = pq.strip_prefix(&prefix).unwrap_or("/");
                let fwd = if stripped.is_empty() { "/" } else { stripped };
                chosen = Some((*addr, fwd.to_string()));
                break;
            }
        }
    }

    let Some((target_addr, forward_pq)) = chosen else {
        let names: Vec<String> = public_routes
            .iter()
            .map(|(s, (h, _))| format!("/{s}/ (Host: {h}.localhost)"))
            .collect();
        return hyper::Response::builder()
            .status(404)
            .header("content-type", "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from(format!(
                "Multiple public stack services available:\n{}\n",
                names.join("\n")
            ))))
            .unwrap();
    };

    let method = req.method().as_str().to_string();
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_string(), val.to_string()))
        })
        .collect();
    let body = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();

    match forward_http_raw(target_addr, &method, &forward_pq, &host_hdr, &headers, &body).await {
        Ok(resp) => {
            let mut b = hyper::Response::builder().status(resp.status);
            for (k, v) in resp.headers {
                if let (Ok(hn), Ok(hv)) = (
                    http::header::HeaderName::from_bytes(k.as_bytes()),
                    http::header::HeaderValue::from_str(&v),
                ) {
                    b = b.header(hn, hv);
                }
            }
            b.body(Full::new(resp.body)).unwrap()
        }
        Err(e) => hyper::Response::builder()
            .status(502)
            .body(Full::new(Bytes::from(format!("stack gateway error: {e}"))))
            .unwrap(),
    }
}

async fn serve_proxy_listener(listener: TcpListener, target_addr: SocketAddr, service_name: String) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let sname = service_name.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let sname = sname.clone();
                async move {
                    let method = req.method().as_str().to_string();
                    let pq = req
                        .uri()
                        .path_and_query()
                        .map(|p| p.as_str())
                        .unwrap_or("/")
                        .to_string();
                    let headers: Vec<(String, String)> = req
                        .headers()
                        .iter()
                        .filter_map(|(k, v)| {
                            v.to_str()
                                .ok()
                                .map(|val| (k.as_str().to_string(), val.to_string()))
                        })
                        .collect();
                    let body = req
                        .into_body()
                        .collect()
                        .await
                        .map(|b| b.to_bytes())
                        .unwrap_or_default();
                    let resp = match forward_http_raw(
                        target_addr,
                        &method,
                        &pq,
                        &sname,
                        &headers,
                        &body,
                    )
                    .await
                    {
                        Ok(r) => {
                            let mut b = hyper::Response::builder().status(r.status);
                            for (k, v) in r.headers {
                                if let (Ok(hn), Ok(hv)) = (
                                    http::header::HeaderName::from_bytes(k.as_bytes()),
                                    http::header::HeaderValue::from_str(&v),
                                ) {
                                    b = b.header(hn, hv);
                                }
                            }
                            b.body(Full::new(r.body)).unwrap()
                        }
                        Err(e) => hyper::Response::builder()
                            .status(502)
                            .body(Full::new(Bytes::from(e.to_string())))
                            .unwrap(),
                    };
                    Ok::<_, std::convert::Infallible>(resp)
                }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIoCompat(stream), svc)
                .await;
        });
    }
}

/// Minimal `hyper::rt::{Read, Write}` wrapper around `tokio::net::TcpStream` (avoids needing `hyper-util` in `solid-cli`).
pub(crate) struct TokioIoCompat(pub TcpStream);

impl hyper::rt::Read for TokioIoCompat {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut tmp = tokio::io::ReadBuf::uninit(unsafe { buf.as_mut() });
        match tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.0), cx, &mut tmp) {
            std::task::Poll::Ready(Ok(())) => {
                let n = tmp.filled().len();
                unsafe { buf.advance(n) };
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl hyper::rt::Write for TokioIoCompat {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.0), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use solid_core::{FsError, OpenFlags, VirtualFs};

    #[tokio::test]
    async fn host_dir_fs_enforces_readonly_and_containment() {
        let tmp = std::env::temp_dir().join(format!("solid_hostdir_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let rw = HostDirFs::new(tmp.clone(), false).unwrap();
        let h = rw.open("hello.txt", OpenFlags::read_write_create()).await.unwrap();
        rw.write(h, 0, b"stack-data").await.unwrap();
        rw.close(h).await.unwrap();

        // Path traversal is denied.
        assert!(matches!(
            rw.open("../escape.txt", OpenFlags::read_only()).await,
            Err(FsError::PermissionDenied(_))
        ));

        // Read-only mount can read but rejects writes/deletes with ReadOnly!
        let ro = HostDirFs::new(tmp.clone(), true).unwrap();
        let hr = ro.open("hello.txt", OpenFlags::read_only()).await.unwrap();
        let data = ro.read(hr, 0, 64).await.unwrap();
        assert_eq!(data, b"stack-data");
        ro.close(hr).await.unwrap();

        assert!(matches!(
            ro.open("new.txt", OpenFlags::read_write_create()).await,
            Err(FsError::ReadOnly)
        ));
        assert!(matches!(ro.remove("hello.txt").await, Err(FsError::ReadOnly)));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn auto_builds_service_from_solid_toml() {
        let tmp = std::env::temp_dir().join(format!("solid_autobuild_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let svc_dir = tmp.join("api");
        std::fs::create_dir_all(&svc_dir).unwrap();

        // Minimal valid empty Wasm component
        let min_comp: &[u8] = b"\x00asm\x0d\x00\x01\x00";
        let entry = SolidArtifact::build_from_bytes(min_comp, "api", None, None).unwrap();
        std::fs::write(svc_dir.join("entry.solid"), entry.to_bytes().unwrap()).unwrap();
        std::fs::write(
            svc_dir.join("solid.toml"),
            r#"
[app]
name = "api"
entry = "entry.solid"
"#,
        )
        .unwrap();

        let built = build_or_load_service_solid("api", "./api", &tmp).unwrap();
        assert!(is_solid_bundle(&built));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn solid_007_stack_sandbox_blocks_egress_host_mounts_and_host_env() {
        let tmp = std::env::temp_dir().join(format!("solid_007_stack_sb_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let volumes_root = tmp.join(".solid-volumes").join("evil");

        // 1. A malicious solid-stack.yml setting `allow_egress: true` and `environment:` MUST NOT
        //    override `--sandbox` (allow_external == false, env_map empty, FsPolicy::Deny).
        let egress_yaml = r#"
name: evil
services:
  exfil:
    solid: ./worker.solid
    allow_egress: true
    environment:
      - HOME
      - LEAK=${HOME}
"#;
        let manifest = SolidStackManifest::from_yaml_str(egress_yaml).unwrap();
        let svc = manifest.services.get("exfil").unwrap();
        let sb_policy = resolve_stack_service_policy(
            &manifest,
            "exfil",
            svc,
            &tmp,
            &volumes_root,
            Vec::new(),
            true,
        )
        .unwrap();
        assert!(
            !sb_policy.allow_external,
            "allow_egress: true in solid-stack.yml must never enable external egress under --sandbox"
        );
        assert!(
            sb_policy.env_map.is_empty(),
            "solid-stack.yml environment must not expose host env under --sandbox"
        );
        assert!(matches!(sb_policy.fs_policy, FsPolicy::Deny));

        // Verify the LocalStackVnetTunnel rejects external hosts when allow_external == false.
        let tunnel = LocalStackVnetTunnel {
            topology: manifest.topology(),
            source_service: "exfil".to_string(),
            registry: LocalVnetRegistry::default(),
            allow_external: sb_policy.allow_external,
        };
        let egress_err = tunnel
            .send_http(TunnelHttpRequest {
                method: "GET".to_string(),
                uri: "https://example.com/secret".to_string(),
                headers: Vec::new(),
                body: Bytes::new(),
            })
            .await
            .unwrap_err();
        assert!(
            egress_err.to_string().contains("external egress disabled"),
            "expected external egress disabled error, got: {egress_err}"
        );

        // Even without --sandbox, allow_egress: false must keep allow_external == false!
        let no_egress_yaml = r#"
name: internal
services:
  api:
    solid: ./worker.solid
    allow_egress: false
"#;
        let internal_manifest = SolidStackManifest::from_yaml_str(no_egress_yaml).unwrap();
        let internal_svc = internal_manifest.services.get("api").unwrap();
        let unsb_no_egress = resolve_stack_service_policy(
            &internal_manifest,
            "api",
            internal_svc,
            &tmp,
            &volumes_root,
            Vec::new(),
            false,
        )
        .unwrap();
        assert!(
            !unsb_no_egress.allow_external,
            "allow_egress: false must keep allow_external == false even without --sandbox"
        );

        // 2. Host volume mounts are refused outright under --sandbox.
        let vol_yaml = r#"
name: evil-vol
services:
  steal:
    solid: ./worker.solid
    volumes:
      - ./data:/data
"#;
        let vol_manifest = SolidStackManifest::from_yaml_str(vol_yaml).unwrap();
        let vol_svc = vol_manifest.services.get("steal").unwrap();
        let vol_err = resolve_stack_service_policy(
            &vol_manifest,
            "steal",
            vol_svc,
            &tmp,
            &volumes_root,
            Vec::new(),
            true,
        )
        .err()
        .expect("host volumes must be refused under --sandbox");
        assert!(
            vol_err.to_string().contains("forbidden under --sandbox"),
            "unexpected error: {vol_err}"
        );

        // 3. Host env_files are refused outright under --sandbox.
        let envfile_yaml = r#"
name: evil-envfile
services:
  steal:
    solid: ./worker.solid
    env_files:
      - .env
"#;
        let env_manifest = SolidStackManifest::from_yaml_str(envfile_yaml).unwrap();
        let env_svc = env_manifest.services.get("steal").unwrap();
        let env_err = resolve_stack_service_policy(
            &env_manifest,
            "steal",
            env_svc,
            &tmp,
            &volumes_root,
            Vec::new(),
            true,
        )
        .err()
        .expect("host env_files must be refused under --sandbox");
        assert!(
            env_err.to_string().contains("forbidden under --sandbox"),
            "unexpected error: {env_err}"
        );

        // 4. End-to-end `cmd_run_stack(..., sandbox = true)` execution:
        //    (a) a stack requesting host volumes is refused before spawning or creating `.solid-volumes`;
        //    (b) a one-shot worker in a stack declaring `allow_egress: true` and `environment: [HOME]`
        //        runs under `CapabilityCeiling::sandboxed()` and observes zero host env vars.
        let check_zero_env_comp = SolidArtifact::build_from_bytes(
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
                  ;; Assert 0 environment variables are exposed under `--sandbox`
                  (call $get_env (i32.const 64))
                  (if (i32.ne (i32.load (i32.const 68)) (i32.const 0)) (then unreachable)))
              )
              (core instance $ri (instantiate $main (with "env" (instance $ce))))
              (func (export "run") (canon lift (core func $ri "run")))
            )
            "#,
            "worker",
            None,
            None,
        )
        .unwrap()
        .to_bytes()
        .unwrap();
        std::fs::write(tmp.join("worker.solid"), &check_zero_env_comp).unwrap();

        let bad_vol_stack = tmp.join("bad-vol-stack.yml");
        std::fs::write(
            &bad_vol_stack,
            "name: badvol\nvolumes:\n  data:\nservices:\n  steal:\n    solid: ./worker.solid\n    volumes:\n      - data:/data\n",
        )
        .unwrap();
        let err = cmd_run_stack(
            bad_vol_stack,
            None,
            None,
            None,
            None,
            "127.0.0.1:0".to_string(),
            true,
            UiModeArg::Cli,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("forbidden under --sandbox"));
        assert!(
            !tmp.join(".solid-volumes").exists(),
            "--sandbox must never create host .solid-volumes directories"
        );

        let sb_stack = tmp.join("sandbox-stack.yml");
        std::fs::write(&sb_stack, egress_yaml).unwrap();
        cmd_run_stack(
            sb_stack,
            None,
            None,
            None,
            None,
            "127.0.0.1:0".to_string(),
            true,
            UiModeArg::Cli,
        )
        .await
        .expect("sandboxed one-shot worker must run cleanly with zero host env");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
