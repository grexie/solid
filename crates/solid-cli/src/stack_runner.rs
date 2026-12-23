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

use crate::{attach_optional_extensions, UiModeArg};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use solid_core::{
    DirEntry, FileStat, FileType, FsError, FsPolicy, FsResult, HttpServerHandle, MeteringConfig,
    MountEntry, NetPolicy, NetworkTunnel, OpenFlags, SolidEngine, Supervisor, TunnelHttpRequest,
    TunnelHttpResponse, VfsHandle, VirtualFs, WorkerSpec,
};
use solid_pkg::{
    is_solid_bundle, load_solid_bundle_bytes, package_bundle, parse_bind_spec,
    validate_bind_socket_addr, PackedBundle, SolidArtifact, SolidStackManifest, StackVnetTopology,
};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Host-directory-backed `VirtualFs` for local stack volumes, enforcing path containment and `:ro`.
pub struct HostDirFs {
    root: PathBuf,
    readonly: bool,
    next_handle: AtomicU64,
    handles: RwLock<HashMap<VfsHandle, OpenHostFile>>,
}

struct OpenHostFile {
    path: PathBuf,
    writable: bool,
    is_dir: bool,
}

impl HostDirFs {
    pub fn open_dir(root: PathBuf, readonly: bool) -> Result<Self> {
        std::fs::create_dir_all(&root)
            .with_context(|| format!("failed to create volume directory '{}'", root.display()))?;
        let canonical = root.canonicalize().unwrap_or(root);
        Ok(Self {
            root: canonical,
            readonly,
            next_handle: AtomicU64::new(1),
            handles: RwLock::new(HashMap::new()),
        })
    }

    fn resolve_path(&self, rel: &str) -> FsResult<PathBuf> {
        let mut p = self.root.clone();
        for seg in rel.split('/') {
            match seg {
                "" | "." => continue,
                ".." => return Err(FsError::PermissionDenied(format!("path escape: {rel}"))),
                s => p.push(s),
            }
        }
        Ok(p)
    }
}

#[async_trait]
impl VirtualFs for HostDirFs {
    async fn open(&self, path: &str, flags: OpenFlags) -> FsResult<VfsHandle> {
        let writable = flags.write || flags.create || flags.truncate || flags.append;
        if writable && self.readonly {
            return Err(FsError::ReadOnly);
        }
        let target = self.resolve_path(path)?;

        if flags.directory || target.is_dir() {
            let h = self.next_handle.fetch_add(1, Ordering::Relaxed);
            self.handles.write().unwrap().insert(
                h,
                OpenHostFile {
                    path: target,
                    writable: false,
                    is_dir: true,
                },
            );
            return Ok(h);
        }

        if flags.create || flags.truncate {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| FsError::Io(e.to_string()))?;
            }
            if flags.truncate || !target.exists() {
                std::fs::write(&target, &[]).map_err(|e| FsError::Io(e.to_string()))?;
            }
        } else if !target.exists() {
            return Err(FsError::NotFound(path.to_string()));
        }

        let h = self.next_handle.fetch_add(1, Ordering::Relaxed);
        self.handles.write().unwrap().insert(
            h,
            OpenHostFile {
                path: target,
                writable,
                is_dir: false,
            },
        );
        Ok(h)
    }

    async fn read(&self, handle: VfsHandle, offset: u64, len: usize) -> FsResult<Vec<u8>> {
        let path = {
            let map = self.handles.read().unwrap();
            let f = map.get(&handle).ok_or(FsError::InvalidHandle(handle))?;
            if f.is_dir {
                return Err(FsError::IsDirectory(f.path.display().to_string()));
            }
            f.path.clone()
        };
        let bytes = std::fs::read(&path).map_err(|e| FsError::Io(e.to_string()))?;
        let start = (offset as usize).min(bytes.len());
        let end = start.saturating_add(len).min(bytes.len());
        Ok(bytes[start..end].to_vec())
    }

    async fn write(&self, handle: VfsHandle, offset: u64, data: &[u8]) -> FsResult<usize> {
        if self.readonly {
            return Err(FsError::ReadOnly);
        }
        let path = {
            let map = self.handles.read().unwrap();
            let f = map.get(&handle).ok_or(FsError::InvalidHandle(handle))?;
            if f.is_dir {
                return Err(FsError::IsDirectory(f.path.display().to_string()));
            }
            if !f.writable {
                return Err(FsError::PermissionDenied("file opened read-only".into()));
            }
            f.path.clone()
        };
        let mut buf = std::fs::read(&path).unwrap_or_default();
        let start = if offset == u64::MAX {
            buf.len()
        } else {
            offset as usize
        };
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| FsError::Io("write offset overflow".into()))?;
        if buf.len() < end {
            buf.resize(end, 0);
        }
        buf[start..end].copy_from_slice(data);
        std::fs::write(&path, &buf).map_err(|e| FsError::Io(e.to_string()))?;
        Ok(data.len())
    }

    async fn set_size(&self, handle: VfsHandle, size: u64) -> FsResult<()> {
        if self.readonly {
            return Err(FsError::ReadOnly);
        }
        let path = {
            let map = self.handles.read().unwrap();
            let f = map.get(&handle).ok_or(FsError::InvalidHandle(handle))?;
            if !f.writable {
                return Err(FsError::PermissionDenied("file opened read-only".into()));
            }
            f.path.clone()
        };
        let mut buf = std::fs::read(&path).unwrap_or_default();
        buf.resize(size as usize, 0);
        std::fs::write(&path, &buf).map_err(|e| FsError::Io(e.to_string()))?;
        Ok(())
    }

    async fn stat(&self, path: &str) -> FsResult<FileStat> {
        let target = self.resolve_path(path)?;
        let meta = std::fs::metadata(&target).map_err(|_| FsError::NotFound(path.to_string()))?;
        Ok(FileStat {
            file_type: if meta.is_dir() {
                FileType::Directory
            } else {
                FileType::File
            },
            size: if meta.is_dir() { 0 } else { meta.len() },
            readonly: self.readonly || meta.permissions().readonly(),
            modified: meta.modified().ok(),
            accessed: meta.accessed().ok(),
        })
    }

    async fn readdir(&self, path: &str) -> FsResult<Vec<DirEntry>> {
        let target = self.resolve_path(path)?;
        let rd = std::fs::read_dir(&target).map_err(|_| FsError::NotFound(path.to_string()))?;
        let mut out = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let file_type = if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                FileType::Directory
            } else {
                FileType::File
            };
            out.push(DirEntry { name, file_type });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn create_dir(&self, path: &str) -> FsResult<()> {
        if self.readonly {
            return Err(FsError::ReadOnly);
        }
        let target = self.resolve_path(path)?;
        std::fs::create_dir_all(&target).map_err(|e| FsError::Io(e.to_string()))
    }

    async fn remove(&self, path: &str) -> FsResult<()> {
        if self.readonly {
            return Err(FsError::ReadOnly);
        }
        let target = self.resolve_path(path)?;
        if target == self.root {
            return Err(FsError::PermissionDenied("cannot remove volume root".into()));
        }
        if target.is_dir() {
            std::fs::remove_dir_all(&target).map_err(|e| FsError::Io(e.to_string()))
        } else {
            std::fs::remove_file(&target).map_err(|e| FsError::Io(e.to_string()))
        }
    }

    async fn close(&self, handle: VfsHandle) -> FsResult<()> {
        self.handles.write().unwrap().remove(&handle);
        Ok(())
    }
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
    let resolved = base_dir.join(source_path);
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

        // External HTTP/HTTPS fallback in local mode.
        let scheme = uri.scheme_str().unwrap_or("http");
        let port = uri
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        crate::deploy::http_request_raw(
            scheme,
            &host,
            port,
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
    let mut stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("failed to connect to local stack service at {addr}"))?;

    let mut raw = format!("{method} {path_and_query} HTTP/1.1\r\nHost: {host_hdr}\r\n");
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if lower == "host" || lower == "content-length" || lower == "connection" {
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
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut resp_buf))
        .await
        .context("local stack vnet call timed out")??;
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

    // Prepare local persistent volume folders under `.solid-volumes/<stack-name>/<volume-name>`.
    let volumes_root = base_dir.join(".solid-volumes").join(&stack_name);
    for vol_name in manifest.volumes.keys() {
        let vdir = volumes_root.join(vol_name);
        std::fs::create_dir_all(&vdir)
            .with_context(|| format!("failed to create local volume '{}'", vdir.display()))?;
    }

    let epoch_interval = epoch_ms
        .or_else(|| timeout_ms.map(|_| 10))
        .map(Duration::from_millis);
    let engine = SolidEngine::new(MeteringConfig {
        fuel,
        epoch_interval,
        max_memory_bytes: max_memory,
    })?;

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
        let env_map = manifest.resolve_service_env(svc_name, base_dir)?;

        let supervisor = Supervisor::new_root(engine.clone());
        attach_optional_extensions(&supervisor, ui);

        let (component_bytes, mut mounts) = if is_solid_bundle(&solid_bytes) {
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

        // Mount stack volumes (or local bind paths) with `:ro` enforcement!
        for vol in &svc_spec.volumes {
            let host_dir = if vol.source.starts_with('.') || vol.source.starts_with('/') {
                base_dir.join(&vol.source)
            } else {
                volumes_root.join(&vol.source)
            };
            let fs = Arc::new(HostDirFs::open_dir(host_dir, vol.read_only)?);
            mounts.push(MountEntry::new(&vol.target, fs, vol.read_only));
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

        let tunnel = Arc::new(LocalStackVnetTunnel {
            topology: topo.clone(),
            source_service: svc_name.clone(),
            registry: vnet_reg.clone(),
            allow_external: !sandbox || svc_spec.allow_egress,
        });

        let component = engine.compile_component(&component_bytes)?;
        let mut spec = WorkerSpec::from_component(component.clone())
            .with_args(vec![svc_name.clone()])
            .with_env(env_map.into_iter().collect())
            .with_fs_policy(fs_policy)
            .with_net_policy(NetPolicy::Tunnel(tunnel));
        if let Some(f) = svc_spec.fuel.or(fuel) {
            spec = spec.with_fuel(f);
        }
        if let Some(ms) = svc_spec.timeout_ms.or(timeout_ms) {
            spec = spec.with_timeout(Duration::from_millis(ms));
        }
        if let Some(mem) = svc_spec.max_memory_bytes.or(max_memory) {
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

    #[tokio::test]
    async fn host_dir_fs_enforces_readonly_and_containment() {
        let tmp = std::env::temp_dir().join(format!("solid_hostdir_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);

        let rw = HostDirFs::open_dir(tmp.clone(), false).unwrap();
        let h = rw.open("hello.txt", OpenFlags::read_write_create()).await.unwrap();
        rw.write(h, 0, b"stack-data").await.unwrap();
        rw.close(h).await.unwrap();

        // Path traversal is denied.
        assert!(matches!(
            rw.open("../escape.txt", OpenFlags::read_only()).await,
            Err(FsError::PermissionDenied(_))
        ));

        // Read-only mount can read but rejects writes/deletes with ReadOnly!
        let ro = HostDirFs::open_dir(tmp.clone(), true).unwrap();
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
}
