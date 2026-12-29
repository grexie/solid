//! `solid deploy` (and `solid login` / `solid logout`) with WebAuthn Passkey browser
//! authentication (OAuth 2.1 + PKCE) and atomic multi-service `solid-stack.yml` deployments.

use crate::stack_runner::{build_or_load_service_solid, parse_raw_http_response, TokioIoCompat};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solid_core::TunnelHttpResponse;
use solid_pkg::{package_bundle, resolve_all_service_envs, SolidStackManifest};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

pub const DEFAULT_HOSTED_ENDPOINT: &str = "https://solid.grexie.com";

#[derive(Debug, Default, Serialize, Deserialize)]
struct CredentialsFile {
    #[serde(default)]
    endpoints: BTreeMap<String, StoredCredential>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredCredential {
    token: String,
    #[serde(default)]
    updated_at_epoch_s: u64,
}

fn credentials_path() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .ok_or_else(|| anyhow::anyhow!("cannot determine home/config directory"))?;
    Ok(base.join("solid").join("credentials.json"))
}

fn load_saved_token(endpoint: &str) -> Option<String> {
    let path = credentials_path().ok()?;
    let raw = std::fs::read_to_string(path).ok()?;
    let file: CredentialsFile = serde_json::from_str(&raw).ok()?;
    file.endpoints
        .get(endpoint.trim_end_matches('/'))
        .map(|c| c.token.clone())
        .filter(|t| !t.is_empty())
}

fn save_token(endpoint: &str, token: &str) -> Result<()> {
    let path = credentials_path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file: CredentialsFile = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    file.endpoints.insert(
        endpoint.trim_end_matches('/').to_string(),
        StoredCredential {
            token: token.to_string(),
            updated_at_epoch_s: now,
        },
    );
    let json = serde_json::to_string_pretty(&file)?;
    std::fs::write(&path, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn cmd_logout(endpoint: &str) -> Result<()> {
    let path = credentials_path()?;
    if !path.is_file() {
        eprintln!("solid: not logged in");
        return Ok(());
    }
    let mut file: CredentialsFile = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let removed = file
        .endpoints
        .remove(endpoint.trim_end_matches('/'))
        .is_some();
    std::fs::write(&path, serde_json::to_string_pretty(&file)?)?;
    if removed {
        eprintln!("solid: logged out from {endpoint}");
    } else {
        eprintln!("solid: no saved credentials for {endpoint}");
    }
    Ok(())
}

/// Performs interactive browser WebAuthn Passkey authentication via OAuth 2.1 + PKCE
/// against `<endpoint>/oauth/authorize` with a local ephemeral loopback callback server.
pub async fn browser_passkey_login(endpoint: &str) -> Result<String> {
    let base = endpoint.trim_end_matches('/');

    // 1. Bind local loopback callback server (`http://127.0.0.1:<port>/callback`).
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    // 2. Generate PKCE S256 verifier/challenge + anti-CSRF state.
    let mut verifier_bytes = [0u8; 32];
    getrandom::getrandom(&mut verifier_bytes)
        .map_err(|e| anyhow::anyhow!("CSPRNG failed: {e}"))?;
    let code_verifier = B64U.encode(verifier_bytes);
    let code_challenge = B64U.encode(Sha256::digest(code_verifier.as_bytes()));

    let mut state_bytes = [0u8; 16];
    getrandom::getrandom(&mut state_bytes)
        .map_err(|e| anyhow::anyhow!("CSPRNG failed: {e}"))?;
    let expected_state = hex::encode(state_bytes);

    // 3. Dynamic client registration (`POST /oauth/register`).
    let reg_payload = serde_json::json!({
        "client_name": "solid-cli",
        "redirect_uris": [redirect_uri]
    });
    let reg_resp = http_request_url(
        &format!("{base}/oauth/register"),
        "POST",
        &[("content-type".into(), "application/json".into())],
        serde_json::to_vec(&reg_payload)?.as_slice(),
    )
    .await
    .context("failed to register OAuth client with Solid Hosted")?;
    if reg_resp.status < 200 || reg_resp.status >= 300 {
        bail!(
            "OAuth registration failed (HTTP {}): {}",
            reg_resp.status,
            String::from_utf8_lossy(&reg_resp.body)
        );
    }
    let reg_json: serde_json::Value = serde_json::from_slice(&reg_resp.body)?;
    let client_id = reg_json["client_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("OAuth register response missing client_id"))?
        .to_string();

    // 4. Open Passkey login/approve URL in the user's browser.
    let auth_url = format!(
        "{base}/oauth/authorize?client_id={}&redirect_uri={}&response_type=code&state={}&code_challenge={}&code_challenge_method=S256",
        url_encode(&client_id),
        url_encode(&redirect_uri),
        url_encode(&expected_state),
        url_encode(&code_challenge),
    );
    eprintln!("solid: authenticating via WebAuthn Passkey in your browser...");
    eprintln!("  If the browser does not open automatically, visit:\n  {auth_url}");
    let _ = open_browser(&auth_url);

    // 5. Wait for callback with authorization code (up to 5 minutes).
    let (tx, rx) = oneshot::channel::<Result<String>>();
    let tx_slot = Arc::new(std::sync::Mutex::new(Some(tx)));
    let exp_state = expected_state.clone();
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let tx_slot = tx_slot.clone();
            let exp_state = exp_state.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let tx_slot = tx_slot.clone();
                    let exp_state = exp_state.clone();
                    async move {
                        if req.uri().path() != "/callback" {
                            return Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(404)
                                    .body(Full::new(Bytes::from_static(b"not found")))
                                    .unwrap(),
                            );
                        }
                        let params = parse_query(req.uri().query().unwrap_or(""));
                        let res = if let Some(err) = params.get("error") {
                            Err(anyhow::anyhow!("passkey authentication denied: {err}"))
                        } else if params.get("state").map(String::as_str) != Some(exp_state.as_str())
                        {
                            Err(anyhow::anyhow!("OAuth state mismatch"))
                        } else if let Some(code) = params.get("code") {
                            Ok(code.clone())
                        } else {
                            Err(anyhow::anyhow!("missing authorization code"))
                        };
                        let ok = res.is_ok();
                        if let Some(sender) = tx_slot.lock().unwrap().take() {
                            let _ = sender.send(res);
                        }
                        let html = if ok {
                            "<!doctype html><html><body style=\"font-family:system-ui;padding:2rem;text-align:center\"><h2>Solid CLI Authenticated</h2><p>Passkey verification succeeded. You can close this tab and return to your terminal.</p></body></html>"
                        } else {
                            "<!doctype html><html><body style=\"font-family:system-ui;padding:2rem;text-align:center\"><h2>Authentication Failed</h2><p>Return to your terminal for details.</p></body></html>"
                        };
                        Ok(hyper::Response::builder()
                            .status(if ok { 200 } else { 400 })
                            .header("content-type", "text/html; charset=utf-8")
                            .body(Full::new(Bytes::from(html.as_bytes().to_vec())))
                            .unwrap())
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIoCompat(stream), svc)
                    .await;
            });
        }
    });

    let code = tokio::time::timeout(Duration::from_secs(300), rx)
        .await
        .context("timed out waiting for Passkey authentication in browser")?
        .map_err(|_| anyhow::anyhow!("Passkey callback channel closed"))??;
    srv_task.abort();

    // 6. Exchange authorization code + PKCE verifier for `sh_live_...` bearer token.
    let token_payload = serde_json::json!({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
        "client_id": client_id
    });
    let tok_resp = http_request_url(
        &format!("{base}/oauth/token"),
        "POST",
        &[("content-type".into(), "application/json".into())],
        serde_json::to_vec(&token_payload)?.as_slice(),
    )
    .await
    .context("failed to exchange Passkey OAuth code for token")?;
    if tok_resp.status < 200 || tok_resp.status >= 300 {
        bail!(
            "OAuth token exchange failed (HTTP {}): {}",
            tok_resp.status,
            String::from_utf8_lossy(&tok_resp.body)
        );
    }
    let tok_json: serde_json::Value = serde_json::from_slice(&tok_resp.body)?;
    let access_token = tok_json["access_token"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("OAuth token response missing access_token"))?
        .to_string();

    save_token(base, &access_token)?;
    eprintln!("solid: Passkey authentication successful (credentials saved)");
    Ok(access_token)
}

pub async fn ensure_authenticated(
    endpoint: &str,
    explicit_token: Option<&str>,
    force_login: bool,
) -> Result<String> {
    if !force_login {
        if let Some(tok) = explicit_token.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(tok.to_string());
        }
        if let Ok(tok) = std::env::var("SOLID_TOKEN") {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        if let Some(saved) = load_saved_token(endpoint) {
            return Ok(saved);
        }
    }
    browser_passkey_login(endpoint).await
}

/// Deploys a `solid-stack.yml` / `solid-stack.yaml` atomically (or a single `solid.toml`/`.solid` app)
/// to Solid Hosted with browser Passkey authentication.
pub async fn cmd_deploy(
    input: Option<PathBuf>,
    endpoint: String,
    name: Option<String>,
    token: Option<String>,
    force_login: bool,
) -> Result<()> {
    let target = input.unwrap_or_else(|| PathBuf::from("."));

    // Auto-detect `solid-stack.yml` / `solid-stack.yaml`.
    if let Some(stack_file) = SolidStackManifest::find_in_path(&target) {
        return deploy_stack_file(&stack_file, &endpoint, name, token.as_deref(), force_login).await;
    }

    // Fallback: single app deploy (`solid.toml` or `.solid`).
    let single_path = if target.is_dir() {
        let toml = target.join("solid.toml");
        if toml.is_file() {
            toml
        } else {
            bail!(
                "no solid-stack.yml, solid-stack.yaml, or solid.toml found in '{}'",
                target.display()
            );
        }
    } else {
        target
    };

    deploy_single_app(&single_path, &endpoint, name, token.as_deref(), force_login).await
}

async fn deploy_stack_file(
    stack_file: &Path,
    endpoint: &str,
    name_override: Option<String>,
    explicit_token: Option<&str>,
    force_login: bool,
) -> Result<()> {
    let base = endpoint.trim_end_matches('/');
    let stack_yaml = std::fs::read_to_string(stack_file)
        .with_context(|| format!("failed to read '{}'", stack_file.display()))?;
    let mut manifest = SolidStackManifest::from_file(stack_file)?;
    if let Some(n) = name_override.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        manifest.name = Some(n.to_string());
    }
    let stack_name = manifest.stack_name();
    let base_dir = stack_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // 1. Expand local `env_files` + `environment` for every service BEFORE contacting the server.
    let resolved_envs = resolve_all_service_envs(&manifest, base_dir)?;

    // 2. Build/load ALL service `.solid` bundles locally BEFORE starting the remote transaction.
    let mut built_services: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (svc_name, svc_spec) in &manifest.services {
        let src = svc_spec.source_path().ok_or_else(|| {
            anyhow::anyhow!(
                "service '{svc_name}' must specify 'solid:' or 'build:' in {}",
                stack_file.display()
            )
        })?;
        eprintln!("solid: preparing service '{svc_name}' from '{src}'...");
        let bytes = build_or_load_service_solid(svc_name, src, base_dir)?;
        eprintln!("  ✓ '{svc_name}' ready ({} bytes)", bytes.len());
        built_services.insert(svc_name.clone(), bytes);
    }

    // 3. Authenticate with Passkey in browser (or cached bearer token).
    let mut bearer = ensure_authenticated(base, explicit_token, force_login).await?;

    // 4. Phase 1: Prepare atomic stack deploy transaction (`POST /api/stacks/deploy/prepare`).
    let prepare_body = serde_json::to_vec(&serde_json::json!({
        "stack_yaml": stack_yaml,
        "name": stack_name,
        "resolved_envs": resolved_envs,
        "create_upload_urls": true
    }))?;

    let mut prep_resp = http_request_url(
        &format!("{base}/api/stacks/deploy/prepare"),
        "POST",
        &[
            ("content-type".into(), "application/json".into()),
            ("authorization".into(), format!("Bearer {bearer}")),
        ],
        &prepare_body,
    )
    .await?;

    // If cached token was revoked/expired (401), trigger fresh Passkey browser login automatically.
    if prep_resp.status == 401 && explicit_token.is_none() {
        eprintln!("solid: saved session expired; opening browser for Passkey re-authentication...");
        bearer = browser_passkey_login(base).await?;
        prep_resp = http_request_url(
            &format!("{base}/api/stacks/deploy/prepare"),
            "POST",
            &[
                ("content-type".into(), "application/json".into()),
                ("authorization".into(), format!("Bearer {bearer}")),
            ],
            &prepare_body,
        )
        .await?;
    }

    if prep_resp.status < 200 || prep_resp.status >= 300 {
        bail!(
            "stack deploy prepare failed (HTTP {}): {}",
            prep_resp.status,
            String::from_utf8_lossy(&prep_resp.body)
        );
    }

    let prep_json: serde_json::Value = serde_json::from_slice(&prep_resp.body)?;
    let tx_id = prep_json["tx_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("prepare response missing tx_id"))?
        .to_string();
    let upload_urls = prep_json["upload_urls"]
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("prepare response missing upload_urls"))?;

    // 5. Phase 2: Upload every service binary; abort & roll back immediately if ANY upload fails!
    for (svc_name, bytes) in &built_services {
        let Some(upload_url) = upload_urls.get(svc_name).and_then(|v| v.as_str()) else {
            let _ = abort_remote_tx(base, &bearer, &tx_id).await;
            bail!("server did not return upload URL for service '{svc_name}'; rolled back");
        };
        // Rewrite URL origin to match `--endpoint` (useful when testing against local daemon).
        let target_url = rewrite_url_base(upload_url, base);
        eprintln!(
            "solid: uploading service '{svc_name}' ({} bytes)...",
            bytes.len()
        );
        let up_res = http_request_url(
            &target_url,
            "POST",
            &[("content-type".into(), "application/octet-stream".into())],
            bytes,
        )
        .await;
        match up_res {
            Ok(r) if r.status >= 200 && r.status < 300 => {
                let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
                let sha = v["sha256"].as_str().unwrap_or("");
                eprintln!("  ✓ staged '{svc_name}' (sha256: {})", &sha[..sha.len().min(12)]);
            }
            Ok(r) => {
                let _ = abort_remote_tx(base, &bearer, &tx_id).await;
                bail!(
                    "upload failed for service '{svc_name}' (HTTP {}): {} — entire stack rolled back atomically",
                    r.status,
                    String::from_utf8_lossy(&r.body)
                );
            }
            Err(e) => {
                let _ = abort_remote_tx(base, &bearer, &tx_id).await;
                bail!("upload error for service '{svc_name}': {e} — entire stack rolled back atomically");
            }
        }
    }

    // 6. Phase 3: Atomic commit!
    eprintln!("solid: committing stack '{stack_name}' atomically...");
    let commit_resp = http_request_url(
        &format!("{base}/api/stacks/tx/{tx_id}/commit"),
        "POST",
        &[
            ("content-type".into(), "application/json".into()),
            ("authorization".into(), format!("Bearer {bearer}")),
        ],
        b"{}",
    )
    .await?;
    if commit_resp.status < 200 || commit_resp.status >= 300 {
        bail!(
            "atomic stack commit failed (HTTP {}): {}",
            commit_resp.status,
            String::from_utf8_lossy(&commit_resp.body)
        );
    }

    let summary: serde_json::Value = serde_json::from_slice(&commit_resp.body)?;
    println!(
        "✓ Stack '{}' deployed atomically (id: {}, version: {})",
        summary["name"].as_str().unwrap_or(&stack_name),
        summary["stack_id"].as_str().unwrap_or(""),
        summary["version"].as_u64().unwrap_or(1)
    );
    if let Some(svcs) = summary["services"].as_object() {
        for (sname, info) in svcs {
            let host = info["hostname"].as_str().unwrap_or(sname);
            let pub_url = info["public_url"].as_str();
            let nets = info["networks"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            if let Some(url) = pub_url {
                println!("  • {sname} (vnet: {host}, nets: [{nets}]) -> {url}");
            } else {
                println!("  • {sname} (vnet: {host}, nets: [{nets}]) -> [internal only]");
            }
        }
    }
    Ok(())
}

async fn abort_remote_tx(base: &str, bearer: &str, tx_id: &str) -> Result<()> {
    let _ = http_request_url(
        &format!("{base}/api/stacks/tx/{tx_id}/abort"),
        "POST",
        &[
            ("content-type".into(), "application/json".into()),
            ("authorization".into(), format!("Bearer {bearer}")),
        ],
        b"{}",
    )
    .await;
    Ok(())
}

async fn deploy_single_app(
    path: &Path,
    endpoint: &str,
    name_override: Option<String>,
    explicit_token: Option<&str>,
    force_login: bool,
) -> Result<()> {
    let base = endpoint.trim_end_matches('/');
    let solid_bytes = if path.extension().and_then(|s| s.to_str()) == Some("toml") {
        let mut nonce = [0u8; 6];
        let _ = getrandom::getrandom(&mut nonce);
        let tmp_out = std::env::temp_dir().join(format!("solid_deploy_{}.solid", hex::encode(nonce)));
        package_bundle(path, &tmp_out, None)?;
        let bytes = std::fs::read(&tmp_out)?;
        let _ = std::fs::remove_file(&tmp_out);
        bytes
    } else {
        std::fs::read(path).with_context(|| format!("failed to read '{}'", path.display()))?
    };

    let bearer = ensure_authenticated(base, explicit_token, force_login).await?;
    let create_payload = serde_json::to_vec(&serde_json::json!({
        "name": name_override.unwrap_or_else(|| "auto".to_string())
    }))?;
    let create_resp = http_request_url(
        &format!("{base}/api/apps"),
        "POST",
        &[
            ("content-type".into(), "application/json".into()),
            ("authorization".into(), format!("Bearer {bearer}")),
        ],
        &create_payload,
    )
    .await?;
    if create_resp.status < 200 || create_resp.status >= 300 {
        bail!(
            "failed to create app (HTTP {}): {}",
            create_resp.status,
            String::from_utf8_lossy(&create_resp.body)
        );
    }
    let app: serde_json::Value = serde_json::from_slice(&create_resp.body)?;
    let app_id = app["app_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("create app response missing app_id"))?;
    let domain = app["domains"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let deploy_resp = http_request_url(
        &format!("{base}/api/apps/{app_id}/deploy"),
        "POST",
        &[
            ("content-type".into(), "application/octet-stream".into()),
            ("authorization".into(), format!("Bearer {bearer}")),
        ],
        &solid_bytes,
    )
    .await?;
    if deploy_resp.status < 200 || deploy_resp.status >= 300 {
        bail!(
            "failed to deploy app (HTTP {}): {}",
            deploy_resp.status,
            String::from_utf8_lossy(&deploy_resp.body)
        );
    }
    println!("✓ App deployed: https://{domain} (app_id: {app_id})");
    Ok(())
}

fn rewrite_url_base(url: &str, base: &str) -> String {
    if let Ok(parsed) = url.parse::<http::Uri>() {
        if let Some(pq) = parsed.path_and_query() {
            return format!("{}{}", base.trim_end_matches('/'), pq.as_str());
        }
    }
    url.to_string()
}

pub(crate) async fn http_request_url(
    raw_url: &str,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<TunnelHttpResponse> {
    let uri: http::Uri = raw_url
        .parse()
        .with_context(|| format!("invalid URL '{raw_url}'"))?;
    let scheme = uri.scheme_str().unwrap_or("https");
    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("URL missing host: '{raw_url}'"))?;
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let pq = uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    http_request_raw(scheme, host, port, method, pq, headers, body).await
}

fn reject_crlf(label: &str, val: &str) -> Result<()> {
    if val.contains('\r') || val.contains('\n') || val.contains('\0') {
        bail!("forbidden CR/LF/NUL character in HTTP {label}");
    }
    Ok(())
}

/// Minimal pure-Rust HTTP/1.1 + rustls HTTPS client (zero external curl dependency).
pub(crate) async fn http_request_raw(
    scheme: &str,
    host: &str,
    port: u16,
    method: &str,
    path_and_query: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<TunnelHttpResponse> {
    let addr = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("failed to resolve {host}:{port}"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("no addresses resolved for {host}:{port}"))?;
    http_request_raw_pinned(scheme, host, port, addr, method, path_and_query, headers, body).await
}

/// Pure-Rust HTTP/1.1 + rustls HTTPS client connecting directly to a pre-validated `SocketAddr`,
/// rejecting CR/LF header injection and capping response body size.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn http_request_raw_pinned(
    scheme: &str,
    host: &str,
    port: u16,
    pinned_addr: std::net::SocketAddr,
    method: &str,
    path_and_query: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<TunnelHttpResponse> {
    reject_crlf("method", method)?;
    reject_crlf("path", path_and_query)?;
    reject_crlf("host", host)?;

    let host_hdr = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let mut raw = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: solid-cli/0.1\r\nAccept-Encoding: identity\r\n"
    );
    for (k, v) in headers {
        reject_crlf("header name", k)?;
        reject_crlf("header value", v)?;
        let kl = k.to_ascii_lowercase();
        if kl == "host"
            || kl == "content-length"
            || kl == "connection"
            || kl == "transfer-encoding"
        {
            continue;
        }
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));

    const RAW_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
    let tcp = tokio::time::timeout(RAW_HTTP_TIMEOUT, TcpStream::connect(pinned_addr))
        .await
        .with_context(|| format!("timed out connecting to {host}:{port} ({pinned_addr})"))?
        .with_context(|| format!("failed to connect to {host}:{port} ({pinned_addr})"))?;

    let max_resp = crate::stack_runner::MAX_RAW_HTTP_RESPONSE_BYTES;
    let mut resp_buf = Vec::new();
    if scheme == "https" {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let sni_host = solid_core::net::normalize_host(host);
        let server_name = rustls::pki_types::ServerName::try_from(sni_host)
            .map_err(|_| anyhow::anyhow!("invalid TLS hostname '{host}'"))?;
        let mut tls = tokio::time::timeout(RAW_HTTP_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .with_context(|| format!("TLS handshake timed out for {host}:{port}"))??;
        tokio::time::timeout(RAW_HTTP_TIMEOUT, async {
            tls.write_all(raw.as_bytes()).await?;
            if !body.is_empty() {
                tls.write_all(body).await?;
            }
            tls.flush().await
        })
        .await
        .with_context(|| format!("HTTPS write timed out for {host}:{port}"))??;
        tokio::time::timeout(
            RAW_HTTP_TIMEOUT,
            (&mut tls)
                .take((max_resp + 1) as u64)
                .read_to_end(&mut resp_buf),
        )
        .await
        .with_context(|| format!("HTTPS read timed out for {host}:{port}"))??;
    } else {
        let mut tcp = tcp;
        tokio::time::timeout(RAW_HTTP_TIMEOUT, async {
            tcp.write_all(raw.as_bytes()).await?;
            if !body.is_empty() {
                tcp.write_all(body).await?;
            }
            tcp.flush().await
        })
        .await
        .with_context(|| format!("HTTP write timed out for {host}:{port}"))??;
        tokio::time::timeout(
            RAW_HTTP_TIMEOUT,
            (&mut tcp)
                .take((max_resp + 1) as u64)
                .read_to_end(&mut resp_buf),
        )
        .await
        .with_context(|| format!("HTTP read timed out for {host}:{port}"))??;
    }
    if resp_buf.len() > max_resp {
        bail!("HTTP response from {host}:{port} exceeded maximum {max_resp} bytes");
    }

    parse_raw_http_response(&resp_buf)
}

/// Validates a browser launch URL to block non-HTTP(S) schemes and OS shell metacharacters (`SOLID-017`).
pub(crate) fn validate_browser_url(url: &str) -> Result<()> {
    if url.len() > 2048 {
        bail!("browser URL exceeds maximum length (2048 bytes)");
    }
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        bail!("refusing to open non-http(s) browser URL: '{url}'");
    }
    for ch in url.chars() {
        if ch.is_control()
            || ch.is_whitespace()
            || matches!(
                ch,
                '&' | '|' | ';' | '<' | '>' | '^' | '!' | '"' | '\'' | '`' | '$' | '(' | ')' | '\\'
            )
        {
            bail!("refusing to open browser URL containing unsafe character '{ch}'");
        }
    }
    Ok(())
}

fn open_browser(url: &str) -> Result<()> {
    validate_browser_url(url)?;
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(url).spawn()?;
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open").arg(url).spawn()?;
    }
    #[cfg(target_os = "windows")]
    {
        // Invoke Win32 ShellExecuteW directly — NEVER pass URLs through `cmd /C start` (`SOLID-017`).
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut std::ffi::c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        let op: Vec<u16> = OsStr::new("open").encode_wide().chain(Some(0)).collect();
        let file: Vec<u16> = OsStr::new(url).encode_wide().chain(Some(0)).collect();
        const SW_SHOWNORMAL: i32 = 1;
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if rc <= 32 {
            bail!("ShellExecuteW failed to launch browser (code={rc})");
        }
    }
    Ok(())
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn parse_query(q: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), url_decode(v));
        }
    }
    map
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                        out.push(val);
                        i += 3;
                        continue;
                    }
                }
                out.push(bytes[i]);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solid_017_validate_browser_url_blocks_shell_injection_and_non_http_schemes() {
        assert!(validate_browser_url("https://solid.grexie.com/login?next=/dashboard").is_ok());
        assert!(validate_browser_url("http://127.0.0.1:8787/callback?code=abc_123").is_ok());

        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://solid.grexie.com/?a=1&calc.exe",
            "https://solid.grexie.com/?a=1|whoami",
            "https://solid.grexie.com/?a=1;id",
            "https://solid.grexie.com/?a=\"$(id)\"",
            "https://solid.grexie.com/\nfoo",
            "https://solid.grexie.com/?a=1^&calc",
        ] {
            assert!(
                validate_browser_url(bad).is_err(),
                "unsafe browser URL must be rejected: {bad}"
            );
        }
    }
}
