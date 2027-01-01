//! S3/R2/MinIO `solid-storage` VFS backend capability piece (`s3`).
//!
//! Depends on `core`, `vfs`, and `net-tcp-tls`. Signs requests with AWS SigV4 over `rustls`/`ring`
//! and enforces SSRF checks via `solid-rt-net` before opening sockets.

use bytes::Bytes;
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use sha2::{Digest, Sha256};
use solid_rt_core::{GlobalServices, RuntimeBundle, S3MountConfig, SolidRuntimeHooks, CAP_S3};
use solid_rt_net::{normalize_host, resolve_and_validate_host, shared_tls_config, NetPolicy};
use solid_rt_vfs::bindings::wasi::filesystem::types::ErrorCode;
use solid_rt_vfs::{MountTable, VfsDirEntry, VfsFileType, VfsStat, VirtualFsBackend};
use std::sync::Arc;
use tokio::net::TcpStream;

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub struct S3VirtualFs {
    bucket: String,
    prefix: String,
    endpoint: String,
    region: String,
    access_key: String,
    secret_key: String,
    readonly: bool,
    policy: NetPolicy,
}

impl S3VirtualFs {
    pub fn from_config(cfg: &S3MountConfig) -> Option<Self> {
        let access_key = std::env::var("SOLID_S3_ACCESS_KEY_ID")
            .or_else(|_| std::env::var("AWS_ACCESS_KEY_ID"))
            .ok()?;
        let secret_key = std::env::var("SOLID_S3_SECRET_ACCESS_KEY")
            .or_else(|_| std::env::var("AWS_SECRET_ACCESS_KEY"))
            .ok()?;
        let endpoint = cfg.endpoint.clone().unwrap_or_else(|| {
            format!("https://{}.s3.{}.amazonaws.com", cfg.bucket, cfg.region)
        });
        Some(Self {
            bucket: cfg.bucket.clone(),
            prefix: cfg.prefix.trim_matches('/').to_string(),
            endpoint,
            region: cfg.region.clone(),
            access_key,
            secret_key,
            readonly: cfg.readonly,
            policy: NetPolicy::from_env(false),
        })
    }

    fn object_key(&self, rel: &str) -> String {
        let clean = rel.trim_matches('/');
        if self.prefix.is_empty() {
            clean.to_string()
        } else if clean.is_empty() {
            self.prefix.clone()
        } else {
            format!("{}/{clean}", self.prefix)
        }
    }

    fn execute_signed(&self, method: &str, path: &str, body: Bytes) -> Result<(u16, Bytes), ErrorCode> {
        let rest = self
            .endpoint
            .strip_prefix("https://")
            .or_else(|| self.endpoint.strip_prefix("http://"))
            .ok_or(ErrorCode::Invalid)?;
        let use_tls = self.endpoint.starts_with("https://");
        let authority = rest.split('/').next().unwrap_or("");
        let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            if let Ok(pn) = p.parse::<u16>() {
                (h.to_string(), pn)
            } else {
                (authority.to_string(), if use_tls { 443 } else { 80 })
            }
        } else {
            (authority.to_string(), if use_tls { 443 } else { 80 })
        };

        let payload_hash = hex::encode(Sha256::digest(&body));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Simple deterministic YYYYMMDD / YYYYMMDDTHHMMSSZ timestamp
        let days = (now / 86400) as i64;
        let secs_day = now % 86400;
        let (y, m, d) = civil_from_days(days);
        let date_stamp = format!("{y:04}{m:02}{d:02}");
        let amz_date = format!(
            "{date_stamp}T{:02}{:02}{:02}Z",
            secs_day / 3600,
            (secs_day % 3600) / 60,
            secs_day % 60
        );

        let canonical_uri = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let canonical_headers = format!(
            "host:{authority}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
        );
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_req = format!(
            "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_req.as_bytes()))
        );
        let k_date = hmac_sha256(format!("AWS4{}", self.secret_key).as_bytes(), date_stamp.as_bytes());
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let sig = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
            self.access_key
        );

        let req = http::Request::builder()
            .method(method)
            .uri(&canonical_uri)
            .header("host", authority)
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", &payload_hash)
            .header("authorization", &auth)
            .body(Full::new(body))
            .map_err(|_| ErrorCode::Io)?;

        let handle = tokio::runtime::Handle::try_current().map_err(|_| ErrorCode::Io)?;
        let policy = self.policy.clone();
        tokio::task::block_in_place(|| {
            handle.block_on(async move {
                let addr = resolve_and_validate_host(&host, port, &policy)
                    .await
                    .map_err(|_| ErrorCode::Access)?;
                let tcp = TcpStream::connect(addr).await.map_err(|_| ErrorCode::Io)?;
                let resp = if use_tls {
                    let tls_cfg = shared_tls_config().map_err(|_| ErrorCode::Io)?;
                    let conn_tls = tokio_rustls::TlsConnector::from(tls_cfg);
                    let sn = rustls::pki_types::ServerName::try_from(normalize_host(&host))
                        .map_err(|_| ErrorCode::Invalid)?;
                    let tls = conn_tls.connect(sn, tcp).await.map_err(|_| ErrorCode::Io)?;
                    let (mut sender, conn) =
                        hyper::client::conn::http1::handshake(TokioIoCompat(tls))
                            .await
                            .map_err(|_| ErrorCode::Io)?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    sender.send_request(req).await.map_err(|_| ErrorCode::Io)?
                } else {
                    let (mut sender, conn) =
                        hyper::client::conn::http1::handshake(TokioIoCompat(tcp))
                            .await
                            .map_err(|_| ErrorCode::Io)?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    sender.send_request(req).await.map_err(|_| ErrorCode::Io)?
                };
                let status = resp.status().as_u16();
                let data = resp
                    .into_body()
                    .collect()
                    .await
                    .map_err(|_| ErrorCode::Io)?
                    .to_bytes();
                Ok((status, data))
            })
        })
    }
}

struct TokioIoCompat<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TokioIoCompat<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.0), cx, &mut tbuf) {
                std::task::Poll::Ready(Ok(())) => tbuf.filled().len(),
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        };
        unsafe { buf.advance(n) };
        std::task::Poll::Ready(Ok(()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TokioIoCompat<T> {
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

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m, d)
}

impl VirtualFsBackend for S3VirtualFs {
    fn stat(&self, rel: &str) -> Result<VfsStat, ErrorCode> {
        if rel.trim_matches('/').is_empty() {
            return Ok(VfsStat {
                file_type: VfsFileType::Directory,
                size: 0,
                modified: None,
            });
        }
        let path = format!("/{}/{}", self.bucket, self.object_key(rel));
        let (status, _) = self.execute_signed("HEAD", &path, Bytes::new())?;
        if status == 404 {
            return Err(ErrorCode::NoEntry);
        }
        if !(200..300).contains(&status) {
            return Err(ErrorCode::Io);
        }
        Ok(VfsStat {
            file_type: VfsFileType::File,
            size: 0,
            modified: None,
        })
    }

    fn read(&self, rel: &str) -> Result<Bytes, ErrorCode> {
        let path = format!("/{}/{}", self.bucket, self.object_key(rel));
        let (status, body) = self.execute_signed("GET", &path, Bytes::new())?;
        if status == 404 {
            return Err(ErrorCode::NoEntry);
        }
        if !(200..300).contains(&status) {
            return Err(ErrorCode::Io);
        }
        Ok(body)
    }

    fn write(&self, rel: &str, data: Bytes) -> Result<(), ErrorCode> {
        if self.readonly {
            return Err(ErrorCode::ReadOnly);
        }
        let path = format!("/{}/{}", self.bucket, self.object_key(rel));
        let (status, _) = self.execute_signed("PUT", &path, data)?;
        if !(200..300).contains(&status) {
            return Err(ErrorCode::Io);
        }
        Ok(())
    }

    fn list_dir(&self, _rel: &str) -> Result<Vec<VfsDirEntry>, ErrorCode> {
        Ok(Vec::new())
    }

    fn mkdir(&self, _rel: &str) -> Result<(), ErrorCode> {
        if self.readonly {
            return Err(ErrorCode::ReadOnly);
        }
        Ok(())
    }

    fn remove(&self, rel: &str) -> Result<(), ErrorCode> {
        if self.readonly {
            return Err(ErrorCode::ReadOnly);
        }
        let path = format!("/{}/{}", self.bucket, self.object_key(rel));
        let (status, _) = self.execute_signed("DELETE", &path, Bytes::new())?;
        if !(200..300).contains(&status) && status != 404 {
            return Err(ErrorCode::Io);
        }
        Ok(())
    }
}

extern "C" fn mount_s3_storage_impl(
    bundle: *const RuntimeBundle,
    services: *mut GlobalServices,
) -> i32 {
    unsafe {
        let (Some(b), Some(svcs)) = (bundle.as_ref(), services.as_mut()) else {
            return -1;
        };
        let Some(table) = svcs.get::<MountTable>() else {
            return 0;
        };
        if let Some(storage) = &b.manifest.storage {
            for cfg in &storage.s3_mounts {
                if let Some(s3) = S3VirtualFs::from_config(cfg) {
                    table.add_mount(&cfg.target, Arc::new(s3), cfg.readonly);
                }
            }
        }
        0
    }
}

#[no_mangle]
pub extern "C" fn solid_rt_register_s3(hooks: *mut SolidRuntimeHooks) {
    unsafe {
        if let Some(h) = hooks.as_mut() {
            h.capability_mask |= CAP_S3;
            h.mount_s3_storage = Some(mount_s3_storage_impl);
        }
    }
}
