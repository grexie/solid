//! Zero-extraction `SOLIDPKG` trailer + `SOLARC01`/`SOLARC02` archive + `SOLID01` envelope
//! reader with strict Ed25519 / ML-DSA-65 verification and authenticated `.cwasm` hashing.

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use bytes::Bytes;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use subtle::ConstantTimeEq;

pub const SOLID_MAGIC: &[u8; 8] = b"SOLID01\0";
pub const SOLID_ENVELOPE_VERSION: u32 = 1;
pub const RUNTIME_STUB_MAGIC: &[u8; 4] = b"SRT1";
pub const ARCHIVE_MAGIC: &[u8; 8] = b"SOLARC01";
pub const ARCHIVE_MAGIC_V2: &[u8; 8] = b"SOLARC02";
pub const PQ_TRAILER_MAGIC: &[u8; 8] = b"SOLIDPQS";
pub const FOOTER_MAGIC: &[u8; 8] = b"SOLIDPKG";
pub const FOOTER_VERSION: u32 = 1;
pub const FOOTER_SIZE: usize = 128;
pub const SIG_FLAG_ED25519: u32 = 1;
pub const SIG_FLAG_MLDSA65: u32 = 2;
pub const MAX_PQ_SIG_BYTES: usize = 16 * 1024;
pub const SOLID_PQ_SIG_CONTEXT: &[u8] = b"solid:pkg:mldsa65:v1";

pub const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_ARCHIVE_MODULES: usize = 512;
pub const MAX_ARCHIVE_MOUNTS: usize = 64;
pub const MAX_ARCHIVE_FILES_PER_MOUNT: usize = 16_384;
pub const MAX_ARCHIVE_TOTAL_VFS_FILES: usize = 2_048;
pub const MAX_ARCHIVE_RUNTIMES: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeManifest {
    pub app: AppSection,
    #[serde(default)]
    pub metering: MeteringSection,
    #[serde(default)]
    pub embed: EmbedSection,
    #[serde(default)]
    pub signing: Option<SigningSection>,
    #[serde(default)]
    pub storage: Option<StorageSection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSection {
    pub name: String,
    pub entry: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub http_bind: Option<String>,
}

fn default_mode() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeteringSection {
    pub fuel_default: Option<u64>,
    pub epoch_interval_ms: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub max_memory_bytes: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmbedSection {
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub mounts: Vec<EmbedMount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbedMount {
    pub source: String,
    pub target: String,
    #[serde(default = "default_readonly")]
    pub readonly: bool,
}

fn default_readonly() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SigningSection {
    pub public_key: Option<String>,
    #[serde(default)]
    pub pq_public_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageSection {
    #[serde(default)]
    pub s3_mounts: Vec<S3MountConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3MountConfig {
    pub target: String,
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default)]
    pub readonly: bool,
}

fn default_region() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeStubRef {
    pub language: String,
    pub version: String,
    pub sha256: String,
    pub size: usize,
}

impl RuntimeStubRef {
    pub fn dedupe_key(&self) -> String {
        format!("{}@{}:{}", self.language, self.version, self.sha256)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactMetadata {
    pub version: u32,
    pub name: String,
    pub entry: String,
    pub component_sha256: String,
    pub cwasm_target: Option<String>,
    #[serde(default)]
    pub cwasm_sha256: Option<String>,
    #[serde(default)]
    pub runtime_stub: Option<RuntimeStubRef>,
}

#[derive(Debug, Clone)]
pub struct RuntimeArtifact {
    pub metadata: ArtifactMetadata,
    pub component_bytes: Vec<u8>,
    pub cwasm_bytes: Option<Vec<u8>>,
    pub signature: Option<[u8; 64]>,
    pub runtime_stub_bytes: Option<Vec<u8>>,
}

impl RuntimeArtifact {
    pub fn is_solid_envelope(bytes: &[u8]) -> bool {
        bytes.len() >= 12 && &bytes[..8] == SOLID_MAGIC
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if !Self::is_solid_envelope(bytes) {
            bail!("not a .solid envelope");
        }
        let mut cur = 8usize;
        let header_len = read_u32(bytes, &mut cur)? as usize;
        let header_slice = read_slice(bytes, &mut cur, header_len)?;
        let metadata: ArtifactMetadata =
            serde_json::from_slice(header_slice).context("corrupt .solid metadata JSON")?;
        if metadata.version != SOLID_ENVELOPE_VERSION {
            bail!("unsupported .solid envelope version {}", metadata.version);
        }

        let comp_len = usize::try_from(read_u64(bytes, &mut cur)?)
            .map_err(|_| anyhow::anyhow!("component length overflow"))?;
        let component_bytes = read_slice(bytes, &mut cur, comp_len)?.to_vec();

        let actual_sha = hex::encode(Sha256::digest(&component_bytes));
        if actual_sha != metadata.component_sha256 {
            bail!(
                ".solid component SHA-256 mismatch: expected {}, got {}",
                metadata.component_sha256,
                actual_sha
            );
        }

        let cwasm_len = usize::try_from(read_u64(bytes, &mut cur)?)
            .map_err(|_| anyhow::anyhow!("cwasm length overflow"))?;
        let cwasm_bytes = if cwasm_len > 0 {
            let slice = read_slice(bytes, &mut cur, cwasm_len)?;
            let actual_cwasm_sha = hex::encode(Sha256::digest(slice));
            let Some(expected_cwasm_sha) = metadata.cwasm_sha256.as_deref() else {
                bail!("refusing to load unauthenticated .cwasm slice without cwasm_sha256");
            };
            if !bool::from(
                actual_cwasm_sha
                    .as_bytes()
                    .ct_eq(expected_cwasm_sha.as_bytes()),
            ) {
                bail!(
                    ".cwasm SHA-256 mismatch: expected {expected_cwasm_sha}, got {actual_cwasm_sha}"
                );
            }
            Some(slice.to_vec())
        } else {
            None
        };

        let sig_present = read_slice(bytes, &mut cur, 1)?[0];
        let signature = if sig_present == 1 {
            let s = read_slice(bytes, &mut cur, 64)?;
            let mut arr = [0u8; 64];
            arr.copy_from_slice(s);
            Some(arr)
        } else {
            None
        };

        let runtime_stub_bytes = if cur + 8 <= bytes.len() && &bytes[cur..cur + 4] == RUNTIME_STUB_MAGIC {
            cur += 4;
            let slen = usize::try_from(read_u64(bytes, &mut cur)?)
                .map_err(|_| anyhow::anyhow!("runtime stub length overflow"))?;
            Some(read_slice(bytes, &mut cur, slen)?.to_vec())
        } else {
            None
        };

        Ok(Self {
            metadata,
            component_bytes,
            cwasm_bytes,
            signature,
            runtime_stub_bytes,
        })
    }
}

#[derive(Debug, Clone)]
pub struct PackageFooter {
    pub version: u32,
    pub archive_offset: u64,
    pub archive_len: u64,
    pub archive_sha256: [u8; 32],
    pub sig_flags: u32,
    pub signature: [u8; 64],
}

impl PackageFooter {
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() != FOOTER_SIZE || &buf[0..8] != FOOTER_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes(buf[8..12].try_into().ok()?);
        if version != FOOTER_VERSION {
            return None;
        }
        let archive_offset = u64::from_le_bytes(buf[12..20].try_into().ok()?);
        let archive_len = u64::from_le_bytes(buf[20..28].try_into().ok()?);
        let mut archive_sha256 = [0u8; 32];
        archive_sha256.copy_from_slice(&buf[28..60]);
        let sig_flags = u32::from_le_bytes(buf[60..64].try_into().ok()?);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[64..128]);
        Some(Self {
            version,
            archive_offset,
            archive_len,
            archive_sha256,
            sig_flags,
            signature,
        })
    }
}

#[derive(Debug, Clone)]
pub struct PackedMount {
    pub target: String,
    pub readonly: bool,
    pub files: BTreeMap<String, Bytes>,
}

#[derive(Debug, Clone)]
pub struct RuntimeBundle {
    pub manifest: RuntimeManifest,
    pub manifest_raw: String,
    pub modules: BTreeMap<String, Vec<u8>>,
    pub mounts: Vec<PackedMount>,
    pub runtimes: BTreeMap<String, Vec<u8>>,
    pub footer: PackageFooter,
    pub pq_signature: Option<Vec<u8>>,
}

impl RuntimeBundle {
    pub fn load_from_executable(path: &Path) -> Result<Self> {
        let mut file = File::open(path)
            .with_context(|| format!("failed to open executable '{}'", path.display()))?;
        let total_len = file.metadata()?.len();
        if total_len < FOOTER_SIZE as u64 {
            bail!("executable too small to contain Solid package footer");
        }

        // Fast path 1: EOF `SOLIDPKG` footer (ELF, PE, or legacy stub + trailer).
        file.seek(SeekFrom::End(-(FOOTER_SIZE as i64)))?;
        let mut footer_buf = [0u8; FOOTER_SIZE];
        file.read_exact(&mut footer_buf)?;
        if let Some(footer) = PackageFooter::from_bytes(&footer_buf) {
            return Self::load_from_region(&mut file, 0, total_len, footer);
        }

        // Fast path 2: Mach-O 64-bit `__SOLID,__pkg` section (ad-hoc / Developer ID code-signed Darwin executables).
        if let Some((sect_off, sect_len)) = find_macho_solid_pkg_section(&mut file, total_len)? {
            if sect_len < FOOTER_SIZE as u64 {
                bail!("Mach-O __SOLID,__pkg section is smaller than SOLIDPKG footer");
            }
            file.seek(SeekFrom::Start(sect_off + sect_len - FOOTER_SIZE as u64))?;
            file.read_exact(&mut footer_buf)?;
            if let Some(footer) = PackageFooter::from_bytes(&footer_buf) {
                return Self::load_from_region(&mut file, sect_off, sect_len, footer);
            }
        }

        bail!("missing SOLIDPKG trailer footer or Mach-O __SOLID,__pkg section");
    }

    fn load_from_region(
        file: &mut File,
        base_offset: u64,
        region_len: u64,
        footer: PackageFooter,
    ) -> Result<Self> {
        let archive_end = footer
            .archive_offset
            .checked_add(footer.archive_len)
            .ok_or_else(|| anyhow::anyhow!("SOLIDPKG archive offset overflow"))?;
        let footer_start = region_len - FOOTER_SIZE as u64;
        if archive_end > footer_start || footer.archive_len as usize > MAX_ARCHIVE_BYTES {
            bail!("invalid SOLIDPKG archive bounds");
        }

        file.seek(SeekFrom::Start(base_offset + footer.archive_offset))?;
        let mut archive = vec![0u8; footer.archive_len as usize];
        file.read_exact(&mut archive)?;

        let actual_sha: [u8; 32] = Sha256::digest(&archive).into();
        if !bool::from(actual_sha.ct_eq(&footer.archive_sha256)) {
            bail!("packaged executable payload SHA-256 mismatch (archive tampered or corrupt)");
        }

        let pq_signature = if archive_end + 12 <= footer_start {
            file.seek(SeekFrom::Start(base_offset + archive_end))?;
            let mut pq_hdr = [0u8; 12];
            file.read_exact(&mut pq_hdr)?;
            if &pq_hdr[..8] == PQ_TRAILER_MAGIC {
                let pq_len = u32::from_le_bytes(pq_hdr[8..12].try_into().unwrap()) as usize;
                if pq_len > MAX_PQ_SIG_BYTES || archive_end + 12 + pq_len as u64 > footer_start {
                    bail!("corrupt SOLIDPQS trailer");
                }
                let mut pq = vec![0u8; pq_len];
                file.read_exact(&mut pq)?;
                Some(pq)
            } else {
                None
            }
        } else {
            None
        };

        let (manifest_raw, modules, mounts, runtimes) = decode_archive(&archive)?;
        let manifest: RuntimeManifest =
            toml::from_str(&manifest_raw).context("failed to parse embedded solid.toml")?;

        Ok(Self {
            manifest,
            manifest_raw,
            modules,
            mounts,
            runtimes,
            footer,
            pq_signature,
        })
    }

    pub fn entry_artifact(&self) -> Result<RuntimeArtifact> {
        self.module_artifact(&self.manifest.app.entry)
    }

    pub fn module_artifact(&self, name: &str) -> Result<RuntimeArtifact> {
        let bytes = self
            .modules
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("module '{name}' missing from packed bundle"))?;
        let mut art = RuntimeArtifact::from_bytes(bytes)?;
        if art.runtime_stub_bytes.is_none() {
            if let Some(ref stub_ref) = art.metadata.runtime_stub {
                if let Some(rt_bytes) = self.runtimes.get(&stub_ref.dedupe_key()) {
                    let actual_sha = hex::encode(Sha256::digest(rt_bytes));
                    if rt_bytes.len() != stub_ref.size || actual_sha != stub_ref.sha256 {
                        bail!("deduplicated runtime stub integrity mismatch");
                    }
                    art.runtime_stub_bytes = Some(rt_bytes.clone());
                }
            }
        }
        Ok(art)
    }

    pub fn verify_authenticity(
        &self,
        expected_archive_sha256: &[u8; 32],
        trusted_ed25519: Option<&VerifyingKey>,
        trusted_pq_key: Option<&[u8]>,
        allow_self_signed: bool,
        require_signature: bool,
    ) -> Result<()> {
        // 1. Verify archive hash matches the link-time `.rodata` hash baked into `solid_app_glue.o`
        //    (if non-zero; prevents swapping/tampering with unsigned trailers!).
        let is_zero = expected_archive_sha256.iter().all(|&b| b == 0);
        if !is_zero && !bool::from(self.footer.archive_sha256.ct_eq(expected_archive_sha256)) {
            bail!(
                "refusing to execute tampered payload: trailer archive SHA-256 does not match authenticated link-time hash"
            );
        }

        // 2. Verify cryptographic signatures (strict fail-closed).
        let unknown_flags = self.footer.sig_flags & !(SIG_FLAG_ED25519 | SIG_FLAG_MLDSA65);
        if unknown_flags != 0 {
            bail!("unsupported bundle signature flags {}", self.footer.sig_flags);
        }
        let has_ed25519 = (self.footer.sig_flags & SIG_FLAG_ED25519) != 0;
        let has_mldsa65 = (self.footer.sig_flags & SIG_FLAG_MLDSA65) != 0;
        let manifest_key = self
            .manifest
            .signing
            .as_ref()
            .and_then(|s| s.public_key.as_deref())
            .map(parse_ed25519_public_key)
            .transpose()?;
        let manifest_pq = self
            .manifest
            .signing
            .as_ref()
            .and_then(|s| s.pq_public_key.as_deref())
            .map(parse_mldsa65_public_key)
            .transpose()?;
        let has_ed = has_ed25519 || manifest_key.is_some();
        let has_pq = has_mldsa65 || self.pq_signature.is_some() || manifest_pq.is_some();

        if let Some(vk) = trusted_ed25519 {
            if !has_ed25519 {
                bail!("bundle requires Ed25519 signature verification but archive is unsigned");
            }
            if let Some(ref mk) = manifest_key {
                if mk.to_bytes() != vk.to_bytes() {
                    bail!("manifest [signing].public_key does not match SOLID_TRUSTED_KEY");
                }
            }
            let sig = Signature::from_bytes(&self.footer.signature);
            vk.verify_strict(&self.footer.archive_sha256, &sig)
                .context("Ed25519 signature verification failed for packaged executable")?;
        } else if has_ed {
            if !allow_self_signed {
                bail!(
                    "signed executable requires a pinned SOLID_TRUSTED_KEY (set SOLID_ALLOW_SELF_SIGNED=1 only for local testing)"
                );
            }
            let Some(mk) = manifest_key else {
                bail!("signed executable has no [signing].public_key");
            };
            if !has_ed25519 {
                bail!("manifest declares [signing].public_key but footer has no signature");
            }
            let sig = Signature::from_bytes(&self.footer.signature);
            mk.verify_strict(&self.footer.archive_sha256, &sig)
                .context("self-signed Ed25519 verification failed")?;
        } else if require_signature {
            bail!("unsigned executable rejected by SOLID_REQUIRE_SIGNATURE=1");
        }

        if let Some(pq_pk) = trusted_pq_key {
            self.verify_mldsa65(pq_pk)?;
        } else if has_pq && !allow_self_signed && trusted_ed25519.is_none() {
            bail!("ML-DSA-65 signed executable requires SOLID_TRUSTED_PQ_KEY");
        }

        Ok(())
    }

    fn verify_mldsa65(&self, pk_bytes: &[u8]) -> Result<()> {
        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature as PqSig, VerifyingKey as PqVk};
        let Some(ref raw_sig) = self.pq_signature else {
            bail!("ML-DSA-65 signature missing from SOLIDPQS trailer");
        };
        let ek: EncodedVerifyingKey<MlDsa65> = pk_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 verifying key length"))?;
        let vk = PqVk::<MlDsa65>::decode(&ek);
        let es: EncodedSignature<MlDsa65> = raw_sig
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 signature length"))?;
        let sig = PqSig::<MlDsa65>::decode(&es)
            .ok_or_else(|| anyhow::anyhow!("malformed ML-DSA-65 signature"))?;
        if !vk.verify_with_context(&self.footer.archive_sha256, SOLID_PQ_SIG_CONTEXT, &sig) {
            bail!("ML-DSA-65 signature verification failed");
        }
        Ok(())
    }
}

pub fn parse_ed25519_public_key(raw: &str) -> Result<VerifyingKey> {
    let stripped = raw
        .trim()
        .strip_prefix("ed25519:")
        .unwrap_or(raw.trim())
        .trim();
    let bytes = if stripped.len() == 64 && stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(stripped).context("invalid hex Ed25519 public key")?
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(stripped)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(stripped))
            .context("invalid base64/hex Ed25519 public key")?
    };
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&arr).context("invalid Ed25519 verifying key")
}

pub fn parse_mldsa65_public_key(raw: &str) -> Result<Vec<u8>> {
    let stripped = raw
        .trim()
        .strip_prefix("mldsa65:")
        .unwrap_or(raw.trim())
        .trim();
    if stripped.chars().all(|c| c.is_ascii_hexdigit()) && stripped.len() >= 1952 * 2 {
        hex::decode(stripped).context("invalid hex ML-DSA-65 public key")
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(stripped)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(stripped))
            .context("invalid base64 ML-DSA-65 public key")
    }
}

fn decode_archive(
    bytes: &[u8],
) -> Result<(
    String,
    BTreeMap<String, Vec<u8>>,
    Vec<PackedMount>,
    BTreeMap<String, Vec<u8>>,
)> {
    if bytes.len() > MAX_ARCHIVE_BYTES || bytes.len() < 8 {
        bail!("invalid Solid package archive length");
    }
    let has_runtimes = if &bytes[..8] == ARCHIVE_MAGIC {
        false
    } else if &bytes[..8] == ARCHIVE_MAGIC_V2 {
        true
    } else {
        bail!("invalid Solid package archive magic");
    };
    let mut cur = 8usize;
    let mlen = usize::try_from(read_u64(bytes, &mut cur)?)
        .map_err(|_| anyhow::anyhow!("manifest length overflow"))?;
    let manifest_raw = String::from_utf8(read_slice(bytes, &mut cur, mlen)?.to_vec())
        .context("solid.toml is not valid UTF-8")?;

    let mod_count = read_u32(bytes, &mut cur)? as usize;
    if mod_count > MAX_ARCHIVE_MODULES {
        bail!("too many modules in archive");
    }
    let mut modules = BTreeMap::new();
    for _ in 0..mod_count {
        let nlen = read_u32(bytes, &mut cur)? as usize;
        let name = String::from_utf8(read_slice(bytes, &mut cur, nlen)?.to_vec())?;
        let dlen = usize::try_from(read_u64(bytes, &mut cur)?)
            .map_err(|_| anyhow::anyhow!("module length overflow"))?;
        let data = read_slice(bytes, &mut cur, dlen)?.to_vec();
        modules.insert(name, data);
    }

    let mount_count = read_u32(bytes, &mut cur)? as usize;
    if mount_count > MAX_ARCHIVE_MOUNTS {
        bail!("too many mounts in archive");
    }
    let mut mounts = Vec::with_capacity(mount_count);
    let mut total_files = 0usize;
    for _ in 0..mount_count {
        let tlen = read_u32(bytes, &mut cur)? as usize;
        let target = String::from_utf8(read_slice(bytes, &mut cur, tlen)?.to_vec())?;
        if target.is_empty() || target.contains('\0') || target.contains("..") {
            bail!("unsafe mount target '{target}'");
        }
        let readonly = read_slice(bytes, &mut cur, 1)?[0] != 0;
        let fcount = read_u32(bytes, &mut cur)? as usize;
        if fcount > MAX_ARCHIVE_FILES_PER_MOUNT {
            bail!("too many files in mount '{target}'");
        }
        total_files = total_files
            .checked_add(fcount)
            .ok_or_else(|| anyhow::anyhow!("vfs file count overflow"))?;
        if total_files > MAX_ARCHIVE_TOTAL_VFS_FILES {
            bail!("too many total VFS files");
        }
        let mut files = BTreeMap::new();
        for _ in 0..fcount {
            let rlen = read_u32(bytes, &mut cur)? as usize;
            let rel = String::from_utf8(read_slice(bytes, &mut cur, rlen)?.to_vec())?;
            if rel.is_empty() || rel.starts_with('/') || rel.contains("..") || rel.contains('\0') {
                bail!("unsafe VFS path '{rel}'");
            }
            let dlen = usize::try_from(read_u64(bytes, &mut cur)?)
                .map_err(|_| anyhow::anyhow!("file length overflow"))?;
            let data = Bytes::copy_from_slice(read_slice(bytes, &mut cur, dlen)?);
            files.insert(rel, data);
        }
        mounts.push(PackedMount {
            target,
            readonly,
            files,
        });
    }

    let mut runtimes = BTreeMap::new();
    if has_runtimes {
        let rt_count = read_u32(bytes, &mut cur)? as usize;
        if rt_count > MAX_ARCHIVE_RUNTIMES {
            bail!("too many runtimes in archive");
        }
        for _ in 0..rt_count {
            let klen = read_u32(bytes, &mut cur)? as usize;
            let key = String::from_utf8(read_slice(bytes, &mut cur, klen)?.to_vec())?;
            let dlen = usize::try_from(read_u64(bytes, &mut cur)?)
                .map_err(|_| anyhow::anyhow!("runtime length overflow"))?;
            let data = read_slice(bytes, &mut cur, dlen)?.to_vec();
            runtimes.insert(key, data);
        }
    }

    if cur != bytes.len() {
        bail!("unexpected trailing bytes in SOLARC archive");
    }

    Ok((manifest_raw, modules, mounts, runtimes))
}

fn read_u32(buf: &[u8], cur: &mut usize) -> Result<u32> {
    Ok(u32::from_le_bytes(read_slice(buf, cur, 4)?.try_into().unwrap()))
}

fn read_u64(buf: &[u8], cur: &mut usize) -> Result<u64> {
    Ok(u64::from_le_bytes(read_slice(buf, cur, 8)?.try_into().unwrap()))
}

fn read_slice<'a>(buf: &'a [u8], cur: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = cur
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("archive length overflow"))?;
    if end > buf.len() {
        bail!("unexpected EOF in Solid archive");
    }
    let s = &buf[*cur..end];
    *cur = end;
    Ok(s)
}

/// Locates the `(file_offset, section_size)` of `__SOLID,__pkg` inside a 64-bit Mach-O binary.
fn find_macho_solid_pkg_section(file: &mut File, total_len: u64) -> Result<Option<(u64, u64)>> {
    if total_len < 32 {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; 32];
    file.read_exact(&mut hdr)?;
    // 64-bit little-endian Mach-O magic: MH_MAGIC_64 = 0xFEEDFACF
    if &hdr[0..4] != &[0xCF, 0xFA, 0xED, 0xFE] {
        return Ok(None);
    }
    let ncmds = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
    let sizeofcmds = u32::from_le_bytes(hdr[20..24].try_into().unwrap()) as usize;
    if sizeofcmds > 16 * 1024 * 1024 || 32u64 + sizeofcmds as u64 > total_len {
        return Ok(None);
    }
    let mut cmds = vec![0u8; sizeofcmds];
    file.read_exact(&mut cmds)?;
    let mut off = 0usize;
    for _ in 0..ncmds {
        if off + 8 > cmds.len() {
            break;
        }
        let cmd = u32::from_le_bytes(cmds[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(cmds[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmdsize < 8 || off + cmdsize > cmds.len() {
            break;
        }
        // LC_SEGMENT_64 = 0x19
        if cmd == 0x19 && cmdsize >= 72 {
            let segname = &cmds[off + 8..off + 24];
            let seg_trim = segname.split(|&b| b == 0).next().unwrap_or(segname);
            if seg_trim == b"__SOLID" {
                let nsects = u32::from_le_bytes(cmds[off + 64..off + 68].try_into().unwrap()) as usize;
                let mut soff = off + 72;
                for _ in 0..nsects {
                    if soff + 80 > off + cmdsize {
                        break;
                    }
                    let sectname = &cmds[soff..soff + 16];
                    let sect_trim = sectname.split(|&b| b == 0).next().unwrap_or(sectname);
                    if sect_trim == b"__pkg" {
                        let size = u64::from_le_bytes(cmds[soff + 40..soff + 48].try_into().unwrap());
                        let fileoff =
                            u32::from_le_bytes(cmds[soff + 48..soff + 52].try_into().unwrap()) as u64;
                        if fileoff.checked_add(size).is_some_and(|end| end <= total_len) {
                            return Ok(Some((fileoff, size)));
                        }
                    }
                    soff += 80;
                }
            }
        }
        off += cmdsize;
    }
    Ok(None)
}
