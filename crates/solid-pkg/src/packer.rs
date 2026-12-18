use crate::envelope::SolidArtifact;
use crate::manifest::SolidManifest;
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use solid_core::{EmbeddedFs, MountEntry};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

pub const ARCHIVE_MAGIC: &[u8; 8] = b"SOLARC01";
pub const FOOTER_MAGIC: &[u8; 8] = b"SOLIDPKG";
pub const FOOTER_VERSION: u32 = 1;
pub const FOOTER_SIZE: usize = 128;

/// Fixed-size 128-byte trailer footer appended to self-contained Solid executables.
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
    pub fn to_bytes(&self) -> [u8; FOOTER_SIZE] {
        let mut buf = [0u8; FOOTER_SIZE];
        buf[0..8].copy_from_slice(FOOTER_MAGIC);
        buf[8..12].copy_from_slice(&self.version.to_le_bytes());
        buf[12..20].copy_from_slice(&self.archive_offset.to_le_bytes());
        buf[20..28].copy_from_slice(&self.archive_len.to_le_bytes());
        buf[28..60].copy_from_slice(&self.archive_sha256);
        buf[60..64].copy_from_slice(&self.sig_flags.to_le_bytes());
        buf[64..128].copy_from_slice(&self.signature);
        buf
    }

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

/// Embedded mount loaded from a packaged executable's tail archive (zero extraction to disk).
#[derive(Debug, Clone)]
pub struct PackedMount {
    pub target: String,
    pub readonly: bool,
    pub files: BTreeMap<String, Bytes>,
}

/// Decoded tail archive from a packaged Solid executable.
#[derive(Debug, Clone)]
pub struct PackedBundle {
    pub manifest: SolidManifest,
    pub manifest_raw: String,
    pub modules: BTreeMap<String, Vec<u8>>,
    pub mounts: Vec<PackedMount>,
    pub footer: PackageFooter,
}

impl PackedBundle {
    /// Builds `MountEntry` list backed by read-only `EmbeddedFs` instances directly from memory.
    pub fn build_mount_entries(&self) -> Vec<MountEntry> {
        self.mounts
            .iter()
            .map(|m| {
                let fs = EmbeddedFs::from_files(
                    m.files.iter().map(|(k, v)| (k.as_str(), v.clone())),
                );
                MountEntry::new(&m.target, Arc::new(fs), m.readonly)
            })
            .collect()
    }

    /// Returns the entry `.solid` artifact decoded from the bundle.
    pub fn entry_artifact(&self) -> Result<SolidArtifact> {
        let bytes = self
            .modules
            .get(&self.manifest.app.entry)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "entry module '{}' missing from packed bundle",
                    self.manifest.app.entry
                )
            })?;
        if SolidArtifact::is_solid_envelope(bytes) {
            SolidArtifact::from_bytes(bytes)
        } else {
            SolidArtifact::build_from_bytes(bytes, &self.manifest.app.name, None, None)
        }
    }

    /// Verifies the bundle's Ed25519 signature (if `[signing].public_key` or an explicit key is provided).
    pub fn verify(&self, override_key: Option<&VerifyingKey>) -> Result<()> {
        let manifest_key = self.manifest.verifying_key()?;
        let Some(vk) = override_key.or(manifest_key.as_ref()) else {
            return Ok(());
        };
        if self.footer.sig_flags != 1 {
            bail!("bundle requires Ed25519 signature verification but archive is unsigned");
        }
        let sig = Signature::from_bytes(&self.footer.signature);
        vk.verify(&self.footer.archive_sha256, &sig)
            .context("Ed25519 signature verification failed for packaged executable")
    }
}

/// Packages a `solid.toml` manifest, all referenced `.solid` modules, and one or more
/// embedded virtual filesystems (`embed.mounts`) into a portable, runtime-less `.solid`
/// bundle file that can be loaded in one go via `solid run app.solid` or `load_solid_bundle_bytes`.
pub fn package_bundle(
    manifest_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
) -> Result<PackageFooter> {
    let (archive_bytes, archive_sha256) = build_archive_from_manifest(manifest_path.as_ref())?;
    let archive_len = archive_bytes.len() as u64;

    let (sig_flags, signature) = if let Some(sk) = signing_key {
        let sig = sk.sign(&archive_sha256);
        (1u32, sig.to_bytes())
    } else {
        (0u32, [0u8; 64])
    };

    let footer = PackageFooter {
        version: FOOTER_VERSION,
        archive_offset: 0,
        archive_len,
        archive_sha256,
        sig_flags,
        signature,
    };

    let output_path = output_path.as_ref();
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut out = File::create(output_path)
        .with_context(|| format!("failed to create output '{}'", output_path.display()))?;
    out.write_all(&archive_bytes)?;
    out.write_all(&footer.to_bytes())?;
    out.flush()?;
    Ok(footer)
}

/// Bundles multiple `.solid` files (single-component envelopes or existing `.solid` bundles)
/// plus optional directory/file VFS mounts into one unified portable `.solid` bundle without
/// requiring a `solid.toml` file on disk.
pub fn bundle_solids(
    name: impl Into<String>,
    entry_path: impl AsRef<Path>,
    additional_paths: &[impl AsRef<Path>],
    extra_mounts: &[(std::path::PathBuf, String, bool)],
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
) -> Result<PackageFooter> {
    let app_name = name.into();
    let entry_path = entry_path.as_ref();
    let entry_name = entry_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("entry.solid")
        .to_string();

    let mut modules = BTreeMap::<String, Vec<u8>>::new();
    let entry_bytes = fs::read(entry_path)
        .with_context(|| format!("failed to read entry '{}'", entry_path.display()))?;
    modules.insert(entry_name.clone(), entry_bytes);

    let mut embed_mod_names = Vec::new();
    for p in additional_paths {
        let p = p.as_ref();
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid module path '{}'", p.display()))?
            .to_string();
        let data = fs::read(p)
            .with_context(|| format!("failed to read module '{}'", p.display()))?;
        if fname != entry_name {
            embed_mod_names.push(fname.clone());
        }
        modules.insert(fname, data);
    }

    let mut mounts = Vec::new();
    let mut manifest_mounts = Vec::new();
    for (src, target, readonly) in extra_mounts {
        let mut files = BTreeMap::new();
        if src.is_dir() {
            collect_dir_files(src, src, &mut files)?;
            mounts.push(PackedMount {
                target: target.clone(),
                readonly: *readonly,
                files,
            });
        } else if src.is_file() {
            let data = fs::read(src)
                .with_context(|| format!("failed to read mount file '{}'", src.display()))?;
            let (mount_target, file_rel) = split_single_file_mount(target, src);
            files.insert(file_rel, Bytes::from(data));
            mounts.push(PackedMount {
                target: mount_target,
                readonly: *readonly,
                files,
            });
        } else {
            bail!("mount source '{}' does not exist", src.display());
        }
        manifest_mounts.push(crate::manifest::EmbedMount {
            source: src.to_string_lossy().into_owned(),
            target: target.clone(),
            readonly: *readonly,
        });
    }

    let signing = signing_key.map(|sk| crate::manifest::SigningSection {
        public_key: Some(crate::manifest::format_ed25519_public_key(&sk.verifying_key())),
    });

    let manifest = SolidManifest {
        app: crate::manifest::AppSection {
            name: app_name,
            entry: entry_name,
            mode: crate::manifest::AppMode::Auto,
            http_bind: None,
        },
        metering: crate::manifest::MeteringSection::default(),
        embed: crate::manifest::EmbedSection {
            modules: embed_mod_names,
            mounts: manifest_mounts,
        },
        signing,
        playground: None,
    };
    let manifest_raw = toml::to_string_pretty(&manifest)?;

    let archive_bytes = encode_archive(&manifest_raw, &modules, &mounts);
    let archive_sha256: [u8; 32] = Sha256::digest(&archive_bytes).into();
    let archive_len = archive_bytes.len() as u64;

    let (sig_flags, signature) = if let Some(sk) = signing_key {
        let sig = sk.sign(&archive_sha256);
        (1u32, sig.to_bytes())
    } else {
        (0u32, [0u8; 64])
    };

    let footer = PackageFooter {
        version: FOOTER_VERSION,
        archive_offset: 0,
        archive_len,
        archive_sha256,
        sig_flags,
        signature,
    };

    let output_path = output_path.as_ref();
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut out = File::create(output_path)?;
    out.write_all(&archive_bytes)?;
    out.write_all(&footer.to_bytes())?;
    out.flush()?;
    Ok(footer)
}

/// Returns true if `bytes` is a portable runtime-less `.solid` bundle (`SOLARC01` + footer).
pub fn is_solid_bundle(bytes: &[u8]) -> bool {
    bytes.len() >= 8 + FOOTER_SIZE && &bytes[..8] == ARCHIVE_MAGIC
}

/// Loads a portable runtime-less `.solid` bundle (or any byte slice carrying a `SOLIDPKG` footer)
/// directly from memory in one go.
pub fn load_solid_bundle_bytes(bytes: &[u8]) -> Result<Option<PackedBundle>> {
    if bytes.len() < FOOTER_SIZE {
        return Ok(None);
    }
    let footer = match PackageFooter::from_bytes(&bytes[bytes.len() - FOOTER_SIZE..]) {
        Some(f) => f,
        None => return Ok(None),
    };
    let start = footer.archive_offset as usize;
    let end = start
        .checked_add(footer.archive_len as usize)
        .ok_or_else(|| anyhow::anyhow!("corrupt Solid bundle footer: offset overflow"))?;
    if end > bytes.len() {
        bail!("corrupt Solid bundle footer: archive bounds exceed buffer length");
    }
    let archive_bytes = &bytes[start..end];
    let actual_sha: [u8; 32] = Sha256::digest(archive_bytes).into();
    if actual_sha != footer.archive_sha256 {
        bail!("Solid bundle SHA-256 integrity check failed");
    }
    let (manifest_raw, modules, mounts) = decode_archive(archive_bytes)?;
    let manifest = SolidManifest::from_toml_str(&manifest_raw)?;
    Ok(Some(PackedBundle {
        manifest,
        manifest_raw,
        modules,
        mounts,
        footer,
    }))
}

fn build_archive_from_manifest(manifest_path: &Path) -> Result<(Vec<u8>, [u8; 32])> {
    let base_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let manifest_raw = fs::read_to_string(manifest_path)
        .with_context(|| format!("failed to read {}", manifest_path.display()))?;
    let manifest = SolidManifest::from_toml_str(&manifest_raw)?;

    // Collect entry module + embed.modules.
    let mut modules = BTreeMap::<String, Vec<u8>>::new();
    let mut module_names = vec![manifest.app.entry.clone()];
    for m in &manifest.embed.modules {
        if !module_names.contains(m) {
            module_names.push(m.clone());
        }
    }
    for rel in &module_names {
        let full = base_dir.join(rel);
        let data = fs::read(&full)
            .with_context(|| format!("failed to read module '{}'", full.display()))?;
        modules.insert(rel.clone(), data);
    }

    // Collect embedded static asset mounts (one or more VFS backends).
    let mut mounts = Vec::new();
    for m in &manifest.embed.mounts {
        let src = base_dir.join(&m.source);
        let mut files = BTreeMap::new();
        if src.is_dir() {
            collect_dir_files(&src, &src, &mut files)?;
        } else if src.is_file() {
            let data = fs::read(&src)
                .with_context(|| format!("failed to read embedded file '{}'", src.display()))?;
            let (mount_target, file_rel) = split_single_file_mount(&m.target, &src);
            files.insert(file_rel, Bytes::from(data));
            mounts.push(PackedMount {
                target: mount_target,
                readonly: m.readonly,
                files,
            });
            continue;
        } else {
            bail!(
                "embedded mount source '{}' does not exist",
                src.display()
            );
        }
        mounts.push(PackedMount {
            target: m.target.clone(),
            readonly: m.readonly,
            files,
        });
    }

    let archive_bytes = encode_archive(&manifest_raw, &modules, &mounts);
    let archive_sha256: [u8; 32] = Sha256::digest(&archive_bytes).into();
    Ok((archive_bytes, archive_sha256))
}

/// Packages a `solid.toml` manifest, all referenced `.solid` modules, and embedded static files
/// onto a prebuilt `solid` runtime stub binary using the stub + trailer pattern (no `rustc` needed).
pub fn package_executable(
    manifest_path: impl AsRef<Path>,
    stub_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
) -> Result<PackageFooter> {
    let (archive_bytes, archive_sha256) = build_archive_from_manifest(manifest_path.as_ref())?;

    // Read stub binary (stripping any existing trailer if stub was itself packaged).
    let raw_stub = fs::read(stub_path.as_ref())
        .with_context(|| format!("failed to read stub binary '{}'", stub_path.as_ref().display()))?;
    let stub_len = strip_existing_trailer_len(&raw_stub);
    let stub_bytes = &raw_stub[..stub_len];

    let archive_offset = stub_bytes.len() as u64;
    let archive_len = archive_bytes.len() as u64;

    let (sig_flags, signature) = if let Some(sk) = signing_key {
        let sig = sk.sign(&archive_sha256);
        (1u32, sig.to_bytes())
    } else {
        (0u32, [0u8; 64])
    };

    let footer = PackageFooter {
        version: FOOTER_VERSION,
        archive_offset,
        archive_len,
        archive_sha256,
        sig_flags,
        signature,
    };

    let output_path = output_path.as_ref();
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut out = File::create(output_path)
        .with_context(|| format!("failed to create output '{}'", output_path.display()))?;
    out.write_all(stub_bytes)?;
    out.write_all(&archive_bytes)?;
    out.write_all(&footer.to_bytes())?;
    out.flush()?;
    drop(out);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(output_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(output_path, perms)?;
    }

    Ok(footer)
}

/// Detects and loads an embedded tail archive from an executable (e.g., `std::env::current_exe()`).
///
/// Returns `Ok(None)` if the executable does not contain a Solid package footer.
pub fn load_embedded_bundle(exe_path: impl AsRef<Path>) -> Result<Option<PackedBundle>> {
    let mut file = File::open(exe_path.as_ref())
        .with_context(|| format!("failed to open executable '{}'", exe_path.as_ref().display()))?;
    let file_len = file.metadata()?.len();
    if file_len < FOOTER_SIZE as u64 {
        return Ok(None);
    }

    // Fast path: footer is at the exact end of file.
    file.seek(SeekFrom::End(-(FOOTER_SIZE as i64)))?;
    let mut tail = [0u8; FOOTER_SIZE];
    file.read_exact(&mut tail)?;

    let footer = if let Some(f) = PackageFooter::from_bytes(&tail) {
        Some(f)
    } else {
        // Fallback: scan up to the last 256 KiB in case a platform code-signing tool
        // appended a signature blob after our footer.
        let scan_len = file_len.min(256 * 1024) as usize;
        file.seek(SeekFrom::End(-(scan_len as i64)))?;
        let mut window = vec![0u8; scan_len];
        file.read_exact(&mut window)?;
        find_footer_in_window(&window)
    };

    let Some(footer) = footer else {
        return Ok(None);
    };

    if footer.archive_offset.saturating_add(footer.archive_len) > file_len {
        bail!("corrupt Solid package footer: archive bounds exceed file length");
    }

    file.seek(SeekFrom::Start(footer.archive_offset))?;
    let mut archive_bytes = vec![0u8; footer.archive_len as usize];
    file.read_exact(&mut archive_bytes)?;

    let actual_sha: [u8; 32] = Sha256::digest(&archive_bytes).into();
    if actual_sha != footer.archive_sha256 {
        bail!("Solid package archive SHA-256 integrity check failed");
    }

    let (manifest_raw, modules, mounts) = decode_archive(&archive_bytes)?;
    let manifest = SolidManifest::from_toml_str(&manifest_raw)?;

    Ok(Some(PackedBundle {
        manifest,
        manifest_raw,
        modules,
        mounts,
        footer,
    }))
}

fn strip_existing_trailer_len(raw: &[u8]) -> usize {
    if raw.len() >= FOOTER_SIZE {
        if let Some(f) = PackageFooter::from_bytes(&raw[raw.len() - FOOTER_SIZE..]) {
            if (f.archive_offset as usize) < raw.len() {
                return f.archive_offset as usize;
            }
        }
    }
    raw.len()
}

fn find_footer_in_window(window: &[u8]) -> Option<PackageFooter> {
    if window.len() < FOOTER_SIZE {
        return None;
    }
    // Search backwards for FOOTER_MAGIC.
    for pos in (0..=window.len() - FOOTER_SIZE).rev() {
        if &window[pos..pos + 8] == FOOTER_MAGIC {
            if let Some(f) = PackageFooter::from_bytes(&window[pos..pos + FOOTER_SIZE]) {
                return Some(f);
            }
        }
    }
    None
}

fn split_single_file_mount(target: &str, src: &Path) -> (String, String) {
    let trimmed = target.trim_end_matches('/');
    if let Some(idx) = trimmed.rfind('/') {
        let dir = if idx == 0 {
            "/".to_string()
        } else {
            trimmed[..idx].to_string()
        };
        let fname = trimmed[idx + 1..].to_string();
        if !fname.is_empty() {
            return (dir, fname);
        }
    }
    let fname = src
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();
    ("/".to_string(), fname)
}

fn collect_dir_files(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Bytes>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_dir_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            let data = fs::read(&path)?;
            out.insert(rel, Bytes::from(data));
        }
    }
    Ok(())
}

fn encode_archive(
    manifest_raw: &str,
    modules: &BTreeMap<String, Vec<u8>>,
    mounts: &[PackedMount],
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(ARCHIVE_MAGIC);

    // Manifest
    let mbytes = manifest_raw.as_bytes();
    buf.extend_from_slice(&(mbytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(mbytes);

    // Modules
    buf.extend_from_slice(&(modules.len() as u32).to_le_bytes());
    for (name, data) in modules {
        let nb = name.as_bytes();
        buf.extend_from_slice(&(nb.len() as u32).to_le_bytes());
        buf.extend_from_slice(nb);
        buf.extend_from_slice(&(data.len() as u64).to_le_bytes());
        buf.extend_from_slice(data);
    }

    // Mounts
    buf.extend_from_slice(&(mounts.len() as u32).to_le_bytes());
    for mount in mounts {
        let tb = mount.target.as_bytes();
        buf.extend_from_slice(&(tb.len() as u32).to_le_bytes());
        buf.extend_from_slice(tb);
        buf.push(if mount.readonly { 1 } else { 0 });
        buf.extend_from_slice(&(mount.files.len() as u32).to_le_bytes());
        for (rel, data) in &mount.files {
            let rb = rel.as_bytes();
            buf.extend_from_slice(&(rb.len() as u32).to_le_bytes());
            buf.extend_from_slice(rb);
            buf.extend_from_slice(&(data.len() as u64).to_le_bytes());
            buf.extend_from_slice(data);
        }
    }

    buf
}

fn decode_archive(
    bytes: &[u8],
) -> Result<(String, BTreeMap<String, Vec<u8>>, Vec<PackedMount>)> {
    if bytes.len() < 8 || &bytes[..8] != ARCHIVE_MAGIC {
        bail!("invalid Solid package archive magic");
    }
    let mut cur = 8usize;

    let mlen = read_u64(bytes, &mut cur)? as usize;
    let manifest_raw = String::from_utf8(read_slice(bytes, &mut cur, mlen)?.to_vec())
        .context("solid.toml in archive is not valid UTF-8")?;

    let mod_count = read_u32(bytes, &mut cur)? as usize;
    let mut modules = BTreeMap::new();
    for _ in 0..mod_count {
        let nlen = read_u32(bytes, &mut cur)? as usize;
        let name = String::from_utf8(read_slice(bytes, &mut cur, nlen)?.to_vec())?;
        let dlen = read_u64(bytes, &mut cur)? as usize;
        let data = read_slice(bytes, &mut cur, dlen)?.to_vec();
        modules.insert(name, data);
    }

    let mount_count = read_u32(bytes, &mut cur)? as usize;
    let mut mounts = Vec::with_capacity(mount_count);
    for _ in 0..mount_count {
        let tlen = read_u32(bytes, &mut cur)? as usize;
        let target = String::from_utf8(read_slice(bytes, &mut cur, tlen)?.to_vec())?;
        let readonly = read_slice(bytes, &mut cur, 1)?[0] != 0;
        let fcount = read_u32(bytes, &mut cur)? as usize;
        let mut files = BTreeMap::new();
        for _ in 0..fcount {
            let rlen = read_u32(bytes, &mut cur)? as usize;
            let rel = String::from_utf8(read_slice(bytes, &mut cur, rlen)?.to_vec())?;
            let dlen = read_u64(bytes, &mut cur)? as usize;
            let data = Bytes::copy_from_slice(read_slice(bytes, &mut cur, dlen)?);
            files.insert(rel, data);
        }
        mounts.push(PackedMount {
            target,
            readonly,
            files,
        });
    }

    Ok((manifest_raw, modules, mounts))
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
        bail!("unexpected EOF while decoding Solid package archive");
    }
    let s = &buf[*cur..end];
    *cur = end;
    Ok(s)
}
