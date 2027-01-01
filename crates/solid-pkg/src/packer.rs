use crate::envelope::SolidArtifact;
use crate::manifest::SolidManifest;
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use solid_core::{EmbeddedFs, MountEntry};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

pub const ARCHIVE_MAGIC: &[u8; 8] = b"SOLARC01";
pub const ARCHIVE_MAGIC_V2: &[u8; 8] = b"SOLARC02";
pub const PQ_TRAILER_MAGIC: &[u8; 8] = b"SOLIDPQS";
pub const FOOTER_MAGIC: &[u8; 8] = b"SOLIDPKG";
pub const FOOTER_VERSION: u32 = 1;
pub const FOOTER_SIZE: usize = 128;
pub const SIG_FLAG_ED25519: u32 = 1;
pub const SIG_FLAG_MLDSA65: u32 = 2;
pub const MAX_PQ_SIG_BYTES: usize = 16 * 1024;

/// Hard upper bounds when decoding untrusted Solid package archives (anti-OOM / DoS).
pub const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_ARCHIVE_MODULES: usize = 512;
pub const MAX_ARCHIVE_MOUNTS: usize = 64;
pub const MAX_ARCHIVE_FILES_PER_MOUNT: usize = 16_384;
pub const MAX_ARCHIVE_TOTAL_VFS_FILES: usize = 2_048;
pub const MAX_ARCHIVE_RUNTIMES: usize = 32;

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

/// Decoded tail archive from a packaged Solid executable or portable `.solid` bundle.
#[derive(Debug, Clone)]
pub struct PackedBundle {
    pub manifest: SolidManifest,
    pub manifest_raw: String,
    pub modules: BTreeMap<String, Vec<u8>>,
    pub mounts: Vec<PackedMount>,
    /// Deduplicated language runtime stubs shared across bundled `.solid` modules,
    /// keyed by `<language>@<version>:<sha256>`.
    pub runtimes: BTreeMap<String, Vec<u8>>,
    pub footer: PackageFooter,
    /// Optional NIST FIPS 204 ML-DSA-65 post-quantum signature over `footer.archive_sha256`
    /// under `SOLID_PQ_SIG_CONTEXT` (`PQ-006`).
    pub pq_signature: Option<Vec<u8>>,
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

    /// Returns the entry `.solid` artifact decoded from the bundle (re-attaching any deduplicated runtime stub).
    pub fn entry_artifact(&self) -> Result<SolidArtifact> {
        self.module_artifact(&self.manifest.app.entry)
    }

    /// Returns a named `.solid` artifact decoded from the bundle, automatically re-attaching
    /// its deduplicated language runtime stub from `self.runtimes` if stripped during `solid pkg`.
    pub fn module_artifact(&self, name: &str) -> Result<SolidArtifact> {
        let bytes = self
            .modules
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("module '{}' missing from packed bundle", name))?;
        let mut art = if SolidArtifact::is_solid_envelope(bytes) {
            SolidArtifact::from_bytes(bytes)?
        } else {
            SolidArtifact::build_from_bytes(bytes, &self.manifest.app.name, None, None)?
        };
        if art.runtime_stub_bytes.is_none() {
            if let Some(ref stub_ref) = art.metadata.runtime_stub {
                if let Some(rt_bytes) = self.runtimes.get(&stub_ref.dedupe_key()) {
                    if rt_bytes.len() != stub_ref.size {
                        bail!(
                            "deduplicated runtime stub '{}' size mismatch: expected {}, got {}",
                            stub_ref.dedupe_key(),
                            stub_ref.size,
                            rt_bytes.len()
                        );
                    }
                    let actual_sha = hex::encode(Sha256::digest(rt_bytes));
                    if actual_sha != stub_ref.sha256 {
                        bail!(
                            "deduplicated runtime stub '{}' SHA-256 mismatch: expected {}, got {}",
                            stub_ref.dedupe_key(),
                            stub_ref.sha256,
                            actual_sha
                        );
                    }
                    art.runtime_stub_bytes = Some(rt_bytes.clone());
                }
            }
        }
        Ok(art)
    }

    /// Verifies the bundle's Ed25519 signature against a pinned trusted `expected_key`.
    ///
    /// Fails closed if the bundle is signed (or declares `[signing].public_key`) and
    /// `expected_key` is `None` (self-signed manifest keys are NOT implicitly trusted).
    /// Call [`Self::verify_required`] or [`Self::verify_policy`] with `allow_unsigned = false`
    /// to reject unsigned bundles as well, or [`Self::verify_self_signed`] to explicitly opt into
    /// self-signed verification.
    pub fn verify(&self, expected_key: Option<&VerifyingKey>) -> Result<()> {
        self.verify_policy(expected_key, false, expected_key.is_none())
    }

    /// Strict fail-closed verification requiring a valid strict Ed25519 signature from
    /// `expected_key` (rejects unsigned bundles as well, `SOLID-017` / `PQ-006`).
    pub fn verify_required(&self, expected_key: &VerifyingKey) -> Result<()> {
        self.verify_policy(Some(expected_key), false, false)
    }

    /// Explicitly verifies a self-signed bundle using its embedded `[signing].public_key`.
    pub fn verify_self_signed(&self) -> Result<()> {
        self.verify_policy(None, true, true)
    }

    /// Verifies the bundle's Ed25519 signature with explicit self-signed policy control.
    pub fn verify_with_options(
        &self,
        expected_key: Option<&VerifyingKey>,
        allow_self_signed: bool,
    ) -> Result<()> {
        self.verify_policy(expected_key, allow_self_signed, expected_key.is_none())
    }

    /// Full fail-closed signature verification policy (`SOLID-017` / `PQ-006` / `SOLID-014`).
    ///
    /// When `allow_unsigned` is `false`, unsigned bundles are rejected even if no pinned keys are provided.
    pub fn verify_policy(
        &self,
        expected_key: Option<&VerifyingKey>,
        allow_self_signed: bool,
        allow_unsigned: bool,
    ) -> Result<()> {
        self.verify_policy_with_pq(expected_key, None, allow_self_signed, allow_unsigned)
    }

    /// Full fail-closed signature verification policy checking both Ed25519 and ML-DSA-65 (`SOLID-014`).
    pub fn verify_policy_with_pq(
        &self,
        expected_key: Option<&VerifyingKey>,
        expected_pq_key: Option<&[u8]>,
        allow_self_signed: bool,
        allow_unsigned: bool,
    ) -> Result<()> {
        let unknown_flags = self.footer.sig_flags & !(SIG_FLAG_ED25519 | SIG_FLAG_MLDSA65);
        if unknown_flags != 0 {
            bail!("unsupported bundle signature flags {}", self.footer.sig_flags);
        }
        let has_ed25519 = (self.footer.sig_flags & SIG_FLAG_ED25519) != 0;
        let has_mldsa65 = (self.footer.sig_flags & SIG_FLAG_MLDSA65) != 0;
        let manifest_key = self.manifest.verifying_key()?;
        let manifest_pq_key = self.manifest.pq_verifying_key_bytes()?;
        let has_ed = has_ed25519 || manifest_key.is_some();
        let has_pq = has_mldsa65 || self.pq_signature.is_some() || manifest_pq_key.is_some();

        if let Some(vk) = expected_key {
            if !has_ed25519 {
                bail!("bundle requires Ed25519 signature verification but archive has no Ed25519 signature");
            }
            if let Some(ref mk) = manifest_key {
                if mk.to_bytes() != vk.to_bytes() {
                    bail!("bundle manifest [signing].public_key does not match trusted verifying key");
                }
            }
            let sig = Signature::from_bytes(&self.footer.signature);
            vk.verify_strict(&self.footer.archive_sha256, &sig)
                .context("Ed25519 signature verification failed for packaged executable")?;
        }

        if let Some(pq_pk) = expected_pq_key {
            self.verify_mldsa65(pq_pk)?;
        }

        if expected_key.is_none() && has_ed {
            if expected_pq_key.is_none() || allow_self_signed {
                if !allow_self_signed {
                    bail!(
                        "signed bundle requires a pinned trusted verifying key (self-signed manifest key is not implicitly trusted)"
                    );
                }
                if !has_ed25519 {
                    bail!("bundle declares [signing].public_key but archive has no Ed25519 signature");
                }
                let Some(mk) = manifest_key else {
                    bail!("signed bundle has no trusted verifying key and no [signing].public_key");
                };
                let sig = Signature::from_bytes(&self.footer.signature);
                mk.verify_strict(&self.footer.archive_sha256, &sig)
                    .context("self-signed Ed25519 signature verification failed for packaged executable")?;
            }
        }

        if expected_pq_key.is_none() && has_pq {
            if expected_key.is_none() || allow_self_signed {
                if !allow_self_signed {
                    bail!(
                        "ML-DSA-65 signed bundle requires a pinned trusted PQ verifying key (self-signed manifest key is not implicitly trusted)"
                    );
                }
                self.verify_mldsa65_self_signed()?;
            }
        }

        if !has_ed && !has_pq {
            if expected_key.is_some() || expected_pq_key.is_some() {
                bail!("bundle is unsigned but a trusted key was required");
            }
            if !allow_unsigned {
                bail!("unsigned bundle rejected by strict signature verification policy (allow_unsigned = false)");
            }
        }

        Ok(())
    }

    /// Verifies the bundle's NIST FIPS 204 ML-DSA-65 post-quantum signature over
    /// `footer.archive_sha256` against a pinned trusted `expected_pk` (`PQ-006`).
    pub fn verify_mldsa65(&self, expected_pk: &[u8]) -> Result<()> {
        if (self.footer.sig_flags & SIG_FLAG_MLDSA65) == 0 {
            bail!("bundle requires ML-DSA-65 signature verification but has no PQ signature");
        }
        let Some(ref pq_sig) = self.pq_signature else {
            bail!("bundle sig_flags declares ML-DSA-65 signature but PQ trailer is missing");
        };
        if let Some(manifest_pq_pk) = self.manifest.pq_verifying_key_bytes()? {
            if manifest_pq_pk.as_slice() != expected_pk {
                bail!("bundle manifest [signing].pq_public_key does not match trusted ML-DSA-65 key");
            }
        }
        crate::manifest::verify_mldsa65(expected_pk, &self.footer.archive_sha256, pq_sig)
    }

    /// Explicitly verifies a self-signed ML-DSA-65 bundle signature against its embedded
    /// `[signing].pq_public_key` (`PQ-006`).
    pub fn verify_mldsa65_self_signed(&self) -> Result<()> {
        let Some(pk) = self.manifest.pq_verifying_key_bytes()? else {
            bail!("bundle has no [signing].pq_public_key for self-signed ML-DSA-65 verification");
        };
        self.verify_mldsa65(&pk)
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
    package_bundle_with_pq(manifest_path, output_path, signing_key, None)
}

/// Same as [`package_bundle`], with optional NIST FIPS 204 ML-DSA-65 post-quantum signing
/// (supports pure Ed25519, pure ML-DSA-65, or hybrid Ed25519 + ML-DSA-65 bundles, `PQ-006`).
pub fn package_bundle_with_pq(
    manifest_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
    pq_signing_seed: Option<&[u8; 32]>,
) -> Result<PackageFooter> {
    let (archive_bytes, archive_sha256) =
        build_archive_from_manifest_with_pq(manifest_path.as_ref(), signing_key, pq_signing_seed)?;
    let archive_len = archive_bytes.len() as u64;

    let (mut sig_flags, signature) = if let Some(sk) = signing_key {
        let sig = sk.sign(&archive_sha256);
        (SIG_FLAG_ED25519, sig.to_bytes())
    } else {
        (0u32, [0u8; 64])
    };

    let pq_trailer = if let Some(seed) = pq_signing_seed {
        let pq_sig = crate::manifest::sign_mldsa65(seed, &archive_sha256)?;
        sig_flags |= SIG_FLAG_MLDSA65;
        Some(encode_pq_trailer(&pq_sig))
    } else {
        None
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
    if let Some(trailer) = pq_trailer {
        out.write_all(&trailer)?;
    }
    out.write_all(&footer.to_bytes())?;
    out.flush()?;
    Ok(footer)
}

fn encode_pq_trailer(pq_sig: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + 4 + pq_sig.len());
    buf.extend_from_slice(PQ_TRAILER_MAGIC);
    buf.extend_from_slice(&(pq_sig.len() as u32).to_le_bytes());
    buf.extend_from_slice(pq_sig);
    buf
}

fn decode_pq_trailer(slice: &[u8]) -> Result<Vec<u8>> {
    if slice.len() < 12 || &slice[0..8] != PQ_TRAILER_MAGIC {
        bail!("corrupt ML-DSA-65 bundle signature trailer magic");
    }
    let sig_len = u32::from_le_bytes(slice[8..12].try_into().unwrap()) as usize;
    if sig_len > MAX_PQ_SIG_BYTES || 12 + sig_len != slice.len() {
        bail!(
            "corrupt ML-DSA-65 bundle signature trailer length (declared {sig_len}, available {})",
            slice.len().saturating_sub(12)
        );
    }
    Ok(slice[12..].to_vec())
}

/// Packages a `SolidManifest`, in-memory `.solid` modules, and pre-built in-memory VFS mounts
/// directly into a portable runtime-less `.solid` bundle (`SOLARC02` + `SOLIDPKG` footer)
/// without writing any temporary directories to disk (used by Grexie Pages `--pages`).
pub fn package_bundle_with_mounts(
    manifest: &SolidManifest,
    modules: BTreeMap<String, Vec<u8>>,
    mounts: Vec<PackedMount>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
) -> Result<PackageFooter> {
    let mut manifest = manifest.clone();
    let initial_raw = toml::to_string_pretty(&manifest)?;
    let manifest_raw = ensure_manifest_signing_key(&initial_raw, &mut manifest, signing_key)?;
    let (deduped_modules, runtimes) = deduplicate_module_runtimes(&modules);
    let archive_bytes =
        encode_archive_with_runtimes(&manifest_raw, &deduped_modules, &mounts, &runtimes);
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

    let mut out = File::create(output_path)
        .with_context(|| format!("failed to create output '{}'", output_path.display()))?;
    out.write_all(&archive_bytes)?;
    out.write_all(&footer.to_bytes())?;
    out.flush()?;
    Ok(footer)
}

/// Packages an in-memory `SolidManifest` with prebuilt in-memory modules (plus any remaining
/// disk modules/mounts referenced by the manifest relative to `base_dir`) into a portable,
/// runtime-less `.solid` bundle file.
pub fn package_bundle_in_memory(
    manifest: &SolidManifest,
    base_dir: impl AsRef<Path>,
    mut modules: BTreeMap<String, Vec<u8>>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
) -> Result<PackageFooter> {
    let base_dir = base_dir.as_ref();
    let mut module_names = vec![manifest.app.entry.clone()];
    for m in &manifest.embed.modules {
        if !module_names.contains(m) {
            module_names.push(m.clone());
        }
    }
    for rel in &module_names {
        if !modules.contains_key(rel) {
            let full = resolve_confined_path(base_dir, rel)?;
            let data = fs::read(&full)
                .with_context(|| format!("failed to read module '{}'", full.display()))?;
            modules.insert(rel.clone(), data);
        }
    }

    let mut mounts = Vec::new();
    for m in &manifest.embed.mounts {
        let src = resolve_confined_path(base_dir, &m.source)?;
        let meta = fs::symlink_metadata(&src)
            .with_context(|| format!("embedded mount source '{}' does not exist", src.display()))?;
        if meta.file_type().is_symlink() {
            bail!("symlinks are forbidden in embedded mount sources: '{}'", src.display());
        }
        let mut files = BTreeMap::new();
        if meta.is_dir() {
            collect_dir_files(&src, &src, &mut files)?;
        } else if meta.is_file() {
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
                "embedded mount source '{}' is neither a regular file nor directory",
                src.display()
            );
        }
        mounts.push(PackedMount {
            target: m.target.clone(),
            readonly: m.readonly,
            files,
        });
    }

    let mut manifest = manifest.clone();
    let initial_raw = toml::to_string_pretty(&manifest)?;
    let manifest_raw = ensure_manifest_signing_key(&initial_raw, &mut manifest, signing_key)?;
    let (deduped_modules, runtimes) = deduplicate_module_runtimes(&modules);
    let archive_bytes = encode_archive_with_runtimes(&manifest_raw, &deduped_modules, &mounts, &runtimes);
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

    let entry_meta = fs::symlink_metadata(entry_path)
        .with_context(|| format!("failed to stat entry '{}'", entry_path.display()))?;
    if entry_meta.file_type().is_symlink() {
        bail!(
            "symlinks are forbidden for bundle entry '{}'",
            entry_path.display()
        );
    }
    let mut modules = BTreeMap::<String, Vec<u8>>::new();
    let entry_bytes = fs::read(entry_path)
        .with_context(|| format!("failed to read entry '{}'", entry_path.display()))?;
    modules.insert(entry_name.clone(), entry_bytes);

    let mut embed_mod_names = Vec::new();
    for p in additional_paths {
        let p = p.as_ref();
        let meta = fs::symlink_metadata(p)
            .with_context(|| format!("failed to stat module '{}'", p.display()))?;
        if meta.file_type().is_symlink() {
            bail!("symlinks are forbidden for bundle module '{}'", p.display());
        }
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
        let meta = fs::symlink_metadata(src)
            .with_context(|| format!("mount source '{}' does not exist", src.display()))?;
        if meta.file_type().is_symlink() {
            bail!(
                "symlinks are forbidden in bundle mount source '{}'",
                src.display()
            );
        }
        let mut files = BTreeMap::new();
        if meta.is_dir() {
            collect_dir_files(src, src, &mut files)?;
            mounts.push(PackedMount {
                target: target.clone(),
                readonly: *readonly,
                files,
            });
        } else if meta.is_file() {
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
            bail!(
                "mount source '{}' is neither a regular file nor directory",
                src.display()
            );
        }
        manifest_mounts.push(crate::manifest::EmbedMount {
            source: src.to_string_lossy().into_owned(),
            target: target.clone(),
            readonly: *readonly,
        });
    }

    let signing = signing_key.map(|sk| crate::manifest::SigningSection {
        public_key: Some(crate::manifest::format_ed25519_public_key(&sk.verifying_key())),
        pq_public_key: None,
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
        storage: None,
        build_meta: None,
    };
    let manifest_raw = toml::to_string_pretty(&manifest)?;

    let (deduped_modules, runtimes) = deduplicate_module_runtimes(&modules);
    let archive_bytes = encode_archive_with_runtimes(&manifest_raw, &deduped_modules, &mounts, &runtimes);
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

/// Returns true if `bytes` is a portable runtime-less `.solid` bundle (`SOLARC01`/`SOLARC02` + footer).
pub fn is_solid_bundle(bytes: &[u8]) -> bool {
    bytes.len() >= 8 + FOOTER_SIZE
        && (&bytes[..8] == ARCHIVE_MAGIC || &bytes[..8] == ARCHIVE_MAGIC_V2)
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
    let archive_len = usize::try_from(footer.archive_len)
        .map_err(|_| anyhow::anyhow!("Solid bundle archive length exceeds usize::MAX"))?;
    if archive_len > MAX_ARCHIVE_BYTES {
        bail!(
            "Solid bundle archive length {} exceeds maximum {} bytes",
            footer.archive_len,
            MAX_ARCHIVE_BYTES
        );
    }
    let start = usize::try_from(footer.archive_offset)
        .map_err(|_| anyhow::anyhow!("Solid bundle archive offset exceeds usize::MAX"))?;
    let footer_start = bytes.len() - FOOTER_SIZE;
    let end = start
        .checked_add(archive_len)
        .ok_or_else(|| anyhow::anyhow!("corrupt Solid bundle footer: offset overflow"))?;
    if start != 0 || end > footer_start {
        bail!("corrupt Solid bundle footer: archive bounds are not contiguous with footer");
    }
    let pq_signature = if (footer.sig_flags & SIG_FLAG_MLDSA65) != 0 {
        Some(decode_pq_trailer(&bytes[end..footer_start])?)
    } else {
        if end != footer_start {
            bail!("corrupt Solid bundle footer: archive bounds are not contiguous with footer");
        }
        None
    };
    let archive_bytes = &bytes[start..end];
    let actual_sha: [u8; 32] = Sha256::digest(archive_bytes).into();
    if actual_sha != footer.archive_sha256 {
        bail!("Solid bundle SHA-256 integrity check failed");
    }
    let (manifest_raw, modules, mounts, runtimes) = decode_archive(archive_bytes)?;
    let manifest = SolidManifest::from_toml_str(&manifest_raw)?;
    Ok(Some(PackedBundle {
        manifest,
        manifest_raw,
        modules,
        mounts,
        runtimes,
        footer,
        pq_signature,
    }))
}

fn ensure_manifest_signing_key(
    manifest_raw: &str,
    manifest: &mut SolidManifest,
    signing_key: Option<&SigningKey>,
) -> Result<String> {
    ensure_manifest_signing_keys(manifest_raw, manifest, signing_key, None)
}

fn ensure_manifest_signing_keys(
    manifest_raw: &str,
    manifest: &mut SolidManifest,
    signing_key: Option<&SigningKey>,
    pq_signing_seed: Option<&[u8; 32]>,
) -> Result<String> {
    let mut modified = false;
    if let Some(sk) = signing_key {
        let derived_vk = sk.verifying_key();
        if let Some(existing_vk) = manifest.verifying_key()? {
            if existing_vk.to_bytes() != derived_vk.to_bytes() {
                bail!(
                    "manifest [signing].public_key does not match the provided --sign-key (expected {})",
                    crate::manifest::format_ed25519_public_key(&derived_vk)
                );
            }
        } else {
            let entry = manifest.signing.get_or_insert_with(Default::default);
            entry.public_key = Some(crate::manifest::format_ed25519_public_key(&derived_vk));
            modified = true;
        }
    }
    if let Some(seed) = pq_signing_seed {
        let derived_pq_pk = crate::manifest::derive_mldsa65_public_key(seed);
        if let Some(existing_pq_pk) = manifest.pq_verifying_key_bytes()? {
            if existing_pq_pk != derived_pq_pk {
                bail!("manifest [signing].pq_public_key does not match the provided ML-DSA-65 signing seed");
            }
        } else {
            let entry = manifest.signing.get_or_insert_with(Default::default);
            entry.pq_public_key = Some(crate::manifest::format_mldsa65_public_key(&derived_pq_pk));
            modified = true;
        }
    }
    if modified {
        Ok(toml::to_string_pretty(manifest)?)
    } else {
        Ok(manifest_raw.to_string())
    }
}

fn metering_for_manifest(manifest: &SolidManifest) -> solid_core::MeteringConfig {
    let epoch_ms = manifest
        .metering
        .epoch_interval_ms
        .or_else(|| manifest.metering.timeout_ms.map(|_| 10))
        .unwrap_or(10);
    solid_core::MeteringConfig {
        fuel: Some(manifest.metering.fuel_default.unwrap_or(10_000_000)),
        epoch_interval: Some(std::time::Duration::from_millis(epoch_ms)),
        max_memory_bytes: manifest.metering.max_memory_bytes,
    }
}

/// Ahead-of-time compiles every `.solid` component in `modules` into native machine code
/// (`.cwasm`) for `(target_triple, target_label)` matching `manifest.metering`.
fn precompile_modules_for_target(
    manifest: &SolidManifest,
    modules: &mut BTreeMap<String, Vec<u8>>,
    target_triple: &str,
    target_label: &str,
    signing_key: Option<&SigningKey>,
) -> Result<usize> {
    let metering = metering_for_manifest(manifest);
    let mut compiled_count = 0usize;
    for (name, bytes) in modules.iter_mut() {
        let art = if SolidArtifact::is_solid_envelope(bytes) {
            SolidArtifact::from_bytes(bytes)?
        } else {
            SolidArtifact::build_from_bytes(bytes, name, None, None)?
        };
        let cwasm = solid_core::SolidEngine::precompile_component_for_target(
            metering.clone(),
            target_triple,
            &art.component_bytes,
        )
        .with_context(|| {
            format!(
                "failed to AOT-compile module '{name}' to native machine code for {target_triple}"
            )
        })?;
        let updated = art.with_precompiled_target(target_label, cwasm, signing_key)?;
        *bytes = updated.to_bytes()?;
        compiled_count += 1;
    }
    Ok(compiled_count)
}

fn build_archive_from_manifest_with_pq_and_target(
    manifest_path: &Path,
    signing_key: Option<&SigningKey>,
    pq_signing_seed: Option<&[u8; 32]>,
    native_target: Option<(&str, &str)>,
) -> Result<(Vec<u8>, [u8; 32])> {
    let base_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let initial_raw = fs::read_to_string(manifest_path)
        .with_context(|| format!("failed to read {}", manifest_path.display()))?;
    let mut manifest = SolidManifest::from_toml_str(&initial_raw)?;
    let manifest_raw =
        ensure_manifest_signing_keys(&initial_raw, &mut manifest, signing_key, pq_signing_seed)?;

    // Collect entry module + embed.modules.
    let mut modules = BTreeMap::<String, Vec<u8>>::new();
    let mut module_names = vec![manifest.app.entry.clone()];
    for m in &manifest.embed.modules {
        if !module_names.contains(m) {
            module_names.push(m.clone());
        }
    }
    for rel in &module_names {
        let full = resolve_confined_path(base_dir, rel)?;
        let data = fs::read(&full)
            .with_context(|| format!("failed to read module '{}'", full.display()))?;
        modules.insert(rel.clone(), data);
    }

    if let Some((triple, label)) = native_target {
        precompile_modules_for_target(&manifest, &mut modules, triple, label, signing_key)?;
    }

    // Collect embedded static asset mounts (one or more VFS backends).
    let mut mounts = Vec::new();
    for m in &manifest.embed.mounts {
        let src = resolve_confined_path(base_dir, &m.source)?;
        let meta = fs::symlink_metadata(&src)
            .with_context(|| format!("embedded mount source '{}' does not exist", src.display()))?;
        if meta.file_type().is_symlink() {
            bail!("symlinks are forbidden in embedded mount sources: '{}'", src.display());
        }
        let mut files = BTreeMap::new();
        if meta.is_dir() {
            collect_dir_files(&src, &src, &mut files)?;
        } else if meta.is_file() {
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
                "embedded mount source '{}' is neither a regular file nor directory",
                src.display()
            );
        }
        mounts.push(PackedMount {
            target: m.target.clone(),
            readonly: m.readonly,
            files,
        });
    }

    let (deduped_modules, runtimes) = deduplicate_module_runtimes(&modules);
    let archive_bytes = encode_archive_with_runtimes(&manifest_raw, &deduped_modules, &mounts, &runtimes);
    let archive_sha256: [u8; 32] = Sha256::digest(&archive_bytes).into();
    Ok((archive_bytes, archive_sha256))
}

fn build_archive_from_manifest_with_pq(
    manifest_path: &Path,
    signing_key: Option<&SigningKey>,
    pq_signing_seed: Option<&[u8; 32]>,
) -> Result<(Vec<u8>, [u8; 32])> {
    build_archive_from_manifest_with_pq_and_target(manifest_path, signing_key, pq_signing_seed, None)
}

/// Packages a `solid.toml` manifest, all referenced `.solid` modules, and embedded static files
/// onto a prebuilt `solid` runtime stub binary using the stub + trailer pattern (no `rustc` needed).
pub fn package_executable(
    manifest_path: impl AsRef<Path>,
    stub_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
) -> Result<PackageFooter> {
    package_executable_with_pq(manifest_path, stub_path, output_path, signing_key, None)
}

/// Packages a `solid.toml` manifest into a native executable, ahead-of-time compiling all embedded
/// `.solid` components into target native CPU machine code (`.cwasm`) for `(target_triple, target_label)`
/// alongside any embedded VFS mounts.
pub fn package_executable_for_target(
    manifest_path: impl AsRef<Path>,
    stub_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
    native_target: Option<(&str, &str)>,
) -> Result<PackageFooter> {
    package_executable_with_pq_and_target(
        manifest_path,
        stub_path,
        output_path,
        signing_key,
        None,
        native_target,
    )
}

/// Same as [`package_executable`], with optional NIST FIPS 204 ML-DSA-65 post-quantum signing (`PQ-006`).
pub fn package_executable_with_pq(
    manifest_path: impl AsRef<Path>,
    stub_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
    pq_signing_seed: Option<&[u8; 32]>,
) -> Result<PackageFooter> {
    package_executable_with_pq_and_target(
        manifest_path,
        stub_path,
        output_path,
        signing_key,
        pq_signing_seed,
        None,
    )
}

fn package_executable_with_pq_and_target(
    manifest_path: impl AsRef<Path>,
    stub_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
    pq_signing_seed: Option<&[u8; 32]>,
    native_target: Option<(&str, &str)>,
) -> Result<PackageFooter> {
    let (archive_bytes, archive_sha256) = build_archive_from_manifest_with_pq_and_target(
        manifest_path.as_ref(),
        signing_key,
        pq_signing_seed,
        native_target,
    )?;

    // Read stub binary (stripping any existing trailer if stub was itself packaged).
    let raw_stub = fs::read(stub_path.as_ref())
        .with_context(|| format!("failed to read stub binary '{}'", stub_path.as_ref().display()))?;
    let stub_len = strip_existing_trailer_len(&raw_stub);
    let stub_bytes = &raw_stub[..stub_len];

    let archive_offset = stub_bytes.len() as u64;
    let archive_len = archive_bytes.len() as u64;

    let (mut sig_flags, signature) = if let Some(sk) = signing_key {
        let sig = sk.sign(&archive_sha256);
        (SIG_FLAG_ED25519, sig.to_bytes())
    } else {
        (0u32, [0u8; 64])
    };

    let pq_trailer = if let Some(seed) = pq_signing_seed {
        let pq_sig = crate::manifest::sign_mldsa65(seed, &archive_sha256)?;
        sig_flags |= SIG_FLAG_MLDSA65;
        Some(encode_pq_trailer(&pq_sig))
    } else {
        None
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
    if let Some(trailer) = pq_trailer {
        out.write_all(&trailer)?;
    }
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

/// Packages an existing `.solid` file (either a portable `.solid` bundle such as a Grexie Pages
/// bundle, or a single `.solid` component artifact) directly onto a target runtime stub into a
/// self-booting executable, preserving embedded mounts/modules and signing with `signing_key`.
pub fn package_executable_from_solid(
    solid_path: impl AsRef<Path>,
    stub_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
) -> Result<PackageFooter> {
    package_executable_from_solid_for_target(solid_path, stub_path, output_path, signing_key, None)
}

/// Same as [`package_executable_from_solid`], ahead-of-time compiling every `.solid` module into
/// target-specific native CPU machine code (`.cwasm`) for `(target_triple, target_label)`
/// alongside all embedded VFS mounts.
pub fn package_executable_from_solid_for_target(
    solid_path: impl AsRef<Path>,
    stub_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
    native_target: Option<(&str, &str)>,
) -> Result<PackageFooter> {
    let solid_path = solid_path.as_ref();
    let raw = fs::read(solid_path)
        .with_context(|| format!("failed to read '{}'", solid_path.display()))?;

    let (mut manifest, mut modules, mounts) = if is_solid_bundle(&raw) {
        let bundle = load_solid_bundle_bytes(&raw)?
            .ok_or_else(|| anyhow::anyhow!("invalid .solid bundle '{}'", solid_path.display()))?;
        let mut mods = BTreeMap::new();
        for name in bundle.modules.keys() {
            let art = bundle.module_artifact(name)?;
            mods.insert(name.clone(), art.to_bytes()?);
        }
        (bundle.manifest, mods, bundle.mounts)
    } else if SolidArtifact::is_solid_envelope(&raw) {
        let art = SolidArtifact::from_bytes(&raw)?;
        let entry_name = "app.solid".to_string();
        let manifest = SolidManifest {
            app: crate::manifest::AppSection {
                name: art.metadata.name.clone(),
                entry: entry_name.clone(),
                mode: crate::manifest::AppMode::Auto,
                http_bind: Some("0.0.0.0:8080".to_string()),
            },
            metering: crate::manifest::MeteringSection {
                fuel_default: Some(10_000_000),
                epoch_interval_ms: Some(10),
                timeout_ms: Some(2_000),
                max_memory_bytes: Some(33_554_432),
            },
            embed: Default::default(),
            signing: None,
            playground: None,
            storage: None,
            build_meta: None,
        };
        let mut mods = BTreeMap::new();
        mods.insert(entry_name, raw);
        (manifest, mods, Vec::new())
    } else {
        bail!(
            "'{}' is neither a valid .solid artifact nor a .solid bundle",
            solid_path.display()
        );
    };

    if let Some((triple, label)) = native_target {
        precompile_modules_for_target(&manifest, &mut modules, triple, label, signing_key)?;
    }

    let initial_raw = toml::to_string_pretty(&manifest)?;
    let manifest_raw = ensure_manifest_signing_key(&initial_raw, &mut manifest, signing_key)?;
    let (deduped_modules, runtimes) = deduplicate_module_runtimes(&modules);
    let archive_bytes =
        encode_archive_with_runtimes(&manifest_raw, &deduped_modules, &mounts, &runtimes);
    let archive_sha256: [u8; 32] = Sha256::digest(&archive_bytes).into();

    let raw_stub = fs::read(stub_path.as_ref())
        .with_context(|| format!("failed to read stub binary '{}'", stub_path.as_ref().display()))?;
    let stub_len = strip_existing_trailer_len(&raw_stub);
    let stub_bytes = &raw_stub[..stub_len];

    let archive_offset = stub_bytes.len() as u64;
    let archive_len = archive_bytes.len() as u64;
    let (sig_flags, signature) = if let Some(sk) = signing_key {
        let sig = sk.sign(&archive_sha256);
        (SIG_FLAG_ED25519, sig.to_bytes())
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

    // Fast path 1: footer is at the exact end of file (ELF, PE, portable bundle, or legacy stub).
    file.seek(SeekFrom::End(-(FOOTER_SIZE as i64)))?;
    let mut tail = [0u8; FOOTER_SIZE];
    file.read_exact(&mut tail)?;

    let region_and_footer: Option<(u64, PackageFooter, u64)> =
        if let Some(f) = PackageFooter::from_bytes(&tail) {
            Some((0, f, file_len - FOOTER_SIZE as u64))
        } else if let Some((sect_off, sect_len)) =
            crate::platform_plugin::find_macho_solid_pkg_section(&mut file, file_len)?
        {
            // Fast path 2: Mach-O 64-bit `__SOLID,__pkg` section (ad-hoc / Developer ID code-signed Darwin executable).
            if sect_len >= FOOTER_SIZE as u64 {
                file.seek(SeekFrom::Start(sect_off + sect_len - FOOTER_SIZE as u64))?;
                file.read_exact(&mut tail)?;
                PackageFooter::from_bytes(&tail)
                    .map(|f| (sect_off, f, sect_len - FOOTER_SIZE as u64))
            } else {
                None
            }
        } else {
            // Fallback: scan up to the last 256 KiB in case a platform code-signing tool
            // appended a signature blob after our footer.
            let scan_len = file_len.min(256 * 1024) as usize;
            let window_start = file_len - scan_len as u64;
            file.seek(SeekFrom::End(-(scan_len as i64)))?;
            let mut window = vec![0u8; scan_len];
            file.read_exact(&mut window)?;
            find_footer_in_window(&window)
                .map(|(f, rel_pos)| (0, f, window_start + rel_pos as u64))
        };

    let Some((base_offset, mut footer, footer_offset)) = region_and_footer else {
        return Ok(None);
    };

    let archive_len = usize::try_from(footer.archive_len)
        .map_err(|_| anyhow::anyhow!("Solid package archive length exceeds usize::MAX"))?;
    if archive_len > MAX_ARCHIVE_BYTES {
        bail!(
            "Solid package archive length {} exceeds maximum {} bytes",
            footer.archive_len,
            MAX_ARCHIVE_BYTES
        );
    }
    let archive_end = footer
        .archive_offset
        .checked_add(footer.archive_len)
        .ok_or_else(|| anyhow::anyhow!("corrupt Solid package footer: offset overflow"))?;
    if archive_end > footer_offset {
        bail!("corrupt Solid package footer: archive bounds are not contiguous with footer");
    }

    file.seek(SeekFrom::Start(base_offset + footer.archive_offset))?;
    let mut archive_bytes = vec![0u8; archive_len];
    file.read_exact(&mut archive_bytes)?;

    let pq_signature = if (footer.sig_flags & SIG_FLAG_MLDSA65) != 0 {
        let trailer_len = usize::try_from(footer_offset - archive_end)
            .map_err(|_| anyhow::anyhow!("PQ trailer length overflow"))?;
        if trailer_len > 12 + MAX_PQ_SIG_BYTES {
            bail!("ML-DSA-65 bundle trailer exceeds maximum size");
        }
        let mut trailer = vec![0u8; trailer_len];
        file.read_exact(&mut trailer)?;
        Some(decode_pq_trailer(&trailer)?)
    } else {
        if archive_end != footer_offset {
            bail!("corrupt Solid package footer: archive bounds are not contiguous with footer");
        }
        None
    };

    let actual_sha: [u8; 32] = Sha256::digest(&archive_bytes).into();
    if actual_sha != footer.archive_sha256 {
        bail!("Solid package archive SHA-256 integrity check failed");
    }

    // Preserve >0 archive_offset for Mach-O section-embedded executables so callers can distinguish
    // packaged executables from portable `.solid` bundles (`archive_offset == 0`).
    if base_offset > 0 && footer.archive_offset == 0 {
        footer.archive_offset = base_offset;
    }

    let (manifest_raw, modules, mounts, runtimes) = decode_archive(&archive_bytes)?;
    let manifest = SolidManifest::from_toml_str(&manifest_raw)?;

    Ok(Some(PackedBundle {
        manifest,
        manifest_raw,
        modules,
        mounts,
        runtimes,
        footer,
        pq_signature,
    }))
}

/// Decoded application inputs ready for capability analysis, AOT compilation, and native linking.
#[derive(Debug, Clone)]
pub struct PreparedPackageInputs {
    pub manifest: SolidManifest,
    pub modules: BTreeMap<String, Vec<u8>>,
    pub mounts: Vec<PackedMount>,
    pub analysis: crate::capabilities::CapabilityAnalysis,
}

/// Loads a `.solid` artifact, portable `.solid` bundle, or `solid.toml` manifest with ALL
/// embedded modules & VFS mounts and analyzes EVERY component's WIT imports/exports + manifest
/// capabilities. Fails closed if any component imports an unsupported WIT interface.
pub fn prepare_package_inputs(input_path: impl AsRef<Path>) -> Result<PreparedPackageInputs> {
    let input_path = input_path.as_ref();
    let is_toml = input_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("toml"))
        .unwrap_or(false);

    let (manifest, modules, mounts) = if !is_toml {
        let raw = fs::read(input_path)
            .with_context(|| format!("failed to read '{}'", input_path.display()))?;
        if is_solid_bundle(&raw) {
            let bundle = load_solid_bundle_bytes(&raw)?
                .ok_or_else(|| anyhow::anyhow!("invalid .solid bundle '{}'", input_path.display()))?;
            let mut mods = BTreeMap::new();
            for name in bundle.modules.keys() {
                let art = bundle.module_artifact(name)?;
                mods.insert(name.clone(), art.to_bytes()?);
            }
            (bundle.manifest, mods, bundle.mounts)
        } else if SolidArtifact::is_solid_envelope(&raw) {
            let art = SolidArtifact::from_bytes(&raw)?;
            let entry_name = "app.solid".to_string();
            let manifest = SolidManifest {
                app: crate::manifest::AppSection {
                    name: art.metadata.name.clone(),
                    entry: entry_name.clone(),
                    mode: crate::manifest::AppMode::Auto,
                    http_bind: Some("0.0.0.0:8080".to_string()),
                },
                metering: crate::manifest::MeteringSection {
                    fuel_default: Some(10_000_000),
                    epoch_interval_ms: Some(10),
                    timeout_ms: Some(2_000),
                    max_memory_bytes: Some(33_554_432),
                },
                embed: Default::default(),
                signing: None,
                playground: None,
                storage: None,
                build_meta: None,
            };
            let mut mods = BTreeMap::new();
            mods.insert(entry_name, raw);
            (manifest, mods, Vec::new())
        } else {
            bail!(
                "'{}' is neither a valid .solid artifact, .solid bundle, nor solid.toml manifest",
                input_path.display()
            );
        }
    } else {
        let base_dir = input_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let initial_raw = fs::read_to_string(input_path)
            .with_context(|| format!("failed to read {}", input_path.display()))?;
        let manifest = SolidManifest::from_toml_str(&initial_raw)?;

        let mut modules = BTreeMap::<String, Vec<u8>>::new();
        let mut module_names = vec![manifest.app.entry.clone()];
        for m in &manifest.embed.modules {
            if !module_names.contains(m) {
                module_names.push(m.clone());
            }
        }
        for rel in &module_names {
            let full = resolve_confined_path(base_dir, rel)?;
            let data = fs::read(&full)
                .with_context(|| format!("failed to read module '{}'", full.display()))?;
            modules.insert(rel.clone(), data);
        }

        let mut mounts = Vec::new();
        for m in &manifest.embed.mounts {
            let src = resolve_confined_path(base_dir, &m.source)?;
            let meta = fs::symlink_metadata(&src)
                .with_context(|| format!("embedded mount source '{}' does not exist", src.display()))?;
            if meta.file_type().is_symlink() {
                bail!("symlinks are forbidden in embedded mount sources: '{}'", src.display());
            }
            let mut files = BTreeMap::new();
            if meta.is_dir() {
                collect_dir_files(&src, &src, &mut files)?;
            } else if meta.is_file() {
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
                    "embedded mount source '{}' is neither a regular file nor directory",
                    src.display()
                );
            }
            mounts.push(PackedMount {
                target: m.target.clone(),
                readonly: m.readonly,
                files,
            });
        }
        (manifest, modules, mounts)
    };

    let analysis = crate::capabilities::analyze_package_capabilities(&manifest, &modules)?;
    analysis.ensure_supported()?;

    Ok(PreparedPackageInputs {
        manifest,
        modules,
        mounts,
        analysis,
    })
}

/// Packages a prepared application offline into a native executable by:
/// 1. Ahead-of-time compiling EVERY module to `.cwasm` for `target` (never falling back to JIT),
/// 2. Embedding `[build_meta]` (target triple, AOT status, runtime version/hash, tier, capabilities),
/// 3. Synthesizing `solid_app_glue.o` in pure Rust and invoking `lld` offline to link ONLY
///    the selected verified capability pieces from `plugin`,
/// 4. Atomically installing the resulting executable (zero partial output on error).
#[allow(clippy::too_many_arguments)]
pub fn package_native_composed(
    mut prepared: PreparedPackageInputs,
    plugin: &crate::platform_plugin::VerifiedPlatformPlugin,
    target: crate::platform_plugin::NativeTarget,
    selected_caps: &std::collections::BTreeSet<crate::capabilities::Capability>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
    pq_signing_seed: Option<&[u8; 32]>,
) -> Result<(PackageFooter, Vec<String>)> {
    let (wt_triple, wt_label) = target.wasmtime_target();
    let ordered_caps = crate::capabilities::topological_order(selected_caps);
    let tier = crate::capabilities::tier_name(selected_caps);

    precompile_modules_for_target(
        &prepared.manifest,
        &mut prepared.modules,
        wt_triple,
        wt_label,
        signing_key,
    )?;

    let pm = plugin.manifest();
    prepared.manifest.build_meta = Some(crate::manifest::PackageBuildMeta {
        target_triple: Some(pm.target_triple.clone()),
        platform: Some(target.label().to_string()),
        packaging_mode: Some("native-aot-embedded-runtime".to_string()),
        aot_status: Some("precompiled-cwasm".to_string()),
        runtime_version: Some(pm.runtime_version.clone()),
        runtime_hash: Some(pm.runtime_hash.clone()),
        tier: Some(tier),
        capabilities: ordered_caps.iter().map(|c| c.slug().to_string()).collect(),
    });

    let initial_raw = toml::to_string_pretty(&prepared.manifest)?;
    let manifest_raw = ensure_manifest_signing_keys(
        &initial_raw,
        &mut prepared.manifest,
        signing_key,
        pq_signing_seed,
    )?;
    let (deduped_modules, runtimes) = deduplicate_module_runtimes(&prepared.modules);
    let archive_bytes = encode_archive_with_runtimes(
        &manifest_raw,
        &deduped_modules,
        &prepared.mounts,
        &runtimes,
    );
    let archive_sha256: [u8; 32] = Sha256::digest(&archive_bytes).into();

    let (mut sig_flags, signature) = if let Some(sk) = signing_key {
        let sig = sk.sign(&archive_sha256);
        (SIG_FLAG_ED25519, sig.to_bytes())
    } else {
        (0u32, [0u8; 64])
    };

    let pq_trailer = if let Some(seed) = pq_signing_seed {
        let pq_sig = crate::manifest::sign_mldsa65(seed, &archive_sha256)?;
        sig_flags |= SIG_FLAG_MLDSA65;
        Some(encode_pq_trailer(&pq_sig))
    } else {
        None
    };

    crate::platform_plugin::link_composed_executable(
        plugin,
        target,
        selected_caps,
        &archive_bytes,
        &archive_sha256,
        pq_trailer.as_deref(),
        sig_flags,
        signature,
        output_path.as_ref(),
    )
}

/// Packages a prepared application offline onto a user-supplied `--stub <local-path>` binary
/// after verifying the stub's target format/architecture and supported capabilities.
#[allow(clippy::too_many_arguments)]
pub fn package_native_with_stub(
    mut prepared: PreparedPackageInputs,
    stub_path: impl AsRef<Path>,
    target: crate::platform_plugin::NativeTarget,
    stub_caps: &std::collections::BTreeSet<crate::capabilities::Capability>,
    output_path: impl AsRef<Path>,
    signing_key: Option<&SigningKey>,
    pq_signing_seed: Option<&[u8; 32]>,
) -> Result<PackageFooter> {
    let stub_path = stub_path.as_ref();
    let (wt_triple, wt_label) = target.wasmtime_target();
    let ordered_caps = crate::capabilities::topological_order(stub_caps);
    let tier = crate::capabilities::tier_name(stub_caps);

    precompile_modules_for_target(
        &prepared.manifest,
        &mut prepared.modules,
        wt_triple,
        wt_label,
        signing_key,
    )?;

    let raw_stub = fs::read(stub_path)
        .with_context(|| format!("failed to read --stub '{}'", stub_path.display()))?;
    let stub_len = strip_existing_trailer_len(&raw_stub);
    let stub_bytes = &raw_stub[..stub_len];
    let stub_hash = hex::encode(Sha256::digest(stub_bytes));

    prepared.manifest.build_meta = Some(crate::manifest::PackageBuildMeta {
        target_triple: Some(target.rust_target_triple().to_string()),
        platform: Some(target.label().to_string()),
        packaging_mode: Some("native-aot-stub-override".to_string()),
        aot_status: Some("precompiled-cwasm".to_string()),
        runtime_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        runtime_hash: Some(stub_hash),
        tier: Some(tier),
        capabilities: ordered_caps.iter().map(|c| c.slug().to_string()).collect(),
    });

    let initial_raw = toml::to_string_pretty(&prepared.manifest)?;
    let manifest_raw = ensure_manifest_signing_keys(
        &initial_raw,
        &mut prepared.manifest,
        signing_key,
        pq_signing_seed,
    )?;
    let (deduped_modules, runtimes) = deduplicate_module_runtimes(&prepared.modules);
    let archive_bytes = encode_archive_with_runtimes(
        &manifest_raw,
        &deduped_modules,
        &prepared.mounts,
        &runtimes,
    );
    let archive_sha256: [u8; 32] = Sha256::digest(&archive_bytes).into();

    let (mut sig_flags, signature) = if let Some(sk) = signing_key {
        let sig = sk.sign(&archive_sha256);
        (SIG_FLAG_ED25519, sig.to_bytes())
    } else {
        (0u32, [0u8; 64])
    };
    let pq_trailer = if let Some(seed) = pq_signing_seed {
        let pq_sig = crate::manifest::sign_mldsa65(seed, &archive_sha256)?;
        sig_flags |= SIG_FLAG_MLDSA65;
        Some(encode_pq_trailer(&pq_sig))
    } else {
        None
    };

    let footer = PackageFooter {
        version: FOOTER_VERSION,
        archive_offset: stub_bytes.len() as u64,
        archive_len: archive_bytes.len() as u64,
        archive_sha256,
        sig_flags,
        signature,
    };

    let output_path = output_path.as_ref();
    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd)
        .map_err(|e| anyhow::anyhow!("OS CSPRNG unavailable: {e}"))?;
    let staged = parent.join(format!(
        ".solid-stub-tmp-{}-{}",
        std::process::id(),
        hex::encode(rnd)
    ));
    let write_res = (|| -> Result<()> {
        let mut out = File::create(&staged)?;
        out.write_all(stub_bytes)?;
        out.write_all(&archive_bytes)?;
        if let Some(ref pqt) = pq_trailer {
            out.write_all(pqt)?;
        }
        out.write_all(&footer.to_bytes())?;
        out.flush()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&staged);
        return Err(e);
    }
    let install_res =
        crate::platform_plugin::atomic_install_executable(&staged, output_path, !target.is_windows());
    let _ = fs::remove_file(&staged);
    install_res?;
    Ok(footer)
}

fn strip_existing_trailer_len(raw: &[u8]) -> usize {
    if raw.len() >= FOOTER_SIZE {
        if let Some(f) = PackageFooter::from_bytes(&raw[raw.len() - FOOTER_SIZE..]) {
            if let Ok(off) = usize::try_from(f.archive_offset) {
                if off < raw.len() {
                    return off;
                }
            }
        }
    }
    raw.len()
}

fn find_footer_in_window(window: &[u8]) -> Option<(PackageFooter, usize)> {
    if window.len() < FOOTER_SIZE {
        return None;
    }
    // Search backwards for FOOTER_MAGIC.
    for pos in (0..=window.len() - FOOTER_SIZE).rev() {
        if &window[pos..pos + 8] == FOOTER_MAGIC {
            if let Some(f) = PackageFooter::from_bytes(&window[pos..pos + FOOTER_SIZE]) {
                return Some((f, pos));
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

/// Resolves `rel` strictly inside `base_dir`, rejecting absolute paths, `..` traversal,
/// and any symlink along the path.
pub fn resolve_confined_path(base_dir: &Path, rel: &str) -> Result<PathBuf> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        bail!("absolute path '{}' is forbidden in manifest/loader", rel);
    }
    let mut cleaned = PathBuf::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => cleaned.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("path traversal '{}' escapes base directory", rel);
            }
        }
    }
    let base_canon = fs::canonicalize(base_dir)
        .with_context(|| format!("failed to canonicalize base dir '{}'", base_dir.display()))?;
    let mut cur = base_dir.to_path_buf();
    for comp in cleaned.components() {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur)
            .with_context(|| format!("path '{}' does not exist", cur.display()))?;
        if meta.file_type().is_symlink() {
            bail!("symlinks are forbidden in manifest/loader paths: '{}'", cur.display());
        }
    }
    let full = base_dir.join(&cleaned);
    let full_canon = fs::canonicalize(&full)
        .with_context(|| format!("failed to canonicalize '{}'", full.display()))?;
    if !full_canon.starts_with(&base_canon) {
        bail!(
            "resolved path '{}' escapes base directory '{}'",
            full_canon.display(),
            base_canon.display()
        );
    }
    Ok(full)
}

fn collect_dir_files(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Bytes>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to stat '{}'", path.display()))?;
        if meta.file_type().is_symlink() {
            bail!("symlinks are forbidden in embedded mounts: '{}'", path.display());
        }
        if meta.is_dir() {
            collect_dir_files(root, &path, out)?;
        } else if meta.is_file() {
            if out.len() >= MAX_ARCHIVE_FILES_PER_MOUNT {
                bail!(
                    "embedded mount exceeds maximum file count ({MAX_ARCHIVE_FILES_PER_MOUNT})"
                );
            }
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

/// Scans `.solid` modules in a package, extracts any embedded language runtime stub payloads
/// into a single deduplicated table keyed by `<language>@<version>:<sha256>`, and strips
/// duplicate stub bytes from individual module envelopes!
fn deduplicate_module_runtimes(
    modules: &BTreeMap<String, Vec<u8>>,
) -> (BTreeMap<String, Vec<u8>>, BTreeMap<String, Vec<u8>>) {
    let mut out_modules = BTreeMap::new();
    let mut runtimes = BTreeMap::new();

    for (name, raw) in modules {
        if SolidArtifact::is_solid_envelope(raw) {
            if let Ok(mut art) = SolidArtifact::from_bytes(raw) {
                if let Some((stub_ref, stub_bytes)) = art.strip_runtime_stub_bytes() {
                    let key = stub_ref.dedupe_key();
                    runtimes.entry(key).or_insert(stub_bytes);
                    if let Ok(stripped) = art.to_bytes() {
                        out_modules.insert(name.clone(), stripped);
                        continue;
                    }
                }
            }
        }
        out_modules.insert(name.clone(), raw.clone());
    }

    (out_modules, runtimes)
}

fn encode_archive_with_runtimes(
    manifest_raw: &str,
    modules: &BTreeMap<String, Vec<u8>>,
    mounts: &[PackedMount],
    runtimes: &BTreeMap<String, Vec<u8>>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    if runtimes.is_empty() {
        buf.extend_from_slice(ARCHIVE_MAGIC);
    } else {
        buf.extend_from_slice(ARCHIVE_MAGIC_V2);
    }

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

    // Deduplicated language runtime stubs (SOLARC02)
    if !runtimes.is_empty() {
        buf.extend_from_slice(&(runtimes.len() as u32).to_le_bytes());
        for (key, data) in runtimes {
            let kb = key.as_bytes();
            buf.extend_from_slice(&(kb.len() as u32).to_le_bytes());
            buf.extend_from_slice(kb);
            buf.extend_from_slice(&(data.len() as u64).to_le_bytes());
            buf.extend_from_slice(data);
        }
    }

    buf
}

fn validate_mount_target(target: &str) -> Result<()> {
    if target.is_empty() {
        bail!("archive mount target must not be empty");
    }
    if target.contains('\\') || target.contains('\0') || target.chars().any(|c| c.is_control()) {
        bail!("archive mount target '{target}' contains forbidden characters");
    }
    for seg in target.split('/') {
        if seg == "." || seg == ".." {
            bail!("archive mount target '{target}' contains forbidden path traversal segment '{seg}'");
        }
    }
    Ok(())
}

fn validate_vfs_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.starts_with('/') {
        bail!("archive VFS file key '{rel}' must be a non-empty relative path without leading '/'");
    }
    if rel.contains('\\') || rel.contains('\0') || rel.chars().any(|c| c.is_control()) {
        bail!("archive VFS file key '{rel}' contains forbidden characters");
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("archive VFS file key '{rel}' contains invalid path segment '{seg}'");
        }
    }
    Ok(())
}

fn decode_archive(
    bytes: &[u8],
) -> Result<(
    String,
    BTreeMap<String, Vec<u8>>,
    Vec<PackedMount>,
    BTreeMap<String, Vec<u8>>,
)> {
    if bytes.len() > MAX_ARCHIVE_BYTES {
        bail!(
            "Solid package archive size {} exceeds maximum {} bytes",
            bytes.len(),
            MAX_ARCHIVE_BYTES
        );
    }
    if bytes.len() < 8 {
        bail!("invalid Solid package archive magic");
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
        .map_err(|_| anyhow::anyhow!("manifest length exceeds usize::MAX"))?;
    let manifest_raw = String::from_utf8(read_slice(bytes, &mut cur, mlen)?.to_vec())
        .context("solid.toml in archive is not valid UTF-8")?;

    let mod_count = read_u32(bytes, &mut cur)? as usize;
    if mod_count > MAX_ARCHIVE_MODULES {
        bail!("archive module count {mod_count} exceeds maximum {MAX_ARCHIVE_MODULES}");
    }
    let mut modules = BTreeMap::new();
    for _ in 0..mod_count {
        let nlen = read_u32(bytes, &mut cur)? as usize;
        let name = String::from_utf8(read_slice(bytes, &mut cur, nlen)?.to_vec())?;
        let dlen = usize::try_from(read_u64(bytes, &mut cur)?)
            .map_err(|_| anyhow::anyhow!("module length exceeds usize::MAX"))?;
        let data = read_slice(bytes, &mut cur, dlen)?.to_vec();
        modules.insert(name, data);
    }

    let mount_count = read_u32(bytes, &mut cur)? as usize;
    if mount_count > MAX_ARCHIVE_MOUNTS {
        bail!("archive mount count {mount_count} exceeds maximum {MAX_ARCHIVE_MOUNTS}");
    }
    let mut mounts = Vec::with_capacity(mount_count);
    let mut total_vfs_files: usize = 0;
    for _ in 0..mount_count {
        let tlen = read_u32(bytes, &mut cur)? as usize;
        let target = String::from_utf8(read_slice(bytes, &mut cur, tlen)?.to_vec())?;
        validate_mount_target(&target)?;
        let readonly = read_slice(bytes, &mut cur, 1)?[0] != 0;
        let fcount = read_u32(bytes, &mut cur)? as usize;
        if fcount > MAX_ARCHIVE_FILES_PER_MOUNT {
            bail!(
                "archive mount '{target}' file count {fcount} exceeds maximum {MAX_ARCHIVE_FILES_PER_MOUNT}"
            );
        }
        total_vfs_files = total_vfs_files
            .checked_add(fcount)
            .ok_or_else(|| anyhow::anyhow!("archive total VFS file count overflow"))?;
        if total_vfs_files > MAX_ARCHIVE_TOTAL_VFS_FILES {
            bail!(
                "archive total VFS file count {total_vfs_files} exceeds maximum {MAX_ARCHIVE_TOTAL_VFS_FILES}"
            );
        }
        let mut files = BTreeMap::new();
        for _ in 0..fcount {
            let rlen = read_u32(bytes, &mut cur)? as usize;
            let rel = String::from_utf8(read_slice(bytes, &mut cur, rlen)?.to_vec())?;
            validate_vfs_rel_path(&rel)?;
            let dlen = usize::try_from(read_u64(bytes, &mut cur)?)
                .map_err(|_| anyhow::anyhow!("mount file length exceeds usize::MAX"))?;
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
            bail!("archive runtime count {rt_count} exceeds maximum {MAX_ARCHIVE_RUNTIMES}");
        }
        for _ in 0..rt_count {
            let klen = read_u32(bytes, &mut cur)? as usize;
            let key = String::from_utf8(read_slice(bytes, &mut cur, klen)?.to_vec())?;
            let dlen = usize::try_from(read_u64(bytes, &mut cur)?)
                .map_err(|_| anyhow::anyhow!("runtime length exceeds usize::MAX"))?;
            let data = read_slice(bytes, &mut cur, dlen)?.to_vec();
            runtimes.insert(key, data);
        }
    }

    if cur != bytes.len() {
        bail!(
            "unexpected trailing bytes in Solid package archive ({} extra bytes)",
            bytes.len() - cur
        );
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
        bail!("unexpected EOF while decoding Solid package archive");
    }
    let s = &buf[*cur..end];
    *cur = end;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_archive_rejects_oversized_counts_without_oom() {
        // Craft minimal SOLARC01 archive claiming 0xFFFF_FFFF mounts
        let mut evil = Vec::new();
        evil.extend_from_slice(ARCHIVE_MAGIC);
        evil.extend_from_slice(&(0u64).to_le_bytes()); // manifest len = 0
        evil.extend_from_slice(&(0u32).to_le_bytes()); // mod_count = 0
        evil.extend_from_slice(&(u32::MAX).to_le_bytes()); // mount_count = 4B
        assert!(decode_archive(&evil).is_err());
    }

    #[test]
    fn verify_fails_closed_on_self_signed_bundle_without_pinned_key() {
        let tmp = std::env::temp_dir().join(format!("solid-pkg-selfsign-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let art = SolidArtifact::build_from_bytes(
            b"(module (func (export \"run\") (nop)))",
            "entry",
            None,
            None,
        )
        .unwrap();
        fs::write(tmp.join("entry.solid"), art.to_bytes().unwrap()).unwrap();

        let sk = SigningKey::from_bytes(&[73u8; 32]);
        let pk_str = crate::manifest::format_ed25519_public_key(&sk.verifying_key());
        let manifest = format!(
            "[app]\nname = \"signed\"\nentry = \"entry.solid\"\n[signing]\npublic_key = \"{pk_str}\"\n"
        );
        let manifest_path = tmp.join("solid.toml");
        fs::write(&manifest_path, manifest).unwrap();
        let out_path = tmp.join("signed.solid");
        package_bundle(&manifest_path, &out_path, Some(&sk)).unwrap();

        let bytes = fs::read(&out_path).unwrap();
        let bundle = load_solid_bundle_bytes(&bytes).unwrap().unwrap();

        // verify(None) MUST fail closed (self-signed key not implicitly trusted)
        assert!(bundle.verify(None).is_err());
        // verify(Some(&wrong_key)) MUST fail
        let wrong_sk = SigningKey::from_bytes(&[1u8; 32]);
        assert!(bundle.verify(Some(&wrong_sk.verifying_key())).is_err());
        // verify(Some(&pinned_key)) MUST succeed
        bundle.verify(Some(&sk.verifying_key())).unwrap();
        // explicit opt-in self-signed verification succeeds
        bundle.verify_self_signed().unwrap();

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_confined_path_rejects_traversal_and_symlinks() {
        let tmp = std::env::temp_dir().join(format!("solid-pkg-confine-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("sub")).unwrap();
        fs::write(tmp.join("sub/ok.txt"), b"ok").unwrap();

        assert!(resolve_confined_path(&tmp, "sub/ok.txt").is_ok());
        assert!(resolve_confined_path(&tmp, "/etc/passwd").is_err());
        assert!(resolve_confined_path(&tmp, "../outside").is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(tmp.join("sub/ok.txt"), tmp.join("sub/link.txt")).unwrap();
            assert!(resolve_confined_path(&tmp, "sub/link.txt").is_err());
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sign_key_auto_embeds_public_key_and_rejects_mismatch() {
        let tmp = std::env::temp_dir().join(format!("solid-pkg-autosign-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let art = SolidArtifact::build_from_bytes(
            b"(module (func (export \"run\") (nop)))",
            "entry",
            None,
            None,
        )
        .unwrap();
        fs::write(tmp.join("entry.solid"), art.to_bytes().unwrap()).unwrap();

        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let manifest_path = tmp.join("solid.toml");
        fs::write(
            &manifest_path,
            "[app]\nname = \"auto-signed\"\nentry = \"entry.solid\"\n",
        )
        .unwrap();

        let out_path = tmp.join("auto-signed.solid");
        package_bundle(&manifest_path, &out_path, Some(&sk)).unwrap();

        let bytes = fs::read(&out_path).unwrap();
        let bundle = load_solid_bundle_bytes(&bytes).unwrap().unwrap();
        assert_eq!(bundle.footer.sig_flags, 1);
        assert!(bundle.manifest.verifying_key().unwrap().is_some());
        bundle.verify_self_signed().unwrap();
        bundle.verify(Some(&sk.verifying_key())).unwrap();
        assert!(bundle.verify(None).is_err());

        // Mismatched [signing].public_key must be rejected at package time.
        let other_sk = SigningKey::from_bytes(&[99u8; 32]);
        let wrong_pk = crate::manifest::format_ed25519_public_key(&other_sk.verifying_key());
        fs::write(
            &manifest_path,
            format!(
                "[app]\nname = \"mismatch\"\nentry = \"entry.solid\"\n[signing]\npublic_key = \"{wrong_pk}\"\n"
            ),
        )
        .unwrap();
        assert!(package_bundle(&manifest_path, &out_path, Some(&sk)).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn module_artifact_verifies_deduped_runtime_stub_and_bundle_rejects_footer_overlap() {
        let art = SolidArtifact::build_from_bytes(
            b"(module (func (export \"run\") (nop)))",
            "stubbed",
            None,
            None,
        )
        .unwrap()
        .with_runtime_stub("rust", "1.0", b"valid-stub-bytes".to_vec(), None)
        .unwrap();
        let mut stripped = art.clone();
        let (stub_ref, _) = stripped.strip_runtime_stub_bytes().unwrap();

        let mut modules = BTreeMap::new();
        modules.insert("stubbed.solid".to_string(), stripped.to_bytes().unwrap());
        let mut runtimes = BTreeMap::new();
        // Tampered stub with wrong content!
        runtimes.insert(stub_ref.dedupe_key(), b"EVIL!!stub-bytes".to_vec());

        let manifest = SolidManifest::from_toml_str(
            "[app]\nname = \"stubbed\"\nentry = \"stubbed.solid\"\n",
        )
        .unwrap();
        let bundle = PackedBundle {
            manifest,
            manifest_raw: String::new(),
            modules,
            mounts: Vec::new(),
            runtimes,
            footer: PackageFooter {
                version: FOOTER_VERSION,
                archive_offset: 0,
                archive_len: 0,
                archive_sha256: [0u8; 32],
                sig_flags: 0,
                signature: [0u8; 64],
            },
            pq_signature: None,
        };
        assert!(
            bundle.entry_artifact().is_err(),
            "tampered deduplicated runtime stub must be rejected"
        );

        // Unsigned bundle MUST be rejected when allow_unsigned == false (`SOLID-017`).
        assert!(
            bundle.verify_policy(None, false, false).is_err(),
            "unsigned bundle must be rejected when allow_unsigned == false"
        );
        // Unsigned bundle permitted only when allow_unsigned == true.
        bundle.verify_policy(None, false, true).unwrap();

        // Footer whose archive_offset + archive_len overlaps the footer itself must be rejected!
        let mut fake = vec![0u8; 32 + FOOTER_SIZE];
        let bad_footer = PackageFooter {
            version: FOOTER_VERSION,
            archive_offset: 0,
            archive_len: (32 + 16) as u64, // overlaps into footer!
            archive_sha256: Sha256::digest(&fake[..48]).into(),
            sig_flags: 0,
            signature: [0u8; 64],
        };
        fake[32..].copy_from_slice(&bad_footer.to_bytes());
        assert!(load_solid_bundle_bytes(&fake).is_err());
    }

    #[test]
    fn pq_006_bundle_hybrid_ed25519_and_mldsa65_signing_and_verification() {
        let tmp = std::env::temp_dir().join(format!("solid-pkg-pq-bundle-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let art = SolidArtifact::build_from_bytes(
            b"(module (func (export \"run\") (nop)))",
            "entry",
            None,
            None,
        )
        .unwrap();
        fs::write(tmp.join("entry.solid"), art.to_bytes().unwrap()).unwrap();
        let manifest_path = tmp.join("solid.toml");
        fs::write(
            &manifest_path,
            "[app]\nname = \"pq-hybrid\"\nentry = \"entry.solid\"\n",
        )
        .unwrap();

        let ed_sk = SigningKey::from_bytes(&[17u8; 32]);
        let pq_seed = [88u8; 32];
        let pq_pk = crate::manifest::derive_mldsa65_public_key(&pq_seed);
        let wrong_pq_pk = crate::manifest::derive_mldsa65_public_key(&[99u8; 32]);

        let out_path = tmp.join("pq-hybrid.solid");
        let footer = package_bundle_with_pq(&manifest_path, &out_path, Some(&ed_sk), Some(&pq_seed))
            .unwrap();
        assert_eq!(footer.sig_flags, SIG_FLAG_ED25519 | SIG_FLAG_MLDSA65);

        let bytes = fs::read(&out_path).unwrap();
        let loaded = load_solid_bundle_bytes(&bytes).unwrap().unwrap();
        assert!(loaded.pq_signature.is_some());
        loaded.verify_required(&ed_sk.verifying_key()).unwrap();
        loaded.verify_mldsa65(&pq_pk).unwrap();
        loaded.verify_mldsa65_self_signed().unwrap();

        // Wrong ML-DSA-65 public key MUST fail!
        assert!(loaded.verify_mldsa65(&wrong_pq_pk).is_err());

        // Flip 1 bit in ML-DSA-65 signature trailer -> verify_mldsa65 MUST fail!
        let mut tampered = bytes.clone();
        let sig_byte_pos = tampered.len() - FOOTER_SIZE - 5;
        tampered[sig_byte_pos] ^= 0x01;
        let loaded_tampered = load_solid_bundle_bytes(&tampered).unwrap().unwrap();
        assert!(loaded_tampered.verify_mldsa65(&pq_pk).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn solid_004_decode_archive_rejects_traversal_control_chars_and_excess_vfs_files() {
        let mut modules = BTreeMap::new();
        modules.insert("entry.solid".to_string(), b"dummy".to_vec());
        let manifest_raw = "[app]\nname = \"vfs-sec\"\nentry = \"entry.solid\"\n";

        // 1. Invalid `rel` keys
        for bad_rel in [
            "../entry.wasm",
            "a/../b",
            "./ok.txt",
            "/leading.txt",
            "win\\path.txt",
            "nul\0byte",
            "ctrl\nchar",
            "",
        ] {
            let mut files = BTreeMap::new();
            files.insert(bad_rel.to_string(), Bytes::from_static(b"x"));
            let archive = encode_archive_with_runtimes(
                manifest_raw,
                &modules,
                &[PackedMount {
                    target: "/public".to_string(),
                    readonly: true,
                    files,
                }],
                &BTreeMap::new(),
            );
            assert!(
                decode_archive(&archive).is_err(),
                "decode_archive must reject bad rel '{bad_rel:?}'"
            );
        }

        // 2. Invalid `target` paths
        for bad_target in ["", "/../etc", "/./pub", "a\\b", "bad\0target", "bad\ntarget"] {
            let archive = encode_archive_with_runtimes(
                manifest_raw,
                &modules,
                &[PackedMount {
                    target: bad_target.to_string(),
                    readonly: true,
                    files: BTreeMap::new(),
                }],
                &BTreeMap::new(),
            );
            assert!(
                decode_archive(&archive).is_err(),
                "decode_archive must reject bad target '{bad_target:?}'"
            );
        }

        // 3. > 2,048 total VFS files across mounts rejected
        let mut f1 = BTreeMap::new();
        for i in 0..1025 {
            f1.insert(format!("f_{i}.txt"), Bytes::from_static(b"a"));
        }
        let mut f2 = BTreeMap::new();
        for i in 0..1024 {
            f2.insert(format!("g_{i}.txt"), Bytes::from_static(b"b"));
        }
        let archive_too_many = encode_archive_with_runtimes(
            manifest_raw,
            &modules,
            &[
                PackedMount {
                    target: "/m1".to_string(),
                    readonly: true,
                    files: f1,
                },
                PackedMount {
                    target: "/m2".to_string(),
                    readonly: true,
                    files: f2,
                },
            ],
            &BTreeMap::new(),
        );
        assert!(
            decode_archive(&archive_too_many).is_err(),
            "decode_archive must reject > 2,048 total VFS files"
        );
    }

    #[test]
    fn solid_014_pure_mldsa65_bundle_fails_closed_on_verify_none_and_corrupted_sig() {
        let tmp = std::env::temp_dir().join(format!("solid-pkg-pure-pq-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let art = SolidArtifact::build_from_bytes(
            b"(module (func (export \"run\") (nop)))",
            "entry",
            None,
            None,
        )
        .unwrap();
        fs::write(tmp.join("entry.solid"), art.to_bytes().unwrap()).unwrap();
        let manifest_path = tmp.join("solid.toml");
        fs::write(
            &manifest_path,
            "[app]\nname = \"pure-pq\"\nentry = \"entry.solid\"\n",
        )
        .unwrap();

        let pq_seed = [33u8; 32];
        let pq_pk = crate::manifest::derive_mldsa65_public_key(&pq_seed);
        let out_path = tmp.join("pure-pq.solid");
        let footer = package_bundle_with_pq(&manifest_path, &out_path, None, Some(&pq_seed)).unwrap();
        assert_eq!(footer.sig_flags, SIG_FLAG_MLDSA65);

        let bytes = fs::read(&out_path).unwrap();
        let bundle = load_solid_bundle_bytes(&bytes).unwrap().unwrap();

        // verify(None) MUST fail closed for pure ML-DSA-65 signed bundle!
        assert!(bundle.verify(None).is_err());
        // verify_policy_with_pq with pinned PQ key succeeds!
        bundle
            .verify_policy_with_pq(None, Some(&pq_pk), false, false)
            .unwrap();
        // Self-signed verification succeeds for valid signature!
        bundle.verify_self_signed().unwrap();

        // Corrupt 1 byte in pure ML-DSA-65 signature trailer -> BOTH verify(None) and verify_self_signed() fail!
        let mut tampered = bytes.clone();
        let sig_byte_pos = tampered.len() - FOOTER_SIZE - 5;
        tampered[sig_byte_pos] ^= 0x01;
        let bundle_tampered = load_solid_bundle_bytes(&tampered).unwrap().unwrap();
        assert!(bundle_tampered.verify(None).is_err());
        assert!(bundle_tampered.verify_self_signed().is_err());
        assert!(bundle_tampered
            .verify_policy_with_pq(None, Some(&pq_pk), false, false)
            .is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
