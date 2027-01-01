//! Signed composable platform runtime plugin container (`SOLPPLG2`), pure-Rust
//! `cranelift-object` glue object synthesis (`solid_app_glue.o`), offline `lld` linking
//! across all 6 native targets, `--stub` target/capability verification, and bare-metal
//! executable inspection metadata (`SOLBM01`).

use crate::capabilities::{topological_order, Capability};
use crate::manifest::PackageBuildMeta;
use anyhow::{anyhow, bail, Context, Result};
use cranelift_codegen::ir::{AbiParam, InstBuilder, Signature};
use cranelift_codegen::settings::{self, Configurable};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};
use cranelift_module::{DataDescription, Linkage, Module};
use cranelift_object::{ObjectBuilder, ObjectModule};
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, VerifyingKey};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use subtle::ConstantTimeEq;

/// Binary container magic for composable signed platform packaging plugins (`pkg-<slug>.solid-plugin`).
pub const PLATFORM_PLUGIN_MAGIC: &[u8; 8] = b"SOLPPLG2";
pub const PLATFORM_PLUGIN_FORMAT_VERSION: u32 = 2;
pub const PLATFORM_RUNTIME_ABI_VERSION: u32 = 1;
pub const PLATFORM_PLUGIN_MANIFEST_DOMAIN: &[u8] = b"solid:platform-plugin-manifest:v2\0";
pub const PLATFORM_PLUGIN_BLOB_DOMAIN: &[u8] = b"solid:platform-plugin-blob:v2\0";
pub const MAX_PLUGIN_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_PLUGIN_BLOB_UNCOMPRESSED_BYTES: usize = 512 * 1024 * 1024;

/// Pinned official Solid release Ed25519 public verifying key (private key is NEVER committed).
/// Ephemeral CI builds may pin a throwaway key at compile time via `SOLID_BUILD_RELEASE_PUBKEY_HEX`
/// so PR workflows can exercise full Ed25519 verification without production signing secrets.
pub const SOLID_RELEASE_PUBKEY_HEX: &str = match option_env!("SOLID_BUILD_RELEASE_PUBKEY_HEX") {
    Some(k) => k,
    None => "cf43ca1ec3853a13fc33a2386d19519343760264feddb0b2070646127018fcbe",
};

/// Marker prefix embedded in `.rodata` of composed executables and the `solid` binary
/// so `--stub <local-path>` can reliably verify which capabilities a stub supports.
pub const STUB_CAPS_MARKER_PREFIX: &[u8] = b"\0SOLID_STUB_CAPS_V1:";

/// Tiny footer appended to bare-metal CLI executables (non-Mach-O or inside section) for `solid inspect`.
pub const BARE_METAL_META_MAGIC: &[u8; 8] = b"SOLBM01\0";

/// Returns the pinned official release Ed25519 verifying key.
pub fn release_verifying_key() -> VerifyingKey {
    let bytes = hex::decode(SOLID_RELEASE_PUBKEY_HEX)
        .expect("SOLID_RELEASE_PUBKEY_HEX must be valid hex");
    let arr: [u8; 32] = bytes
        .try_into()
        .expect("SOLID_RELEASE_PUBKEY_HEX must be 32 bytes");
    VerifyingKey::from_bytes(&arr).expect("SOLID_RELEASE_PUBKEY_HEX must be valid Ed25519 key")
}

/// Canonical 6 native packaging targets (plus helper mappings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NativeTarget {
    LinuxAmd64,
    LinuxArm64,
    DarwinAmd64,
    DarwinArm64,
    WindowsAmd64,
    WindowsArm64,
}

impl NativeTarget {
    pub const ALL: &'static [NativeTarget] = &[
        Self::LinuxAmd64,
        Self::LinuxArm64,
        Self::DarwinAmd64,
        Self::DarwinArm64,
        Self::WindowsAmd64,
        Self::WindowsArm64,
    ];

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "linux/amd64" | "linux-amd64" | "linux/x86_64" | "x86_64-unknown-linux-gnu"
            | "x86_64-unknown-linux-musl" => Ok(Self::LinuxAmd64),
            "linux/arm64" | "linux-arm64" | "linux/aarch64" | "aarch64-unknown-linux-gnu"
            | "aarch64-unknown-linux-musl" => Ok(Self::LinuxArm64),
            "darwin/amd64" | "darwin-amd64" | "darwin/x86_64" | "macos/amd64" | "macos-amd64"
            | "macos/x86_64" | "x86_64-apple-darwin" => Ok(Self::DarwinAmd64),
            "darwin/arm64" | "darwin-arm64" | "macos/arm64" | "macos-arm64"
            | "aarch64-apple-darwin" => Ok(Self::DarwinArm64),
            "windows/amd64" | "windows-amd64" | "windows/x86_64" | "win/amd64" | "win-amd64"
            | "win32/amd64" | "win32-amd64" | "x86_64-pc-windows-msvc"
            | "x86_64-pc-windows-gnu" | "x86_64-pc-windows-gnullvm" => Ok(Self::WindowsAmd64),
            "windows/arm64" | "windows-arm64" | "win/arm64" | "win-arm64" | "win32/arm64"
            | "win32-arm64" | "aarch64-pc-windows-msvc" | "aarch64-pc-windows-gnu"
            | "aarch64-pc-windows-gnullvm" => Ok(Self::WindowsArm64),
            other => bail!(
                "unsupported native target '{other}'; supported targets: \
                 linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64, windows/arm64"
            ),
        }
    }

    pub fn host() -> Option<Self> {
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "x86_64") => Some(Self::LinuxAmd64),
            ("linux", "aarch64") => Some(Self::LinuxArm64),
            ("macos", "x86_64") => Some(Self::DarwinAmd64),
            ("macos", "aarch64") => Some(Self::DarwinArm64),
            ("windows", "x86_64") => Some(Self::WindowsAmd64),
            ("windows", "aarch64") => Some(Self::WindowsArm64),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "linux/amd64",
            Self::LinuxArm64 => "linux/arm64",
            Self::DarwinAmd64 => "darwin/amd64",
            Self::DarwinArm64 => "darwin/arm64",
            Self::WindowsAmd64 => "windows/amd64",
            Self::WindowsArm64 => "windows/arm64",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "linux-amd64",
            Self::LinuxArm64 => "linux-arm64",
            Self::DarwinAmd64 => "darwin-amd64",
            Self::DarwinArm64 => "darwin-arm64",
            Self::WindowsAmd64 => "windows-amd64",
            Self::WindowsArm64 => "windows-arm64",
        }
    }

    pub fn rust_target_triple(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "x86_64-unknown-linux-musl",
            Self::LinuxArm64 => "aarch64-unknown-linux-musl",
            Self::DarwinAmd64 => "x86_64-apple-darwin",
            Self::DarwinArm64 => "aarch64-apple-darwin",
            Self::WindowsAmd64 => "x86_64-pc-windows-gnullvm",
            Self::WindowsArm64 => "aarch64-pc-windows-gnullvm",
        }
    }

    pub fn wasmtime_target(self) -> (&'static str, &'static str) {
        match self {
            Self::LinuxAmd64 => ("x86_64-unknown-linux-gnu", "x86_64-linux"),
            Self::LinuxArm64 => ("aarch64-unknown-linux-gnu", "aarch64-linux"),
            Self::DarwinAmd64 => ("x86_64-apple-darwin", "x86_64-macos"),
            Self::DarwinArm64 => ("aarch64-apple-darwin", "aarch64-macos"),
            Self::WindowsAmd64 => ("x86_64-pc-windows-msvc", "x86_64-windows"),
            Self::WindowsArm64 => ("aarch64-pc-windows-msvc", "aarch64-windows"),
        }
    }

    pub fn linker_flavor(self) -> &'static str {
        match self {
            Self::LinuxAmd64 | Self::LinuxArm64 => "gnu",
            Self::DarwinAmd64 | Self::DarwinArm64 => "darwin",
            Self::WindowsAmd64 | Self::WindowsArm64 => "link",
        }
    }

    pub fn linker_arch(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "elf_x86_64",
            Self::LinuxArm64 => "aarch64linux",
            Self::DarwinAmd64 => "x86_64",
            Self::DarwinArm64 => "arm64",
            Self::WindowsAmd64 => "X64",
            Self::WindowsArm64 => "ARM64",
        }
    }

    pub fn is_windows(self) -> bool {
        matches!(self, Self::WindowsAmd64 | Self::WindowsArm64)
    }

    pub fn is_darwin(self) -> bool {
        matches!(self, Self::DarwinAmd64 | Self::DarwinArm64)
    }

    /// Strict header + architecture validation (ELF e_machine, Mach-O cputype, PE COFF Machine).
    pub fn verify_executable_format(self, bytes: &[u8]) -> Result<()> {
        if bytes.len() < 64 {
            bail!("binary for {} is too small ({} bytes)", self.label(), bytes.len());
        }
        match self {
            Self::LinuxAmd64 | Self::LinuxArm64 => {
                if &bytes[..4] != b"\x7fELF" || bytes[4] != 2 {
                    bail!("expected 64-bit ELF executable for {}", self.label());
                }
                let e_machine = u16::from_le_bytes(bytes[18..20].try_into().unwrap());
                let expected = if self == Self::LinuxAmd64 { 62u16 } else { 183u16 };
                if e_machine != expected {
                    bail!(
                        "ELF architecture mismatch for {}: expected e_machine={expected}, got {e_machine}",
                        self.label()
                    );
                }
                Ok(())
            }
            Self::DarwinAmd64 | Self::DarwinArm64 => {
                if &bytes[..4] != &[0xCF, 0xFA, 0xED, 0xFE] {
                    bail!("expected 64-bit Mach-O executable for {}", self.label());
                }
                let cputype = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
                let expected = if self == Self::DarwinAmd64 {
                    0x0100_0007u32 // CPU_TYPE_X86_64
                } else {
                    0x0100_000Cu32 // CPU_TYPE_ARM64
                };
                if cputype != expected {
                    bail!(
                        "Mach-O architecture mismatch for {}: expected cputype=0x{expected:08x}, got 0x{cputype:08x}",
                        self.label()
                    );
                }
                Ok(())
            }
            Self::WindowsAmd64 | Self::WindowsArm64 => {
                if &bytes[..2] != b"MZ" {
                    bail!("expected Windows PE executable (MZ header) for {}", self.label());
                }
                let pe_off = u32::from_le_bytes(bytes[60..64].try_into().unwrap()) as usize;
                if pe_off + 6 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
                    bail!("missing PE\\0\\0 signature in Windows executable for {}", self.label());
                }
                let machine = u16::from_le_bytes(bytes[pe_off + 4..pe_off + 6].try_into().unwrap());
                let expected = if self == Self::WindowsAmd64 {
                    0x8664u16 // IMAGE_FILE_MACHINE_AMD64
                } else {
                    0xAA64u16 // IMAGE_FILE_MACHINE_ARM64
                };
                if machine != expected {
                    bail!(
                        "PE architecture mismatch for {}: expected machine=0x{expected:04x}, got 0x{machine:04x}",
                        self.label()
                    );
                }
                Ok(())
            }
        }
    }
}

/// A single gzip-compressed, SHA-256-hashed, individually Ed25519-signed object or static archive
/// stored inside a `SOLPPLG2` platform runtime plugin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedBlobEntry {
    pub name: String,
    pub role: String,
    pub offset: u64,
    pub compressed_len: u64,
    pub uncompressed_len: u64,
    pub sha256: String,
    pub signature_hex: String,
}

/// Signed JSON manifest stored at the front of `pkg-<slug>.solid-plugin`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformRuntimeManifest {
    pub format_version: u32,
    pub cli_version: String,
    pub runtime_version: String,
    pub runtime_hash: String,
    pub platform: String,
    pub slug: String,
    pub target_triple: String,
    pub wasmtime_target: String,
    pub wasmtime_target_label: String,
    pub wasmtime_version: String,
    pub abi_version: u32,
    pub linker_flavor: String,
    pub linker_arch: String,
    pub capabilities: Vec<Capability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bare_metal_assembler: Option<SignedBlobEntry>,
    pub entry_objects: Vec<SignedBlobEntry>,
    #[serde(default)]
    pub crt_prefix: Vec<SignedBlobEntry>,
    #[serde(default)]
    pub crt_libs: Vec<SignedBlobEntry>,
    #[serde(default)]
    pub crt_suffix: Vec<SignedBlobEntry>,
    pub pieces: BTreeMap<Capability, Vec<SignedBlobEntry>>,
    /// SHA-256 of the entire compressed blob payload region (`data_start..EOF`), covered by the
    /// manifest Ed25519 signature so tampering with ANY piece (even unused ones) or appending
    /// trailing bytes is rejected immediately on open before linking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
}

/// Lightweight parsed header from `pkg-<slug>.solid-plugin` (fast startup enumeration).
#[derive(Debug, Clone)]
pub struct PlatformPluginHeader {
    pub manifest: PlatformRuntimeManifest,
    pub manifest_raw: Vec<u8>,
    pub manifest_sig: [u8; 64],
    pub data_start: u64,
    pub file_bytes: u64,
}

/// Input specification for building a signed `SOLPPLG2` platform plugin.
#[derive(Debug, Clone)]
pub struct PlatformPluginBuildInput {
    pub cli_version: String,
    pub runtime_version: String,
    pub target: NativeTarget,
    pub wasmtime_version: String,
    pub bare_metal_assembler: Option<(String, Vec<u8>)>,
    pub entry_objects: Vec<(String, Vec<u8>)>,
    pub crt_prefix: Vec<(String, Vec<u8>)>,
    pub crt_libs: Vec<(String, Vec<u8>)>,
    pub crt_suffix: Vec<(String, Vec<u8>)>,
    pub pieces: BTreeMap<Capability, Vec<(String, Vec<u8>)>>,
}

fn blob_signing_message(role: &str, name: &str, uncompressed_sha256: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        PLATFORM_PLUGIN_BLOB_DOMAIN.len() + role.len() + 1 + name.len() + 1 + 32,
    );
    msg.extend_from_slice(PLATFORM_PLUGIN_BLOB_DOMAIN);
    msg.extend_from_slice(role.as_bytes());
    msg.push(0);
    msg.extend_from_slice(name.as_bytes());
    msg.push(0);
    msg.extend_from_slice(uncompressed_sha256);
    msg
}

fn manifest_signing_digest(manifest_json: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PLATFORM_PLUGIN_MANIFEST_DOMAIN);
    h.update(PLATFORM_PLUGIN_MAGIC);
    h.update((manifest_json.len() as u32).to_le_bytes());
    h.update(manifest_json);
    h.finalize().into()
}

fn gzip_compress(raw: &[u8]) -> Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(raw)?;
    Ok(enc.finish()?)
}

fn gzip_decompress_bounded(compressed: &[u8], expected_len: u64) -> Result<Vec<u8>> {
    if expected_len as usize > MAX_PLUGIN_BLOB_UNCOMPRESSED_BYTES {
        bail!(
            "plugin blob uncompressed length {expected_len} exceeds limit {MAX_PLUGIN_BLOB_UNCOMPRESSED_BYTES}"
        );
    }
    let mut dec = GzDecoder::new(compressed).take(expected_len + 1);
    let mut out = Vec::with_capacity((expected_len as usize).min(16 * 1024 * 1024));
    dec.read_to_end(&mut out)
        .context("failed to gzip-decompress plugin blob")?;
    if out.len() as u64 != expected_len {
        bail!(
            "plugin blob decompressed length mismatch: expected {expected_len}, got {}",
            out.len()
        );
    }
    Ok(out)
}

/// Encodes and Ed25519-signs a `SOLPPLG2` platform runtime plugin container.
pub fn encode_signed_platform_plugin(
    input: &PlatformPluginBuildInput,
    signing_key: &SigningKey,
) -> Result<(Vec<u8>, PlatformRuntimeManifest)> {
    let mut blob_data = Vec::<u8>::new();
    let mut runtime_hasher = Sha256::new();
    runtime_hasher.update(input.target.rust_target_triple().as_bytes());
    runtime_hasher.update(input.wasmtime_version.as_bytes());
    runtime_hasher.update(PLATFORM_RUNTIME_ABI_VERSION.to_le_bytes());

    let mut append_blob = |role: &str, name: &str, raw: &[u8]| -> Result<SignedBlobEntry> {
        let sha: [u8; 32] = Sha256::digest(raw).into();
        let sha_hex = hex::encode(sha);
        let sig_msg = blob_signing_message(role, name, &sha);
        let sig = signing_key.sign(&sig_msg);
        let compressed = gzip_compress(raw)?;
        let offset = blob_data.len() as u64;
        let compressed_len = compressed.len() as u64;
        blob_data.extend_from_slice(&compressed);

        runtime_hasher.update(role.as_bytes());
        runtime_hasher.update(name.as_bytes());
        runtime_hasher.update(sha);

        Ok(SignedBlobEntry {
            name: name.to_string(),
            role: role.to_string(),
            offset,
            compressed_len,
            uncompressed_len: raw.len() as u64,
            sha256: sha_hex,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    };

    let bare_metal_assembler = match &input.bare_metal_assembler {
        Some((name, raw)) => Some(append_blob("bare-metal-assembler", name, raw)?),
        None => None,
    };

    let mut entry_objects = Vec::with_capacity(input.entry_objects.len());
    for (name, raw) in &input.entry_objects {
        entry_objects.push(append_blob("entry-object", name, raw)?);
    }

    let mut crt_prefix = Vec::with_capacity(input.crt_prefix.len());
    for (name, raw) in &input.crt_prefix {
        crt_prefix.push(append_blob("crt-prefix", name, raw)?);
    }

    let mut crt_libs = Vec::with_capacity(input.crt_libs.len());
    for (name, raw) in &input.crt_libs {
        crt_libs.push(append_blob("crt-lib", name, raw)?);
    }

    let mut crt_suffix = Vec::with_capacity(input.crt_suffix.len());
    for (name, raw) in &input.crt_suffix {
        crt_suffix.push(append_blob("crt-suffix", name, raw)?);
    }

    let mut pieces = BTreeMap::new();
    let mut capabilities = Vec::new();
    for (cap, files) in &input.pieces {
        capabilities.push(*cap);
        let role = format!("piece:{}", cap.slug());
        let mut entries = Vec::with_capacity(files.len());
        for (name, raw) in files {
            entries.push(append_blob(&role, name, raw)?);
        }
        pieces.insert(*cap, entries);
    }

    let runtime_hash = hex::encode(runtime_hasher.finalize());
    let payload_sha256 = Some(hex::encode(Sha256::digest(&blob_data)));
    let (wt_triple, wt_label) = input.target.wasmtime_target();

    let manifest = PlatformRuntimeManifest {
        format_version: PLATFORM_PLUGIN_FORMAT_VERSION,
        cli_version: input.cli_version.clone(),
        runtime_version: input.runtime_version.clone(),
        runtime_hash,
        platform: input.target.label().to_string(),
        slug: input.target.slug().to_string(),
        target_triple: input.target.rust_target_triple().to_string(),
        wasmtime_target: wt_triple.to_string(),
        wasmtime_target_label: wt_label.to_string(),
        wasmtime_version: input.wasmtime_version.clone(),
        abi_version: PLATFORM_RUNTIME_ABI_VERSION,
        linker_flavor: input.target.linker_flavor().to_string(),
        linker_arch: input.target.linker_arch().to_string(),
        capabilities,
        bare_metal_assembler,
        entry_objects,
        crt_prefix,
        crt_libs,
        crt_suffix,
        pieces,
        payload_sha256,
    };

    let manifest_json = serde_json::to_vec(&manifest)?;
    let digest = manifest_signing_digest(&manifest_json);
    let manifest_sig = signing_key.sign(&digest);

    let mut out = Vec::with_capacity(12 + manifest_json.len() + 64 + blob_data.len());
    out.extend_from_slice(PLATFORM_PLUGIN_MAGIC);
    out.extend_from_slice(&(manifest_json.len() as u32).to_le_bytes());
    out.extend_from_slice(&manifest_json);
    out.extend_from_slice(&manifest_sig.to_bytes());
    out.extend_from_slice(&blob_data);

    Ok((out, manifest))
}

/// Checks if a file begins with the `SOLPPLG2` composable platform plugin magic.
pub fn is_platform_plugin_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).is_ok() && &magic == PLATFORM_PLUGIN_MAGIC
}

/// Fast header-only reader for `SOLPPLG2` plugins (does NOT read or decompress piece payloads).
pub fn read_platform_plugin_header(path: &Path) -> Result<PlatformPluginHeader> {
    let mut f = File::open(path)
        .with_context(|| format!("failed to open platform plugin '{}'", path.display()))?;
    let file_bytes = f.metadata()?.len();
    let mut prefix = [0u8; 12];
    f.read_exact(&mut prefix)
        .context("platform plugin file truncated before header")?;
    if &prefix[..8] != PLATFORM_PLUGIN_MAGIC {
        bail!("not a SOLPPLG2 platform runtime plugin");
    }
    let manifest_len = u32::from_le_bytes(prefix[8..12].try_into().unwrap()) as usize;
    if manifest_len == 0 || manifest_len > MAX_PLUGIN_MANIFEST_BYTES {
        bail!("invalid platform plugin manifest length {manifest_len}");
    }
    let mut manifest_raw = vec![0u8; manifest_len];
    f.read_exact(&mut manifest_raw)
        .context("platform plugin manifest JSON truncated")?;
    let mut manifest_sig = [0u8; 64];
    f.read_exact(&mut manifest_sig)
        .context("platform plugin Ed25519 signature truncated")?;
    let manifest: PlatformRuntimeManifest = serde_json::from_slice(&manifest_raw)
        .context("corrupt platform plugin manifest JSON")?;
    let data_start = 12u64 + manifest_len as u64 + 64u64;
    Ok(PlatformPluginHeader {
        manifest,
        manifest_raw,
        manifest_sig,
        data_start,
        file_bytes,
    })
}

/// Cryptographically verified handle to an installed `pkg-<slug>.solid-plugin`.
pub struct VerifiedPlatformPlugin {
    pub path: PathBuf,
    pub header: PlatformPluginHeader,
    verifying_key: VerifyingKey,
}

impl VerifiedPlatformPlugin {
    /// Opens `path`, verifies the manifest Ed25519 signature strictly against the pinned release
    /// key, and checks ABI version, target platform slug, and CLI release version lockstep.
    pub fn open_and_verify(
        path: &Path,
        expected_target: NativeTarget,
        expected_cli_version: &str,
    ) -> Result<Self> {
        Self::open_and_verify_with_key(
            path,
            expected_target,
            expected_cli_version,
            &release_verifying_key(),
        )
    }

    pub fn open_and_verify_with_key(
        path: &Path,
        expected_target: NativeTarget,
        expected_cli_version: &str,
        verifying_key: &VerifyingKey,
    ) -> Result<Self> {
        let header = read_platform_plugin_header(path)?;

        // 1. Strict Ed25519 verification of the manifest BEFORE trusting any field.
        let digest = manifest_signing_digest(&header.manifest_raw);
        let sig = EdSignature::from_bytes(&header.manifest_sig);
        verifying_key.verify_strict(&digest, &sig).with_context(|| {
            format!(
                "refusing to use tampered or untrusted platform plugin '{}': manifest Ed25519 signature verification failed",
                path.display()
            )
        })?;

        let m = &header.manifest;
        if m.format_version != PLATFORM_PLUGIN_FORMAT_VERSION {
            bail!(
                "unsupported platform plugin format version {} in '{}' (expected {PLATFORM_PLUGIN_FORMAT_VERSION})",
                m.format_version,
                path.display()
            );
        }
        if m.abi_version != PLATFORM_RUNTIME_ABI_VERSION {
            bail!(
                "incompatible platform runtime ABI version {} in '{}' (CLI expects ABI {PLATFORM_RUNTIME_ABI_VERSION}); reinstall with `solid plugins install pkg-{}`",
                m.abi_version,
                path.display(),
                expected_target.slug()
            );
        }

        // 2. Reject wrong-platform plugins cleanly.
        if m.slug != expected_target.slug() {
            bail!(
                "wrong-platform plugin '{}': plugin is built for '{}' ({}), but packaging requested '{}' ({})",
                path.display(),
                m.platform,
                m.slug,
                expected_target.label(),
                expected_target.slug()
            );
        }

        // 3. Enforce strict CLI <-> plugin version lockstep.
        if m.cli_version != expected_cli_version {
            bail!(
                "incompatible plugin version: '{}' is for Solid {}, but this CLI is Solid {}.\n\
                 Update it with: solid plugins install pkg-{}\n\
                 Offline alternative: solid plugins install --from <path> pkg-{}",
                path.display(),
                m.cli_version,
                expected_cli_version,
                expected_target.slug(),
                expected_target.slug()
            );
        }

        // 4. Verify whole-container payload integrity (`data_start..EOF`) so tampering with ANY
        // piece (including unused pieces) or appending trailing bytes fails closed before linking.
        if let Some(expected_hex) = &m.payload_sha256 {
            let expected = hex::decode(expected_hex)
                .with_context(|| format!("corrupt payload_sha256 hex in '{}'", path.display()))?;
            let mut f = File::open(path)?;
            f.seek(SeekFrom::Start(header.data_start))?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let actual: [u8; 32] = hasher.finalize().into();
            if expected.len() != 32 || !bool::from(actual.ct_eq(expected.as_slice())) {
                bail!(
                    "tampered platform plugin '{}': payload SHA-256 mismatch (expected {}, got {})",
                    path.display(),
                    expected_hex,
                    hex::encode(actual)
                );
            }
        }

        Ok(Self {
            path: path.to_path_buf(),
            header,
            verifying_key: *verifying_key,
        })
    }

    pub fn manifest(&self) -> &PlatformRuntimeManifest {
        &self.header.manifest
    }

    /// Reads, decompresses, SHA-256 checks, and Ed25519-verifies a single signed blob.
    pub fn extract_verified_blob(&self, entry: &SignedBlobEntry) -> Result<Vec<u8>> {
        let abs_off = self
            .header
            .data_start
            .checked_add(entry.offset)
            .ok_or_else(|| anyhow!("plugin blob offset overflow for '{}'", entry.name))?;
        let abs_end = abs_off
            .checked_add(entry.compressed_len)
            .ok_or_else(|| anyhow!("plugin blob end overflow for '{}'", entry.name))?;
        if abs_end > self.header.file_bytes {
            bail!(
                "plugin blob '{}' bounds ({abs_off}..{abs_end}) exceed file size {} (truncated or tampered)",
                entry.name,
                self.header.file_bytes
            );
        }

        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(abs_off))?;
        let mut comp = vec![0u8; entry.compressed_len as usize];
        f.read_exact(&mut comp)
            .with_context(|| format!("failed to read blob '{}' from plugin", entry.name))?;

        let raw = gzip_decompress_bounded(&comp, entry.uncompressed_len)
            .with_context(|| format!("failed to decompress plugin piece '{}'", entry.name))?;

        let actual_sha: [u8; 32] = Sha256::digest(&raw).into();
        let expected_sha = hex::decode(&entry.sha256)
            .with_context(|| format!("corrupt SHA-256 hex for plugin piece '{}'", entry.name))?;
        if expected_sha.len() != 32 || !bool::from(actual_sha.ct_eq(expected_sha.as_slice())) {
            bail!(
                "tampered plugin piece '{}' in '{}': SHA-256 mismatch (expected {}, got {})",
                entry.name,
                self.path.display(),
                entry.sha256,
                hex::encode(actual_sha)
            );
        }

        let sig_raw = hex::decode(&entry.signature_hex).with_context(|| {
            format!("corrupt Ed25519 signature hex for plugin piece '{}'", entry.name)
        })?;
        let sig_arr: [u8; 64] = sig_raw.try_into().map_err(|_| {
            anyhow!("invalid Ed25519 signature length for plugin piece '{}'", entry.name)
        })?;
        let sig = EdSignature::from_bytes(&sig_arr);
        let msg = blob_signing_message(&entry.role, &entry.name, &actual_sha);
        self.verifying_key.verify_strict(&msg, &sig).with_context(|| {
            format!(
                "tampered plugin piece '{}' in '{}': Ed25519 signature verification failed",
                entry.name,
                self.path.display()
            )
        })?;

        Ok(raw)
    }

    /// Extracts and verifies the embedded bare-metal assembler `.wasm` component if present.
    pub fn extract_bare_metal_assembler(&self) -> Result<Option<Vec<u8>>> {
        let Some(ref entry) = self.header.manifest.bare_metal_assembler else {
            return Ok(None);
        };
        Ok(Some(self.extract_verified_blob(entry)?))
    }
}

/// Synthesizes `solid_app_glue.o` in pure Rust using `cranelift-object` for any of the 6 targets
/// (ZERO C compiler, ZERO Xcode, ZERO MSVC, ZERO gcc required on the host!).
///
/// Exports:
/// - `solid_rt_link_manifest(hooks: *mut SolidRuntimeHooks)` calling ONLY the selected
///   capabilities' `solid_rt_register_<cap>(hooks)` functions in topological order;
/// - `SOLID_RT_EXPECTED_ARCHIVE_SHA256: [u8; 32]` authenticating the embedded payload archive;
/// - `SOLID_RT_STUB_CAPS_MARKER` read-only capability marker for `--stub` verification.
pub fn synthesize_app_glue_object(
    target: NativeTarget,
    selected_caps: &BTreeSet<Capability>,
    archive_sha256: &[u8; 32],
) -> Result<Vec<u8>> {
    let cranelift_triple_str = match target {
        NativeTarget::LinuxAmd64 => "x86_64-unknown-linux-musl",
        NativeTarget::LinuxArm64 => "aarch64-unknown-linux-musl",
        NativeTarget::DarwinAmd64 => "x86_64-apple-darwin",
        NativeTarget::DarwinArm64 => "aarch64-apple-darwin",
        NativeTarget::WindowsAmd64 => "x86_64-pc-windows-gnu",
        NativeTarget::WindowsArm64 => "aarch64-pc-windows-gnu",
    };
    let triple = target_lexicon::Triple::from_str(cranelift_triple_str)
        .map_err(|e| anyhow!("invalid Cranelift triple '{cranelift_triple_str}': {e}"))?;

    let mut flag_builder = settings::builder();
    // Windows COFF uses direct PC-relative call relocations (BRANCH26/REL32) rather than GOT relocations.
    flag_builder
        .set("is_pic", if target.is_windows() { "false" } else { "true" })
        .map_err(|e| anyhow!("failed to set is_pic: {e}"))?;
    flag_builder
        .set("opt_level", "speed")
        .map_err(|e| anyhow!("failed to set opt_level: {e}"))?;
    let isa = cranelift_codegen::isa::lookup(triple)
        .map_err(|e| anyhow!("Cranelift ISA unavailable for {cranelift_triple_str}: {e}"))?
        .finish(settings::Flags::new(flag_builder))
        .map_err(|e| anyhow!("failed to finish Cranelift ISA: {e}"))?;

    let obj_builder = ObjectBuilder::new(
        isa,
        "solid_app_glue",
        cranelift_module::default_libcall_names(),
    )
    .context("failed to initialize cranelift ObjectBuilder")?;
    let mut module = ObjectModule::new(obj_builder);

    // 1. Export `SOLID_RT_EXPECTED_ARCHIVE_SHA256` ([u8; 32]) in .rodata
    let sha_id = module
        .declare_data("SOLID_RT_EXPECTED_ARCHIVE_SHA256", Linkage::Export, false, false)
        .context("failed to declare SOLID_RT_EXPECTED_ARCHIVE_SHA256")?;
    let mut sha_desc = DataDescription::new();
    sha_desc.define(archive_sha256.to_vec().into_boxed_slice());
    sha_desc.set_align(8);
    module
        .define_data(sha_id, &sha_desc)
        .context("failed to define SOLID_RT_EXPECTED_ARCHIVE_SHA256")?;

    // 2. Export `SOLID_RT_STUB_CAPS_MARKER` read-only capability marker
    let ordered = topological_order(selected_caps);
    let cap_list: Vec<&str> = ordered.iter().map(|c| c.slug()).collect();
    let mut marker_bytes = Vec::new();
    marker_bytes.extend_from_slice(STUB_CAPS_MARKER_PREFIX);
    marker_bytes.extend_from_slice(cap_list.join(",").as_bytes());
    marker_bytes.push(0);
    let marker_id = module
        .declare_data("SOLID_RT_STUB_CAPS_MARKER", Linkage::Export, false, false)
        .context("failed to declare SOLID_RT_STUB_CAPS_MARKER")?;
    let mut marker_desc = DataDescription::new();
    marker_desc.define(marker_bytes.into_boxed_slice());
    marker_desc.set_align(1);
    module
        .define_data(marker_id, &marker_desc)
        .context("failed to define SOLID_RT_STUB_CAPS_MARKER")?;

    // 3. Export `solid_rt_link_manifest(hooks: *mut SolidRuntimeHooks)`
    let ptr_ty = module.target_config().pointer_type();
    let call_conv = module.target_config().default_call_conv;
    let mut sig = Signature::new(call_conv);
    sig.params.push(AbiParam::new(ptr_ty));

    let fn_id = module
        .declare_function("solid_rt_link_manifest", Linkage::Export, &sig)
        .context("failed to declare solid_rt_link_manifest")?;

    let mut ctx = module.make_context();
    ctx.func.signature = sig.clone();
    let mut fb_ctx = FunctionBuilderContext::new();
    {
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry_block = fb.create_block();
        fb.append_block_params_for_function_params(entry_block);
        fb.switch_to_block(entry_block);
        fb.seal_block(entry_block);
        let hooks_ptr = fb.block_params(entry_block)[0];

        for cap in &ordered {
            if let Some(sym) = cap.register_symbol() {
                let callee_id = module
                    .declare_function(sym, Linkage::Import, &sig)
                    .with_context(|| format!("failed to declare capability hook '{sym}'"))?;
                let callee_ref = module.declare_func_in_func(callee_id, fb.func);
                fb.ins().call(callee_ref, &[hooks_ptr]);
            }
        }

        let target_cfg = module.target_config();
        fb.ins().return_(&[]);
        fb.finalize(target_cfg);
    }

    module
        .define_function(fn_id, &mut ctx)
        .context("failed to define solid_rt_link_manifest")?;
    module.clear_context(&mut ctx);

    let product = module.finish();
    let obj_bytes = product
        .emit()
        .context("failed to emit solid_app_glue.o object bytes")?;
    Ok(obj_bytes)
}

/// Locates the offline multi-format `lld` linker without performing any network activity.
///
/// Search order:
/// 1. `SOLID_LLD` env var (if set)
/// 2. Sibling `solid-lld` / `solid-lld.exe` next to the `solid` binary (resolving symlinks)
/// 3. `$SOLID_HOME/solid-lld` or `~/.solid/solid-lld`
/// 4. `lld` / `ld.lld` on `PATH`
/// 5. `rust-lld` inside `rustc --print sysroot` (developer toolchain fallback)
pub fn resolve_lld_binary() -> Result<PathBuf> {
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    let bundled_name = format!("solid-lld{exe_suffix}");

    if let Ok(custom) = std::env::var("SOLID_LLD") {
        let p = PathBuf::from(custom.trim());
        if p.is_file() {
            return Ok(p);
        }
        bail!("SOLID_LLD points to '{}' which does not exist", p.display());
    }

    if let Ok(exe) = std::env::current_exe() {
        let canon = fs::canonicalize(&exe).unwrap_or_else(|_| exe.clone());
        for cand_exe in [&canon, &exe] {
            if let Some(dir) = cand_exe.parent() {
                for name in [bundled_name.as_str(), "rust-lld", "lld"] {
                    let cand = dir.join(name);
                    if cand.is_file() {
                        return Ok(cand);
                    }
                }
            }
        }
    }

    let solid_home = std::env::var("SOLID_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var("HOME").ok().map(|h| PathBuf::from(h).join(".solid")));
    if let Some(home) = solid_home {
        let cand = home.join(&bundled_name);
        if cand.is_file() {
            return Ok(cand);
        }
    }

    // Check PATH for `solid-lld` or `lld` (not GNU ld; we specifically need multi-flavor LLD).
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            for name in [bundled_name.as_str(), "lld", "lld-22", "lld-21", "lld-20", "lld-19", "lld-18"] {
                let cand = dir.join(name);
                if cand.is_file() {
                    return Ok(cand);
                }
            }
        }
    }

    // Homebrew LLVM on macOS (common local dev setup before solid-lld is bundled).
    for brew_cand in [
        "/opt/homebrew/opt/lld@22/bin/lld",
        "/opt/homebrew/opt/lld/bin/lld",
        "/opt/homebrew/opt/llvm@22/bin/lld",
        "/opt/homebrew/opt/llvm/bin/lld",
        "/usr/local/opt/lld/bin/lld",
    ] {
        let p = Path::new(brew_cand);
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
    }

    // Fallback to `rust-lld` in the active rustc sysroot (offline developer fallback).
    if let Ok(sysroot_out) = Command::new("rustc").args(["--print", "sysroot"]).output() {
        if sysroot_out.status.success() {
            let sysroot = String::from_utf8_lossy(&sysroot_out.stdout).trim().to_string();
            let rustlib = Path::new(&sysroot).join("lib").join("rustlib");
            if let Ok(rd) = fs::read_dir(&rustlib) {
                for ent in rd.flatten() {
                    let cand = ent.path().join("bin").join(format!("rust-lld{exe_suffix}"));
                    if cand.is_file() {
                        return Ok(cand);
                    }
                }
            }
        }
    }

    bail!(
        "offline linker `solid-lld` (or `lld`) was not found next to `solid` or on PATH. \
         Reinstall Solid (`curl -fsSL https://solid.grexie.com/install.sh | sh`) or set SOLID_LLD=/path/to/lld."
    )
}

/// RAII owner-only (`0700`) temporary directory that cleans itself up on drop.
struct IsolatedTempDir(PathBuf);

impl IsolatedTempDir {
    fn new(prefix: &str) -> Result<Self> {
        let mut rnd = [0u8; 16];
        getrandom::getrandom(&mut rnd)
            .map_err(|e| anyhow!("OS CSPRNG unavailable while creating temp dir: {e}"))?;
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .with_context(|| format!("failed to create temp dir '{}'", dir.display()))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(&dir)
                .with_context(|| format!("failed to create temp dir '{}'", dir.display()))?;
        }
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for IsolatedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Extracts and verifies ONLY the required runtime pieces from `plugin`, synthesizes
/// `solid_app_glue.o`, invokes `lld` offline to compose a native ELF / Mach-O / PE executable,
/// embeds the signed `SOLARC` + `SOLIDPKG` payload (via `-sectcreate __SOLID __pkg` on Darwin
/// so ad-hoc codesign covers the entire executable, or EOF trailer on Linux/Windows),
/// and atomically writes the final executable to `output_path`.
///
/// Guarantees ZERO partial output files on failure!
#[allow(clippy::too_many_arguments)]
pub fn link_composed_executable(
    plugin: &VerifiedPlatformPlugin,
    target: NativeTarget,
    selected_caps: &BTreeSet<Capability>,
    archive_bytes: &[u8],
    archive_sha256: &[u8; 32],
    pq_trailer: Option<&[u8]>,
    sig_flags: u32,
    ed25519_sig: [u8; 64],
    output_path: &Path,
) -> Result<(crate::packer::PackageFooter, Vec<String>)> {
    let lld = resolve_lld_binary()?;
    let tmp = IsolatedTempDir::new(&format!("solid-link-{}", target.slug()))?;
    let m = plugin.manifest();

    // 1. Validate that the plugin provides every requested capability.
    let ordered_caps = topological_order(selected_caps);
    for cap in &ordered_caps {
        if !m.pieces.contains_key(cap) {
            bail!(
                "platform plugin '{}' does not contain required capability piece '{}'",
                plugin.path.display(),
                cap.slug()
            );
        }
    }

    // Helper to extract, verify, and write a signed blob into the isolated temp dir.
    let mut linked_object_names = Vec::new();
    let extract_to = |entry: &SignedBlobEntry, sub: &str| -> Result<PathBuf> {
        let raw = plugin.extract_verified_blob(entry)?;
        // Reject any path traversal in blob name.
        if entry.name.contains('/') || entry.name.contains('\\') || entry.name.contains("..") {
            bail!("unsafe blob filename '{}' in platform plugin", entry.name);
        }
        let dir = tmp.path().join(sub);
        fs::create_dir_all(&dir)?;
        let dst = dir.join(&entry.name);
        fs::write(&dst, &raw)?;
        Ok(dst)
    };

    // 2. Extract verified entry objects, CRT files, and ONLY the selected capability pieces.
    let mut entry_objs = Vec::new();
    for e in &m.entry_objects {
        linked_object_names.push(format!("entry:{}", e.name));
        entry_objs.push(extract_to(e, "entry")?);
    }

    let mut crt_prefix = Vec::new();
    for e in &m.crt_prefix {
        crt_prefix.push(extract_to(e, "crt")?);
    }
    let mut crt_libs = Vec::new();
    for e in &m.crt_libs {
        crt_libs.push(extract_to(e, "crt")?);
    }
    let mut crt_suffix = Vec::new();
    for e in &m.crt_suffix {
        crt_suffix.push(extract_to(e, "crt")?);
    }

    let mut piece_files = Vec::new();
    for cap in &ordered_caps {
        if let Some(entries) = m.pieces.get(cap) {
            for e in entries {
                linked_object_names.push(format!("{}:{}", cap.slug(), e.name));
                piece_files.push(extract_to(e, &format!("piece-{}", cap.slug()))?);
            }
        }
    }

    // 3. Synthesize `solid_app_glue.o` in pure Rust (zero C compiler!).
    let glue_bytes = synthesize_app_glue_object(target, selected_caps, archive_sha256)?;
    let glue_path = tmp.path().join("solid_app_glue.o");
    fs::write(&glue_path, &glue_bytes)?;
    linked_object_names.push("glue:solid_app_glue.o".to_string());

    let linked_tmp = tmp.path().join(if target.is_windows() {
        "linked.exe"
    } else {
        "linked"
    });

    // 4. Invoke `lld` with target-specific flags and dead-code stripping.
    let final_footer: crate::packer::PackageFooter;
    match m.linker_flavor.as_str() {
        "gnu" => {
            let mut cmd = Command::new(&lld);
            cmd.args([
                "-flavor",
                "gnu",
                "-m",
                &m.linker_arch,
                "-static",
                "--gc-sections",
                "--strip-all",
                "--eh-frame-hdr",
                "-z",
                "noexecstack",
            ]);
            for p in &crt_prefix {
                cmd.arg(p);
            }
            for o in &entry_objs {
                cmd.arg(o);
            }
            cmd.arg(&glue_path);
            cmd.arg("--start-group");
            for p in &piece_files {
                cmd.arg(p);
            }
            for c in &crt_libs {
                cmd.arg(c);
            }
            cmd.arg("--end-group");
            for s in &crt_suffix {
                cmd.arg(s);
            }
            cmd.arg("-o").arg(&linked_tmp);
            run_lld_checked(&mut cmd, target)?;

            let exe_len = fs::metadata(&linked_tmp)?.len();
            final_footer = crate::packer::PackageFooter {
                version: crate::packer::FOOTER_VERSION,
                archive_offset: exe_len,
                archive_len: archive_bytes.len() as u64,
                archive_sha256: *archive_sha256,
                sig_flags,
                signature: ed25519_sig,
            };
            let mut out = fs::OpenOptions::new().append(true).open(&linked_tmp)?;
            out.write_all(archive_bytes)?;
            if let Some(pqt) = pq_trailer {
                out.write_all(pqt)?;
            }
            out.write_all(&final_footer.to_bytes())?;
            out.flush()?;
        }
        "darwin" => {
            // Embed `SOLARC + SOLIDPQS + SOLIDPKG` directly inside Mach-O `__SOLID,__pkg`
            // BEFORE ad-hoc code signing so `codesign -vv --strict` passes on macOS even when
            // cross-linked offline from Linux amd64!
            let section_footer = crate::packer::PackageFooter {
                version: crate::packer::FOOTER_VERSION,
                archive_offset: 0,
                archive_len: archive_bytes.len() as u64,
                archive_sha256: *archive_sha256,
                sig_flags,
                signature: ed25519_sig,
            };
            let payload_path = tmp.path().join("solid_pkg_payload.bin");
            {
                let mut pf = File::create(&payload_path)?;
                pf.write_all(archive_bytes)?;
                if let Some(pqt) = pq_trailer {
                    pf.write_all(pqt)?;
                }
                pf.write_all(&section_footer.to_bytes())?;
                pf.flush()?;
            }
            let min_ver = if target == NativeTarget::DarwinAmd64 {
                "10.15"
            } else {
                "11.0"
            };
            let mut cmd = Command::new(&lld);
            cmd.args([
                "-flavor",
                "darwin",
                "-arch",
                &m.linker_arch,
                "-platform_version",
                "macos",
                min_ver,
                "27.0",
                "-dead_strip",
                "-adhoc_codesign",
                "-w",
                "-sectcreate",
                "__SOLID",
                "__pkg",
            ]);
            cmd.arg(&payload_path);
            for o in &entry_objs {
                cmd.arg(o);
            }
            cmd.arg(&glue_path);
            for p in &piece_files {
                cmd.arg(p);
            }
            for c in &crt_libs {
                cmd.arg(c);
            }
            cmd.arg("-o").arg(&linked_tmp);
            run_lld_checked(&mut cmd, target)?;

            // Report section file offset in returned footer so callers see >0 offset.
            let mut f = File::open(&linked_tmp)?;
            let total_len = f.metadata()?.len();
            let sect_off = find_macho_solid_pkg_section(&mut f, total_len)?
                .map(|(off, _)| off)
                .unwrap_or(1);
            final_footer = crate::packer::PackageFooter {
                archive_offset: sect_off,
                ..section_footer
            };
        }
        "link" => {
            let mut cmd = Command::new(&lld);
            cmd.args([
                "-flavor",
                "link",
                "-lldmingw",
                "-NOLOGO",
                &format!("-MACHINE:{}", m.linker_arch),
                "-SUBSYSTEM:CONSOLE",
                "-STACK:16777216",
                "-NXCOMPAT",
                "-OPT:REF",
                "-OPT:ICF",
                "-ALTERNATENAME:__image_base__=__ImageBase",
            ]);
            for o in &entry_objs {
                cmd.arg(o);
            }
            cmd.arg(&glue_path);
            for p in &piece_files {
                cmd.arg(p);
            }
            for c in &crt_libs {
                cmd.arg(c);
            }
            cmd.arg(format!("-OUT:{}", linked_tmp.display()));
            run_lld_checked(&mut cmd, target)?;

            let exe_len = fs::metadata(&linked_tmp)?.len();
            final_footer = crate::packer::PackageFooter {
                version: crate::packer::FOOTER_VERSION,
                archive_offset: exe_len,
                archive_len: archive_bytes.len() as u64,
                archive_sha256: *archive_sha256,
                sig_flags,
                signature: ed25519_sig,
            };
            let mut out = fs::OpenOptions::new().append(true).open(&linked_tmp)?;
            out.write_all(archive_bytes)?;
            if let Some(pqt) = pq_trailer {
                out.write_all(pqt)?;
            }
            out.write_all(&final_footer.to_bytes())?;
            out.flush()?;
        }
        other => bail!("unsupported linker_flavor '{other}' in platform plugin"),
    }

    // 5. Verify linked output binary header & arch before moving atomically to output_path!
    let mut head = vec![0u8; 4096];
    {
        let mut f = File::open(&linked_tmp)?;
        let n = f.read(&mut head)?;
        head.truncate(n);
    }
    target.verify_executable_format(&head)?;

    atomic_install_executable(&linked_tmp, output_path, !target.is_windows())?;
    Ok((final_footer, linked_object_names))
}

fn run_lld_checked(cmd: &mut Command, target: NativeTarget) -> Result<()> {
    let out = cmd.output().with_context(|| {
        format!(
            "failed to execute offline linker `lld` while composing {} executable",
            target.label()
        )
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        bail!(
            "offline linker failed for {} (status={}):\n{}{}",
            target.label(),
            out.status,
            stderr,
            stdout
        );
    }
    Ok(())
}

/// Atomically installs `src_tmp` to `dest_path` (temp sibling + rename) so no partial output
/// file is ever left behind if anything fails or is interrupted.
pub fn atomic_install_executable(src_tmp: &Path, dest_path: &Path, make_exec: bool) -> Result<()> {
    if let Some(parent) = dest_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd)
        .map_err(|e| anyhow!("OS CSPRNG unavailable while finalizing output: {e}"))?;
    let staged = parent.join(format!(
        ".solid-pkg-tmp-{}-{}",
        std::process::id(),
        hex::encode(rnd)
    ));
    let copy_res = (|| -> Result<()> {
        fs::copy(src_tmp, &staged).with_context(|| {
            format!("failed to stage packaged executable at '{}'", staged.display())
        })?;
        #[cfg(unix)]
        if make_exec {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&staged)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&staged, perms)?;
        }
        fs::rename(&staged, dest_path).with_context(|| {
            format!(
                "failed to move packaged executable into '{}'",
                dest_path.display()
            )
        })?;
        Ok(())
    })();
    if copy_res.is_err() {
        let _ = fs::remove_file(&staged);
    }
    copy_res
}

/// Detects the supported capabilities of a user-supplied `--stub <local-path>` binary.
///
/// Verification order:
/// 1. Strict binary format & CPU architecture match for `target`.
/// 2. Embedded `SOLID_STUB_CAPS_V1:<csv>` `.rodata` marker (present in `solid` CLI and every
///    composed Solid executable).
/// 3. Existing `SOLIDPKG` / `__SOLID,__pkg` `[build_meta].capabilities` if stub is a packaged binary.
/// 4. Optional sidecar `<stub>.caps` file containing comma-separated capability names.
/// 5. Legacy 0.9.0 `solid` CLI heuristic (contains `solid-cli` / `wasi:http/incoming-handler` +
///    `SOLIDPKG` markers, indicating full runtime support).
/// Otherwise fails closed so unverified or incompatible stubs cannot silently break at runtime.
pub fn inspect_override_stub(stub_path: &Path, target: NativeTarget) -> Result<BTreeSet<Capability>> {
    let bytes = fs::read(stub_path)
        .with_context(|| format!("failed to read --stub '{}'", stub_path.display()))?;
    target.verify_executable_format(&bytes).with_context(|| {
        format!(
            "--stub '{}' does not match target platform {}",
            stub_path.display(),
            target.label()
        )
    })?;

    // 1. Check embedded `SOLID_STUB_CAPS_V1:<csv>\0` marker.
    if let Some(pos) = find_subslice(&bytes, STUB_CAPS_MARKER_PREFIX) {
        let start = pos + STUB_CAPS_MARKER_PREFIX.len();
        let rest = &bytes[start..bytes.len().min(start + 512)];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        let csv = std::str::from_utf8(&rest[..end])
            .context("corrupt SOLID_STUB_CAPS_V1 marker in --stub binary")?;
        return crate::capabilities::parse_capabilities_flag(csv);
    }

    // 2. Check existing packaged bundle metadata if stub is itself a packaged Solid executable.
    if let Ok(Some(bundle)) = crate::packer::load_embedded_bundle(stub_path) {
        if let Some(ref bm) = bundle.manifest.build_meta {
            if !bm.capabilities.is_empty() {
                let mut set = BTreeSet::new();
                for c in &bm.capabilities {
                    set.insert(Capability::parse(c)?);
                }
                return Ok(crate::capabilities::transitive_closure(&set));
            }
        }
    }

    // 3. Check optional `<stub>.caps` sidecar file.
    let sidecar = PathBuf::from(format!("{}.caps", stub_path.display()));
    if sidecar.is_file() {
        let raw = fs::read_to_string(&sidecar)
            .with_context(|| format!("failed to read stub capabilities file '{}'", sidecar.display()))?;
        return crate::capabilities::parse_capabilities_flag(&raw);
    }

    // 4. Backwards-compatibility heuristic for legacy 0.9.0 full `solid` CLI binary stubs.
    if find_subslice(&bytes, b"SOLIDPKG").is_some()
        && find_subslice(&bytes, b"wasi:http/incoming-handler").is_some()
        && find_subslice(&bytes, b"solid-cli").is_some()
    {
        return Ok(Capability::ALL.iter().copied().collect());
    }

    bail!(
        "cannot verify capabilities of --stub '{}': binary contains no SOLID_STUB_CAPS_V1 marker \
         and no '{}.caps' sidecar file. Use an installed pkg-{}.solid-plugin or provide a \
         capability-tagged stub.",
        stub_path.display(),
        stub_path.display(),
        target.slug()
    )
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Locates the `(file_offset, section_size)` of `__SOLID,__pkg` inside a 64-bit Mach-O binary.
pub fn find_macho_solid_pkg_section(file: &mut File, total_len: u64) -> Result<Option<(u64, u64)>> {
    if total_len < 32 {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; 32];
    file.read_exact(&mut hdr)?;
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

/// Metadata trailer stored on bare-metal CLI executables for `solid inspect`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BareMetalMetadata {
    pub app: String,
    pub format: String,
    pub arch: String,
    pub text_bytes: usize,
    pub functions_compiled: usize,
    pub sha256: String,
    pub build_meta: PackageBuildMeta,
}

/// Encodes a compact `SOLBM01` footer trailer for non-Mach-O bare-metal executables.
pub fn encode_bare_metal_footer(meta: &BareMetalMetadata) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(meta)?;
    let mut out = Vec::with_capacity(8 + json.len() + 4 + 8);
    out.extend_from_slice(BARE_METAL_META_MAGIC);
    out.extend_from_slice(&json);
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(BARE_METAL_META_MAGIC);
    Ok(out)
}

/// Reads a `SOLBM01` bare-metal metadata footer if present at EOF (or within the last 16 KiB).
pub fn read_bare_metal_footer(bytes: &[u8]) -> Option<BareMetalMetadata> {
    if bytes.len() < 20 {
        return None;
    }
    let window_start = bytes.len().saturating_sub(16 * 1024);
    let window = &bytes[window_start..];
    for pos in (12..=window.len().saturating_sub(8)).rev() {
        if &window[pos..pos + 8] == BARE_METAL_META_MAGIC {
            let json_len = u32::from_le_bytes(window[pos - 4..pos].try_into().ok()?) as usize;
            if pos >= 12 + json_len {
                let start = pos - 4 - json_len;
                if &window[start - 8..start] == BARE_METAL_META_MAGIC {
                    if let Ok(meta) = serde_json::from_slice::<BareMetalMetadata>(
                        &window[start..start + json_len],
                    ) {
                        return Some(meta);
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesize_glue_object_succeeds_for_all_6_targets() {
        let sha = [0xABu8; 32];
        let cli_caps = BTreeSet::from([Capability::Core]);
        let full_caps: BTreeSet<Capability> = Capability::ALL.iter().copied().collect();

        for target in NativeTarget::ALL {
            let cli_obj = synthesize_app_glue_object(*target, &cli_caps, &sha)
                .unwrap_or_else(|e| panic!("CLI glue failed for {}: {e:#}", target.label()));
            let full_obj = synthesize_app_glue_object(*target, &full_caps, &sha)
                .unwrap_or_else(|e| panic!("full glue failed for {}: {e:#}", target.label()));
            assert!(cli_obj.len() > 64, "empty CLI glue for {}", target.label());
            assert!(full_obj.len() > cli_obj.len(), "full glue should reference capability hooks for {}", target.label());
            assert!(
                find_subslice(&cli_obj, b"SOLID_STUB_CAPS_V1:core\0").is_some(),
                "CLI glue missing capability marker for {}",
                target.label()
            );
            assert!(
                find_subslice(&cli_obj, b"solid_rt_register_inbound_http").is_none(),
                "CLI glue must NEVER reference inbound-http for {}",
                target.label()
            );
            assert!(
                find_subslice(&full_obj, b"solid_rt_register_inbound_http").is_some(),
                "full glue must reference inbound-http for {}",
                target.label()
            );
        }
    }

    #[test]
    fn signed_platform_plugin_roundtrip_and_tamper_wrong_platform_version_rejection() {
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let vk = sk.verifying_key();

        let mut pieces = BTreeMap::new();
        pieces.insert(
            Capability::Core,
            vec![("libsolid_rt_core.a".to_string(), b"!<arch>\ncore-piece-payload".to_vec())],
        );
        pieces.insert(
            Capability::NetTcpTls,
            vec![("libsolid_rt_net.a".to_string(), b"!<arch>\nnet-piece-payload".to_vec())],
        );

        let build = PlatformPluginBuildInput {
            cli_version: "0.9.1".to_string(),
            runtime_version: "0.9.1".to_string(),
            target: NativeTarget::LinuxAmd64,
            wasmtime_version: "50.0.5".to_string(),
            bare_metal_assembler: Some(("solid-pkg-plugin.wasm".to_string(), b"\0asm\x0d\0\x01\0".to_vec())),
            entry_objects: vec![("symbols.o".to_string(), b"\x7fELFdummy".to_vec())],
            crt_prefix: vec![],
            crt_libs: vec![],
            crt_suffix: vec![],
            pieces,
        };

        let (bytes, manifest) = encode_signed_platform_plugin(&build, &sk).unwrap();
        let tmp = IsolatedTempDir::new("solid-pplg-test").unwrap();
        let p = tmp.path().join("pkg-linux-amd64.solid-plugin");
        fs::write(&p, &bytes).unwrap();

        // 1. Valid open & piece extraction succeeds!
        let verified =
            VerifiedPlatformPlugin::open_and_verify_with_key(&p, NativeTarget::LinuxAmd64, "0.9.1", &vk)
                .unwrap();
        assert_eq!(verified.manifest().runtime_hash, manifest.runtime_hash);
        let core_entry = &verified.manifest().pieces[&Capability::Core][0];
        let core_raw = verified.extract_verified_blob(core_entry).unwrap();
        assert_eq!(core_raw, b"!<arch>\ncore-piece-payload");

        // 2. Wrong platform rejected!
        let err = VerifiedPlatformPlugin::open_and_verify_with_key(
            &p,
            NativeTarget::DarwinArm64,
            "0.9.1",
            &vk,
        )
        .err()
        .expect("wrong platform must fail");
        assert!(err.to_string().contains("wrong-platform"), "unexpected err: {err}");

        // 3. Version mismatch rejected!
        let err = VerifiedPlatformPlugin::open_and_verify_with_key(
            &p,
            NativeTarget::LinuxAmd64,
            "0.9.2",
            &vk,
        )
        .err()
        .expect("version mismatch must fail");
        assert!(
            err.to_string().contains("incompatible plugin version"),
            "unexpected err: {err}"
        );

        // 4. Wrong verifying key rejected!
        let wrong_vk = SigningKey::from_bytes(&[0x99u8; 32]).verifying_key();
        assert!(VerifiedPlatformPlugin::open_and_verify_with_key(
            &p,
            NativeTarget::LinuxAmd64,
            "0.9.1",
            &wrong_vk
        )
        .is_err());

        // 5. Tampered piece byte (even at very end of file!) rejected immediately on open!
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        let tp = tmp.path().join("tampered.solid-plugin");
        fs::write(&tp, &tampered).unwrap();
        let err = VerifiedPlatformPlugin::open_and_verify_with_key(
            &tp,
            NativeTarget::LinuxAmd64,
            "0.9.1",
            &vk,
        )
        .err()
        .expect("tampered plugin byte must fail on open");
        assert!(err.to_string().contains("payload SHA-256 mismatch"));
    }
}
