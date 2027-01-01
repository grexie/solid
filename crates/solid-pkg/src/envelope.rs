use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solid_core::SolidEngine;
use wasm_encoder::{
    CanonicalFunctionSection, Component as ComponentEncoder, ComponentAliasSection,
    ComponentExportKind, ComponentExportSection, ComponentSectionId, ComponentTypeSection,
    ExportKind, InstanceSection, ModuleArg, RawSection,
};
use wasmparser::{Parser, Payload, Validator};

pub const SOLID_MAGIC: &[u8; 8] = b"SOLID01\0";
pub const SOLID_ENVELOPE_VERSION: u32 = 1;
pub const RUNTIME_STUB_MAGIC: &[u8; 4] = b"SRT1";

/// Reference to a language runtime stub embedded in (or deduplicated from) a `.solid` artifact.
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

/// Plugin manifest metadata embedded in a `.solid-plugin` header for fast, zero-Wasmtime
/// enumeration at startup (`solid --help`, `solid plugins`, on-demand dispatch).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifestMeta {
    /// Plugin protocol version (e.g. `"solid-plugin/1"`).
    pub protocol: String,
    /// Plugin role/kind (e.g. `"language-host"`, `"linter"`, `"formatter"`, `"deployer"`).
    pub kind: String,
    /// Optional language identifier when `kind == "language-host"` (e.g. `"typescript"`, `"ruby"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// CLI flags / aliases advertised by this plugin (e.g. `["--typescript", "--ts"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cli_flags: Vec<String>,
    /// File extensions handled by this plugin (e.g. `["ts", "mts", "cts", "tsx"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    /// Project manifest files recognized by this plugin (e.g. `["package.json", "tsconfig.json"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifests: Vec<String>,
    /// Human-readable one-line summary for fast enumeration.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// Metadata header stored inside a `.solid` artifact envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SolidMetadata {
    pub version: u32,
    pub name: String,
    pub entry: String,
    pub component_sha256: String,
    pub cwasm_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwasm_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_stub: Option<RuntimeStubRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<PluginManifestMeta>,
    /// Optional NIST FIPS 204 ML-DSA-65 post-quantum signature (`"mldsa65:<base64>"`, `PQ-006`)
    /// over the canonical `signing_digest` (computed with `pq_signature = None` for full v1 compat).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

/// Decoded `.solid` artifact containing portable `wasip2` component bytes,
/// optional precompiled `.cwasm` slice, optional Ed25519 signature, and optional language runtime stub.
#[derive(Debug, Clone)]
pub struct SolidArtifact {
    pub metadata: SolidMetadata,
    pub component_bytes: Vec<u8>,
    pub cwasm_bytes: Option<Vec<u8>>,
    pub signature: Option<[u8; 64]>,
    pub runtime_stub_bytes: Option<Vec<u8>>,
}

impl SolidArtifact {
    /// Parses `.wat` text or `.wasm` binary into a validated `wasip2` component and wraps it
    /// in a `.solid` envelope.
    pub fn build_from_bytes(
        input: &[u8],
        name: impl Into<String>,
        precompile_engine: Option<&SolidEngine>,
        signing_key: Option<&SigningKey>,
    ) -> Result<Self> {
        let wasm_bytes = parse_wat_or_wasm(input)?;
        let component_bytes = ensure_component(&wasm_bytes)?;

        // Validate final component bytes with wasmparser.
        Validator::new()
            .validate_all(&component_bytes)
            .context("failed to validate WebAssembly component")?;

        let entry = detect_entry_export(&component_bytes);
        let component_sha256 = hex::encode(Sha256::digest(&component_bytes));

        let (cwasm_bytes, cwasm_target, cwasm_sha256) = if let Some(engine) = precompile_engine {
            let compiled = engine
                .compile_component(&component_bytes)
                .context("failed to compile component for .cwasm precompilation")?;
            let serialized = engine
                .serialize_component(&compiled)
                .context("failed to serialize .cwasm slice")?;
            let sha = hex::encode(Sha256::digest(&serialized));
            (
                Some(serialized),
                Some(format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)),
                Some(sha),
            )
        } else {
            (None, None, None)
        };

        let metadata = SolidMetadata {
            version: SOLID_ENVELOPE_VERSION,
            name: name.into(),
            entry,
            component_sha256,
            cwasm_target,
            cwasm_sha256,
            runtime_stub: None,
            plugin: None,
            pq_signature: None,
        };

        let mut artifact = Self {
            metadata,
            component_bytes,
            cwasm_bytes,
            signature: None,
            runtime_stub_bytes: None,
        };

        if let Some(sk) = signing_key {
            let digest = artifact.signing_digest()?;
            let sig = sk.sign(&digest);
            artifact.signature = Some(sig.to_bytes());
        }

        Ok(artifact)
    }

    /// Attaches a target-specific AOT precompiled native machine-code `.cwasm` slice to this
    /// `.solid` artifact (re-signing if `signing_key` is provided).
    pub fn with_precompiled_target(
        mut self,
        target_label: impl Into<String>,
        cwasm_bytes: Vec<u8>,
        signing_key: Option<&SigningKey>,
    ) -> Result<Self> {
        let sha = hex::encode(Sha256::digest(&cwasm_bytes));
        self.metadata.cwasm_target = Some(target_label.into());
        self.metadata.cwasm_sha256 = Some(sha);
        self.cwasm_bytes = Some(cwasm_bytes);
        if let Some(sk) = signing_key {
            let digest = self.signing_digest()?;
            let sig = sk.sign(&digest);
            self.signature = Some(sig.to_bytes());
        } else {
            self.signature = None;
        }
        Ok(self)
    }

    /// Attaches plugin manifest metadata to a `.solid-plugin` envelope (re-signing if needed).
    pub fn with_plugin_metadata(
        mut self,
        plugin: PluginManifestMeta,
        signing_key: Option<&SigningKey>,
    ) -> Result<Self> {
        self.metadata.plugin = Some(plugin);
        if let Some(sk) = signing_key {
            let digest = self.signing_digest()?;
            let sig = sk.sign(&digest);
            self.signature = Some(sig.to_bytes());
        }
        Ok(self)
    }

    /// Reads ONLY the JSON metadata header from the start of a `.solid` or `.solid-plugin` file
    /// without reading or hashing the Wasm component payload (fast microsecond enumeration!).
    pub fn read_metadata_from_file(path: &std::path::Path) -> Result<SolidMetadata> {
        use std::io::Read;
        let mut f = std::fs::File::open(path)
            .with_context(|| format!("failed to open '{}'", path.display()))?;
        let mut prefix = [0u8; 12];
        f.read_exact(&mut prefix)
            .context("file too short for .solid header")?;
        if &prefix[..8] != SOLID_MAGIC {
            bail!("not a .solid envelope (invalid magic)");
        }
        let header_len = u32::from_le_bytes(prefix[8..12].try_into().unwrap()) as usize;
        if header_len == 0 || header_len > 1024 * 1024 {
            bail!("invalid .solid metadata header length: {header_len}");
        }
        let mut header_buf = vec![0u8; header_len];
        f.read_exact(&mut header_buf)
            .context("truncated .solid metadata header")?;
        let metadata: SolidMetadata =
            serde_json::from_slice(&header_buf).context("corrupt .solid metadata header")?;
        if metadata.version != SOLID_ENVELOPE_VERSION {
            bail!("unsupported .solid envelope version: {}", metadata.version);
        }
        Ok(metadata)
    }

    /// Attaches a language runtime stub to this `.solid` artifact (re-signing if `signing_key` is provided).
    pub fn with_runtime_stub(
        mut self,
        language: impl Into<String>,
        version: impl Into<String>,
        stub_bytes: Vec<u8>,
        signing_key: Option<&SigningKey>,
    ) -> Result<Self> {
        let sha256 = hex::encode(Sha256::digest(&stub_bytes));
        self.metadata.runtime_stub = Some(RuntimeStubRef {
            language: language.into(),
            version: version.into(),
            sha256,
            size: stub_bytes.len(),
        });
        self.runtime_stub_bytes = Some(stub_bytes);
        if let Some(sk) = signing_key {
            let digest = self.signing_digest()?;
            let sig = sk.sign(&digest);
            self.signature = Some(sig.to_bytes());
        }
        Ok(self)
    }

    /// Strips the inline runtime stub payload bytes (preserving `metadata.runtime_stub` reference)
    /// when `solid pkg` deduplicates the shared runtime stub into the bundle's runtime table.
    pub fn strip_runtime_stub_bytes(&mut self) -> Option<(RuntimeStubRef, Vec<u8>)> {
        let stub_ref = self.metadata.runtime_stub.clone()?;
        let bytes = self.runtime_stub_bytes.take()?;
        Some((stub_ref, bytes))
    }

    fn signing_digest(&self) -> Result<[u8; 32]> {
        // Compute digest with `pq_signature` cleared so dual Ed25519 + ML-DSA-65 signatures
        // bind the exact same canonical payload without breaking `.solid` v1 Ed25519 signatures.
        let mut canonical_meta = self.metadata.clone();
        canonical_meta.pq_signature = None;
        let header_json = serde_json::to_vec(&canonical_meta)?;
        let mut hasher = Sha256::new();
        hasher.update(SOLID_MAGIC);
        hasher.update((header_json.len() as u32).to_le_bytes());
        hasher.update(&header_json);
        hasher.update((self.component_bytes.len() as u64).to_le_bytes());
        hasher.update(&self.component_bytes);
        let cwasm_slice = self.cwasm_bytes.as_deref().unwrap_or(&[]);
        hasher.update((cwasm_slice.len() as u64).to_le_bytes());
        hasher.update(cwasm_slice);
        Ok(hasher.finalize().into())
    }

    /// Attaches a NIST FIPS 204 ML-DSA-65 post-quantum signature (`PQ-006`) to this `.solid`
    /// artifact without disturbing any existing Ed25519 v1 signature.
    pub fn sign_mldsa65(&mut self, seed: &[u8; 32]) -> Result<()> {
        use base64::Engine;
        let digest = self.signing_digest()?;
        let sig_bytes = crate::manifest::sign_mldsa65(seed, &digest)?;
        self.metadata.pq_signature = Some(format!(
            "mldsa65:{}",
            base64::engine::general_purpose::STANDARD.encode(sig_bytes)
        ));
        Ok(())
    }

    /// Verifies the artifact's payload hashes and NIST FIPS 204 ML-DSA-65 signature (`PQ-006`).
    pub fn verify_mldsa65_signature(&self, pq_public_key: &[u8]) -> Result<()> {
        use base64::Engine;
        self.verify_payload_hashes()?;
        let pq_sig_str = self.metadata.pq_signature.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "artifact '{}' has no ML-DSA-65 post-quantum signature",
                self.metadata.name
            )
        })?;
        let raw_b64 = pq_sig_str
            .strip_prefix("mldsa65:")
            .ok_or_else(|| anyhow::anyhow!("unsupported pq_signature scheme in .solid metadata"))?;
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(raw_b64.trim())
            .context("invalid base64 in .solid pq_signature")?;
        let digest = self.signing_digest()?;
        crate::manifest::verify_mldsa65(pq_public_key, &digest, &sig_bytes)
            .context("ML-DSA-65 signature verification failed for .solid artifact")
    }

    pub(crate) fn verify_payload_hashes(&self) -> Result<()> {
        let actual_comp = hex::encode(Sha256::digest(&self.component_bytes));
        if actual_comp != self.metadata.component_sha256 {
            bail!(
                ".solid component SHA-256 mismatch: expected {}, got {}",
                self.metadata.component_sha256,
                actual_comp
            );
        }
        match (&self.cwasm_bytes, &self.metadata.cwasm_sha256) {
            (Some(cwasm), Some(expected)) => {
                let actual_cwasm = hex::encode(Sha256::digest(cwasm));
                if &actual_cwasm != expected {
                    bail!(
                        ".solid cwasm SHA-256 mismatch: expected {expected}, got {actual_cwasm}"
                    );
                }
            }
            (Some(_), None) => {
                bail!(".solid envelope contains .cwasm payload without cwasm_sha256 in metadata");
            }
            (None, Some(_)) => {
                bail!(".solid metadata declares cwasm_sha256 but .cwasm payload is absent");
            }
            (None, None) => {}
        }
        if let Some(ref stub) = self.runtime_stub_bytes {
            let meta_stub = self.metadata.runtime_stub.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    ".solid envelope contains inline runtime stub bytes without metadata.runtime_stub"
                )
            })?;
            if stub.len() != meta_stub.size {
                bail!(
                    ".solid runtime stub size mismatch: expected {}, got {}",
                    meta_stub.size,
                    stub.len()
                );
            }
            let actual_stub = hex::encode(Sha256::digest(stub));
            if actual_stub != meta_stub.sha256 {
                bail!(
                    ".solid runtime stub SHA-256 mismatch: expected {}, got {}",
                    meta_stub.sha256,
                    actual_stub
                );
            }
        }
        Ok(())
    }

    /// Verifies the artifact's payload hashes and strict Ed25519 signature against `verifying_key`.
    pub fn verify_signature(&self, verifying_key: &VerifyingKey) -> Result<()> {
        self.verify_payload_hashes()?;
        let sig_bytes = self
            .signature
            .ok_or_else(|| anyhow::anyhow!("artifact '{}' is unsigned", self.metadata.name))?;
        let digest = self.signing_digest()?;
        let sig = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(&digest, &sig)
            .context("Ed25519 signature verification failed for .solid artifact")
    }

    /// Encodes this artifact into the binary `.solid` envelope format.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.verify_payload_hashes()?;
        let header_json = serde_json::to_vec(&self.metadata)?;
        let cwasm_len = self.cwasm_bytes.as_ref().map(|b| b.len()).unwrap_or(0);
        let mut out = Vec::with_capacity(
            8 + 4 + header_json.len() + 8 + self.component_bytes.len() + 8 + cwasm_len + 65,
        );
        out.extend_from_slice(SOLID_MAGIC);
        out.extend_from_slice(&(header_json.len() as u32).to_le_bytes());
        out.extend_from_slice(&header_json);
        out.extend_from_slice(&(self.component_bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.component_bytes);
        out.extend_from_slice(&(cwasm_len as u64).to_le_bytes());
        if let Some(cwasm) = &self.cwasm_bytes {
            out.extend_from_slice(cwasm);
        }
        if let Some(sig) = &self.signature {
            out.push(1u8);
            out.extend_from_slice(sig);
        } else {
            out.push(0u8);
        }
        if let Some(stub) = &self.runtime_stub_bytes {
            out.extend_from_slice(RUNTIME_STUB_MAGIC);
            out.extend_from_slice(&(stub.len() as u64).to_le_bytes());
            out.extend_from_slice(stub);
        }
        Ok(out)
    }

    /// Decodes a `.solid` artifact from binary envelope bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 || &bytes[..8] != SOLID_MAGIC {
            bail!("invalid .solid magic header");
        }
        let mut cursor = 8usize;

        let header_len = read_u32(bytes, &mut cursor)? as usize;
        let header_slice = read_slice(bytes, &mut cursor, header_len)?;
        let metadata: SolidMetadata =
            serde_json::from_slice(header_slice).context("corrupt .solid metadata header")?;
        if metadata.version != SOLID_ENVELOPE_VERSION {
            bail!("unsupported .solid envelope version: {}", metadata.version);
        }

        let comp_len = usize::try_from(read_u64(bytes, &mut cursor)?)
            .map_err(|_| anyhow::anyhow!("component length exceeds usize::MAX"))?;
        let component_bytes = read_slice(bytes, &mut cursor, comp_len)?.to_vec();

        let cwasm_len = usize::try_from(read_u64(bytes, &mut cursor)?)
            .map_err(|_| anyhow::anyhow!("cwasm length exceeds usize::MAX"))?;
        let cwasm_bytes = if cwasm_len > 0 {
            Some(read_slice(bytes, &mut cursor, cwasm_len)?.to_vec())
        } else {
            None
        };

        let has_sig = read_slice(bytes, &mut cursor, 1)?[0];
        let signature = match has_sig {
            0 => None,
            1 => {
                let sig_slice = read_slice(bytes, &mut cursor, 64)?;
                let mut arr = [0u8; 64];
                arr.copy_from_slice(sig_slice);
                Some(arr)
            }
            other => bail!("invalid .solid signature flag byte: {other}"),
        };

        let runtime_stub_bytes = if cursor < bytes.len() {
            let magic = read_slice(bytes, &mut cursor, 4)?;
            if magic != RUNTIME_STUB_MAGIC {
                bail!("unexpected trailing bytes in .solid envelope");
            }
            if metadata.runtime_stub.is_none() {
                bail!("inline SRT1 runtime stub bytes present without metadata.runtime_stub");
            }
            let slen = usize::try_from(read_u64(bytes, &mut cursor)?)
                .map_err(|_| anyhow::anyhow!("runtime stub length exceeds usize::MAX"))?;
            let stub = read_slice(bytes, &mut cursor, slen)?.to_vec();
            Some(stub)
        } else {
            None
        };

        if cursor != bytes.len() {
            bail!(
                "unexpected trailing bytes in .solid envelope ({} extra bytes)",
                bytes.len() - cursor
            );
        }

        let artifact = Self {
            metadata,
            component_bytes,
            cwasm_bytes,
            signature,
            runtime_stub_bytes,
        };
        artifact.verify_payload_hashes()?;
        Ok(artifact)
    }

    pub fn is_solid_envelope(bytes: &[u8]) -> bool {
        bytes.len() >= 8 && &bytes[..8] == SOLID_MAGIC
    }
}

fn read_u32(buf: &[u8], cursor: &mut usize) -> Result<u32> {
    let s = read_slice(buf, cursor, 4)?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

fn read_u64(buf: &[u8], cursor: &mut usize) -> Result<u64> {
    let s = read_slice(buf, cursor, 8)?;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

fn read_slice<'a>(buf: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("length overflow in .solid envelope"))?;
    if end > buf.len() {
        bail!("unexpected EOF while reading .solid envelope");
    }
    let slice = &buf[*cursor..end];
    *cursor = end;
    Ok(slice)
}

/// Parses either binary `.wasm` (module or component) or WebAssembly text `.wat` into Wasm bytes.
pub fn parse_wat_or_wasm(input: &[u8]) -> Result<Vec<u8>> {
    if input.starts_with(b"\0asm") {
        Ok(input.to_vec())
    } else {
        let parsed = wat::parse_bytes(input).context("failed to parse WAT input")?;
        Ok(parsed.into_owned())
    }
}

/// Ensures `wasm_bytes` is a valid WebAssembly Component.
///
/// - If already a component, returns as-is.
/// - If a core Wasm module with WIT component-type sections, encodes via `wit-component`.
/// - If a plain core Wasm module (e.g. from hand-written `.wat` exporting `run` or `_start`),
///   wraps it directly into a valid Component exporting `run: func()`.
pub fn ensure_component(wasm_bytes: &[u8]) -> Result<Vec<u8>> {
    if Parser::is_component(wasm_bytes) {
        return Ok(wasm_bytes.to_vec());
    }

    // Check if the core module has component-type metadata for wit-component.
    let mut has_component_type = false;
    let mut exported_entry: Option<String> = None;
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        match payload? {
            Payload::CustomSection(s) if s.name().starts_with("component-type") => {
                has_component_type = true;
            }
            Payload::ExportSection(reader) => {
                for export in reader {
                    let export = export?;
                    if export.kind == wasmparser::ExternalKind::Func
                        && (export.name == "run" || export.name == "_start")
                    {
                        exported_entry = Some(export.name.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    if has_component_type {
        let encoded = wit_component::ComponentEncoder::default()
            .module(wasm_bytes)
            .context("wit-component module load failed")?
            .validate(true)
            .encode()
            .context("wit-component encode failed")?;
        return Ok(encoded);
    }

    // Wrap plain core module into a Component exporting `run: func()`.
    let mut comp = ComponentEncoder::new();
    comp.section(&RawSection {
        id: ComponentSectionId::CoreModule as u8,
        data: wasm_bytes,
    });

    let mut instances = InstanceSection::new();
    instances.instantiate(0, Vec::<(&str, ModuleArg)>::new());
    comp.section(&instances);

    if let Some(entry_name) = exported_entry {
        let mut aliases = ComponentAliasSection::new();
        aliases.alias(wasm_encoder::Alias::CoreInstanceExport {
            instance: 0,
            kind: ExportKind::Func,
            name: &entry_name,
        });
        comp.section(&aliases);

        let mut types = ComponentTypeSection::new();
        types
            .function()
            .params(Vec::<(&str, wasm_encoder::ComponentValType)>::new())
            .results(Vec::<(&str, wasm_encoder::ComponentValType)>::new());
        comp.section(&types);

        let mut canon = CanonicalFunctionSection::new();
        canon.lift(0, 0, Vec::<wasm_encoder::CanonicalOption>::new());
        comp.section(&canon);

        let mut exports = ComponentExportSection::new();
        exports.export("run", ComponentExportKind::Func, 0, None);
        comp.section(&exports);
    }

    Ok(comp.finish())
}

fn detect_entry_export(component_bytes: &[u8]) -> String {
    for payload in Parser::new(0).parse_all(component_bytes) {
        if let Ok(Payload::ComponentExportSection(reader)) = payload {
            for exp in reader.into_iter().flatten() {
                if exp.name.0.starts_with("wasi:http/incoming-handler") {
                    return "wasi:http/incoming-handler".to_string();
                }
                if exp.name.0.starts_with("wasi:cli/run") {
                    return "wasi:cli/run".to_string();
                }
                if exp.name.0 == "run" {
                    return "run".to_string();
                }
            }
        }
    }
    "wasi:cli/run".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use solid_core::MeteringConfig;

    #[test]
    fn signature_binds_cwasm_and_rejects_tampering_trailing_bytes_and_orphan_stub() {
        let engine = SolidEngine::new(MeteringConfig::unmetered()).unwrap();
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let vk = sk.verifying_key();

        let art = SolidArtifact::build_from_bytes(
            b"(module (func (export \"run\") (nop)))",
            "signed-cwasm",
            Some(&engine),
            Some(&sk),
        )
        .unwrap();
        assert!(art.cwasm_bytes.is_some());
        assert!(art.metadata.cwasm_sha256.is_some());
        art.verify_signature(&vk).unwrap();

        let encoded = art.to_bytes().unwrap();
        let decoded = SolidArtifact::from_bytes(&encoded).unwrap();
        decoded.verify_signature(&vk).unwrap();

        // 1. Tampering with .cwasm bytes in memory must fail verify_signature!
        let mut tampered = decoded.clone();
        if let Some(ref mut cw) = tampered.cwasm_bytes {
            cw[0] ^= 0xff;
        }
        assert!(tampered.verify_signature(&vk).is_err());

        // 2. Tampering with .cwasm bytes in serialized envelope must fail from_bytes!
        let mut raw_tampered = encoded.clone();
        // Flip a byte inside the cwasm region (well before the trailing 65-byte sig)
        let cwasm_len = art.cwasm_bytes.as_ref().unwrap().len();
        let flip_idx = raw_tampered.len() - 65 - cwasm_len / 2;
        raw_tampered[flip_idx] ^= 0x01;
        assert!(SolidArtifact::from_bytes(&raw_tampered).is_err());

        // 3. Arbitrary trailing bytes must be rejected by from_bytes!
        let mut with_trailing = encoded.clone();
        with_trailing.extend_from_slice(b"EXTRA_GARBAGE");
        assert!(SolidArtifact::from_bytes(&with_trailing).is_err());

        // 4. Inline SRT1 runtime stub without metadata.runtime_stub must be rejected!
        let mut with_orphan_stub = encoded.clone();
        with_orphan_stub.extend_from_slice(RUNTIME_STUB_MAGIC);
        with_orphan_stub.extend_from_slice(&(4u64).to_le_bytes());
        with_orphan_stub.extend_from_slice(b"evil");
        assert!(SolidArtifact::from_bytes(&with_orphan_stub).is_err());
    }

    #[test]
    fn pq_006_dual_ed25519_strict_and_mldsa65_artifact_signing_roundtrip_and_tamper_rejection() {
        let ed_sk = SigningKey::from_bytes(&[77u8; 32]);
        let ed_vk = ed_sk.verifying_key();
        let pq_seed = [91u8; 32];
        let pq_pk = crate::manifest::derive_mldsa65_public_key(&pq_seed);

        let mut art = SolidArtifact::build_from_bytes(
            b"(module (func (export \"run\") (nop)))",
            "pq-signed",
            None,
            Some(&ed_sk),
        )
        .unwrap();
        // Attach ML-DSA-65 post-quantum signature alongside v1 Ed25519 signature.
        art.sign_mldsa65(&pq_seed).unwrap();

        let encoded = art.to_bytes().unwrap();
        let decoded = SolidArtifact::from_bytes(&encoded).unwrap();
        // Both classical strict Ed25519 AND post-quantum ML-DSA-65 verify cleanly!
        decoded.verify_signature(&ed_vk).unwrap();
        decoded.verify_mldsa65_signature(&pq_pk).unwrap();

        // Wrong ML-DSA-65 public key must fail!
        let wrong_pq_pk = crate::manifest::derive_mldsa65_public_key(&[12u8; 32]);
        assert!(decoded.verify_mldsa65_signature(&wrong_pq_pk).is_err());

        // Tampered metadata name must break BOTH Ed25519 and ML-DSA-65!
        let mut tampered = decoded.clone();
        tampered.metadata.name = "evil".to_string();
        assert!(tampered.verify_signature(&ed_vk).is_err());
        assert!(tampered.verify_mldsa65_signature(&pq_pk).is_err());
    }
}
