use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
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

/// Metadata header stored inside a `.solid` artifact envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SolidMetadata {
    pub version: u32,
    pub name: String,
    pub entry: String,
    pub component_sha256: String,
    pub cwasm_target: Option<String>,
}

/// Decoded `.solid` artifact containing portable `wasip2` component bytes,
/// optional precompiled `.cwasm` slice, and optional Ed25519 signature.
#[derive(Debug, Clone)]
pub struct SolidArtifact {
    pub metadata: SolidMetadata,
    pub component_bytes: Vec<u8>,
    pub cwasm_bytes: Option<Vec<u8>>,
    pub signature: Option<[u8; 64]>,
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

        let (cwasm_bytes, cwasm_target) = if let Some(engine) = precompile_engine {
            let compiled = engine
                .compile_component(&component_bytes)
                .context("failed to compile component for .cwasm precompilation")?;
            let serialized = engine
                .serialize_component(&compiled)
                .context("failed to serialize .cwasm slice")?;
            (
                Some(serialized),
                Some(format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)),
            )
        } else {
            (None, None)
        };

        let metadata = SolidMetadata {
            version: SOLID_ENVELOPE_VERSION,
            name: name.into(),
            entry,
            component_sha256,
            cwasm_target,
        };

        let mut artifact = Self {
            metadata,
            component_bytes,
            cwasm_bytes,
            signature: None,
        };

        if let Some(sk) = signing_key {
            let digest = artifact.signing_digest()?;
            let sig = sk.sign(&digest);
            artifact.signature = Some(sig.to_bytes());
        }

        Ok(artifact)
    }

    fn signing_digest(&self) -> Result<[u8; 32]> {
        let header_json = serde_json::to_vec(&self.metadata)?;
        let mut hasher = Sha256::new();
        hasher.update(SOLID_MAGIC);
        hasher.update((header_json.len() as u32).to_le_bytes());
        hasher.update(&header_json);
        hasher.update((self.component_bytes.len() as u64).to_le_bytes());
        hasher.update(&self.component_bytes);
        Ok(hasher.finalize().into())
    }

    /// Verifies the artifact's Ed25519 signature against `verifying_key`.
    pub fn verify_signature(&self, verifying_key: &VerifyingKey) -> Result<()> {
        let sig_bytes = self
            .signature
            .ok_or_else(|| anyhow::anyhow!("artifact '{}' is unsigned", self.metadata.name))?;
        let digest = self.signing_digest()?;
        let sig = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify(&digest, &sig)
            .context("Ed25519 signature verification failed for .solid artifact")
    }

    /// Encodes this artifact into the binary `.solid` envelope format.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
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

        let comp_len = read_u64(bytes, &mut cursor)? as usize;
        let component_bytes = read_slice(bytes, &mut cursor, comp_len)?.to_vec();

        let actual_sha = hex::encode(Sha256::digest(&component_bytes));
        if actual_sha != metadata.component_sha256 {
            bail!(
                ".solid component SHA-256 mismatch: expected {}, got {}",
                metadata.component_sha256,
                actual_sha
            );
        }

        let cwasm_len = read_u64(bytes, &mut cursor)? as usize;
        let cwasm_bytes = if cwasm_len > 0 {
            Some(read_slice(bytes, &mut cursor, cwasm_len)?.to_vec())
        } else {
            None
        };

        let has_sig = *read_slice(bytes, &mut cursor, 1)?
            .first()
            .unwrap_or(&0);
        let signature = if has_sig == 1 {
            let sig_slice = read_slice(bytes, &mut cursor, 64)?;
            let mut arr = [0u8; 64];
            arr.copy_from_slice(sig_slice);
            Some(arr)
        } else {
            None
        };

        Ok(Self {
            metadata,
            component_bytes,
            cwasm_bytes,
            signature,
        })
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
