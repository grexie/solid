//! Release packager & Ed25519 signer for `SOLPPLG2` platform runtime plugins
//! (`pkg-<slug>.solid-plugin`) and `SHA256SUMS-<ver>.txt` files.

use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Deserialize;
use solid_pkg::capabilities::Capability;
use solid_pkg::manifest::parse_ed25519_signing_key;
use solid_pkg::platform_plugin::{
    encode_signed_platform_plugin, release_verifying_key, NativeTarget, PlatformPluginBuildInput,
    VerifiedPlatformPlugin,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

#[derive(Deserialize)]
struct PackSpec {
    cli_version: String,
    runtime_version: String,
    platform: String,
    wasmtime_version: String,
    #[serde(default)]
    bare_metal_assembler: Option<PathBuf>,
    entry_objects: Vec<PathBuf>,
    #[serde(default)]
    crt_prefix: Vec<PathBuf>,
    #[serde(default)]
    crt_libs: Vec<PathBuf>,
    #[serde(default)]
    crt_suffix: Vec<PathBuf>,
    pieces: BTreeMap<String, Vec<PathBuf>>,
}

fn read_named_file(path: &PathBuf) -> Result<(String, Vec<u8>)> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid filename '{}'", path.display()))?
        .to_string();
    let bytes = fs::read(path).with_context(|| format!("failed to read '{}'", path.display()))?;
    Ok((name, bytes))
}

fn load_signing_key(path: &PathBuf) -> Result<SigningKey> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read signing key '{}'", path.display()))?;
    parse_ed25519_signing_key(raw.trim())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        bail!(
            "usage:\n  \
             solid-pkg-pack pack <spec.json> <signing-key-file> <out.solid-plugin>\n  \
             solid-pkg-pack sign-file <input-file> <signing-key-file> <out.sig>\n  \
             solid-pkg-pack verify-file <input-file> <sig-file> [pubkey-hex]\n  \
             solid-pkg-pack verify-plugin <plugin.solid-plugin> <platform> <cli-version>"
        );
    }

    match args[1].as_str() {
        "pack" => {
            if args.len() != 5 {
                bail!("usage: solid-pkg-pack pack <spec.json> <signing-key-file> <out.solid-plugin>");
            }
            let spec_raw = fs::read_to_string(&args[2])?;
            let spec: PackSpec = serde_json::from_str(&spec_raw)?;
            let sk = load_signing_key(&PathBuf::from(&args[3]))?;
            let out_path = PathBuf::from(&args[4]);
            let target = NativeTarget::parse(&spec.platform)?;

            let bare_metal_assembler = spec
                .bare_metal_assembler
                .as_ref()
                .map(read_named_file)
                .transpose()?;
            let mut entry_objects = Vec::new();
            for p in &spec.entry_objects {
                entry_objects.push(read_named_file(p)?);
            }
            let mut crt_prefix = Vec::new();
            for p in &spec.crt_prefix {
                crt_prefix.push(read_named_file(p)?);
            }
            let mut crt_libs = Vec::new();
            for p in &spec.crt_libs {
                crt_libs.push(read_named_file(p)?);
            }
            let mut crt_suffix = Vec::new();
            for p in &spec.crt_suffix {
                crt_suffix.push(read_named_file(p)?);
            }
            let mut pieces = BTreeMap::new();
            for (cap_str, paths) in &spec.pieces {
                let cap = Capability::parse(cap_str)?;
                let mut list = Vec::new();
                for p in paths {
                    list.push(read_named_file(p)?);
                }
                pieces.insert(cap, list);
            }

            let build_input = PlatformPluginBuildInput {
                cli_version: spec.cli_version.clone(),
                runtime_version: spec.runtime_version.clone(),
                target,
                wasmtime_version: spec.wasmtime_version.clone(),
                bare_metal_assembler,
                entry_objects,
                crt_prefix,
                crt_libs,
                crt_suffix,
                pieces,
            };

            let (encoded, manifest) = encode_signed_platform_plugin(&build_input, &sk)?;
            if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out_path, &encoded)?;

            // Self-verify EVERY blob right after writing!
            let verified = VerifiedPlatformPlugin::open_and_verify_with_key(
                &out_path,
                target,
                &spec.cli_version,
                &sk.verifying_key(),
            )?;
            if let Some(ref bm) = verified.manifest().bare_metal_assembler {
                verified.extract_verified_blob(bm)?;
            }
            for e in &verified.manifest().entry_objects {
                verified.extract_verified_blob(e)?;
            }
            for e in &verified.manifest().crt_prefix {
                verified.extract_verified_blob(e)?;
            }
            for e in &verified.manifest().crt_libs {
                verified.extract_verified_blob(e)?;
            }
            for e in &verified.manifest().crt_suffix {
                verified.extract_verified_blob(e)?;
            }
            let mut total_uncompressed = 0u64;
            for entries in verified.manifest().pieces.values() {
                for e in entries {
                    let raw = verified.extract_verified_blob(e)?;
                    total_uncompressed += raw.len() as u64;
                }
            }

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "output": out_path.display().to_string(),
                    "platform": manifest.platform,
                    "slug": manifest.slug,
                    "cli_version": manifest.cli_version,
                    "runtime_hash": manifest.runtime_hash,
                    "compressed_bytes": encoded.len(),
                    "pieces_uncompressed_bytes": total_uncompressed,
                    "capabilities": manifest.capabilities.iter().map(|c| c.slug()).collect::<Vec<_>>(),
                    "pubkey_hex": hex::encode(sk.verifying_key().to_bytes()),
                }))?
            );
        }
        "sign-file" => {
            if args.len() != 5 {
                bail!("usage: solid-pkg-pack sign-file <input-file> <signing-key-file> <out.sig>");
            }
            let data = fs::read(&args[2])?;
            let sk = load_signing_key(&PathBuf::from(&args[3]))?;
            let sig = sk.sign(&data);
            fs::write(&args[4], format!("{}\n", hex::encode(sig.to_bytes())))?;
            println!(
                "Signed '{}' -> '{}' (pubkey={})",
                args[2],
                args[4],
                hex::encode(sk.verifying_key().to_bytes())
            );
        }
        "verify-file" => {
            if args.len() < 4 || args.len() > 5 {
                bail!("usage: solid-pkg-pack verify-file <input-file> <sig-file> [pubkey-hex]");
            }
            let data = fs::read(&args[2])?;
            let sig_hex = fs::read_to_string(&args[3])?;
            let sig_bytes: [u8; 64] = hex::decode(sig_hex.trim())?
                .try_into()
                .map_err(|_| anyhow::anyhow!("signature must be 64 bytes (128 hex chars)"))?;
            let vk = if let Some(pk_hex) = args.get(4) {
                let raw: [u8; 32] = hex::decode(pk_hex.trim())?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("pubkey must be 32 bytes"))?;
                VerifyingKey::from_bytes(&raw)?
            } else {
                release_verifying_key()
            };
            vk.verify_strict(&data, &Signature::from_bytes(&sig_bytes))
                .context("Ed25519 signature verification failed")?;
            println!("Verified '{}' cleanly", args[2]);
        }
        "verify-plugin" => {
            if args.len() != 5 {
                bail!("usage: solid-pkg-pack verify-plugin <plugin.solid-plugin> <platform> <cli-version>");
            }
            let target = NativeTarget::parse(&args[3])?;
            let v = VerifiedPlatformPlugin::open_and_verify(&PathBuf::from(&args[2]), target, &args[4])?;
            println!(
                "Verified '{}' (platform={}, cli_version={}, runtime_hash={})",
                args[2],
                v.manifest().platform,
                v.manifest().cli_version,
                v.manifest().runtime_hash
            );
        }
        other => bail!("unknown command '{other}'"),
    }
    Ok(())
}
