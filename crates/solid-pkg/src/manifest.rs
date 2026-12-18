use anyhow::{bail, Context, Result};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use solid_core::MeteringConfig;
use std::path::Path;
use std::time::Duration;

/// Parsed `solid.toml` application manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SolidManifest {
    pub app: AppSection,
    #[serde(default)]
    pub metering: MeteringSection,
    #[serde(default)]
    pub embed: EmbedSection,
    #[serde(default)]
    pub signing: Option<SigningSection>,
    #[serde(default)]
    pub playground: Option<PlaygroundSection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSection {
    pub name: String,
    pub entry: String,
    #[serde(default = "default_mode")]
    pub mode: AppMode,
    /// Optional bind address when serving an HTTP component (e.g. `"0.0.0.0:8080"`).
    #[serde(default)]
    pub http_bind: Option<String>,
}

fn default_mode() -> AppMode {
    AppMode::Auto
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppMode {
    Cli,
    Gui,
    Dom,
    Auto,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeteringSection {
    pub fuel_default: Option<u64>,
    pub epoch_interval_ms: Option<u64>,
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
}

/// Optional zero-trust metered sandbox playground configuration for packaged HTTP apps.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaygroundSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_modules: Vec<String>,
    #[serde(default = "default_pg_max_fuel")]
    pub max_fuel: u64,
    #[serde(default = "default_pg_max_timeout_ms")]
    pub max_timeout_ms: u64,
    #[serde(default = "default_pg_max_memory_bytes")]
    pub max_memory_bytes: usize,
    #[serde(default = "default_pg_max_concurrent")]
    pub max_concurrent: usize,
}

fn default_pg_max_fuel() -> u64 {
    2_000_000
}
fn default_pg_max_timeout_ms() -> u64 {
    250
}
fn default_pg_max_memory_bytes() -> usize {
    8 * 1024 * 1024
}
fn default_pg_max_concurrent() -> usize {
    4
}

impl SolidManifest {
    pub fn from_toml_str(s: &str) -> Result<Self> {
        toml::from_str(s).context("failed to parse solid.toml manifest")
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref())
            .with_context(|| format!("failed to read {}", path.as_ref().display()))?;
        Self::from_toml_str(&raw)
    }

    pub fn metering_config(&self) -> MeteringConfig {
        MeteringConfig {
            fuel: self.metering.fuel_default,
            epoch_interval: self
                .metering
                .epoch_interval_ms
                .map(Duration::from_millis),
            max_memory_bytes: self.metering.max_memory_bytes,
        }
    }

    /// Parses `[signing].public_key` (`"ed25519:<hex-or-base64>"`) if configured.
    pub fn verifying_key(&self) -> Result<Option<VerifyingKey>> {
        let Some(signing) = &self.signing else {
            return Ok(None);
        };
        let Some(pk_str) = &signing.public_key else {
            return Ok(None);
        };
        let key = parse_ed25519_public_key(pk_str)?;
        Ok(Some(key))
    }
}

/// Parses an `"ed25519:<hex-or-base64>"` public key string into a `VerifyingKey`.
pub fn parse_ed25519_public_key(s: &str) -> Result<VerifyingKey> {
    let raw = s.strip_prefix("ed25519:").unwrap_or(s).trim();
    let bytes = if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(raw).context("invalid hex in ed25519 public key")?
    } else {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(raw)
            .context("invalid base64 in ed25519 public key")?
    };
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("ed25519 public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&arr).context("invalid ed25519 public key bytes")
}

/// Formats a `VerifyingKey` as `"ed25519:<hex>"` for `solid.toml`.
pub fn format_ed25519_public_key(vk: &VerifyingKey) -> String {
    format!("ed25519:{}", hex::encode(vk.to_bytes()))
}

/// Parses a 32-byte Ed25519 signing seed from hex.
pub fn parse_ed25519_signing_key(hex_seed: &str) -> Result<ed25519_dalek::SigningKey> {
    let raw = hex_seed.strip_prefix("ed25519:").unwrap_or(hex_seed).trim();
    let bytes = hex::decode(raw).context("invalid hex in ed25519 signing key")?;
    if bytes.len() != 32 {
        bail!("ed25519 signing key must be 32 bytes (64 hex chars)");
    }
    let arr: [u8; 32] = bytes.try_into().unwrap();
    Ok(ed25519_dalek::SigningKey::from_bytes(&arr))
}
