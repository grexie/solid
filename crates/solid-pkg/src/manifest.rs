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
    #[serde(default)]
    pub storage: Option<StorageSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_meta: Option<PackageBuildMeta>,
}

/// Build and composition metadata embedded into packaged executables for `solid inspect`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageBuildMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_triple: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packaging_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aot_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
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
    /// Optional NIST FIPS 204 ML-DSA-65 post-quantum verifying key (`"mldsa65:<base64-or-hex>"`, `PQ-006`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    #[serde(default = "default_s3_region")]
    pub region: String,
    #[serde(default)]
    pub readonly: bool,
}

fn default_s3_region() -> String {
    "auto".to_string()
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

    /// Parses `[signing].pq_public_key` (`"mldsa65:<base64-or-hex>"`, `PQ-006`) if configured.
    pub fn pq_verifying_key_bytes(&self) -> Result<Option<Vec<u8>>> {
        let Some(signing) = &self.signing else {
            return Ok(None);
        };
        let Some(pk_str) = &signing.pq_public_key else {
            return Ok(None);
        };
        Ok(Some(parse_mldsa65_public_key(pk_str)?))
    }
}

/// FIPS 204 domain separation context for Solid package ML-DSA-65 signatures (`PQ-006`).
pub const SOLID_PQ_SIG_CONTEXT: &[u8] = b"solid:pkg:mldsa65:v1";

struct OsGetrandomRng;

#[derive(Debug)]
struct OsRngErr(getrandom::Error);

impl std::fmt::Display for OsRngErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OS CSPRNG error: {}", self.0)
    }
}

impl std::error::Error for OsRngErr {}

impl ml_dsa::signature::rand_core::TryRng for OsGetrandomRng {
    type Error = OsRngErr;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        getrandom::getrandom(&mut buf).map_err(OsRngErr)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        getrandom::getrandom(&mut buf).map_err(OsRngErr)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        getrandom::getrandom(dst).map_err(OsRngErr)
    }
}

impl ml_dsa::signature::rand_core::TryCryptoRng for OsGetrandomRng {}

#[inline]
fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}

/// Derives the encoded NIST FIPS 204 ML-DSA-65 verifying key (1952 bytes) from a 32-byte seed.
/// Secret key material is zeroized on drop via `ml-dsa/zeroize` + `Zeroizing` (`SOLID-003`).
pub fn derive_mldsa65_public_key(seed: &[u8; 32]) -> Vec<u8> {
    use ml_dsa::Keypair;
    let seed_buf = zeroize::Zeroizing::new(*seed);
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&(*seed_buf).into());
    assert_zeroize_on_drop(&sk);
    let pk = sk.verifying_key().encode().to_vec();
    drop(sk);
    drop(seed_buf);
    pk
}

/// Signs `msg` with NIST FIPS 204 ML-DSA-65 hedged signing under `SOLID_PQ_SIG_CONTEXT` (`PQ-006`).
/// Both `SigningKey` and ~4 KiB `ExpandedSigningKey` are zeroized on drop (`SOLID-003`).
pub fn sign_mldsa65(seed: &[u8; 32], msg: &[u8]) -> Result<Vec<u8>> {
    let seed_buf = zeroize::Zeroizing::new(*seed);
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&(*seed_buf).into());
    assert_zeroize_on_drop(&sk);
    let expanded = sk.expanded_key();
    assert_zeroize_on_drop(expanded);
    let mut rng = OsGetrandomRng;
    let sig = expanded
        .sign_randomized(msg, SOLID_PQ_SIG_CONTEXT, &mut rng)
        .map_err(|e| anyhow::anyhow!("ML-DSA-65 signing failed: {e}"))?;
    let out = sig.encode().to_vec();
    drop(sk);
    drop(seed_buf);
    Ok(out)
}

/// Verifies a NIST FIPS 204 ML-DSA-65 signature over `msg` under `SOLID_PQ_SIG_CONTEXT` (`PQ-006`).
pub fn verify_mldsa65(public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<()> {
    let enc_pk = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(public_key)
        .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 public key length ({})", public_key.len()))?;
    let enc_sig = ml_dsa::EncodedSignature::<ml_dsa::MlDsa65>::try_from(signature)
        .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 signature length ({})", signature.len()))?;
    let Some(parsed_sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(&enc_sig) else {
        bail!("malformed ML-DSA-65 signature encoding");
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&enc_pk);
    if !vk.verify_with_context(msg, SOLID_PQ_SIG_CONTEXT, &parsed_sig) {
        bail!("ML-DSA-65 post-quantum signature verification failed");
    }
    Ok(())
}

/// Parses an `"mldsa65:<base64-or-hex>"` public key string into raw encoded ML-DSA-65 bytes (1952 bytes).
pub fn parse_mldsa65_public_key(s: &str) -> Result<Vec<u8>> {
    let raw = s
        .strip_prefix("mldsa65:")
        .or_else(|| s.strip_prefix("ml-dsa-65:"))
        .unwrap_or(s)
        .trim();
    let bytes = if raw.len() == 1952 * 2 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(raw).context("invalid hex in ML-DSA-65 public key")?
    } else {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(raw)
            .context("invalid base64 in ML-DSA-65 public key")?
    };
    let _ = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("ML-DSA-65 public key must be 1952 bytes, got {}", bytes.len()))?;
    Ok(bytes)
}

/// Formats raw encoded ML-DSA-65 verifying key bytes as `"mldsa65:<base64>"` for `solid.toml`.
pub fn format_mldsa65_public_key(pk_bytes: &[u8]) -> String {
    use base64::Engine;
    format!(
        "mldsa65:{}",
        base64::engine::general_purpose::STANDARD.encode(pk_bytes)
    )
}

/// Parses a 32-byte ML-DSA-65 signing seed from hex (`"mldsa65:<64-hex>"` or raw 64-hex).
pub fn parse_mldsa65_signing_seed(hex_seed: &str) -> Result<[u8; 32]> {
    let raw = hex_seed
        .strip_prefix("mldsa65:")
        .or_else(|| hex_seed.strip_prefix("ml-dsa-65:"))
        .unwrap_or(hex_seed)
        .trim();
    let bytes = hex::decode(raw).context("invalid hex in ML-DSA-65 signing seed")?;
    if bytes.len() != 32 {
        bail!("ML-DSA-65 signing seed must be 32 bytes (64 hex chars)");
    }
    Ok(bytes.try_into().unwrap())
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
