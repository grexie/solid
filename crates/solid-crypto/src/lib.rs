//! Optional host cryptographic primitives provider (`solid:crypto/primitives@0.1.0`)
//! and canonical fixed-width integer types (`solid:crypto/types@0.1.0`) for Solid,
//! with configurable fuel metering, input bounds, and ACL-gated host-managed signing keys.

use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, VerifyingKey};
use k256::ecdsa::{
    RecoveryId, Signature as K256Signature, SigningKey as K256SigningKey,
    VerifyingKey as K256VerifyingKey,
};
use sha2::{Digest as Sha2Digest, Sha256, Sha512};
use sha3::Keccak256;
use solid_core::{consume_host_fuel, HostExtension, WorkerState};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use wasmtime::component::{ComponentType, Lift, Linker, Lower};
use zeroize::ZeroizeOnDrop;

/// Hard upper bound (1 MiB) on single crypto host-call input payloads to prevent host DoS/OOM.
pub const MAX_CRYPTO_INPUT_BYTES: usize = 1024 * 1024;

// ============================================================================
// Canonical Fixed-Width Integer Types (`solid:crypto/types@0.1.0`)
// ============================================================================

/// Canonical unsigned 128-bit integer (little-endian limbs: `lo + hi * 2^64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, ComponentType, Lift, Lower)]
#[component(record)]
pub struct Uint128 {
    pub lo: u64,
    pub hi: u64,
}

impl Uint128 {
    pub const ZERO: Self = Self { lo: 0, hi: 0 };
    pub const ONE: Self = Self { lo: 1, hi: 0 };
    pub const MAX: Self = Self {
        lo: u64::MAX,
        hi: u64::MAX,
    };

    pub const fn from_u128(v: u128) -> Self {
        Self {
            lo: v as u64,
            hi: (v >> 64) as u64,
        }
    }

    pub const fn to_u128(self) -> u128 {
        (self.lo as u128) | ((self.hi as u128) << 64)
    }

    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.lo.to_le_bytes());
        out[8..16].copy_from_slice(&self.hi.to_le_bytes());
        out
    }

    pub fn from_le_bytes(bytes: [u8; 16]) -> Self {
        Self {
            lo: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            hi: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        }
    }

    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.to_u128().checked_add(rhs.to_u128()) {
            Some(v) => Some(Self::from_u128(v)),
            None => None,
        }
    }

    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.to_u128().checked_sub(rhs.to_u128()) {
            Some(v) => Some(Self::from_u128(v)),
            None => None,
        }
    }

    pub const fn checked_mul(self, rhs: Self) -> Option<Self> {
        match self.to_u128().checked_mul(rhs.to_u128()) {
            Some(v) => Some(Self::from_u128(v)),
            None => None,
        }
    }
}

impl From<u128> for Uint128 {
    fn from(v: u128) -> Self {
        Self::from_u128(v)
    }
}

impl From<Uint128> for u128 {
    fn from(v: Uint128) -> Self {
        v.to_u128()
    }
}

impl PartialOrd for Uint128 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Uint128 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.to_u128().cmp(&other.to_u128())
    }
}

/// Canonical signed two's-complement 128-bit integer (little-endian limbs: `lo + hi * 2^64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, ComponentType, Lift, Lower)]
#[component(record)]
pub struct Int128 {
    pub lo: u64,
    pub hi: i64,
}

impl Int128 {
    pub const ZERO: Self = Self { lo: 0, hi: 0 };
    pub const ONE: Self = Self { lo: 1, hi: 0 };
    pub const MIN: Self = Self { lo: 0, hi: i64::MIN };
    pub const MAX: Self = Self {
        lo: u64::MAX,
        hi: i64::MAX,
    };

    pub const fn from_i128(v: i128) -> Self {
        let bits = v as u128;
        Self {
            lo: bits as u64,
            hi: (bits >> 64) as u64 as i64,
        }
    }

    pub const fn to_i128(self) -> i128 {
        ((self.lo as u128) | (((self.hi as u64) as u128) << 64)) as i128
    }

    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.lo.to_le_bytes());
        out[8..16].copy_from_slice(&self.hi.to_le_bytes());
        out
    }

    pub fn from_le_bytes(bytes: [u8; 16]) -> Self {
        Self {
            lo: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            hi: i64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        }
    }

    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.to_i128().checked_add(rhs.to_i128()) {
            Some(v) => Some(Self::from_i128(v)),
            None => None,
        }
    }

    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.to_i128().checked_sub(rhs.to_i128()) {
            Some(v) => Some(Self::from_i128(v)),
            None => None,
        }
    }

    pub const fn checked_mul(self, rhs: Self) -> Option<Self> {
        match self.to_i128().checked_mul(rhs.to_i128()) {
            Some(v) => Some(Self::from_i128(v)),
            None => None,
        }
    }
}

impl From<i128> for Int128 {
    fn from(v: i128) -> Self {
        Self::from_i128(v)
    }
}

impl From<Int128> for i128 {
    fn from(v: Int128) -> Self {
        v.to_i128()
    }
}

impl PartialOrd for Int128 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Int128 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.to_i128().cmp(&other.to_i128())
    }
}

/// Canonical unsigned 256-bit integer (little-endian 64-bit limbs `l0..l3`, 32 bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, ComponentType, Lift, Lower)]
#[component(record)]
pub struct Uint256 {
    pub l0: u64,
    pub l1: u64,
    pub l2: u64,
    pub l3: u64,
}

impl Uint256 {
    pub const ZERO: Self = Self {
        l0: 0,
        l1: 0,
        l2: 0,
        l3: 0,
    };
    pub const ONE: Self = Self {
        l0: 1,
        l1: 0,
        l2: 0,
        l3: 0,
    };
    pub const MAX: Self = Self {
        l0: u64::MAX,
        l1: u64::MAX,
        l2: u64::MAX,
        l3: u64::MAX,
    };

    pub const fn from_limbs(limbs: [u64; 4]) -> Self {
        Self {
            l0: limbs[0],
            l1: limbs[1],
            l2: limbs[2],
            l3: limbs[3],
        }
    }

    pub const fn to_limbs(self) -> [u64; 4] {
        [self.l0, self.l1, self.l2, self.l3]
    }

    pub const fn from_u128(v: u128) -> Self {
        Self {
            l0: v as u64,
            l1: (v >> 64) as u64,
            l2: 0,
            l3: 0,
        }
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.l0.to_le_bytes());
        out[8..16].copy_from_slice(&self.l1.to_le_bytes());
        out[16..24].copy_from_slice(&self.l2.to_le_bytes());
        out[24..32].copy_from_slice(&self.l3.to_le_bytes());
        out
    }

    pub fn from_le_bytes(bytes: [u8; 32]) -> Self {
        Self {
            l0: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            l1: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            l2: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            l3: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        }
    }

    pub fn overflowing_add(self, rhs: Self) -> (Self, bool) {
        let a = self.to_limbs();
        let b = rhs.to_limbs();
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = (a[i] as u128) + (b[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (Self::from_limbs(out), carry != 0)
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let (res, overflow) = self.overflowing_add(rhs);
        if overflow {
            None
        } else {
            Some(res)
        }
    }

    pub fn overflowing_sub(self, rhs: Self) -> (Self, bool) {
        let a = self.to_limbs();
        let b = rhs.to_limbs();
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let lhs = a[i] as u128;
            let sub = (b[i] as u128) + borrow;
            if lhs >= sub {
                out[i] = (lhs - sub) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + lhs - sub) as u64;
                borrow = 1;
            }
        }
        (Self::from_limbs(out), borrow != 0)
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let (res, borrow) = self.overflowing_sub(rhs);
        if borrow {
            None
        } else {
            Some(res)
        }
    }

    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        let a = self.to_limbs();
        let b = rhs.to_limbs();
        let mut prod = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let cur = (a[i] as u128) * (b[j] as u128) + (prod[i + j] as u128) + carry;
                prod[i + j] = cur as u64;
                carry = cur >> 64;
            }
            prod[i + 4] = carry as u64;
        }
        if prod[4] != 0 || prod[5] != 0 || prod[6] != 0 || prod[7] != 0 {
            None
        } else {
            Some(Self::from_limbs([prod[0], prod[1], prod[2], prod[3]]))
        }
    }

    fn wrapping_neg(self) -> Self {
        let inv = Self {
            l0: !self.l0,
            l1: !self.l1,
            l2: !self.l2,
            l3: !self.l3,
        };
        inv.overflowing_add(Self::ONE).0
    }
}

impl PartialOrd for Uint256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Uint256 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.l3
            .cmp(&other.l3)
            .then_with(|| self.l2.cmp(&other.l2))
            .then_with(|| self.l1.cmp(&other.l1))
            .then_with(|| self.l0.cmp(&other.l0))
    }
}

/// Canonical signed two's-complement 256-bit integer (little-endian limbs `l0..l2` unsigned, `l3` signed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, ComponentType, Lift, Lower)]
#[component(record)]
pub struct Int256 {
    pub l0: u64,
    pub l1: u64,
    pub l2: u64,
    pub l3: i64,
}

impl Int256 {
    pub const ZERO: Self = Self {
        l0: 0,
        l1: 0,
        l2: 0,
        l3: 0,
    };
    pub const ONE: Self = Self {
        l0: 1,
        l1: 0,
        l2: 0,
        l3: 0,
    };
    pub const MIN: Self = Self {
        l0: 0,
        l1: 0,
        l2: 0,
        l3: i64::MIN,
    };
    pub const MAX: Self = Self {
        l0: u64::MAX,
        l1: u64::MAX,
        l2: u64::MAX,
        l3: i64::MAX,
    };

    pub const fn from_i128(v: i128) -> Self {
        let sign_ext = if v < 0 { u64::MAX } else { 0 };
        let bits = v as u128;
        Self {
            l0: bits as u64,
            l1: (bits >> 64) as u64,
            l2: sign_ext,
            l3: sign_ext as i64,
        }
    }

    pub const fn is_negative(self) -> bool {
        self.l3 < 0
    }

    const fn as_bits(self) -> Uint256 {
        Uint256 {
            l0: self.l0,
            l1: self.l1,
            l2: self.l2,
            l3: self.l3 as u64,
        }
    }

    const fn from_bits(u: Uint256) -> Self {
        Self {
            l0: u.l0,
            l1: u.l1,
            l2: u.l2,
            l3: u.l3 as i64,
        }
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.l0.to_le_bytes());
        out[8..16].copy_from_slice(&self.l1.to_le_bytes());
        out[16..24].copy_from_slice(&self.l2.to_le_bytes());
        out[24..32].copy_from_slice(&self.l3.to_le_bytes());
        out
    }

    pub fn from_le_bytes(bytes: [u8; 32]) -> Self {
        Self {
            l0: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            l1: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            l2: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            l3: i64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        }
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let (sum_u, _) = self.as_bits().overflowing_add(rhs.as_bits());
        let sum = Self::from_bits(sum_u);
        // Signed overflow occurs iff both operands have the same sign and sum has opposite sign.
        let same_sign = self.is_negative() == rhs.is_negative();
        if same_sign && sum.is_negative() != self.is_negative() {
            None
        } else {
            Some(sum)
        }
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let (diff_u, _) = self.as_bits().overflowing_sub(rhs.as_bits());
        let diff = Self::from_bits(diff_u);
        // Signed subtraction overflow occurs iff operands have different signs and result sign != self sign.
        let diff_sign = self.is_negative() != rhs.is_negative();
        if diff_sign && diff.is_negative() != self.is_negative() {
            None
        } else {
            Some(diff)
        }
    }

    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        let neg_result = self.is_negative() ^ rhs.is_negative();
        let abs_a = if self.is_negative() {
            self.as_bits().wrapping_neg()
        } else {
            self.as_bits()
        };
        let abs_b = if rhs.is_negative() {
            rhs.as_bits().wrapping_neg()
        } else {
            rhs.as_bits()
        };
        let mag = abs_a.checked_mul(abs_b)?;
        if neg_result {
            let min_mag = Uint256 {
                l0: 0,
                l1: 0,
                l2: 0,
                l3: 1u64 << 63,
            };
            if mag > min_mag {
                return None;
            }
            Some(Self::from_bits(mag.wrapping_neg()))
        } else {
            let max_mag = Self::MAX.as_bits();
            if mag > max_mag {
                return None;
            }
            Some(Self::from_bits(mag))
        }
    }
}

impl PartialOrd for Int256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Int256 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.l3
            .cmp(&other.l3)
            .then_with(|| self.l2.cmp(&other.l2))
            .then_with(|| self.l1.cmp(&other.l1))
            .then_with(|| self.l0.cmp(&other.l0))
    }
}

// ============================================================================
// Fuel Costs, KeyStore (Zeroize + ACL), and Crypto Primitives
// ============================================================================

/// Configurable fuel costs deducted from the caller's Wasmtime `Store` per crypto call.
#[derive(Debug, Clone)]
pub struct CryptoFuelCosts {
    pub hash_base: u64,
    pub hash_per_kib: u64,
    pub ed25519_verify: u64,
    pub secp256k1_verify: u64,
    pub secp256k1_recover: u64,
    pub sign: u64,
}

impl Default for CryptoFuelCosts {
    fn default() -> Self {
        Self {
            hash_base: 500,
            hash_per_kib: 100,
            ed25519_verify: 5_000,
            secp256k1_verify: 10_000,
            secp256k1_recover: 12_000,
            sign: 8_000,
        }
    }
}

impl CryptoFuelCosts {
    pub fn hash_cost(&self, len: usize) -> u64 {
        let kib = len.div_ceil(1024) as u64;
        self.hash_base
            .saturating_add(kib.saturating_mul(self.hash_per_kib))
    }

    pub fn ed25519_verify_cost(&self, msg_len: usize) -> u64 {
        let kib = msg_len.div_ceil(1024) as u64;
        self.ed25519_verify
            .saturating_add(kib.saturating_mul(self.hash_per_kib))
    }

    pub fn sign_cost(&self, payload_len: usize) -> u64 {
        let kib = payload_len.div_ceil(1024) as u64;
        self.sign
            .saturating_add(kib.saturating_mul(self.hash_per_kib))
    }
}

/// Host-managed private signing key that never leaves host memory and is zeroized on drop.
///
/// Both `ed25519_dalek::SigningKey` (with the `zeroize` feature enabled) and
/// `k256::ecdsa::SigningKey` (via `k256::SecretKey`) zeroize their secret scalar/seed
/// material automatically on drop.
#[derive(Clone)]
pub enum ManagedKey {
    Ed25519(SigningKey),
    Secp256k1(K256SigningKey),
}

impl ZeroizeOnDrop for ManagedKey {}

// Compile-time guarantee that `ed25519_dalek::SigningKey` was compiled with `zeroize` enabled.
const _: fn() = || {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<SigningKey>();
};

/// Per-worker signing ACL stored in `WorkerState::insert_extension`.
///
/// When attached to a worker, restricts `solid:crypto/primitives#sign` and `sign-prehash`
/// strictly to the listed `key_id`s (or denies all signing if the set is empty).
#[derive(Debug, Clone)]
pub struct WorkerCryptoPolicy {
    pub allowed_keys: Option<HashSet<String>>,
}

impl WorkerCryptoPolicy {
    pub fn deny_all() -> Self {
        Self {
            allowed_keys: Some(HashSet::new()),
        }
    }

    pub fn allow<I, S>(keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowed_keys: Some(keys.into_iter().map(Into::into).collect()),
        }
    }

    pub fn permits(&self, key_id: &str) -> bool {
        match &self.allowed_keys {
            Some(set) => set.contains(key_id),
            None => true,
        }
    }
}

/// Thread-safe registry of host-managed signing keys accessible via `sign(key_id, payload)`.
#[derive(Clone, Default)]
pub struct KeyStore {
    keys: Arc<RwLock<HashMap<String, ManagedKey>>>,
}

impl KeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_ed25519(&self, key_id: impl Into<String>, key: SigningKey) {
        self.keys
            .write()
            .unwrap()
            .insert(key_id.into(), ManagedKey::Ed25519(key));
    }

    pub fn insert_secp256k1(&self, key_id: impl Into<String>, key: K256SigningKey) {
        self.keys
            .write()
            .unwrap()
            .insert(key_id.into(), ManagedKey::Secp256k1(key));
    }

    /// Signs a raw message payload.
    ///
    /// For Ed25519, signs `message` directly (Ed25519 hashes internally with SHA-512).
    /// For secp256k1, ALWAYS hashes `message` with SHA-256 prior to signing (never branches
    /// ambiguously on 32-byte input length; use [`Self::sign_prehash`] for pre-hashed digests).
    pub fn sign_message(&self, key_id: &str, message: &[u8]) -> Result<Vec<u8>, String> {
        let guard = self.keys.read().unwrap();
        let key = guard
            .get(key_id)
            .ok_or_else(|| format!("unknown managed key: {key_id}"))?;
        match key {
            ManagedKey::Ed25519(sk) => Ok(sk.sign(message).to_bytes().to_vec()),
            ManagedKey::Secp256k1(sk) => {
                let sig: K256Signature = sk.sign(message);
                let normalized = sig.normalize_s().unwrap_or(sig);
                Ok(normalized.to_bytes().to_vec())
            }
        }
    }

    /// Signs an explicit 32-byte pre-hashed digest.
    pub fn sign_prehash(&self, key_id: &str, digest: &[u8]) -> Result<Vec<u8>, String> {
        if digest.len() != 32 {
            return Err(format!(
                "prehash digest must be 32 bytes, got {}",
                digest.len()
            ));
        }
        let guard = self.keys.read().unwrap();
        let key = guard
            .get(key_id)
            .ok_or_else(|| format!("unknown managed key: {key_id}"))?;
        match key {
            ManagedKey::Ed25519(sk) => Ok(sk.sign(digest).to_bytes().to_vec()),
            ManagedKey::Secp256k1(sk) => {
                use k256::ecdsa::signature::hazmat::PrehashSigner;
                let sig: K256Signature = sk
                    .sign_prehash(digest)
                    .map_err(|e| format!("secp256k1 prehash sign failed: {e}"))?;
                let normalized = sig.normalize_s().unwrap_or(sig);
                Ok(normalized.to_bytes().to_vec())
            }
        }
    }

    /// Alias for [`Self::sign_message`] (preserves backward compatibility while eliminating
    /// the ambiguous 32-byte prehash branch).
    pub fn sign(&self, key_id: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        self.sign_message(key_id, payload)
    }
}

// Pure host helper functions (also directly callable from Rust embedders and unit tests).

pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

pub fn sha512(data: &[u8]) -> Vec<u8> {
    Sha512::digest(data).to_vec()
}

pub fn keccak256(data: &[u8]) -> Vec<u8> {
    Keccak256::digest(data).to_vec()
}

pub fn blake3_hash(data: &[u8]) -> Vec<u8> {
    blake3::hash(data).as_bytes().to_vec()
}

/// Strictly verifies an Ed25519 signature (rejects malleable / small-order non-canonical points).
pub fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, String> {
    let pk_bytes: [u8; 32] = public_key
        .try_into()
        .map_err(|_| format!("invalid ed25519 public key length: {}", public_key.len()))?;
    let sig_bytes: [u8; 64] = signature
        .try_into()
        .map_err(|_| format!("invalid ed25519 signature length: {}", signature.len()))?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("invalid ed25519 public key: {e}"))?;
    let sig = Ed25519Signature::from_bytes(&sig_bytes);
    Ok(vk.verify_strict(message, &sig).is_ok())
}

/// Verifies a canonical low-S secp256k1 ECDSA signature over a 32-byte message hash.
pub fn secp256k1_verify(
    public_key: &[u8],
    message_hash: &[u8],
    signature: &[u8],
) -> Result<bool, String> {
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    if message_hash.len() != 32 {
        return Err(format!(
            "secp256k1 message hash must be 32 bytes, got {}",
            message_hash.len()
        ));
    }
    let vk = K256VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|e| format!("invalid secp256k1 public key: {e}"))?;
    let sig = K256Signature::from_slice(signature)
        .map_err(|e| format!("invalid secp256k1 signature: {e}"))?;
    if sig.normalize_s().is_some() {
        return Err("non-canonical high-S secp256k1 signature".to_string());
    }
    Ok(vk.verify_prehash(message_hash, &sig).is_ok())
}

/// Recovers a 65-byte uncompressed secp256k1 public key from a 32-byte message hash,
/// canonical low-S 64-byte compact signature, and recovery ID.
pub fn secp256k1_recover(
    message_hash: &[u8],
    signature: &[u8],
    recovery_id: u8,
) -> Result<Vec<u8>, String> {
    if message_hash.len() != 32 {
        return Err(format!(
            "secp256k1 message hash must be 32 bytes, got {}",
            message_hash.len()
        ));
    }
    let sig = K256Signature::from_slice(signature)
        .map_err(|e| format!("invalid secp256k1 signature: {e}"))?;
    if sig.normalize_s().is_some() {
        return Err("non-canonical high-S secp256k1 signature".to_string());
    }
    let recid = RecoveryId::from_byte(recovery_id)
        .ok_or_else(|| format!("invalid recovery id: {recovery_id}"))?;
    let vk = K256VerifyingKey::recover_from_prehash(message_hash, &sig, recid)
        .map_err(|e| format!("secp256k1 key recovery failed: {e}"))?;
    Ok(vk.to_encoded_point(false).as_bytes().to_vec())
}

fn check_input_size(len: usize) -> Result<(), String> {
    if len > MAX_CRYPTO_INPUT_BYTES {
        return Err(format!(
            "crypto input size {len} exceeds maximum {MAX_CRYPTO_INPUT_BYTES} bytes"
        ));
    }
    Ok(())
}

/// `HostExtension` wiring `solid:crypto/primitives@0.1.0` into a Solid `Linker<WorkerState>`.
#[derive(Clone)]
pub struct CryptoExtension {
    pub costs: CryptoFuelCosts,
    pub keystore: KeyStore,
    /// Optional default key ACL restricting which keys workers may sign with when no
    /// per-worker `WorkerCryptoPolicy` is installed in `WorkerState`.
    pub allowed_keys: Option<HashSet<String>>,
}

impl Default for CryptoExtension {
    fn default() -> Self {
        Self {
            costs: CryptoFuelCosts::default(),
            keystore: KeyStore::new(),
            allowed_keys: None,
        }
    }
}

impl CryptoExtension {
    pub fn new(costs: CryptoFuelCosts, keystore: KeyStore) -> Self {
        Self {
            costs,
            keystore,
            allowed_keys: None,
        }
    }

    pub fn with_allowed_keys<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_keys = Some(keys.into_iter().map(Into::into).collect());
        self
    }

    fn key_permitted(&self, state: &WorkerState, key_id: &str) -> bool {
        if let Some(worker_policy) = state.get_extension::<WorkerCryptoPolicy>() {
            if !worker_policy.permits(key_id) {
                return false;
            }
        }
        if let Some(default_allowed) = &self.allowed_keys {
            if !default_allowed.contains(key_id) {
                return false;
            }
        }
        true
    }
}

impl HostExtension for CryptoExtension {
    fn add_to_linker(&self, linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
        let mut inst = linker.instance("solid:crypto/primitives@0.1.0")?;

        // sha256
        let costs = self.costs.clone();
        inst.func_wrap(
            "sha256",
            move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                if let Err(msg) = check_input_size(data.len()) {
                    return Err(wasmtime::Error::msg(msg));
                }
                consume_host_fuel(&mut store, costs.hash_cost(data.len()))?;
                Ok((sha256(&data),))
            },
        )?;

        // sha512
        let costs = self.costs.clone();
        inst.func_wrap(
            "sha512",
            move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                if let Err(msg) = check_input_size(data.len()) {
                    return Err(wasmtime::Error::msg(msg));
                }
                consume_host_fuel(&mut store, costs.hash_cost(data.len()))?;
                Ok((sha512(&data),))
            },
        )?;

        // keccak256
        let costs = self.costs.clone();
        inst.func_wrap(
            "keccak256",
            move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                if let Err(msg) = check_input_size(data.len()) {
                    return Err(wasmtime::Error::msg(msg));
                }
                consume_host_fuel(&mut store, costs.hash_cost(data.len()))?;
                Ok((keccak256(&data),))
            },
        )?;

        // blake3
        let costs = self.costs.clone();
        inst.func_wrap(
            "blake3",
            move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                if let Err(msg) = check_input_size(data.len()) {
                    return Err(wasmtime::Error::msg(msg));
                }
                consume_host_fuel(&mut store, costs.hash_cost(data.len()))?;
                Ok((blake3_hash(&data),))
            },
        )?;

        // ed25519-verify
        let costs = self.costs.clone();
        inst.func_wrap(
            "ed25519-verify",
            move |mut store,
                  (pk, msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)|
                  -> wasmtime::Result<(Result<bool, String>,)> {
                if let Err(e) = check_input_size(msg.len()) {
                    return Ok((Err(e),));
                }
                consume_host_fuel(&mut store, costs.ed25519_verify_cost(msg.len()))?;
                Ok((ed25519_verify(&pk, &msg, &sig),))
            },
        )?;

        // secp256k1-verify
        let costs = self.costs.clone();
        inst.func_wrap(
            "secp256k1-verify",
            move |mut store,
                  (pk, hash, sig): (Vec<u8>, Vec<u8>, Vec<u8>)|
                  -> wasmtime::Result<(Result<bool, String>,)> {
                consume_host_fuel(&mut store, costs.secp256k1_verify)?;
                Ok((secp256k1_verify(&pk, &hash, &sig),))
            },
        )?;

        // secp256k1-recover
        let costs = self.costs.clone();
        inst.func_wrap(
            "secp256k1-recover",
            move |mut store,
                  (hash, sig, recid): (Vec<u8>, Vec<u8>, u8)|
                  -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
                consume_host_fuel(&mut store, costs.secp256k1_recover)?;
                Ok((secp256k1_recover(&hash, &sig, recid),))
            },
        )?;

        // sign (always signs message; enforces per-worker & extension key ACL + per-KiB fuel)
        let ext = self.clone();
        inst.func_wrap(
            "sign",
            move |mut store,
                  (key_id, payload): (String, Vec<u8>)|
                  -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
                if let Err(e) = check_input_size(payload.len()) {
                    return Ok((Err(e),));
                }
                consume_host_fuel(&mut store, ext.costs.sign_cost(payload.len()))?;
                if !ext.key_permitted(store.data(), &key_id) {
                    return Ok((Err(format!("signing key '{key_id}' denied by worker ACL")),));
                }
                Ok((ext.keystore.sign_message(&key_id, &payload),))
            },
        )?;

        // sign-prehash (explicit 32-byte digest signing; enforces per-worker & extension key ACL)
        let ext = self.clone();
        inst.func_wrap(
            "sign-prehash",
            move |mut store,
                  (key_id, digest): (String, Vec<u8>)|
                  -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
                consume_host_fuel(&mut store, ext.costs.sign)?;
                if !ext.key_permitted(store.data(), &key_id) {
                    return Ok((Err(format!("signing key '{key_id}' denied by worker ACL")),));
                }
                Ok((ext.keystore.sign_prehash(&key_id, &digest),))
            },
        )?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::ops::Reduce;
    use k256::Scalar;

    #[test]
    fn hash_cost_does_not_overflow_usize_max() {
        let costs = CryptoFuelCosts::default();
        let _ = costs.hash_cost(usize::MAX);
        assert_eq!(costs.hash_cost(0), costs.hash_base);
        assert_eq!(costs.hash_cost(1024), costs.hash_base + costs.hash_per_kib);
        assert_eq!(
            costs.hash_cost(1025),
            costs.hash_base + 2 * costs.hash_per_kib
        );
    }

    #[test]
    fn secp256k1_rejects_high_s_malleable_signatures() {
        let sk = K256SigningKey::from_slice(&[11u8; 32]).unwrap();
        let vk = sk.verifying_key();
        let hash: [u8; 32] = Sha256::digest(b"malleability-test").into();
        let (sig, recid) = sk.sign_prehash_recoverable(&hash).unwrap();
        assert!(secp256k1_verify(
            vk.to_encoded_point(true).as_bytes(),
            &hash,
            &sig.to_bytes()
        )
        .unwrap());

        // Construct malleable high-S counterpart: s' = N - s
        let r_bytes = sig.r().to_bytes();
        let s_scalar = <Scalar as Reduce<k256::U256>>::reduce_bytes(&sig.s().to_bytes());
        let high_s = (-s_scalar).to_bytes();
        let mut malleable = [0u8; 64];
        malleable[..32].copy_from_slice(&r_bytes);
        malleable[32..].copy_from_slice(&high_s);

        assert!(
            secp256k1_verify(vk.to_encoded_point(true).as_bytes(), &hash, &malleable).is_err(),
            "high-S signature must be rejected in verify"
        );
        assert!(
            secp256k1_recover(&hash, &malleable, recid.to_byte() ^ 1).is_err(),
            "high-S signature must be rejected in recover"
        );
    }

    #[test]
    fn secp256k1_sign_message_vs_sign_prehash_are_distinct_for_32_byte_input() {
        let sk = K256SigningKey::from_slice(&[17u8; 32]).unwrap();
        let vk = *sk.verifying_key();
        let ks = KeyStore::new();
        ks.insert_secp256k1("k1", sk);

        let payload_32 = [0x42u8; 32];
        let sig_msg = ks.sign_message("k1", &payload_32).unwrap();
        let sig_pre = ks.sign_prehash("k1", &payload_32).unwrap();

        // sign_message hashed payload_32 with SHA-256 -> verifies against sha256(payload_32), NOT raw payload_32
        let hashed = sha256(&payload_32);
        assert!(
            secp256k1_verify(vk.to_encoded_point(true).as_bytes(), &hashed, &sig_msg).unwrap()
        );
        assert!(
            !secp256k1_verify(vk.to_encoded_point(true).as_bytes(), &payload_32, &sig_msg).unwrap()
        );

        // sign_prehash signed raw 32-byte digest directly
        assert!(
            secp256k1_verify(vk.to_encoded_point(true).as_bytes(), &payload_32, &sig_pre).unwrap()
        );
    }

    #[test]
    fn canonical_128_and_256_bit_integers_roundtrip_and_checked_math() {
        // Uint128
        let a = Uint128::from_u128(u64::MAX as u128);
        let b = Uint128::from_u128(1);
        let sum = a.checked_add(b).unwrap();
        assert_eq!(sum, Uint128 { lo: 0, hi: 1 });
        assert_eq!(Uint128::from_le_bytes(sum.to_le_bytes()), sum);
        assert_eq!(Uint128::MAX.checked_add(Uint128::ONE), None);
        assert_eq!(Uint128::ZERO.checked_sub(Uint128::ONE), None);

        // Int128
        let neg = Int128::from_i128(-42);
        assert_eq!(Int128::from_le_bytes(neg.to_le_bytes()), neg);
        assert_eq!(neg.checked_add(Int128::from_i128(42)), Some(Int128::ZERO));
        assert_eq!(Int128::MAX.checked_add(Int128::ONE), None);
        assert_eq!(Int128::MIN.checked_sub(Int128::ONE), None);
        assert_eq!(Int128::MIN.checked_mul(Int128::from_i128(-1)), None);

        // Uint256
        let u256_a = Uint256 {
            l0: u64::MAX,
            l1: u64::MAX,
            l2: 0,
            l3: 0,
        };
        let u256_sum = u256_a.checked_add(Uint256::ONE).unwrap();
        assert_eq!(
            u256_sum,
            Uint256 {
                l0: 0,
                l1: 0,
                l2: 1,
                l3: 0
            }
        );
        assert_eq!(Uint256::from_le_bytes(u256_sum.to_le_bytes()), u256_sum);
        assert_eq!(Uint256::MAX.checked_add(Uint256::ONE), None);
        assert_eq!(Uint256::ZERO.checked_sub(Uint256::ONE), None);
        assert_eq!(
            Uint256::from_u128(1_000_000_000_000_000_000)
                .checked_mul(Uint256::from_u128(1_000_000_000_000_000_000))
                .unwrap(),
            Uint256::from_u128(1_000_000_000_000_000_000_000_000_000_000_000_000)
        );
        assert_eq!(Uint256::MAX.checked_mul(Uint256::from_u128(2)), None);

        // Int256
        let i256_neg = Int256::from_i128(-1_000_000);
        assert_eq!(Int256::from_le_bytes(i256_neg.to_le_bytes()), i256_neg);
        assert_eq!(
            i256_neg.checked_add(Int256::from_i128(1_000_000)),
            Some(Int256::ZERO)
        );
        assert_eq!(
            i256_neg.checked_mul(Int256::from_i128(-3)),
            Some(Int256::from_i128(3_000_000))
        );
        assert_eq!(Int256::MAX.checked_add(Int256::ONE), None);
        assert_eq!(Int256::MIN.checked_sub(Int256::ONE), None);
        assert_eq!(Int256::MIN.checked_mul(Int256::from_i128(-1)), None);
        assert!(Int256::MIN < Int256::ZERO && Int256::ZERO < Int256::MAX);
    }
}
