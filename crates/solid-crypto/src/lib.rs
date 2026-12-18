//! Optional host cryptographic primitives provider (`solid:crypto/primitives@0.1.0`)
//! for Solid, with configurable fuel metering and host-managed signing keys.

use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier, VerifyingKey};
use k256::ecdsa::{
    RecoveryId, Signature as K256Signature, SigningKey as K256SigningKey,
    VerifyingKey as K256VerifyingKey,
};
use sha2::{Digest as Sha2Digest, Sha256, Sha512};
use sha3::Keccak256;
use solid_core::{consume_host_fuel, HostExtension, WorkerState};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use wasmtime::component::Linker;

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
        let kib = ((len + 1023) / 1024) as u64;
        self.hash_base
            .saturating_add(kib.saturating_mul(self.hash_per_kib))
    }
}

/// Host-managed private signing key that never leaves host memory.
#[derive(Clone)]
pub enum ManagedKey {
    Ed25519(SigningKey),
    Secp256k1(K256SigningKey),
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

    pub fn sign(&self, key_id: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        let guard = self.keys.read().unwrap();
        let key = guard
            .get(key_id)
            .ok_or_else(|| format!("unknown managed key: {key_id}"))?;
        match key {
            ManagedKey::Ed25519(sk) => Ok(sk.sign(payload).to_bytes().to_vec()),
            ManagedKey::Secp256k1(sk) => {
                use k256::ecdsa::signature::hazmat::PrehashSigner;
                if payload.len() == 32 {
                    let sig: K256Signature = sk
                        .sign_prehash(payload)
                        .map_err(|e| format!("secp256k1 prehash sign failed: {e}"))?;
                    Ok(sig.to_bytes().to_vec())
                } else {
                    let sig: K256Signature = sk.sign(payload);
                    Ok(sig.to_bytes().to_vec())
                }
            }
        }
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
    Ok(vk.verify(message, &sig).is_ok())
}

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
    Ok(vk.verify_prehash(message_hash, &sig).is_ok())
}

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
    let recid = RecoveryId::from_byte(recovery_id)
        .ok_or_else(|| format!("invalid recovery id: {recovery_id}"))?;
    let vk = K256VerifyingKey::recover_from_prehash(message_hash, &sig, recid)
        .map_err(|e| format!("secp256k1 key recovery failed: {e}"))?;
    Ok(vk.to_encoded_point(false).as_bytes().to_vec())
}

/// `HostExtension` wiring `solid:crypto/primitives@0.1.0` into a Solid `Linker<WorkerState>`.
#[derive(Clone)]
pub struct CryptoExtension {
    pub costs: CryptoFuelCosts,
    pub keystore: KeyStore,
}

impl Default for CryptoExtension {
    fn default() -> Self {
        Self {
            costs: CryptoFuelCosts::default(),
            keystore: KeyStore::new(),
        }
    }
}

impl CryptoExtension {
    pub fn new(costs: CryptoFuelCosts, keystore: KeyStore) -> Self {
        Self { costs, keystore }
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
                consume_host_fuel(&mut store, costs.hash_cost(data.len()))?;
                Ok((sha256(&data),))
            },
        )?;

        // sha512
        let costs = self.costs.clone();
        inst.func_wrap(
            "sha512",
            move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                consume_host_fuel(&mut store, costs.hash_cost(data.len()))?;
                Ok((sha512(&data),))
            },
        )?;

        // keccak256
        let costs = self.costs.clone();
        inst.func_wrap(
            "keccak256",
            move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                consume_host_fuel(&mut store, costs.hash_cost(data.len()))?;
                Ok((keccak256(&data),))
            },
        )?;

        // blake3
        let costs = self.costs.clone();
        inst.func_wrap(
            "blake3",
            move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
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
                consume_host_fuel(&mut store, costs.ed25519_verify)?;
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

        // sign
        let costs = self.costs.clone();
        let ks = self.keystore.clone();
        inst.func_wrap(
            "sign",
            move |mut store,
                  (key_id, payload): (String, Vec<u8>)|
                  -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
                consume_host_fuel(&mut store, costs.sign)?;
                Ok((ks.sign(&key_id, &payload),))
            },
        )?;

        Ok(())
    }
}
