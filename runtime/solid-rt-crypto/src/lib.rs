//! `solid:crypto` WIT primitives capability piece (`crypto`).

use ed25519_dalek::{Signature as EdSig, VerifyingKey as EdVk};
use k256::ecdsa::{RecoveryId, Signature as K256Sig, VerifyingKey as K256Vk};
use k256::elliptic_curve::scalar::IsHigh;
use sha2::{Digest, Sha256, Sha512};
use sha3::Keccak256;
use solid_rt_core::{RuntimeWorkerState, SolidRuntimeHooks, CAP_CRYPTO};
use wasmtime::component::{HasSelf, Linker};

mod bindings {
    wasmtime::component::bindgen!({
        path: "../../wit/crypto.wit",
        world: "crypto-host",
        imports: { default: async },
    });
}

impl bindings::solid::crypto::types::Host for RuntimeWorkerState {}

impl bindings::solid::crypto::primitives::Host for RuntimeWorkerState {
    async fn sha256(&mut self, data: Vec<u8>) -> Vec<u8> {
        Sha256::digest(&data).to_vec()
    }

    async fn sha512(&mut self, data: Vec<u8>) -> Vec<u8> {
        Sha512::digest(&data).to_vec()
    }

    async fn keccak256(&mut self, data: Vec<u8>) -> Vec<u8> {
        Keccak256::digest(&data).to_vec()
    }

    async fn blake3(&mut self, data: Vec<u8>) -> Vec<u8> {
        blake3::hash(&data).as_bytes().to_vec()
    }

    async fn ed25519_verify(
        &mut self,
        public_key: Vec<u8>,
        message: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<bool, String> {
        let Ok(pk_arr): Result<[u8; 32], _> = public_key.try_into() else {
            return Err("ed25519 public key must be 32 bytes".into());
        };
        let Ok(sig_arr): Result<[u8; 64], _> = signature.try_into() else {
            return Err("ed25519 signature must be 64 bytes".into());
        };
        let Ok(vk) = EdVk::from_bytes(&pk_arr) else {
            return Err("invalid ed25519 public key".into());
        };
        let sig = EdSig::from_bytes(&sig_arr);
        Ok(vk.verify_strict(&message, &sig).is_ok())
    }

    async fn secp256k1_verify(
        &mut self,
        public_key: Vec<u8>,
        message_hash: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<bool, String> {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;
        if message_hash.len() != 32 {
            return Err("message_hash must be 32 bytes".into());
        }
        let Ok(vk) = K256Vk::from_sec1_bytes(&public_key) else {
            return Err("invalid secp256k1 public key".into());
        };
        let Ok(sig) = K256Sig::from_slice(&signature) else {
            return Err("invalid secp256k1 signature".into());
        };
        if bool::from(sig.s().is_high()) {
            return Ok(false);
        }
        Ok(vk.verify_prehash(&message_hash, &sig).is_ok())
    }

    async fn secp256k1_recover(
        &mut self,
        message_hash: Vec<u8>,
        signature: Vec<u8>,
        recovery_id: u8,
    ) -> Result<Vec<u8>, String> {
        if message_hash.len() != 32 {
            return Err("message_hash must be 32 bytes".into());
        }
        let Ok(sig) = K256Sig::from_slice(&signature) else {
            return Err("invalid secp256k1 signature".into());
        };
        let Some(recid) = RecoveryId::from_byte(recovery_id) else {
            return Err("invalid recovery_id".into());
        };
        match K256Vk::recover_from_prehash(&message_hash, &sig, recid) {
            Ok(vk) => Ok(vk.to_encoded_point(false).as_bytes().to_vec()),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn sign(&mut self, key_id: String, _payload: Vec<u8>) -> Result<Vec<u8>, String> {
        Err(format!("host signing key '{key_id}' not configured"))
    }

    async fn sign_prehash(&mut self, key_id: String, _digest: Vec<u8>) -> Result<Vec<u8>, String> {
        Err(format!("host signing key '{key_id}' not configured"))
    }
}

extern "C" fn register_crypto_impl(linker: *mut Linker<RuntimeWorkerState>) -> i32 {
    unsafe {
        let Some(l) = linker.as_mut() else {
            return -1;
        };
        if bindings::solid::crypto::primitives::add_to_linker::<
            RuntimeWorkerState,
            HasSelf<RuntimeWorkerState>,
        >(l, |s| s)
        .is_err()
        {
            return -2;
        }
        0
    }
}

#[no_mangle]
pub extern "C" fn solid_rt_register_crypto(hooks: *mut SolidRuntimeHooks) {
    unsafe {
        if let Some(h) = hooks.as_mut() {
            h.capability_mask |= CAP_CRYPTO;
            h.register_crypto = Some(register_crypto_impl);
        }
    }
}
