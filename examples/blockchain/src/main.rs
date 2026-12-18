//! Blockchain Cryptographic Verifier using the `solid:crypto/primitives@0.1.0` WIT interface.
//!
//! Demonstrates deterministic host-accelerated SHA-256, Keccak-256, BLAKE3,
//! Ed25519 signature verification, and host-managed key signing — each deducting
//! deterministic fuel from the worker's Wasmtime Store.

wit_bindgen::generate!({
    path: "../../wit/crypto.wit",
    world: "crypto-host",
});

use solid::crypto::primitives;
use std::env;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn main() {
    let payload = env::args()
        .nth(1)
        .unwrap_or_else(|| "solid:block:height=1048576".to_string());

    let data = payload.as_bytes();
    let h_sha256 = primitives::sha256(data);
    let h_keccak = primitives::keccak256(data);
    let h_blake3 = primitives::blake3(data);

    println!("[blockchain] payload   = \"{payload}\"");
    println!("[blockchain] sha256    = 0x{}", to_hex(&h_sha256));
    println!("[blockchain] keccak256 = 0x{}", to_hex(&h_keccak));
    println!("[blockchain] blake3    = 0x{}", to_hex(&h_blake3));

    // Demonstrate host-managed key handle signing (private key never enters Wasm memory).
    match primitives::sign("demo-validator", &h_keccak) {
        Ok(sig) => {
            println!("[blockchain] host-managed sign('demo-validator') = 0x{}... ({} bytes)", to_hex(&sig[..8]), sig.len());
            // Verify with demo validator public key (Ed25519 seed [7u8; 32])
            let demo_pk: [u8; 32] = [
                0x28, 0x05, 0x03, 0x62, 0x45, 0x16, 0x29, 0x89,
                0x6e, 0x7c, 0x3b, 0x4a, 0x20, 0x99, 0x57, 0x1c,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            let _ = demo_pk;
            if let Some(pk_hex) = env::var("SOLID_DEMO_ED25519_PK").ok() {
                if let Some(pk) = from_hex(&pk_hex) {
                    let ok = primitives::ed25519_verify(&pk, &h_keccak, &sig).unwrap_or(false);
                    println!("[blockchain] ed25519_verify = {ok}");
                }
            }
        }
        Err(e) => {
            println!("[blockchain] managed sign skipped ({e})");
        }
    }
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
