# Fortitude (`FORT`) — Solid Chain Mode Runtime Integration (v0.5.1)

**Canonical Specification:** See [`github.com/grexie/fortitude` `FORTITUDE.md`](https://github.com/grexie/fortitude/blob/main/FORTITUDE.md) for the complete Fortitude protocol, Plonky3 FRI-STARK shielded ZK circuit, HotStuff BFT consensus, and `forc` smart-contract language specification.

This document summarizes the deterministic **Chain Mode** execution guarantees provided by `solid-wasm` (`solid-core`, `solid-pkg`, and `solid-crypto`) for `fort-vm` in Fortitude **v0.5.1**.

---

## 1. Deterministic Chain Mode (`solid-core`)

`SolidEngine::new_chain_mode(ChainConfig)` and `Supervisor::new_chain(engine)` enforce bit-for-bit consensus determinism across CPU architectures:

- **Pinned Wasmtime 50 Configuration:**
  - `consume_fuel(true)` (exact instruction-level gas metering)
  - `epoch_interruption(false)` (zero wall-clock non-determinism)
  - `memory_init_cow(false)` (identical instantiation costs across platforms)
  - `cranelift_nan_canonicalization(true)` and `cranelift_opt_level(OptLevel::Speed)`
  - Explicitly disabled non-MVP / non-deterministic proposals: `wasm_threads(false)`, `wasm_shared_everything_threads(false)`, `wasm_simd(false)`, `wasm_relaxed_simd(false)`, `wasm_tail_call(false)`, `wasm_exceptions(false)`, `wasm_gc(false)`, `wasm_memory64(false)`, `wasm_multi_memory(false)`, `wasm_function_references(false)`, `wasm_extended_const(false)`, `wasm_wide_arithmetic(false)`, `wasm_custom_page_sizes(false)`, `wasm_stack_switching(false)`.
- **Strict Integer-Only & Anti-Compile-Bomb Validation (`validate_chain_wasm`):**
  - Default-deny operator allow-list rejecting all `f32`/`f64`, SIMD, atomics, GC, exceptions, and tail-call instructions.
  - Recursive validation of `ComponentType::Instance`, `ComponentType::Component`, `CoreType`, `ComponentImportSection`, `TableInit::Expr`, `DataSection`, and `ElementSection` so floats cannot leak through component interfaces.
  - Rejects `Payload::TagSection`, GC `Array`/`Struct`/`Cont`, custom memory page sizes, `memory64`, `table64`, and shared tables.
  - Enforces **cumulative** linear memory and table bounds across all core modules in a component (`validate_chain_wasm` + cumulative `MemoryLimiter`).
  - Caps total functions (`<= 4096`), locals per function (`<= 4096`), and nested core modules (`<= 64`).
- **Zero Ambient Authority (`CapabilityCeiling::chain_mode`):**
  - Strips WASI filesystem, HTTP, sockets, clocks, randomness, and `solid:supervisor/control`; only explicitly registered `HostExtension`s (`solid:chain-state`, `solid:crypto-pq`, `solid:chain-ctx`) are linked via `build_chain_linker` / `build_chain_store`.

## 2. Authenticated `.solid` Envelopes (`solid-pkg`)

- `SolidMetadata.cwasm_sha256` and `SolidArtifact::signing_digest()` cryptographically bind both `component_bytes` and precompiled `cwasm_bytes` (`cwasm_len || cwasm_bytes`).
- `SolidArtifact::from_bytes` rejects `.cwasm` hash mismatches, arbitrary trailing bytes, and orphan inline `SRT1` stubs.
- `PackedBundle::verify` and `LoadedSolid::spawn_on` fail closed on signed bundles unless a pinned trusted `VerifyingKey` is supplied (or explicit opt-in `allow_self_signed` is enabled for local CLI use).

## 3. Canonical Fixed-Width Integers & Hardened Crypto (`solid-crypto`)

- Exposes canonical little-endian `Uint128`, `Int128`, `Uint256`, and `Int256` (`solid:crypto/types@0.1.0`) with overflow-checked arithmetic.
- Enforces strict Ed25519 verification (`verify_strict`), canonical low-S secp256k1 verification/recovery, explicit `sign-message` vs `sign-prehash`, zeroized managed keys on drop, per-worker signing ACLs (`WorkerCryptoPolicy`), 1 MiB input caps, and overflow-safe per-KiB fuel metering.
