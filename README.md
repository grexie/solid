# Solid

**Pure-Rust, composable WASI Preview 2 (`wasip2`) runtime and unified self-packaging toolchain.**

Solid runs portable WebAssembly Component Model applications across three deployment targets from a single codebase:

1. **Full-Capability Local CLI (`solid run app.solid`)** — Runs `.solid` artifacts directly with host filesystem and raw TCP/UDP/DNS/HTTP networking (no packaging step required).
2. **Multi-Tenant / Shared Hosting (`solid-core`)** — Isolated, shared-nothing `wasip2` worker instances with deterministic fuel budgets, non-blocking epoch timeouts, memory `ResourceLimiter`, privilege attenuation (`CapabilityCeiling`), pluggable `VirtualFs`/`MountTable`, and `NetworkTunnel` egress routing.
3. **Self-Contained Signed Executables (`solid pkg solid.toml -o app`)** — Bundles `solid.toml`, child `.solid` modules, and read-only `EmbeddedFs` static assets onto a prebuilt runtime stub with a SHA-256 + Ed25519 footer (zero temp-dir extraction), plus optional `solid:crypto`, `solid:ml` (ONNX), and `solid:ui` (CLI, Desktop, Mobile, and Portable DOM).

---

## Quick Start

```bash
rustup target add wasm32-wasip2
cargo build --release -p solid-cli

# Compile .wat or .wasm into a portable .solid artifact
./target/release/solid build app.wat -o app.solid

# Run .solid or solid.toml directly without packaging
./target/release/solid run app.solid
./target/release/solid run examples/cli/solid.toml

# Package into a single self-booting executable
./target/release/solid pkg examples/cli/solid.toml -o dist/solid-cli-demo
./dist/solid-cli-demo
```

## Workspace Layout

- `wit/` — WIT interfaces (`supervisor.wit`, `crypto.wit`, `ml.wit`, `ui.wit`)
- `crates/solid-core` — Engine, metering, supervisor/worker spawner, `VirtualFs`/`MountTable`, `NetworkTunnel`, `wasi:http` server
- `crates/solid-pkg` — `.solid` envelope, WAT/Wasm component builder, `solid.toml` manifest, stub+trailer packer, Ed25519 signing
- `crates/solid-crypto` — Host crypto primitives (`sha256`, `sha512`, `keccak256`, `blake3`, `ed25519`, `secp256k1`, managed keys) with fuel deduction
- `crates/solid-onnx` — Secured ML/ONNX inference (`MlPolicy`, SHA-256 `ModelRegistry`, bounded pool, tensor caps)
- `crates/solid-ui` — Portable declarative UI (`UiBackend`, main-thread broker, `DomBackend`, `HeadlessMockBackend`) for CLI, Desktop, Mobile, and DOM
- `crates/solid-cli` — Unified `solid` CLI (`run`, `build`, `pkg`, `inspect`, `keygen`, auto-boot embedded apps, opt-in zero-trust metered sandbox playground)
- `examples/` — 10 ready-to-package examples (`cli`, `agent`, `client`, `server`, `proxy`, `tunnel`, `blockchain`, `ml`, `ui`, `website`)
- `tests/integration` — End-to-end Milestone 1–4 integration test suite

## Running Tests & Building All Examples

```bash
cargo test --workspace
./examples/build-all.sh
```

See [SPEC.md](./SPEC.md) for the full technical architecture specification.
