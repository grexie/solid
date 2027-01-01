# Solid

**Pure-Rust, composable WASI Preview 2 (`wasip2`) runtime and offline ahead-of-time native packaging toolchain.**

Solid runs portable WebAssembly Component Model applications across three deployment targets from a single codebase across **22 languages plus Grexie Pages**:

1. **Full-Capability Local CLI (`solid run app.solid`)** — Runs portable `.solid` artefacts directly with host filesystem and networking (no packaging step required). Portable `.solid` components execute via Wasmtime JIT (`jit`) for a fast local edit-compile-run loop; artefacts built with `solid build --precompile` execute ahead-of-time native `.cwasm` (`precompiled .cwasm`).
2. **Multi-Tenant / Shared Hosting (`solid-core`)** — Isolated, shared-nothing `wasip2` worker instances with deterministic fuel budgets, non-blocking epoch timeouts, memory `ResourceLimiter`, privilege attenuation (`CapabilityCeiling`), pluggable `VirtualFs`/`MountTable`, and `NetworkTunnel` egress routing.
3. **Offline Native Executables (`solid pkg`)** — Ahead-of-time compiles every component to native machine code (`.cwasm`, zero JIT fallback) and links **only the required capability pieces** (`core`, `net-tcp-tls`, `outbound-http`, `inbound-http`, `vfs`, `s3`, `crypto`, `ml-onnx`, `ui`) embedded in the installed, Ed25519-signed `pkg-<platform>.solid-plugin` using the bundled offline `solid-lld` linker — producing standalone ELF, Mach-O (ad-hoc code-signed), or PE `.exe` binaries for `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, and `windows/arm64` with **zero network access** during packaging. Simple stdout/exit CLI apps automatically take the zero-runtime **bare-metal** fast path.

---

## Quick Start

```bash
# Install the versioned CLI, standalone solid-lld linker, 23 language/site plugins,
# and the host platform's composable packaging plugin:
curl -fsSL https://solid.grexie.com/install.sh | sh

# Pin a specific immutable release (including older versions):
curl -fsSL https://solid.grexie.com/install.sh | SOLID_VERSION=0.9.2 sh

# Install additional cross-compilation target plugins (matched to your CLI release):
solid plugins install pkg-linux-amd64 pkg-windows-amd64
# Air-gapped install from a local release directory:
solid plugins install --from /path/to/release pkg-windows-arm64

# Compile any supported project into a portable .solid artefact
solid build --typescript . -o app.solid

# Run locally (JIT for fast iteration on portable .solid; precompiled .cwasm with --precompile)
solid run app.solid

# Package offline into a signed native ahead-of-time executable
solid keygen -o .solid-signing.key
solid pkg app.solid -o dist/my-app --sign-key-file .solid-signing.key
solid pkg app.solid --platform linux/amd64 -o dist/my-app-linux --verbose

# Inspect target triple, AOT status, packaging mode, runtime hash, tier, capabilities, and signatures
solid inspect dist/my-app
solid inspect --json dist/my-app
```

### Offline Packaging Options (`solid pkg`)

- `--platform <target>` — Target platform (defaults to host): `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, `windows/arm64` (`.exe` appended automatically on Windows), or `wasm`.
- `--capabilities <csv>` — Explicit capability override (e.g. `outbound-http,vfs`); shared dependencies such as `net-tcp-tls` are added automatically. Refuses to package if an override omits a capability required by any component or manifest setting.
- `--verbose` — Prints per-component WIT import and manifest attribution showing why each runtime piece was selected.
- `--stub <local-path>` — Explicit local runtime override. Verified locally for matching executable format/CPU architecture and required capabilities (via embedded `SOLID_STUB_CAPS_V1:` marker, package metadata, or `<stub>.caps` sidecar) before writing any output.
- `--bundle` (or `-o *.solid`) — Produces a portable runtime-less `.solid` bundle for Solid Hosted or `solid run`.

## Building from Source

```bash
rustup target add wasm32-wasip2
cargo build --release -p solid-cli
./scripts/build-lang-plugins.sh ~/.solid
./scripts/build-pkg-plugins.sh ~/.solid
```

## Workspace Layout

- `wit/` — WIT interfaces (`supervisor.wit`, `websocket.wit`, `db.wit`, `crypto.wit`, `ml.wit`, `ui.wit`)
- `crates/solid-core` — Engine, metering, supervisor/worker spawner, `VirtualFs`/`MountTable`, `NetworkTunnel`, `wasi:http` server, WebSockets
- `crates/solid-pkg` — `.solid` envelope, WIT capability analyser, `SOLPPLG2` signed composable platform plugin loader/verifier, `cranelift-object` glue synthesiser, offline `lld` linker, Ed25519 signing
- `crates/solid-cli` — Unified `solid` CLI (`run`, `build`, `pkg`, `bundle`, `inspect`, `keygen`, `plugins`, `deploy`)
- `crates/solid-compiler` — Shared pure-Rust multi-language IR and 22 language frontends
- `runtime/` — Composable, feature-gated runtime pieces (`solid-rt-core`, `solid-rt-net`, `solid-rt-outbound-http`, `solid-rt-inbound-http`, `solid-rt-vfs`, `solid-rt-s3`, `solid-rt-crypto`, `solid-rt-ml`, `solid-rt-ui`) where `solid-rt-core` contains zero networking crates
- `crates/solid-crypto`, `crates/solid-onnx`, `crates/solid-ui`, `crates/solid-db` — Metered host capability crates
- `examples/` — Reference examples and 23 quickstarts (22 languages + Grexie Pages)
- `tests/integration` — End-to-end integration test suite

## Running Tests

```bash
cargo test --workspace
python3 scripts/test-pkg-matrix.py --solid target/release/solid --plugin-dir ~/.solid
```

See [SPEC.md](./SPEC.md) for the full technical architecture specification.
