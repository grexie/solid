# Solid — Technical Architecture & Implementation Brief

**Repository:** `github.com:grexie/solid`  
**Language:** Pure Rust (no `cgo` / C shims)  
**Core Runtime:** `wasmtime` + `wasmtime-wasi` + `wasmtime-wasi-http` + `tokio`  
**Guest Contract:** WASI Preview 2 (`wasip2`) / WebAssembly Component Model  

---

## 1. Vision & Goals

**Solid** is an open-source, composable WASI Preview 2 (`wasip2`) runtime and self-packaging toolchain designed to support **portable applications** across three primary deployment targets from a single codebase:

1. **Full-Capability Local CLI:** Runs with Node.js-equivalent host capabilities (host filesystem, raw TCP/UDP/DNS/HTTP networking) by default for the root supervisor.
2. **Multi-Tenant / Shared Hosting:** Sandboxed, metered worker instances with virtual filesystems (in-memory, S3, embedded archives) completely disconnected from the host OS and tunneled/filtered networking.
3. **Packaged & Native Desktop Executables:** `solid pkg` bundles a supervisor, child `.solid` modules, and `go:embed`-style static assets into a single signed executable, with optional native OS GUI support (Cocoa/AppKit, Win32, GTK4/Qt) when running on a desktop environment.

Downstream embedders can depend on `solid-core` directly in Rust to customize VFS backends, network tunnels, metering policies, crypto/ML capabilities, and UI backends—without modifying the core runtime.

---

## 2. Workspace Layout

```text
solid/
├── Cargo.toml                  # Workspace definition
├── wit/                        # WIT interface definitions
│   ├── supervisor.wit          # solid:supervisor/control + solid:supervisor/loader
│   ├── crypto.wit              # solid:crypto (feature: crypto)
│   ├── db.wit                  # solid:db (feature: db)
│   ├── ml.wit                  # solid:ml (feature: onnx)
│   └── ui.wit                  # solid:ui (feature: gui)
├── crates/
│   ├── solid-core/             # Core engine, traits, supervisor/worker spawner, metering, solid-debug
│   ├── solid-pkg/              # .solid envelope & multi-VFS bundle format, WAT/Wasm builder, stub+trailer packer, signing
│   ├── solid-crypto/           # Optional host crypto provider (feature-gated)
│   ├── solid-db/               # Pluggable guarded DynamoDB-style virtual DB layer + SqliteDbProvider (feature-gated)
│   ├── solid-onnx/             # Optional secured ONNX Runtime provider (feature-gated)
│   ├── solid-ui/               # Optional native Desktop/Mobile + Portable DOM UI backend + main-thread broker (feature-gated)
│   └── solid-cli/              # Unified CLI binary (`run`, `build`, `pkg`, `bundle`, `inspect`, `debug`, auto-boot embedded apps)
└── tests/
    └── integration/            # Fuel, epoch, VFS isolation, interval, packaging, and mock UI tests
```

---

## 3. Core Architecture (`solid-core`)

### 3.1 Engine & Optional Metering (`SolidEngine` / `MeteringConfig`)

Metering is configured at engine creation so unmetered workloads incur zero overhead:

- `fuel: Option<u64>` — Enables `wasmtime::Config::consume_fuel(true)` for deterministic basic-block instruction budgets. Host functions (crypto, ML, VFS/network I/O) may deduct additional fuel from the caller's `Store`.
- `epoch_interval: Option<Duration>` — Enables `wasmtime::Config::epoch_interruption(true)` with a single background timer task incrementing the engine epoch. Provides low-overhead wall-clock interruption for runaway loops.
- `max_memory_bytes: Option<usize>` — Enforced per instance via a Wasmtime `ResourceLimiter`.
  - `ExecutionReport` — Returned on worker completion containing:
    - `fuel_consumed: Option<u64>`
    - `elapsed: Duration`
    - `outcome: WorkerOutcome` (`Completed`, `OutOfFuel`, `TimedOut`, `Cancelled`, `Trapped(String)`)
  - **Built-in Debugger & Telemetry (`solid-debug`):** `DebugHub` + token-authenticated remote debug HTTP/JSON server (`start_remote_debugger`, `--debug-addr` / `SOLID_DEBUG_ADDR`, `solid debug`) exposing live worker snapshots, captured stdout/stderr tails, structured events, Prometheus/JSON metrics, and live `cancel` / `add-fuel` control so developers and AI agents can debug live executables.

### 3.2 Supervisor / Managed-Worker Model

Standard `wasip2` does not include shared-memory threads. Solid models "managed threads" as isolated, shared-nothing `wasip2` Component instances running on host-managed Tokio tasks, each with its own `wasmtime::Store`.

- **Privilege Attenuation:** A child worker can only receive capabilities equal to or narrower than its parent supervisor. A sandboxed supervisor cannot grant a child raw host access it does not itself hold.
- **Root Supervisor (Default `solid-cli`):**
  - Full host filesystem access via `WasiCtxBuilder::preopened_dir`.
  - Raw network access with Wasmtime 48+ explicit opt-ins:
    ```rust
    wasi.inherit_network()
        .allow_tcp(true)
        .allow_udp(true)
        .allow_ip_name_lookup(true);
    ```
  - Wired with `wasmtime-wasi-http` for outgoing/incoming HTTP.
- **Supervisor API (Rust + `solid:supervisor/control` WIT):**
  - `spawn(spec: WorkerSpec) -> WorkerHandle` — Launches a child instance on a Tokio task.
  - `spawn_interval(spec: WorkerSpec, every: Duration) -> IntervalHandle` — Repeatedly executes a worker on a fixed interval until cancelled, enforcing per-run fuel and timeout budgets.
  - Dynamic control hooks: `add_fuel`, `set_deadline`, `cancel`, `status`.
  - Optional IPC message-passing channels between supervisor and workers.

### 3.3 Pluggable Virtual Filesystem (`VirtualFs` + `MountTable`)

- Core runtime is not coupled to the host OS filesystem.
- Define an async-friendly `VirtualFs` trait (`open`, `read`, `write`, `stat`, `readdir`, `create_dir`, `remove`, `close`).
- `MountTable` maps virtual path prefixes (e.g., `/`, `/public`, `/data`, `/tmp`) to `Arc<dyn VirtualFs>`.
- Per-worker `FsPolicy`:
  - `InheritHost` — Native `preopened_dir` passthrough (supervisor/trusted CLI only).
  - `Deny` — No filesystem access.
  - `MountTable(Vec<MountEntry>)` — Links custom `wasi:filesystem` host bindings backed by the worker's `MountTable` (e.g., `MemFs`, `EmbeddedFs`, `DenyFs`, or external S3/object-storage adapters).

### 3.4 Pluggable Network Layer (`NetworkTunnel`)

- Abstract outbound HTTP (`wasi:http::outgoing-handler`) and/or TCP connections behind a `NetworkTunnel` trait so supervisors can route all child traffic through an external proxy/tunnel endpoint, enforce domain/IP allow-lists, and meter egress bytes.
- Per-worker `NetPolicy`:
  - `InheritRaw` — Full TCP/UDP/DNS/HTTP access (supervisor/trusted CLI only).
  - `Deny` — All network access disabled.
  - `AllowList(Vec<Rule>)` — Enforced via Wasmtime's `socket_addr_check`.
  - `Tunnel(Arc<dyn NetworkTunnel>)` — Routes egress through a custom proxy/endpoint.

---

## 4. Optional Domain Interfaces (Feature-Gated)

### 4.1 Cryptographic Primitives (`solid-crypto`, feature: `crypto`)

Minimal `solid:crypto` WIT interface modeled after `wasi-crypto` for blockchain workloads:

- **Fixed-Width Integer Types (`solid:crypto/types`):** Canonical little-endian fixed-width integers up to 256-bit (`uint8`–`uint256` and signed two's-complement `int8`–`int256`, with explicit `uint128`, `int128`, `uint256`, and `int256` 64-bit limb records alongside native WIT `u8`/`s8`..`u64`/`s64`) for bit-exact deterministic cross-architecture arithmetic without floating-point representation.
- **Hashing:** `sha256`, `sha512`, `keccak256`, `blake3`.
- **Signatures:** `ed25519` and `secp256k1` (`ecdsa_k256`) verification and public key recovery.
- **Managed Key Handles:** Optional `sign(key_id, payload)` where private keys never leave host memory.
- **Metering:** Deducts configurable fuel cost from the caller's `Store` per call.

### 4.2 Secured ONNX Inference (`solid-onnx`, feature: `onnx`)

Minimal `wasi-nn`-style `solid:ml` WIT interface (`load_model`, `set_input`, `compute`, `get_output`) backed by ONNX Runtime (`ort`):

- **`MlPolicy`:**
  - `Deny` (default for untrusted workers).
  - `AllowModels(Vec<ModelId>)` — Workers may only load supervisor-registered, SHA-256-verified models by ID (no arbitrary raw `.onnx` byte uploads unless explicitly allowed).
- **Bounds:** Dedicated bounded inference thread pool, max tensor byte limit, execution timeout, and fuel charge per `compute()`.

### 4.3 Native GUI Layer (`solid-ui`, feature: `gui`)

Minimal declarative `solid:ui` WIT interface so a single `.solid` binary can run as a CLI tool in headless environments or as a native desktop app:

- **Availability Check:** `ui::is_available() -> bool`.
- **Widgets & Events:** Window creation, basic layout/widgets (`vstack`, `hstack`, `label`, `button`, `text-input`, `list`, `image`, `progress`), property updates, and typed events (`click`, `change`, `close`).
- **`UiBackend` Trait:** Pluggable host backends (native OS widgets such as AppKit/Cocoa, Win32, GTK4/Qt; GPU-rendered UIs; or a headless mock for tests).
- **Threading Model:**
  - **CLI mode:** `tokio::main` owns the main thread.
  - **GUI mode:** OS main thread runs the native GUI event loop; the solid Tokio supervisor runs on a background thread. All `solid:ui` calls pass through bounded command/event channels so metered or trapped workers never freeze the UI.

### 4.4 Pluggable Guarded Database (`solid-db`, feature: `db`)

Minimal DynamoDB-style `solid:db/store` WIT interface (`get-item`, `put-item`, `delete-item`, `update-item`, `query`, `scan`, `transact-write`, `usage`) with zero raw SQL:

- **`DbProvider` Trait:** Pluggable backend abstraction (`SqliteDbProvider` built-in for local CLI, tests, `solid pkg`, and single-node deployments; cloud providers such as AWS DynamoDB buckets implement the exact same trait).
- **`GuardedDb` Middleware:** Enforced above `Arc<dyn DbProvider>` so every backend automatically inherits:
  - RCU/WCU metering (1 RCU / 4 KiB read, 0.5 eventual; 1 WCU / 1 KiB write; 2x WCU for transactions) deducting fuel from the caller's `Store`.
  - `allow_scan: false` by default, `max_item_bytes` (400 KiB), `max_batch_items` (25), `max_storage_bytes`, RCU/s & WCU/s rate limits, and strict tenant table-name scoping.

---

## 5. Artifact Format & Packaging Toolchain (`solid-pkg` + `solid-cli`)

### 5.1 `solid build <input.wat|input.wasm> -o <output.solid>`

- Parses WebAssembly text (`.wat`) or binary (`.wasm`) into a valid `wasip2` component.
- Wraps it in a `.solid` envelope:
  - Metadata header (version, name, entry metadata).
  - Portable `wasip2` component bytes (runs on any target).
  - Optional Ed25519 signature over the envelope.
  - Optional target-specific precompiled Wasmtime `.cwasm` slice (`Component::serialize()`) for fast cold starts.

### 5.2 `solid pkg <solid.toml> -o <executable>`

- Uses the stub + trailer pattern (no `rustc` required at package time):
  1. Copies the prebuilt `solid` runtime stub binary.
  2. Appends a packed archive containing `solid.toml`, all referenced `.solid` modules, and all embed files/directories.
  3. Writes a fixed-size footer (magic bytes, archive offset, length, SHA-256 hash, optional Ed25519 signature).
- At startup, if a valid footer is detected on `std::env::current_exe()`, `solid` verifies the signature (if configured), mounts embedded files into a read-only `EmbeddedFs` (zero extraction to disk), and boots the supervisor `.solid` entry point.

### 5.3 Example `solid.toml` Manifest

```toml
[app]
name = "my-app"
entry = "supervisor.solid"
mode = "auto" # "cli" | "gui" | "auto"

[metering]
fuel_default = 10_000_000
epoch_interval_ms = 10

[embed]
modules = [
  "workers/auth.solid",
  "workers/ml_filter.solid",
]
mounts = [
  { source = "assets/", target = "/public", readonly = true },
  { source = "config.json", target = "/etc/app.json", readonly = true },
]

[signing]
public_key = "ed25519:..."
```

---

## 6. Acceptance Criteria & Milestone Verification

1. **Vertical Slice (`solid-core` + `solid-cli`):**
   - Root supervisor runs a `wasip2` component with host FS and raw networking enabled.
   - Child worker hits `OutOfFuel` cleanly and reports exact fuel consumed.
   - Child worker hits `TimedOut` via epoch interruption without blocking the runtime.
2. **Isolation & Composition:**
   - Two concurrent workers with separate `MountTable`s cannot read or list each other's files.
   - A worker with `NetPolicy::Deny` fails outbound requests; a worker with `NetPolicy::Tunnel` routes through the mock proxy endpoint.
   - `spawn_interval` executes a worker multiple times and cancels cleanly.
3. **Optional Interfaces:**
   - `solid-crypto` verifies `ed25519` and `secp256k1` signatures and deducts fuel.
   - `solid-onnx` rejects unregistered models under `MlPolicy::AllowModels` and runs a registered test model (or mocks cleanly when the `onnx` feature is disabled).
   - `solid-ui` runs cleanly against a headless mock backend in CI and reports `is_available() == false` in CLI mode.
4. **Packaging:**
   - `solid build` compiles a `.wat` file into a `.solid` artifact and runs it.
   - `solid pkg` bundles a `solid.toml` manifest, `.solid` modules, and embedded files into a single executable that boots directly from its own tail archive with zero temp-dir extraction.
