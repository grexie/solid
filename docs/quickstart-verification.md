# Solid Quickstart Verification Matrix

- **Verification Date:** 2027-01-01
- **Repository Base Commit:** `c8763d8f845b6c7b5c9891f3cff914ab0532f884` (prior to committing this programme on `master`)
- **CLI Version:** `solid 0.1.0` (release build + live `https://solid.grexie.com/install.sh` SHA-256 verified install; 29 plugins: 22 language compilers + Grexie Pages + 6 native platform packagers)
- **Operating Systems & Architectures Tested:**
  - **Local / Native CLI & Signed `solid pkg`:** macOS Apple silicon (`darwin/arm64`)
  - **Docker Multi-Stage & Docker Compose (`ghcr.io/grexie/solid-builder:0.9` + `ghcr.io/grexie/solid-runtime:0.9`):** `linux/arm64` (23/23 + Docker Compose + all 5 advanced Docker features) and `linux/amd64` (23/23 via `docker buildx --platform linux/amd64` + `--platform linux/amd64` container execution)
  - **Solid Hosted Live Production:** AWS ECS Fargate ARM64 (`solid-hosted-daemon:37`), deployed via upload ticket and verified over real HTTPS (`https://<slug>.grexie.dev/`) through Cloudflare (23/23)

All results below were recorded strictly from real executions of the `solid` CLI, Docker BuildKit / Compose, and live Solid Hosted deployments (no mocks or browser playground runs). All temporary test apps, S3 artefacts, containers, and volumes were cleaned up after verification.

---

## Language & Site Plugin Verification (All 23 Entries)

| Language | Flag | Build OK | Runs OK | HTTP response OK | Native build OK | Docker container serves HTTP OK | Deploys to Solid Hosted OK | Notes |
|---|---|---|---|---|---|---|---|---|
| TypeScript | `--typescript` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` (`Hello from Solid!`); tested from downloaded `typescript.zip` and fresh `install.sh` |
| Rust | `--rust` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8`; also verified end-to-end via Antigravity Docker prompt |
| Go | `--go` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| C | `--c` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| C++ | `--cpp` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Java | `--java` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Python | `--python` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Fortran | `--fortran` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` (not exempt — native HTTP server compiled and verified) |
| Haskell | `--haskell` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Ruby | `--ruby` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Swift | `--swift` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| C# | `--cs` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Visual Basic | `--vb` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| APL | `--apl` | EXEMPT → PASS (wrapper) | PASS (wrapper) | PASS (wrapper) | PASS (wrapper) | PASS (wrapper, `arm64`, `amd64`) | PASS (wrapper) | **Exempt from native HTTP server:** APL array-expression frontend (`crates/solid-compiler/src/frontends/apl.rs`) models scalar/vector array computations without imperative I/O or HTTP handler structs. **Verified fallback:** TypeScript HTTP wrapper linked with `apl/sum.apl` via `--link`; computes `+/⍳10 = 55` inside the linked APL function and returns `Hello from Solid! (APL +/⍳10 = 55)` |
| COBOL | `--cobol` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Kotlin | `--kotlin` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Zig | `--zig` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Erlang | `--erlang` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Lua | `--lua` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Pascal | `--pascal` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Ada | `--ada` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Native `wasi:http/incoming-handler`; `200 text/plain; charset=utf-8` |
| Prolog | `--prolog` | EXEMPT → PASS (wrapper) | PASS (wrapper) | PASS (wrapper) | PASS (wrapper) | PASS (wrapper, `arm64`, `amd64`) | PASS (wrapper) | **Exempt from native HTTP server:** Prolog declarative Horn-clause frontend (`crates/solid-compiler/src/frontends/prolog.rs`) models logical predicates and backtracking resolution rather than imperative HTTP server handlers. **Verified fallback:** TypeScript HTTP wrapper linked with `prolog/fib.pl` via `--link`; computes `fib(10) = 55` inside the linked Prolog module and returns `Hello from Solid! (Prolog fib(10) = 55)` |
| Grexie Pages | `--pages` | PASS | PASS | PASS | PASS | PASS (`arm64`, `amd64`) | PASS | Full static/Markdown website compiler (`solid build --pages`); serves `200 text/html; charset=utf-8` (`<!doctype html>`) |

---

## Advanced Docker & Compose Verification

Executed via `scripts/test-quickstart-e2e.py --docker --docker-features` on `darwin/arm64` host running `linux/arm64` containers (`ghcr.io/grexie/solid-builder:0.9` + `ghcr.io/grexie/solid-runtime:0.9`):

| Feature | Result | Observed Evidence |
|---|---|---|
| BuildKit Ed25519 Secret Signing & `SOLID_TRUSTED_KEY` Enforcement | **PASS** | Signed `/out/solid-app` starts cleanly with matching `SOLID_TRUSTED_KEY`; exits non-zero (`Error: bundle manifest [signing].public_key does not match trusted verifying key`) on mismatched key |
| Environment Variable Override (`GREETING`) | **PASS** | `200 text/plain; charset=utf-8` returning `'Custom Docker Env Greeting!'` |
| Docker Secrets (`/run/secrets/app_secret`) | **PASS** | Mounted read-only inside non-root container (`rc=0`, exact secret content verified) |
| Persistent Volume Across Container Recreation (`/data`) | **PASS** | File written to `/data/marker.txt` persisted across `docker compose down` + `docker compose up -d` (`read='persisted-ok'`) |
| Optional Caddy Local HTTPS (`--profile https`) | **PASS** | `https://localhost:<port>/` served `200 text/plain; charset=utf-8` `'Custom Docker Env Greeting!'` via Caddy internal CA |
| Metering Limits (`SOLID_FUEL_DEFAULT=5`) | **PASS** | Container safely trapped request under absurdly low fuel cap (`SOLID_FUEL_DEFAULT=5`) |

> **Runtime note on AOT `.cwasm` + dynamic metering overrides:** Running the signed container without `SOLID_FUEL_DEFAULT` / `SOLID_TIMEOUT_MS` executes directly from `(precompiled .cwasm)`. Enabling runtime fuel/epoch overrides (`SOLID_FUEL_DEFAULT`, `SOLID_TIMEOUT_MS`) enables Wasmtime fuel/epoch instrumentation and gracefully falls back to JIT execution of the verified Wasm component.

---

## AI Agent Prompt End-to-End Verification (§10.5)

Prompts were copied verbatim from the rendered `https://solid.grexie.com/quickstart` page and executed against live `https://solid.grexie.com`:

| AI agent and version | Language | Ending | MCP sign-up and connection OK | Build OK | Live HTTP response OK | Manual token copying required | Notes |
|---|---|---|---|---|---|---|---|
| Antigravity (local build, 2027-01-01) | Rust | Docker | N/A | PASS | PASS | No | Downloaded `https://solid.grexie.com/quickstart/rust.zip`, compiled + precompiled + signed with Ed25519, built `solid-quickstart-rust:local` using `solid-builder:0.9` + `solid-runtime:0.9`, ran via `docker compose up -d`, verified `HTTP/1.1 200 OK` (`Hello from Solid!`), and verified `GREETING` override + `SOLID_TRUSTED_KEY` tamper rejection; tore down cleanly |
| Antigravity (local build, 2027-01-01) | TypeScript | Solid Hosted | PARTIAL (automated up to human Passkey biometric tap) | PASS | PASS (local); remote verified separately in trial org (23/23 PASS) | No | Tested fresh unauthenticated user flow: `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, unauthenticated `POST /mcp` `tools/list` (`solid_hosted_start_signup` only), `solid_hosted_start_signup` returned live 40-day trial `signup_url` rendering HTTP 200 Passkey UI. Downloaded `https://solid.grexie.com/quickstart/typescript.zip`, installed fresh CLI via `install.sh` with SHA-256 verification, built `app.solid`, verified local HTTP 200. Completing live Passkey registration requires an interactive human biometric tap (not forged) |
| Cursor | TypeScript | Solid Hosted | NOT RUN | NOT RUN | NOT RUN | N/A | Cursor is not installed on this macOS verification host |
| Cursor | Rust | Docker | N/A | NOT RUN | NOT RUN | N/A | Cursor is not installed on this macOS verification host |
| Claude (Claude Code / Desktop) | TypeScript | Solid Hosted | NOT RUN | NOT RUN | NOT RUN | N/A | Claude CLI / Desktop is not installed on this macOS verification host |
| Claude (Claude Code / Desktop) | Rust | Docker | N/A | NOT RUN | NOT RUN | N/A | Claude CLI / Desktop is not installed on this macOS verification host |

---

## CI Strategy Note (§10.4)

`.github/workflows/quickstart-ci.yml` runs on pull requests, `master` pushes, and nightly schedules:
- Builds, runs locally, AOT-precompiles, signs, and tests all 23 quickstart examples in Docker + Docker Compose on both `linux/arm64` and `linux/amd64` (plus all 5 advanced Docker features and the headless browser quickstart UI test).
- Hosted deployment checks run against the Solid Hosted staging/integration endpoint on `master` pushes and nightly schedules using repository secrets never exposed to untrusted fork pull requests.
