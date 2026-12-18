# Solid Examples

Every directory below is a complete, self-contained Solid application ready to compile with `solid build` and package into a single self-booting executable with `solid pkg`.

| Example | Category | Highlights | Package Command |
| :--- | :--- | :--- | :--- |
| [`cli/`](./cli) | Local CLI | Full-capability CLI with embedded banner asset | `solid pkg examples/cli/solid.toml -o dist/solid-cli-demo` |
| [`agent/`](./agent) | Autonomous Agent | Supervisor + metered sandboxed child workers + `spawn_interval` | `solid pkg examples/agent/solid.toml -o dist/solid-agent` |
| [`client/`](./client) | HTTP Client | `wasi:http/outgoing-handler` client with `NetPolicy` support | `solid pkg examples/client/solid.toml -o dist/solid-client` |
| [`server/`](./server) | HTTP Server | `wasi:http/incoming-handler` JSON API server | `solid pkg examples/server/solid.toml -o dist/solid-server` |
| [`proxy/`](./proxy) | Reverse Proxy | Filtering HTTP gateway enforcing allow-lists & headers | `solid pkg examples/proxy/solid.toml -o dist/solid-proxy` |
| [`tunnel/`](./tunnel) | Tunneled Egress | Zero-trust worker routing all egress via `NetworkTunnel` | `solid pkg examples/tunnel/solid.toml -o dist/solid-tunnel` |
| [`blockchain/`](./blockchain) | Blockchain Crypto | `solid:crypto` SHA-256, Keccak-256, BLAKE3, Ed25519, secp256k1 + fuel | `solid pkg examples/blockchain/solid.toml -o dist/solid-blockchain` |
| [`ml/`](./ml) | Secured ML / ONNX | `solid:ml` SHA-256-verified `MlPolicy::AllowModels` inference | `solid pkg examples/ml/solid.toml -o dist/solid-ml` |
| [`ui/`](./ui) | Portable UI | `solid:ui` across CLI, Desktop, Mobile, and DOM HTML5 rendering | `solid pkg examples/ui/solid.toml -o dist/solid-ui-demo` |
| [`website/`](./website) | Website + Docs | Apple-inspired Solid website, docs, Agent Skill & live metered sandbox | `solid pkg examples/website/solid.toml -o dist/solid-website` |

## Quick Build All

```bash
./examples/build-all.sh
```
