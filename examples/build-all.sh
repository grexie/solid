#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
DIST="$ROOT/dist"
mkdir -p "$DIST" "$ROOT/examples/website/workers"

echo "==> Building solid CLI (release)..."
cargo build --release -p solid-cli --bin solid --manifest-path "$ROOT/Cargo.toml"
SOLID="$ROOT/target/release/solid"

build_guest() {
  local dir="$1"
  local crate_out="$2"
  local solid_out="$3"
  local target_dir="$ROOT/target/examples-wasm"
  echo "==> Compiling $dir (wasm32-wasip2)..."
  cargo build \
    --manifest-path "$ROOT/examples/$dir/Cargo.toml" \
    --target wasm32-wasip2 \
    --release \
    --target-dir "$target_dir"
  "$SOLID" build "$target_dir/wasm32-wasip2/release/$crate_out" -o "$ROOT/examples/$dir/$solid_out"
}

build_guest cli        solid-example-cli.wasm        app.solid
build_guest agent      solid-example-agent.wasm      supervisor.solid
build_guest client     solid-example-client.wasm     client.solid
build_guest server     solid_example_server.wasm     server.solid
build_guest proxy      solid_example_proxy.wasm      proxy.solid
build_guest tunnel     solid-example-tunnel.wasm     tunnel.solid
build_guest blockchain solid-example-blockchain.wasm verifier.solid
build_guest ml         solid-example-ml.wasm         classifier.solid
build_guest ui         solid-example-ui.wasm         ui_app.solid
build_guest website    solid_example_website.wasm    supervisor.solid

# Build agent child workers
"$SOLID" build "$ROOT/examples/agent/workers/worker.wat" -o "$ROOT/examples/agent/workers/planner.solid"
"$SOLID" build "$ROOT/examples/agent/workers/worker.wat" -o "$ROOT/examples/agent/workers/evaluator.solid"

# Build loop worker + copy all live sandbox example modules into examples/website/workers/
"$SOLID" build "$ROOT/examples/website/workers/loop.wat" -o "$ROOT/examples/website/workers/loop.solid"
cp "$ROOT/examples/cli/app.solid"             "$ROOT/examples/website/workers/cli.solid"
cp "$ROOT/examples/agent/supervisor.solid"    "$ROOT/examples/website/workers/agent.solid"
cp "$ROOT/examples/client/client.solid"       "$ROOT/examples/website/workers/client.solid"
cp "$ROOT/examples/server/server.solid"       "$ROOT/examples/website/workers/server.solid"
cp "$ROOT/examples/proxy/proxy.solid"         "$ROOT/examples/website/workers/proxy.solid"
cp "$ROOT/examples/tunnel/tunnel.solid"       "$ROOT/examples/website/workers/tunnel.solid"
cp "$ROOT/examples/blockchain/verifier.solid" "$ROOT/examples/website/workers/blockchain.solid"
cp "$ROOT/examples/ml/classifier.solid"       "$ROOT/examples/website/workers/ml.solid"
cp "$ROOT/examples/ui/ui_app.solid"           "$ROOT/examples/website/workers/ui.solid"

# Refresh WIT specs embedded in website
mkdir -p "$ROOT/examples/website/public/wit"
cp "$ROOT"/wit/*.wit "$ROOT/examples/website/public/wit/"

echo "==> Packaging all examples with solid pkg..."
for ex in cli agent client server proxy tunnel blockchain ml ui website; do
  "$SOLID" pkg "$ROOT/examples/$ex/solid.toml" -o "$DIST/solid-$ex"
done

echo ""
echo "✓ Built and packaged all 10 examples into $DIST/"
ls -lh "$DIST"
