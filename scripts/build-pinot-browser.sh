#!/usr/bin/env bash
set -euo pipefail

# Builds the browser-runnable Pinot Wasm runtime (`pinot.wasm`, wasm32-unknown-unknown)
# and copies `pinot-browser.mjs` (WebAssembly + WebGPU + Cache API runner) into OUT_DIR.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATE_DIR="$ROOT_DIR/crates/solid-pinot-wasm"
OUT_DIR="${1:-$ROOT_DIR/examples/website/public/pinot}"

mkdir -p "$OUT_DIR"

echo "==> Building browser Pinot runtime (wasm32-unknown-unknown)..."
cargo build \
  --manifest-path "$CRATE_DIR/Cargo.toml" \
  --target wasm32-unknown-unknown \
  --release

cp -f "$CRATE_DIR/target/wasm32-unknown-unknown/release/solid_pinot_wasm.wasm" \
      "$OUT_DIR/pinot.wasm"
cp -f "$CRATE_DIR/js/pinot-browser.mjs" \
      "$OUT_DIR/pinot-browser.mjs"

ls -lh "$OUT_DIR/pinot.wasm" "$OUT_DIR/pinot-browser.mjs"
