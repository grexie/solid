#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLUGIN_CRATE="$ROOT_DIR/crates/solid-pkg-plugin"
OUT_DIR="${1:-$ROOT_DIR/target/release}"
SOLID_BIN="${SOLID_BIN:-$ROOT_DIR/target/release/solid}"

mkdir -p "$OUT_DIR"

if [ ! -x "$SOLID_BIN" ]; then
  echo "==> Building solid CLI first..."
  cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release -p solid-cli --bin solid
fi

PLATFORMS=(
  "darwin-arm64:darwin/arm64"
  "darwin-amd64:darwin/amd64"
  "linux-arm64:linux/arm64"
  "linux-amd64:linux/amd64"
  "windows-amd64:windows/amd64"
  "windows-arm64:windows/arm64"
)

for entry in "${PLATFORMS[@]}"; do
  slug="${entry%%:*}"
  label="${entry##*:}"
  echo "==> Building platform assembler plugin: pkg-${slug}.solid-plugin (${label})"
  cargo build \
    --manifest-path "$PLUGIN_CRATE/Cargo.toml" \
    --target wasm32-wasip2 \
    --release \
    --no-default-features \
    --features "platform-${slug}"
  "$SOLID_BIN" build \
    "$PLUGIN_CRATE/target/wasm32-wasip2/release/solid-pkg-plugin.wasm" \
    --name "pkg-${slug}" \
    --plugin-kind "platform-assembler" \
    --plugin-lang "${label}" \
    -o "$OUT_DIR/pkg-${slug}.solid-plugin"
done

ls -lh "$OUT_DIR"/pkg-*.solid-plugin
