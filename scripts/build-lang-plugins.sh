#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLUGIN_CRATE="$ROOT_DIR/crates/solid-lang-plugin"
OUT_DIR="${1:-$ROOT_DIR/target/debug}"
SOLID_BIN="${SOLID_BIN:-$ROOT_DIR/target/debug/solid}"

mkdir -p "$OUT_DIR"

if [ ! -x "$SOLID_BIN" ]; then
  echo "==> Building solid CLI first..."
  cargo build --manifest-path "$ROOT_DIR/Cargo.toml" -p solid-cli
fi

LANGS=(
  typescript
  rust
  go
  c
  cpp
  swift
  java
  python
  cs
  vb
  ruby
  fortran
  haskell
  apl
  cobol
  kotlin
  zig
  erlang
  lua
  pascal
  ada
  prolog
)

for lang in "${LANGS[@]}"; do
  echo "==> Building language host plugin: ${lang}.solid-plugin"
  cargo build \
    --manifest-path "$PLUGIN_CRATE/Cargo.toml" \
    --target wasm32-wasip2 \
    --release \
    --no-default-features \
    --features "lang-${lang}"
  "$SOLID_BIN" build \
    "$PLUGIN_CRATE/target/wasm32-wasip2/release/solid-lang-plugin.wasm" \
    --name "solid-lang-${lang}" \
    --plugin-kind "language-host" \
    --plugin-lang "${lang}" \
    -o "$OUT_DIR/${lang}.solid-plugin"
done

PAGES_PLUGIN_CRATE="$ROOT_DIR/crates/solid-pages-plugin"
echo "==> Building Grexie Pages plugin: pages.solid-plugin"
cargo build \
  --manifest-path "$PAGES_PLUGIN_CRATE/Cargo.toml" \
  --target wasm32-wasip2 \
  --release
"$SOLID_BIN" build \
  "$PAGES_PLUGIN_CRATE/target/wasm32-wasip2/release/solid-pages-plugin.wasm" \
  --name "solid-pages" \
  --plugin-kind "pages-host" \
  --plugin-lang "pages" \
  -o "$OUT_DIR/pages.solid-plugin"

ls -lh "$OUT_DIR"/*.solid-plugin
