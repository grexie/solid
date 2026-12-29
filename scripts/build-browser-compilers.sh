#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATE_DIR="$ROOT_DIR/crates/solid-playground-wasm"
OUT_DIR="$ROOT_DIR/examples/website/public/compilers"
mkdir -p "$OUT_DIR"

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
  echo "==> Building lazy-loaded browser compiler: solid-${lang}.wasm"
  cargo build \
    --manifest-path "$CRATE_DIR/Cargo.toml" \
    --target wasm32-unknown-unknown \
    --release \
    --no-default-features \
    --features "lang-${lang}"
  cp "$CRATE_DIR/target/wasm32-unknown-unknown/release/solid_playground_wasm.wasm" \
     "$OUT_DIR/solid-${lang}.wasm"
done

ls -lh "$OUT_DIR"/*.wasm
