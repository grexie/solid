#!/usr/bin/env bash
set -euo pipefail

# Builds Solid's native host plugin shared libraries (.dylib / .so / .dll)
# into OUT_DIR (default: target/release/native) so `solid` can discover and
# load them lazily without linking heavy GPU, ONNX, GUI, or SQLite deps into
# the core binary.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/target/release/native}"
GPU_FEATURES="${SOLID_GPU_FEATURES:-wgpu}"

mkdir -p "$OUT_DIR"

case "$(uname -s)" in
  Darwin)
    LIB_PREFIX="lib"
    LIB_EXT="dylib"
    ;;
  MINGW*|MSYS*|CYGWIN*)
    LIB_PREFIX=""
    LIB_EXT="dll"
    ;;
  *)
    LIB_PREFIX="lib"
    LIB_EXT="so"
    ;;
esac

echo "==> Building solid-gpu (${GPU_FEATURES:-mock})..."
if [ -n "$GPU_FEATURES" ]; then
  cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release -p solid-gpu --features "$GPU_FEATURES"
else
  cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release -p solid-gpu
fi

echo "==> Building solid-pinot, solid-firewater, solid-absinthe, solid-onnx, solid-ui, solid-db native plugins..."
if [ -n "$GPU_FEATURES" ]; then
  cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release -p solid-pinot -p solid-firewater -p solid-absinthe --features "$GPU_FEATURES"
else
  cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release -p solid-pinot -p solid-firewater -p solid-absinthe
fi
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release -p solid-onnx -p solid-ui -p solid-db

for crate in solid_gpu solid_pinot solid_firewater solid_absinthe solid_onnx solid_ui solid_db; do
  src="$ROOT_DIR/target/release/${LIB_PREFIX}${crate}.${LIB_EXT}"
  if [ -f "$src" ]; then
    cp -f "$src" "$OUT_DIR/"
  fi
done

echo "==> Built native plugins in $OUT_DIR:"
ls -lh "$OUT_DIR"/${LIB_PREFIX}solid_*.${LIB_EXT}
