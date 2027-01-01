#!/usr/bin/env bash
# Builds standalone, zero-LLVM-dylib `solid-lld` binaries for CLI distribution tarballs:
#   - darwin-arm64 (Mach-O arm64, links only /usr/lib/libc++.1.dylib + libSystem.B.dylib)
#   - darwin-amd64 (Mach-O x86_64, links only /usr/lib/libc++.1.dylib + libSystem.B.dylib)
#   - linux-arm64  (static musl ELF64, zero dynamic library dependencies)
#   - linux-amd64  (static musl ELF64, zero dynamic library dependencies)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/dist/solid-lld}"
LLVM_TAG="${LLVM_TAG:-llvmorg-19.1.7}"
WORK_DIR="${SOLID_LLD_WORK_DIR:-/tmp/solid-lld-build}"
TARGETS="${TARGETS:-darwin-arm64,darwin-amd64,linux-arm64,linux-amd64}"

mkdir -p "$OUT_DIR" "$WORK_DIR"

ensure_macos_tools() {
  if command -v cmake >/dev/null 2>&1; then
    CMAKE_BIN="$(command -v cmake)"
  else
    CMAKE_DIR="$WORK_DIR/cmake-3.31.6-macos-universal"
    CMAKE_BIN="$CMAKE_DIR/CMake.app/Contents/bin/cmake"
    if [ ! -x "$CMAKE_BIN" ]; then
      echo "==> Fetching portable CMake for macOS..."
      curl -fsSL "https://github.com/Kitware/CMake/releases/download/v3.31.6/cmake-3.31.6-macos-universal.tar.gz" \
        -o "$WORK_DIR/cmake.tar.gz"
      tar -xzf "$WORK_DIR/cmake.tar.gz" -C "$WORK_DIR"
    fi
  fi
  if command -v ninja >/dev/null 2>&1; then
    NINJA_BIN="$(command -v ninja)"
  else
    NINJA_BIN="$WORK_DIR/ninja"
    if [ ! -x "$NINJA_BIN" ]; then
      echo "==> Fetching portable Ninja for macOS..."
      curl -fsSL "https://github.com/ninja-build/ninja/releases/download/v1.12.1/ninja-mac.zip" \
        -o "$WORK_DIR/ninja.zip"
      unzip -oq "$WORK_DIR/ninja.zip" -d "$WORK_DIR"
      chmod +x "$NINJA_BIN"
    fi
  fi
}

ensure_llvm_src() {
  LLVM_SRC="$WORK_DIR/llvm-project"
  if [ ! -d "$LLVM_SRC/lld" ]; then
    echo "==> Cloning llvm-project (${LLVM_TAG}, sparse llvm+lld only)..."
    rm -rf "$LLVM_SRC"
    git clone --depth 1 --filter=blob:none --sparse --branch "$LLVM_TAG" \
      https://github.com/llvm/llvm-project.git "$LLVM_SRC"
    git -C "$LLVM_SRC" sparse-checkout set llvm lld cmake third-party libunwind
  fi
}

build_darwin_arch() {
  local arch="$1"
  local slug="$2"
  local minver="$3"
  ensure_macos_tools
  ensure_llvm_src

  local bdir="$WORK_DIR/build-darwin-${arch}"
  local ncpu
  ncpu="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
  local extra_flags=()
  if [ "$arch" = "x86_64" ] && [ "$(uname -m)" = "arm64" ]; then
    local host_bin="$WORK_DIR/build-darwin-arm64/bin"
    if [ -x "$host_bin/llvm-tblgen" ]; then
      extra_flags+=(
        "-DLLVM_TABLEGEN=$host_bin/llvm-tblgen"
        "-DLLVM_NATIVE_TOOL_DIR=$host_bin"
      )
    fi
  fi
  echo "==> Building standalone solid-lld for darwin/${slug} (${arch})..."
  MACOSX_DEPLOYMENT_TARGET="$minver" "$CMAKE_BIN" -G Ninja \
    -DCMAKE_MAKE_PROGRAM="$NINJA_BIN" \
    -S "$LLVM_SRC/llvm" -B "$bdir" \
    -DCMAKE_BUILD_TYPE=MinSizeRel \
    -DCMAKE_OSX_ARCHITECTURES="$arch" \
    -DCMAKE_OSX_DEPLOYMENT_TARGET="$minver" \
    -DLLVM_ENABLE_PROJECTS=lld \
    -DLLVM_TARGETS_TO_BUILD="" \
    -DLLVM_INCLUDE_TESTS=OFF \
    -DLLVM_INCLUDE_BENCHMARKS=OFF \
    -DLLVM_INCLUDE_EXAMPLES=OFF \
    -DLLVM_INCLUDE_DOCS=OFF \
    -DLLVM_INCLUDE_UTILS=OFF \
    -DLLVM_ENABLE_ZLIB=OFF \
    -DLLVM_ENABLE_ZSTD=OFF \
    -DLLVM_ENABLE_LIBXML2=OFF \
    -DLLVM_ENABLE_TERMINFO=OFF \
    -DLLVM_ENABLE_BACKTRACES=OFF \
    -DLLVM_LINK_LLVM_DYLIB=OFF \
    -DBUILD_SHARED_LIBS=OFF \
    "${extra_flags[@]}"
  "$NINJA_BIN" -C "$bdir" -j"$ncpu" lld
  strip -x "$bdir/bin/lld"
  cp "$bdir/bin/lld" "$OUT_DIR/solid-lld-darwin-${slug}"
  chmod 0755 "$OUT_DIR/solid-lld-darwin-${slug}"
  echo "  => $OUT_DIR/solid-lld-darwin-${slug} ($(wc -c < "$OUT_DIR/solid-lld-darwin-${slug}" | tr -d ' ') bytes)"
  otool -L "$OUT_DIR/solid-lld-darwin-${slug}"
}

build_linux_arch() {
  local arch="$1"
  echo "==> Building static musl solid-lld for linux/${arch} via Docker..."
  local tmpout="$WORK_DIR/export-linux-${arch}"
  rm -rf "$tmpout"
  mkdir -p "$tmpout"
  docker buildx build \
    --platform "linux/${arch}" \
    --build-arg "LLVM_TAG=${LLVM_TAG}" \
    --target export \
    --output "type=local,dest=${tmpout}" \
    -f "$ROOT_DIR/docker/solid-lld.Dockerfile" \
    "$ROOT_DIR"
  cp "$tmpout/solid-lld" "$OUT_DIR/solid-lld-linux-${arch}"
  chmod 0755 "$OUT_DIR/solid-lld-linux-${arch}"
  echo "  => $OUT_DIR/solid-lld-linux-${arch} ($(wc -c < "$OUT_DIR/solid-lld-linux-${arch}" | tr -d ' ') bytes)"
  file "$OUT_DIR/solid-lld-linux-${arch}"
}

IFS=',' read -r -a tgt_list <<< "$TARGETS"
for t in "${tgt_list[@]}"; do
  case "$t" in
    darwin-arm64) build_darwin_arch arm64 arm64 11.0 ;;
    darwin-amd64) build_darwin_arch x86_64 amd64 11.0 ;;
    linux-arm64)  build_linux_arch arm64 ;;
    linux-amd64)  build_linux_arch amd64 ;;
    *) echo "error: unknown solid-lld target '$t'" >&2; exit 1 ;;
  esac
done

ls -lh "$OUT_DIR"/solid-lld-*
