#!/usr/bin/env bash
set -euo pipefail

# Solid CLI + Language Host Plugins Installer (https://solid.grexie.com)
# Installs the `solid` binary and all 11 `.solid-plugin` language host plugins into
# `${SOLID_HOME:-$HOME/.solid}` and makes `solid` available on PATH (via `~/.local/bin/solid`).

SOLID_HOME="${SOLID_HOME:-$HOME/.solid}"
REPO_URL="${SOLID_REPO_URL:-https://github.com/grexie/solid.git}"
SRC_DIR="$SOLID_HOME/src"

echo "==> Installing Solid CLI & language plugins into $SOLID_HOME"
mkdir -p "$SOLID_HOME" "$HOME/.local/bin"

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: Rust/Cargo is required to build Solid from source. Install from https://rustup.rs" >&2
  exit 1
fi

if command -v rustup >/dev/null 2>&1; then
  rustup target add wasm32-wasip2 >/dev/null 2>&1 || true
fi

if [ -d "$SRC_DIR/.git" ]; then
  echo "==> Updating existing checkout in $SRC_DIR"
  git -C "$SRC_DIR" fetch origin master
  git -C "$SRC_DIR" checkout master
  git -C "$SRC_DIR" pull --ff-only origin master
else
  echo "==> Cloning $REPO_URL into $SRC_DIR"
  rm -rf "$SRC_DIR"
  git clone --depth 1 "$REPO_URL" "$SRC_DIR"
fi

echo "==> Building solid CLI (release)"
cargo build --manifest-path "$SRC_DIR/Cargo.toml" -p solid-cli --release
cp "$SRC_DIR/target/release/solid" "$SOLID_HOME/solid"
chmod +x "$SOLID_HOME/solid"

echo "==> Building all 11 portable .solid-plugin language hosts into $SOLID_HOME"
SOLID_BIN="$SOLID_HOME/solid" bash "$SRC_DIR/scripts/build-lang-plugins.sh" "$SOLID_HOME"

ln -sf "$SOLID_HOME/solid" "$HOME/.local/bin/solid"
echo ""
echo "==> Installed:"
"$SOLID_HOME/solid" --version || true
"$SOLID_HOME/solid" plugins || true
echo ""
echo "Ensure \$HOME/.local/bin (or $SOLID_HOME) is on your PATH:"
echo "  export PATH=\"\$HOME/.local/bin:$SOLID_HOME:\$PATH\""
