#!/usr/bin/env sh
set -eu

# Solid CLI + Portable Language Host Plugins Installer (https://solid.grexie.com)
# Usage: curl -fsSL https://solid.grexie.com/install.sh | sh
#
# Installs `solid` and all 11 portable `.solid-plugin` language host plugins into
# `${SOLID_HOME:-$HOME/.solid}` and makes `solid` available on PATH via `~/.local/bin/solid`.

SOLID_HOME="${SOLID_HOME:-$HOME/.solid}"
BASE_URL="${SOLID_BASE_URL:-https://solid.grexie.com}"
REPO_URL="${SOLID_REPO_URL:-https://github.com/grexie/solid.git}"

OS_RAW="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  darwin) OS="darwin" ;;
  linux)  OS="linux" ;;
  *)      OS="$OS_RAW" ;;
esac

case "$ARCH_RAW" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="amd64" ;;
  *)             ARCH="$ARCH_RAW" ;;
esac

PLATFORM="${OS}-${ARCH}"
BIN_DIR="$HOME/.local/bin"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/solid-install.XXXXXX")"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

mkdir -p "$SOLID_HOME" "$BIN_DIR"

echo "==> Installing Solid CLI & all 11 language plugins into $SOLID_HOME ($PLATFORM)"

# 1. Install `solid` CLI binary (prebuilt tarball if available, otherwise build from GitHub source)
TARBALL_URL="$BASE_URL/downloads/solid-${PLATFORM}.tar.gz"
if curl -fsSL "$TARBALL_URL" -o "$TMP_DIR/solid.tar.gz" 2>/dev/null; then
  echo "==> Downloaded prebuilt Solid CLI ($PLATFORM) from $TARBALL_URL"
  tar -xzf "$TMP_DIR/solid.tar.gz" -C "$TMP_DIR"
  if [ -f "$TMP_DIR/solid" ]; then
    mv "$TMP_DIR/solid" "$SOLID_HOME/solid"
  else
    FOUND_BIN="$(find "$TMP_DIR" -maxdepth 2 -type f -name solid | head -n 1 || true)"
    if [ -z "$FOUND_BIN" ]; then
      echo "error: downloaded archive did not contain 'solid' binary" >&2
      exit 1
    fi
    mv "$FOUND_BIN" "$SOLID_HOME/solid"
  fi
  chmod +x "$SOLID_HOME/solid"
else
  echo "==> No prebuilt binary for $PLATFORM; building Solid CLI from $REPO_URL..."
  if ! command -v cargo >/dev/null 2>&1; then
    echo "error: Rust/Cargo is required to build Solid on $PLATFORM. Install from https://rustup.rs" >&2
    exit 1
  fi
  SRC_DIR="$SOLID_HOME/src"
  if [ -d "$SRC_DIR/.git" ]; then
    git -C "$SRC_DIR" fetch origin master
    git -C "$SRC_DIR" checkout master
    git -C "$SRC_DIR" pull --ff-only origin master
  else
    rm -rf "$SRC_DIR"
    git clone --depth 1 "$REPO_URL" "$SRC_DIR"
  fi
  cargo build --manifest-path "$SRC_DIR/Cargo.toml" -p solid-cli --release
  cp "$SRC_DIR/target/release/solid" "$SOLID_HOME/solid"
  chmod +x "$SOLID_HOME/solid"
fi

# 2. Install all 11 portable `.solid-plugin` language hosts (architecture-independent WASI Preview 2)
PLUGINS_URL="$BASE_URL/downloads/solid-plugins.tar.gz"
if curl -fsSL "$PLUGINS_URL" -o "$TMP_DIR/solid-plugins.tar.gz" 2>/dev/null; then
  echo "==> Downloaded all 11 portable .solid-plugin language hosts from $PLUGINS_URL"
  tar -xzf "$TMP_DIR/solid-plugins.tar.gz" -C "$SOLID_HOME"
else
  echo "==> Downloading individual .solid-plugin files from $BASE_URL/plugins/..."
  for lang in typescript rust go c cpp swift java python cs vb ruby; do
    curl -fsSL "$BASE_URL/plugins/${lang}.solid-plugin" -o "$SOLID_HOME/${lang}.solid-plugin"
  done
fi

# 3. Symlink onto PATH (`~/.local/bin/solid`) and verify
ln -sf "$SOLID_HOME/solid" "$BIN_DIR/solid"

# Add ~/.local/bin and ~/.solid to shell profile if neither is already on PATH
case ":${PATH:-}:" in
  *":$BIN_DIR:"*|*":$SOLID_HOME:"*) ;;
  *)
    for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.profile"; do
      if [ -f "$rc" ] && ! grep -q "$SOLID_HOME" "$rc" 2>/dev/null; then
        printf '\n# Solid CLI\nexport PATH="$HOME/.local/bin:$HOME/.solid:$PATH"\n' >> "$rc"
      fi
    done
    ;;
esac

echo ""
echo "==> Solid installed successfully in $SOLID_HOME"
"$SOLID_HOME/solid" --version || true
"$SOLID_HOME/solid" plugins || true
echo ""
echo "Symlinked: $BIN_DIR/solid -> $SOLID_HOME/solid"
