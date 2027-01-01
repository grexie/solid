#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/target/release}"
shift || true

exec python3 "$ROOT_DIR/scripts/build-pkg-plugins.py" --out-dir "$OUT_DIR" "$@"
