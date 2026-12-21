#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="$ROOT_DIR/src${PYTHONPATH:+:$PYTHONPATH}"
BIN="$ROOT_DIR/scripts/.skydiving_menubar"
if command -v swiftc >/dev/null 2>&1; then
  if [[ ! -x "$BIN" || "$ROOT_DIR/scripts/skydiving_menubar.swift" -nt "$BIN" ]]; then
    swiftc -O "$ROOT_DIR/scripts/skydiving_menubar.swift" -o "$BIN"
  fi
  exec "$BIN" "$ROOT_DIR"
else
  echo "swiftc not found; falling back to primary launcher scripts/Skydiving.command..."
  exec "$ROOT_DIR/scripts/Skydiving.command"
fi
