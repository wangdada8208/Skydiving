#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="$ROOT_DIR/src${PYTHONPATH:+:$PYTHONPATH}"
cd "$ROOT_DIR"
echo "Starting Skydiving (close this window or press Ctrl+C to stop & auto-rollback hosts)..."
exec python3 -m skydiving up --apply
