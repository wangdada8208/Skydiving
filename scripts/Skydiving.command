#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="$ROOT_DIR/src${PYTHONPATH:+:$PYTHONPATH}"
cd "$ROOT_DIR"
echo "Opening Skydiving Control Panel (unprivileged; no admin prompt required until you enable routing)..."
exec python3 -m skydiving ui "$@"
