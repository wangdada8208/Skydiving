#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
echo "[Deprecated] Start_Skydiving.command is now a compatibility wrapper. Use scripts/Skydiving.command instead."
exec "$SCRIPT_DIR/Skydiving.command" "$@"
