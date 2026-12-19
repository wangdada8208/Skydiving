#!/usr/bin/env bash
# Transactional uninstall/rollback helper for Skydiving (dry-run by default unless --apply is passed).
set -euo pipefail

APPLY=0
CONFIG_PATH="config/skydiving.example.toml"

for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --help|-h)
      echo "Usage: $0 [--apply] [config_path]"
      exit 0
      ;;
    *) CONFIG_PATH="$arg" ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
export PYTHONPATH="$ROOT_DIR/src${PYTHONPATH:+:$PYTHONPATH}"

if [[ "$CONFIG_PATH" == /* ]]; then
  FULL_CONFIG="$CONFIG_PATH"
else
  FULL_CONFIG="$ROOT_DIR/$CONFIG_PATH"
fi

if [[ "$APPLY" -eq 1 ]]; then
  python3 -m skydiving --config "$FULL_CONFIG" routes rollback --apply
else
  python3 -m skydiving --config "$FULL_CONFIG" routes rollback
  echo "==> Dry-run complete. Pass --apply to restore hosts snapshot and remove pf anchor file."
fi
