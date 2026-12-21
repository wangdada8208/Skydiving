#!/usr/bin/env bash
# Safe setup script for Skydiving (dry-run by default unless --apply is passed).
set -euo pipefail

APPLY=0
CONFIG_PATH="config/skydiving.example.toml"

for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --help|-h)
      echo "Usage: $0 [--apply] [config_path]"
      echo "Default mode is dry-run: validates environment, config, and route plan without mutating system files."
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

echo "==> Checking Python runtime"
python3 --version

echo "==> Validating config: $FULL_CONFIG"
python3 -m skydiving --config "$FULL_CONFIG" config validate

echo "==> Running diagnostics (skydiving doctor)"
python3 -m skydiving --config "$FULL_CONFIG" doctor

if [[ "$APPLY" -eq 0 ]]; then
  echo "==> Dry-run complete. Re-run with --apply to initialize local directories."
  exit 0
fi

mkdir -p "$ROOT_DIR/state" "$ROOT_DIR/logs/traces"
chmod 700 "$ROOT_DIR/state" "$ROOT_DIR/logs/traces"
if [[ "${EUID:-$(id -u)}" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  SUDO_GROUP="$(id -gn "${SUDO_USER}" 2>/dev/null || true)"
  if [[ -n "$SUDO_GROUP" ]]; then
    chown -R "${SUDO_USER}:${SUDO_GROUP}" "$ROOT_DIR/state" "$ROOT_DIR/logs" || true
  fi
fi
echo "==> Initialized $ROOT_DIR/state and $ROOT_DIR/logs/traces"
echo "==> Tip: Launch the Control Panel anytime with scripts/Skydiving.command (or python3 -m skydiving)."
echo "==> Note: macOS /etc/hosts, pfctl anchor, and Keychain CA trust are NOT modified by this script."
