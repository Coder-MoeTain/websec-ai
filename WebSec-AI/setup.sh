#!/usr/bin/env bash
# Reproducible environment for macOS (Apple Silicon) and other Unix systems.
# Uses the default PyTorch wheel, which includes MPS on macOS arm64.
set -euo pipefail

cd "$(dirname "$0")"

if [[ -n "${PYTHON:-}" ]]; then
  PY="$PYTHON"
elif command -v python3.11 >/dev/null 2>&1; then
  PY="python3.11"
elif command -v python3 >/dev/null 2>&1; then
  PY="python3"
else
  echo "Python 3.11 or newer is required." >&2
  exit 1
fi

echo "Using interpreter: $PY"
"$PY" -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
echo "Environment ready. Activate it with: source .venv/bin/activate"
