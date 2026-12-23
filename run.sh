#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY_BIN="/usr/bin/python3"
if [ ! -x "$PY_BIN" ]; then
    PY_BIN="$(command -v python3)"
fi

export PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
exec "$PY_BIN" "$SCRIPT_DIR/app.py" "$@"
