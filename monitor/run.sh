#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
exec python3 monitor.py --host 127.0.0.1 --port "${PORT:-8788}" "$@"
