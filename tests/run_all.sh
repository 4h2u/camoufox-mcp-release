#!/usr/bin/env bash
# Unit tests only: no browser, no daemon, no network, no credentials.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"

echo "== python $(python3 -V 2>&1 | awk '{print $2}')"
out=$(python3 -W ignore -m unittest discover -s tests -p 'test_*.py' 2>&1)
status=$?

printf '%s\n' "$out" | grep -E '^(OK|FAILED|Ran )' || true

if [ "$status" -ne 0 ]; then
  printf '%s\n' "$out" | tail -40
  echo "== FAILED"
  exit "$status"
fi
echo "== all tests passed"
