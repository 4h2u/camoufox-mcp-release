#!/usr/bin/env bash
# Unit tests only: no browser, no daemon, no network, no credentials.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"

# The discover call below picks these up automatically; the explicit list
# keeps the P0 wire/install/platform suites from disappearing silently.
P0_SUITES=(
  tests/test_mcp_stdio_roundtrip.py
  tests/test_tool_cmd_matrix.py
  tests/test_daemon_wire.py
  tests/test_install_upgrade.py
  tests/test_platforms_contract.py
  tests/test_captcha_mcp.py
)
for suite in "${P0_SUITES[@]}"; do
  if [ ! -f "$suite" ]; then
    echo "== missing P0 suite: $suite"
    exit 1
  fi
done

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
