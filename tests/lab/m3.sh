#!/usr/bin/env bash
# M3 lab: sets up the M2 lab (console, PostgreSQL, two nodes, with its own
# tests), then drives the web UI in Chrome (Playwright) as admin and as a
# read-only user.
#
#   tests/lab/m3.sh              build + M2 tests + UI tests + tear down
#   KEEP=1 tests/lab/m3.sh       leave the lab (and the UI) running
#   UI_BIND=0.0.0.0 KEEP=1 ...   also reach the UI from the LAN
set -uo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
export COMPOSE_PROJECT_NAME=rustynail-m2 COMPOSE_FILE=compose.console.yaml

KEEP_AFTER=${KEEP:-0}
KEEP=1 ./m2.sh
m2=$?
echo
echo "== UI tests (Playwright, Chrome)"
(cd "$ROOT/web" && BASE_URL="https://127.0.0.1:${UI_PORT:-8443}" npx playwright test)
ui=$?

if [[ "$KEEP_AFTER" != 1 ]]; then
    echo "== teardown"
    docker compose logs console >"$ROOT/target/m3-console.log" 2>&1 || true
    docker compose down -t 1 >/dev/null 2>&1
    docker run --rm -v /sys/fs/bpf:/bpf --entrypoint rm rustynail-node:lab -rf /bpf/rustynail-m2
fi
echo
echo "== M2 lab tests: $([[ $m2 == 0 ]] && echo passed || echo FAILED); UI tests: $([[ $ui == 0 ]] && echo passed || echo FAILED)"
[[ $m2 == 0 && $ui == 0 ]]
