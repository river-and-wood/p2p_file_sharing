#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TRACKER_PORT="${TRACKER_PORT:-18881}"
TRACKER_UDP_PORT="${TRACKER_UDP_PORT:-$TRACKER_PORT}"
DL_PORT="${DL_PORT:-18883}"
DL_UDP_PORT="${DL_UDP_PORT:-$DL_PORT}"
IDLE_TIMEOUT="${IDLE_TIMEOUT:-8}"
AUTH_KEY="${AUTH_KEY:-demo_auth_key}"
META_SECRET="${META_SECRET:-demo_meta_secret}"
DEMO_DIR="${DEMO_DIR:-/tmp/p2p_cpp_no_seed_test}"
TPID=""

cleanup() {
  stop_pid "${TPID:-}"
}
trap cleanup EXIT

stop_pid() {
  local pid="${1:-}"
  if [[ -z "$pid" ]]; then
    return
  fi
  kill "$pid" >/dev/null 2>&1 || true
  for _ in {1..20}; do
    if ! kill -0 "$pid" >/dev/null 2>&1; then
      wait "$pid" >/dev/null 2>&1 || true
      return
    fi
    sleep 0.1
  done
  kill -9 "$pid" >/dev/null 2>&1 || true
  wait "$pid" >/dev/null 2>&1 || true
}

rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR"
cp build/bootstrap_server build/p2p_node "$DEMO_DIR/"

python3 - "$DEMO_DIR/demo.bin" <<'PY'
from pathlib import Path
p = Path(__import__("sys").argv[1])
p.write_bytes((b'NO_SEED_TEST_BLOCK_' * 80000)[:1_200_000])
PY

cd "$DEMO_DIR"

./p2p_node create-meta --file ./demo.bin --chunk-size 131072 --out ./demo.p2pmeta --meta-secret "$META_SECRET"

./bootstrap_server --host 127.0.0.1 --port "$TRACKER_PORT" --udp-port "$TRACKER_UDP_PORT" --auth-key "$AUTH_KEY" > tracker.log 2>&1 &
TPID=$!

set +e
./p2p_node download \
  --meta ./demo.p2pmeta \
  --tracker 127.0.0.1:"$TRACKER_PORT" \
  --tracker-udp-port "$TRACKER_UDP_PORT" \
  --host 127.0.0.1 \
  --advertise-ip 127.0.0.1 \
  --port "$DL_PORT" \
  --udp-port "$DL_UDP_PORT" \
  --workers 2 \
  --idle-timeout "$IDLE_TIMEOUT" \
  --data-dir ./data \
  --output-dir ./out \
  --auth-key "$AUTH_KEY" \
  --meta-secret "$META_SECRET" > dl.log 2>&1
RC=$?
set -e

if [[ "$RC" -eq 0 ]]; then
  echo "expected download to fail on no-seed scenario, but it succeeded" >&2
  exit 1
fi

if ! grep -q "download stalled:" dl.log; then
  echo "expected stalled error not found in dl.log" >&2
  cat dl.log >&2
  exit 1
fi

echo "no-seed timeout test finished"
