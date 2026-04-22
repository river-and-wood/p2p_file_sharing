#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TRACKER_PORT="${TRACKER_PORT:-17881}"
TRACKER_UDP_PORT="${TRACKER_UDP_PORT:-$TRACKER_PORT}"
GOOD_PORT="${GOOD_PORT:-17882}"
BAD_PORT="${BAD_PORT:-17884}"
DL_PORT="${DL_PORT:-17883}"
GOOD_UDP_PORT="${GOOD_UDP_PORT:-$GOOD_PORT}"
BAD_UDP_PORT="${BAD_UDP_PORT:-$BAD_PORT}"
DL_UDP_PORT="${DL_UDP_PORT:-$DL_PORT}"
AUTH_KEY="${AUTH_KEY:-demo_auth_key}"
META_SECRET="${META_SECRET:-demo_meta_secret}"
DEMO_DIR="${DEMO_DIR:-/tmp/p2p_cpp_malicious_test}"
TLS_ENABLED="${TLS_ENABLED:-0}"
TLS_VERIFY_PEER="${TLS_VERIFY_PEER:-1}"
CERT_DIR="${CERT_DIR:-$DEMO_DIR/certs}"
TPID=""
GPID=""
BPID=""
DPID=""

cleanup() {
  stop_pid "${DPID:-}"
  stop_pid "${BPID:-}"
  stop_pid "${GPID:-}"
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
p.write_bytes((b'MALICIOUS_TEST_BLOCK_' * 250000)[:2_500_000])
PY

cd "$DEMO_DIR"

./p2p_node create-meta --file ./demo.bin --chunk-size 131072 --out ./demo.p2pmeta --meta-secret "$META_SECRET"

TLS_TRACKER_ARGS=()
TLS_NODE_ARGS=()
if [[ "$TLS_ENABLED" == "1" || "$TLS_ENABLED" == "true" ]]; then
  "$ROOT_DIR/scripts/gen_tls_certs.sh" "$CERT_DIR"
  TLS_TRACKER_ARGS=(--tls true --tls-verify-peer "$TLS_VERIFY_PEER" --cert-file "$CERT_DIR/node-cert.pem" --key-file "$CERT_DIR/node-key.pem" --ca-file "$CERT_DIR/ca-cert.pem")
  TLS_NODE_ARGS=(--tls true --tls-verify-peer "$TLS_VERIFY_PEER" --cert-file "$CERT_DIR/node-cert.pem" --key-file "$CERT_DIR/node-key.pem" --ca-file "$CERT_DIR/ca-cert.pem")
fi

./bootstrap_server --host 127.0.0.1 --port "$TRACKER_PORT" --udp-port "$TRACKER_UDP_PORT" --auth-key "$AUTH_KEY" "${TLS_TRACKER_ARGS[@]}" > tracker.log 2>&1 &
TPID=$!

./p2p_node seed \
  --file ./demo.bin \
  --meta ./demo.p2pmeta \
  --tracker 127.0.0.1:"$TRACKER_PORT" \
  --tracker-udp-port "$TRACKER_UDP_PORT" \
  --host 127.0.0.1 \
  --advertise-ip 127.0.0.1 \
  --port "$BAD_PORT" \
  --udp-port "$BAD_UDP_PORT" \
  --auth-key "$AUTH_KEY" \
  --meta-secret "$META_SECRET" \
  --corrupt-rate 1.0 \
  "${TLS_NODE_ARGS[@]}" > seed_bad.log 2>&1 &
BPID=$!

sleep 1

./p2p_node download \
  --meta ./demo.p2pmeta \
  --tracker 127.0.0.1:"$TRACKER_PORT" \
  --tracker-udp-port "$TRACKER_UDP_PORT" \
  --host 127.0.0.1 \
  --advertise-ip 127.0.0.1 \
  --port "$DL_PORT" \
  --udp-port "$DL_UDP_PORT" \
  --workers 6 \
  --data-dir ./data \
  --output-dir ./out \
  --auth-key "$AUTH_KEY" \
  --meta-secret "$META_SECRET" \
  "${TLS_NODE_ARGS[@]}" > dl.log 2>&1 &
DPID=$!

sleep 2

./p2p_node seed \
  --file ./demo.bin \
  --meta ./demo.p2pmeta \
  --tracker 127.0.0.1:"$TRACKER_PORT" \
  --tracker-udp-port "$TRACKER_UDP_PORT" \
  --host 127.0.0.1 \
  --advertise-ip 127.0.0.1 \
  --port "$GOOD_PORT" \
  --udp-port "$GOOD_UDP_PORT" \
  --auth-key "$AUTH_KEY" \
  --meta-secret "$META_SECRET" \
  --corrupt-rate 0.0 \
  "${TLS_NODE_ARGS[@]}" > seed_good.log 2>&1 &
GPID=$!

wait "$DPID"
DPID=""

cmp -s demo.bin out/demo.bin
sha256sum demo.bin out/demo.bin

grep -n "peer_failures" -n ./data/*/state.txt || true

STATE_FILE="$(ls ./data/*/state.txt 2>/dev/null | head -n1 || true)"
if [[ -z "$STATE_FILE" ]]; then
  echo "state file not found after malicious peer test" >&2
  exit 1
fi
FAIL_LINE="$(grep '^peer_failures=' "$STATE_FILE" | head -n1 | cut -d= -f2- || true)"
if [[ -z "$FAIL_LINE" ]]; then
  echo "peer_failures not found in state file: $STATE_FILE" >&2
  exit 1
fi
BAD_NODE_ID="$(printf '%s\n' "$FAIL_LINE" | tr ';' '\n' | cut -d: -f1 | sort -t- -k3,3n | head -n1)"
BAD_FAILURES="$(printf '%s\n' "$FAIL_LINE" | tr ';' '\n' | grep "^${BAD_NODE_ID}:" | head -n1 | cut -d: -f2 || true)"
if [[ -z "$BAD_FAILURES" || "$BAD_FAILURES" -le 0 ]]; then
  echo "expected bad peer failure count > 0, got '${BAD_FAILURES:-none}' (node=$BAD_NODE_ID)" >&2
  exit 1
fi

echo "malicious peer test finished"
