#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TRACKER_PORT="${TRACKER_PORT:-16881}"
TRACKER_UDP_PORT="${TRACKER_UDP_PORT:-$TRACKER_PORT}"
SEED_PORT="${SEED_PORT:-16882}"
DL_PORT="${DL_PORT:-16883}"
SEED_UDP_PORT="${SEED_UDP_PORT:-$SEED_PORT}"
DL_UDP_PORT="${DL_UDP_PORT:-$DL_PORT}"
SEED_STATS_PORT="${SEED_STATS_PORT:-18080}"
DL_STATS_PORT="${DL_STATS_PORT:-18081}"
AUTH_KEY="${AUTH_KEY:-demo_auth_key}"
META_SECRET="${META_SECRET:-demo_meta_secret}"
DEMO_DIR="${DEMO_DIR:-/tmp/p2p_cpp_demo}"
TLS_ENABLED="${TLS_ENABLED:-0}"
TLS_VERIFY_PEER="${TLS_VERIFY_PEER:-1}"
CERT_DIR="${CERT_DIR:-$DEMO_DIR/certs}"
TPID=""
SPID=""

cleanup() {
  stop_pid "${SPID:-}"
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
p.write_bytes((b'P2P_DEMO_BLOCK_' * 200000)[:3_000_000])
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
  --port "$SEED_PORT" \
  --udp-port "$SEED_UDP_PORT" \
  --auth-key "$AUTH_KEY" \
  --meta-secret "$META_SECRET" \
  --stats-port "$SEED_STATS_PORT" \
  "${TLS_NODE_ARGS[@]}" > seed.log 2>&1 &
SPID=$!

sleep 2

./p2p_node download \
  --meta ./demo.p2pmeta \
  --tracker 127.0.0.1:"$TRACKER_PORT" \
  --tracker-udp-port "$TRACKER_UDP_PORT" \
  --host 127.0.0.1 \
  --advertise-ip 127.0.0.1 \
  --port "$DL_PORT" \
  --udp-port "$DL_UDP_PORT" \
  --workers 4 \
  --data-dir ./data \
  --output-dir ./out \
  --auth-key "$AUTH_KEY" \
  --meta-secret "$META_SECRET" \
  --stats-port "$DL_STATS_PORT" \
  "${TLS_NODE_ARGS[@]}" > dl.log 2>&1

cmp -s demo.bin out/demo.bin
sha256sum demo.bin out/demo.bin

curl -fsS --max-time 2 "http://127.0.0.1:${SEED_STATS_PORT}/stats" || true
echo

if ! grep -q "nat_public_udp=" seed.log && ! grep -q "nat_public_udp=" dl.log; then
  echo "warning: nat_public_udp not observed in logs (check tracker UDP route)" >&2
fi

echo "e2e demo finished"
