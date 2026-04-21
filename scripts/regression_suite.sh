#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

BASE_PORT="${BASE_PORT:-26000}"
TLS_ENABLED="${TLS_ENABLED:-0}"
TLS_VERIFY_PEER="${TLS_VERIFY_PEER:-0}"

echo "[suite] build"
cmake --build build -j

echo "[suite] test_common"
ctest --test-dir build --output-on-failure

echo "[suite] e2e_demo"
TRACKER_PORT=$((BASE_PORT + 1)) \
TRACKER_UDP_PORT=$((BASE_PORT + 1)) \
SEED_PORT=$((BASE_PORT + 2)) \
DL_PORT=$((BASE_PORT + 3)) \
SEED_UDP_PORT=$((BASE_PORT + 2)) \
DL_UDP_PORT=$((BASE_PORT + 3)) \
SEED_STATS_PORT=$((BASE_PORT + 80)) \
DL_STATS_PORT=$((BASE_PORT + 81)) \
DEMO_DIR=/tmp/p2p_cpp_demo_suite \
TLS_ENABLED="${TLS_ENABLED}" \
TLS_VERIFY_PEER="${TLS_VERIFY_PEER}" \
./scripts/e2e_demo.sh

echo "[suite] malicious_peer"
TRACKER_PORT=$((BASE_PORT + 11)) \
TRACKER_UDP_PORT=$((BASE_PORT + 11)) \
GOOD_PORT=$((BASE_PORT + 12)) \
BAD_PORT=$((BASE_PORT + 14)) \
DL_PORT=$((BASE_PORT + 13)) \
GOOD_UDP_PORT=$((BASE_PORT + 12)) \
BAD_UDP_PORT=$((BASE_PORT + 14)) \
DL_UDP_PORT=$((BASE_PORT + 13)) \
DEMO_DIR=/tmp/p2p_cpp_malicious_suite \
TLS_ENABLED="${TLS_ENABLED}" \
TLS_VERIFY_PEER="${TLS_VERIFY_PEER}" \
./scripts/malicious_peer_test.sh

echo "[suite] no_seed_timeout"
TRACKER_PORT=$((BASE_PORT + 21)) \
TRACKER_UDP_PORT=$((BASE_PORT + 21)) \
DL_PORT=$((BASE_PORT + 23)) \
DL_UDP_PORT=$((BASE_PORT + 23)) \
IDLE_TIMEOUT=8 \
DEMO_DIR=/tmp/p2p_cpp_no_seed_suite \
./scripts/no_seed_timeout_test.sh

echo "[suite] all checks passed"
