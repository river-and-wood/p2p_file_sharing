#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-./certs}"
mkdir -p "$OUT_DIR"

CA_KEY="$OUT_DIR/ca-key.pem"
CA_CERT="$OUT_DIR/ca-cert.pem"
NODE_KEY="$OUT_DIR/node-key.pem"
NODE_CSR="$OUT_DIR/node.csr"
NODE_CERT="$OUT_DIR/node-cert.pem"
NODE_EXT="$OUT_DIR/node-ext.cnf"

openssl req -x509 -newkey rsa:3072 -days 3650 -nodes \
  -keyout "$CA_KEY" \
  -out "$CA_CERT" \
  -subj "/CN=P2P Demo CA"

openssl req -newkey rsa:3072 -nodes \
  -keyout "$NODE_KEY" \
  -out "$NODE_CSR" \
  -subj "/CN=127.0.0.1"

cat > "$NODE_EXT" <<EOF
subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth,clientAuth
EOF

openssl x509 -req -days 825 \
  -in "$NODE_CSR" \
  -CA "$CA_CERT" \
  -CAkey "$CA_KEY" \
  -CAcreateserial \
  -out "$NODE_CERT" \
  -extfile "$NODE_EXT"

rm -f "$NODE_CSR" "$NODE_EXT"

echo "Generated certificates in: $OUT_DIR"
echo "  CA cert : $CA_CERT"
echo "  Node cert: $NODE_CERT"
echo "  Node key : $NODE_KEY"
