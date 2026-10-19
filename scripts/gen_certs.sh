#!/usr/bin/env bash
# Generate a self-signed TLS cert for running the API over HTTPS without Docker/Caddy, e.g.
#   ./scripts/gen_certs.sh ngfw.local
#   uvicorn ngfw.api.server:app --host 0.0.0.0 --port 8443 \
#       --ssl-keyfile certs/key.pem --ssl-certfile certs/cert.pem
# For production use a CA-issued cert (or the Caddy `--profile tls` path) instead of self-signed.
set -euo pipefail
CN="${1:-localhost}"
OUT="${2:-certs}"
mkdir -p "$OUT"
openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes \
  -keyout "$OUT/key.pem" -out "$OUT/cert.pem" \
  -subj "/C=IN/O=CogniSecure/CN=$CN" \
  -addext "subjectAltName=DNS:$CN,DNS:localhost,IP:127.0.0.1"
chmod 600 "$OUT/key.pem"
echo "wrote $OUT/cert.pem and $OUT/key.pem (CN=$CN)"
