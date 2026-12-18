#!/bin/sh
set -e
DATA_DIR="${DATA_DIR:-/data}"
TLS="${TLS:-self-signed}"

if [ "$TLS" = "self-signed" ] && [ ! -f "$DATA_DIR/tls/cert.pem" ]; then
  mkdir -p "$DATA_DIR/tls"
  SAN="DNS:localhost,IP:127.0.0.1"
  [ -n "$TLS_SAN" ] && SAN="$SAN,$TLS_SAN"
  echo "[tls] generating self-signed certificate (SAN: $SAN)"
  umask 077
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -subj "/CN=financevault" -addext "subjectAltName=$SAN" \
    -keyout "$DATA_DIR/tls/key.pem" -out "$DATA_DIR/tls/cert.pem" 2>/dev/null
fi

exec node /app/server.js
