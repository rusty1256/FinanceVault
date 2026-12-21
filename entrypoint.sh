#!/bin/sh
set -e
DATA_DIR="${DATA_DIR:-/data}"
TLS="${TLS:-self-signed}"

if [ "$TLS" = "self-signed" ]; then
  SAN="DNS:localhost,IP:127.0.0.1"
  # TLS_SAN: comma/space separated. Plain values are fine: an IPv4/IPv6
  # address becomes IP:..., anything else DNS:... (prefixes are kept).
  for v in $(echo "${TLS_SAN:-}" | tr ',' ' '); do
    case "$v" in
      IP:*|DNS:*) ;;
      *[!0-9.]*) case "$v" in *:*) v="IP:$v" ;; *) v="DNS:$v" ;; esac ;;
      *) v="IP:$v" ;;
    esac
    SAN="$SAN,$v"
  done
  # Regenerate when there is no cert yet, or TLS_SAN changed since it was made.
  if [ ! -f "$DATA_DIR/tls/cert.pem" ] || [ "$(cat "$DATA_DIR/tls/san.txt" 2>/dev/null)" != "$SAN" ]; then
    NEED_CERT=1
  fi
fi

if [ -n "$NEED_CERT" ]; then
  mkdir -p "$DATA_DIR/tls"
  echo "[tls] generating self-signed certificate (SAN: $SAN)"
  umask 077
  if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
      -subj "/CN=financevault" -addext "subjectAltName=$SAN" \
      -keyout "$DATA_DIR/tls/key.pem.tmp" -out "$DATA_DIR/tls/cert.pem.tmp" 2>/tmp/openssl.err; then
    echo "[tls] ERROR: could not create the certificate. Check TLS_SAN (e.g. 10.10.10.10,finance.home)." >&2
    cat /tmp/openssl.err >&2
    rm -f "$DATA_DIR/tls/key.pem.tmp" "$DATA_DIR/tls/cert.pem.tmp"
    exit 1
  fi
  mv "$DATA_DIR/tls/key.pem.tmp" "$DATA_DIR/tls/key.pem"
  mv "$DATA_DIR/tls/cert.pem.tmp" "$DATA_DIR/tls/cert.pem"
  echo "$SAN" > "$DATA_DIR/tls/san.txt"
fi

# The Android app asks you to compare this before trusting the server.
if [ "$TLS" = "self-signed" ] && [ -f "$DATA_DIR/tls/cert.pem" ]; then
  FP=$(openssl x509 -in "$DATA_DIR/tls/cert.pem" -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//')
  [ -n "$FP" ] && echo "[tls] Certificate SHA-256: $FP"
fi

exec node /app/server.js
