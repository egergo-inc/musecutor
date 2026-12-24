#!/bin/sh
# Read-only channel deployment checks (#150). Sends no secrets.
# Usage: check-channel-deployment.sh [host]   (default musecutor.egergo.com)
set -eu
host="${1:-musecutor.egergo.com}"

echo "== healthz =="
curl -fsS --max-time 10 "https://${host}/healthz" || echo "healthz FAILED"
echo

echo "== TLS negotiated group (want X25519MLKEM768) =="
# Requires an OpenSSL with ML-KEM group support; absence of the
# group in output means either server or this client lacks it.
echo | openssl s_client -connect "${host}:443" -servername "${host}" \
    -groups X25519MLKEM768:X25519 2>/dev/null \
    | grep -E "Negotiated TLS1.3 group|Protocol|Cipher" || echo "s_client FAILED"

echo "== certificate expiry =="
echo | openssl s_client -connect "${host}:443" -servername "${host}" 2>/dev/null \
    | openssl x509 -noout -dates -subject || echo "cert check FAILED"

echo "== websocket upgrade reaches channel endpoint =="
# Unauthenticated upgrade attempt: any HTTP response proves the
# route exists through the proxy; handshake auth is Noise-level.
curl -sS -o /dev/null -w "channel upgrade HTTP %{http_code}\n" --max-time 10 \
    -H "Connection: Upgrade" -H "Upgrade: websocket" \
    -H "Sec-WebSocket-Version: 13" \
    -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
    "https://${host}/v1/channel" || echo "channel check FAILED"

cat <<'NOTE'
Manual proxy checks (cannot be probed from outside):
- SWAG/nginx proxy_read_timeout and proxy_send_timeout for
  /v1/channel must exceed the ping interval by a wide margin
  (long-lived websocket), or idle channels drop and reconnect.
- Rate limits must not throttle reconnect bursts after an
  outage (one channel per (machine, user) executor instance);
  session-request creation is the abuse surface, the channel
  endpoint is Noise-authenticated.
- X-Forwarded-For trust: requestor IP shown to approver must
  come from the proxy header only when the peer is SWAG.
NOTE
