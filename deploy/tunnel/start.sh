#!/bin/sh
set -eu
umask 077
: "${TUNNEL_TOKEN:?set TUNNEL_TOKEN}" "${TUNNEL_ORIGIN_CA_PEM:?set TUNNEL_ORIGIN_CA_PEM}"
printf '%s\n' "$TUNNEL_ORIGIN_CA_PEM" > /tmp/hub-origin-ca.pem
unset TUNNEL_ORIGIN_CA_PEM
# Tunnel request errors can include raw URLs. Keep traffic diagnostics at
# the Hub's allowlisted logger and use connector status at the edge.
exec cloudflared tunnel --no-autoupdate --loglevel fatal run
