#!/bin/sh
set -eu
umask 077
: "${TUNNEL_TOKEN:?set TUNNEL_TOKEN}" "${TUNNEL_ORIGIN_CA_PEM:?set TUNNEL_ORIGIN_CA_PEM}"
set -- --no-autoupdate --loglevel fatal
case "${TUNNEL_POST_QUANTUM-false}" in
    true)
        set -- "$@" --post-quantum
        ;;
    false)
        ;;
    *)
        echo 'Set TUNNEL_POST_QUANTUM to true or false.' >&2
        exit 1
        ;;
esac
# Pass only the validated CLI flag to cloudflared.
unset TUNNEL_POST_QUANTUM
printf '%s\n' "$TUNNEL_ORIGIN_CA_PEM" > /tmp/hub-origin-ca.pem
unset TUNNEL_ORIGIN_CA_PEM
# Tunnel request errors can include raw URLs. Keep traffic diagnostics at
# the Hub's allowlisted logger and use connector status at the edge.
exec cloudflared tunnel "$@" run
