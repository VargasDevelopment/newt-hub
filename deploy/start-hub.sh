#!/bin/bash
set -euo pipefail
umask 077

# The control directory lives on /data. A missing mount would lose the
# offline and restored-closed latches.
if ! mountpoint -q /data; then
    echo 'Hub needs the control volume at /data.' >&2
    exit 1
fi
case "${HUB_DATASET:-}" in
    live|synthetic) ;;
    *) echo 'Set HUB_DATASET to live or synthetic.' >&2; exit 1 ;;
esac
install -d -m 0700 /run/hub /data/control
rm -f /run/hub/offline
if [[ -e /data/control/offline ]]; then
    touch /run/hub/offline
    echo '{"event":"offline_maintenance"}'
    exec sleep infinity
fi
if [[ "$HUB_DATASET" == live && ( -e /data/control/restored-closed || -L /data/control/restored-closed ) ]]; then
    touch /run/hub/offline
    echo '{"event":"offline_maintenance","reason":"restored_closed"}'
    exec sleep infinity
fi

# newt-hub reads HUB_DATABASE_URL itself: a connection string in argv would
# be visible to every process on the host.
: "${HUB_DATABASE_URL:?set HUB_DATABASE_URL}"
: "${HUB_ORIGIN:?set HUB_ORIGIN}" "${HUB_TUNNEL_HOST:?set HUB_TUNNEL_HOST}"
: "${HUB_TLS_CERT_PEM:?set HUB_TLS_CERT_PEM}" "${HUB_TLS_KEY_PEM:?set HUB_TLS_KEY_PEM}"
printf '%s\n' "$HUB_TLS_CERT_PEM" > /run/hub/cert.pem
printf '%s\n' "$HUB_TLS_KEY_PEM" > /run/hub/key.pem
unset HUB_TLS_CERT_PEM HUB_TLS_KEY_PEM

newt-hub --origin "$HUB_ORIGIN" --bind '[::]:8443' \
    --cert /run/hub/cert.pem --key /run/hub/key.pem \
    --control-dir /data/control --proxy-host "$HUB_TUNNEL_HOST" \
    --proxy-ip-header CF-Connecting-IP --max-records "${HUB_MAX_RECORDS-4096}" &
hub_pid=$!
# newt-hub has no signal handler, and as PID 1 it would ignore SIGTERM until
# the stop timeout kills it. A prompt stop lets a replacement take the
# database sooner.
trap 'kill "$hub_pid" 2>/dev/null || true; wait "$hub_pid" || true; exit 0' TERM INT
wait "$hub_pid"
