#!/bin/bash
set -euo pipefail
umask 077

# A missing mount could otherwise look like a new, empty installation.
if ! mountpoint -q /data; then
    echo 'Hub needs the SQLite volume at /data.' >&2
    exit 1
fi
case "${HUB_DATASET:-}" in
    live|synthetic) ;;
    *) echo 'Set HUB_DATASET to live or synthetic.' >&2; exit 1 ;;
esac
install -d -m 0700 /run/hub /data/control "/data/$HUB_DATASET"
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

: "${HUB_ORIGIN:?set HUB_ORIGIN}" "${HUB_TUNNEL_HOST:?set HUB_TUNNEL_HOST}"
: "${HUB_TLS_CERT_PEM:?set HUB_TLS_CERT_PEM}" "${HUB_TLS_KEY_PEM:?set HUB_TLS_KEY_PEM}"
printf '%s\n' "$HUB_TLS_CERT_PEM" > /run/hub/cert.pem
printf '%s\n' "$HUB_TLS_KEY_PEM" > /run/hub/key.pem
unset HUB_TLS_CERT_PEM HUB_TLS_KEY_PEM

env -u HUB_LOG_DEVICE_KEY /usr/local/bin/backup.sh schedule &
backup_pid=$!
# Only backup.sh gets R2 write credentials. The HTTP process needs TLS and SQLite.
unset HUB_R2_ACCESS_KEY_ID HUB_R2_SECRET_ACCESS_KEY
newt-hub --origin "$HUB_ORIGIN" --bind '[::]:8443' \
    --cert /run/hub/cert.pem --key /run/hub/key.pem --db "/data/$HUB_DATASET/hub.sqlite" \
    --control-dir /data/control --proxy-host "$HUB_TUNNEL_HOST" \
    --proxy-ip-header CF-Connecting-IP --max-records "${HUB_MAX_RECORDS-4096}" &
hub_pid=$!
trap 'kill "$backup_pid" "$hub_pid" 2>/dev/null || true; wait || true; exit 0' TERM INT
status=0
wait -n "$backup_pid" "$hub_pid" || status=$?
kill "$backup_pid" "$hub_pid" 2>/dev/null || true
wait || true
exit "$status"
