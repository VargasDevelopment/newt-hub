#!/bin/bash
# Run in the server image with /data disposable and network disabled.
set -euo pipefail

workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT

# Start the entrypoint, wait for its event, and check its offline marker,
# which it writes first.
expect_offline() {
    local event=$1 log="$workspace/start-hub.log"
    /usr/local/bin/start-hub.sh > "$log" 2>&1 &
    local pid=$!
    for _ in {1..100}; do
        if grep -qx "$event" "$log"; then break; fi
        sleep 0.05
    done
    grep -qx "$event" "$log"
    [[ -f /run/hub/offline ]]
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

if HUB_DATASET=other /usr/local/bin/start-hub.sh 2>/dev/null; then exit 1; fi

# A live restored snapshot stays offline: the latch outranks every mode.
install -d -m 0700 /data/control
[[ $(newt-hub control mark-restored-closed /data/control) == closed ]]
if newt-hub control resume-sync /data/control 2>/dev/null; then exit 1; fi
if newt-hub control open /data/control 2>/dev/null; then exit 1; fi
HUB_DATASET=live expect_offline '{"event":"offline_maintenance","reason":"restored_closed"}'

# A synthetic dataset ignores the live latch and needs its database.
error=$(HUB_DATASET=synthetic /usr/local/bin/start-hub.sh 2>&1) && exit 1
[[ $error == *'HUB_DATABASE_URL: set HUB_DATABASE_URL' ]]
[[ ! -e /run/hub/offline ]]

touch /data/control/offline
HUB_DATASET=synthetic expect_offline '{"event":"offline_maintenance"}'

echo 'PASS start-hub.sh keeps maintenance and restored snapshots offline'
