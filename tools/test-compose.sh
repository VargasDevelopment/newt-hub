#!/bin/bash
# Exercise the published Compose configuration against a disposable database.
set -euo pipefail
cd "$(dirname "$0")/.."

scratch=$(mktemp -d)
suffix=${scratch##*.}
export COMPOSE_PROJECT_NAME="newt-hub-test-${suffix,,}"
export HUB_IMAGE="$COMPOSE_PROJECT_NAME:local"
export HUB_PORT=18443 HUB_LISTEN_ADDRESS=127.0.0.1
export HUB_TLS_DIR="$scratch"
export HUB_ORIGIN="https://127.0.0.1:$HUB_PORT"
HUB_DB_PASSWORD=$(openssl rand -hex 16)
export HUB_DB_PASSWORD
cleanup() {
    docker compose down --volumes >/dev/null
    docker image rm "$HUB_IMAGE" >/dev/null 2>&1 || true
    rm -rf "$scratch"
}
trap cleanup EXIT

tools/dev-tls.sh "$scratch" 127.0.0.1
mv "$scratch/127.0.0.1.pem" "$scratch/cert.pem"
mv "$scratch/127.0.0.1.key" "$scratch/key.pem"

docker compose build
docker compose up -d --wait db
docker run --rm --network "${COMPOSE_PROJECT_NAME}_db" \
    -e HUB_DATABASE_URL="postgres://hub:$HUB_DB_PASSWORD@db/hub" newt-hub:verify \
    /src/target/release/examples/dev-seed --origin "$HUB_ORIGIN" --readers 1 >/dev/null

probe() {
    docker run --rm --network host -v "$scratch:/tls:ro" newt-hub:verify \
        /src/target/release/examples/synthetic-probe "$1" "$HUB_ORIGIN" /tls/ca.pem
}
ready() {
    for ((attempt=1; attempt<=15; attempt++)); do
        if probe tls; then return; fi
        sleep 1
    done
    docker compose logs hub
    return 1
}
record() {
    docker compose exec -T db psql --username=hub --dbname=hub \
        --no-align --tuples-only --set=ON_ERROR_STOP=1 \
        --command="SELECT encode(digest, 'hex') FROM records"
}

docker compose up -d --no-build
ready
probe sync
before=$(record)
test "${#before}" -eq 64

docker compose down
docker compose up -d --no-build
ready
# The sync probe can create a missing record, so inspect persisted state first.
test "$(record)" = "$before"
probe sync
echo 'PASS Compose persisted the signed test record across a container replacement'
