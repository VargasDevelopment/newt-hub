#!/bin/bash
# Exercise the published Compose configuration against a disposable database.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
umask 077
trap 'echo "FAIL test-compose.sh at line $LINENO" >&2' ERR

scratch=$(mktemp -d)
suffix=${scratch##*.}
export COMPOSE_PROJECT_NAME="newt-hub-test-${suffix,,}"
export COMPOSE_DISABLE_ENV_FILE=1
export HUB_IMAGE="$COMPOSE_PROJECT_NAME:local"
export HUB_BACKUP_IMAGE="$COMPOSE_PROJECT_NAME:backup"
export HUB_PORT=18443 HUB_LISTEN_ADDRESS=127.0.0.1
export HUB_TLS_DIR="$scratch"
export HUB_ORIGIN="https://127.0.0.1:$HUB_PORT"
export HUB_BACKUP_TARGET=dir HUB_DATASET=synthetic
unset HUB_BACKUP_DATABASE_URL HUB_BACKUP_RECIPIENT HUB_BACKUP_RETENTION_DAYS HUB_LOG_DEVICE_KEY
export HUB_ENROLLMENT_CAPACITY=0
HUB_DB_PASSWORD=$(openssl rand -hex 16)
export HUB_DB_PASSWORD
export COMPOSE_FILE="compose.yaml:$scratch/control.yaml"
cat >"$scratch/control.yaml" <<'YAML'
services:
  hub:
    command: [--origin, "${HUB_ORIGIN}", --bind, "[::]:8443", --cert, /tls/cert.pem,
              --key, /tls/key.pem, --control-dir, /data/control]
YAML
cleanup() {
    docker compose --profile backup down --volumes >/dev/null || true
    # After switching mounts, Compose leaves the original test volume behind.
    docker volume rm "${COMPOSE_PROJECT_NAME}_db-data" >/dev/null 2>&1 || true
    docker image rm "$HUB_IMAGE" "$HUB_BACKUP_IMAGE" >/dev/null 2>&1 || true
    rm -rf "$scratch"
}
trap cleanup EXIT

tools/dev-tls.sh "$scratch" 127.0.0.1
mv "$scratch/127.0.0.1.pem" "$scratch/cert.pem"
mv "$scratch/127.0.0.1.key" "$scratch/key.pem"

docker compose --profile backup build hub backup
docker compose up -d --wait db
docker run --pull=never --rm --network "${COMPOSE_PROJECT_NAME}_db" \
    -e HUB_DATABASE_URL="postgres://hub:$HUB_DB_PASSWORD@db/hub" newt-hub:verify \
    /src/target/release/examples/dev-seed --origin "$HUB_ORIGIN" --readers 1 >/dev/null

probe() {
    docker run --pull=never --rm --network host -v "$scratch:/tls:ro" newt-hub:verify \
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
sql() {
    docker compose exec -T db psql -XAt --username=hub --dbname="$1" \
        --set=ON_ERROR_STOP=1 --command="$2"
}
records() {
    sql "$1" "SELECT encode(digest, 'hex') FROM records ORDER BY collection, book"
}
check_db_init() {
    test "$(sql hub "SELECT current_setting('data_checksums'), pg_encoding_to_char(encoding),
      datcollate, datctype FROM pg_database WHERE datname = current_database()")" = 'on|UTF8|C|C'
}
control() {
    docker compose exec -T hub newt-hub control "$1" /data/control
}
backup() {
    docker compose --profile backup run --rm -T "$@"
}

check_db_init
docker compose run --rm -T --no-deps --entrypoint install hub -d -m 0700 /data/control
docker compose up -d --no-build hub
test "$(docker compose exec -T hub printenv HUB_ENROLLMENT_CAPACITY)" = 0
test "$(control status)" = closed
control resume-sync
ready
probe sync
before=$(records hub)
[[ $before =~ ^[[:xdigit:]]{64}$ ]]

# INSTANCE_KEY is a bigint advisory lock (two 32-bit halves, objsubid 1).
instance_locks() {
    sql hub "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted
      AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
      AND classid = x'4e485542'::int AND objid = 2 AND objsubid = 1"
}
sessions() {
    sql hub "SELECT count(*) FROM pg_stat_activity
      WHERE datname = current_database() AND application_name = 'newt-hub'"
}
elapsed_since() {
    awk -v start="$1" -v end="$EPOCHREALTIME" 'BEGIN {printf "%.3f", end - start}'
}
stop_hub() {
    local id started elapsed state
    id=$(docker compose ps -q hub)
    started=$EPOCHREALTIME
    docker compose stop -t 10 hub
    elapsed=$(elapsed_since "$started")
    state=$(docker inspect --format '{{.State.Status}} {{.State.ExitCode}}' "$id")
    echo "Compose hub SIGTERM: ${elapsed}s, $state"
    test "$state" = 'exited 143'
    awk -v elapsed="$elapsed" 'BEGIN {exit !(elapsed < 5)}'
}

test "$(sessions)" = 1
test "$(instance_locks)" = 1
stop_hub
test "$(sessions)" = 0
test "$(instance_locks)" = 0
echo 'PASS SIGTERM released the PostgreSQL worker session and instance lock'

docker compose up -d --no-build hub
ready
test "$(instance_locks)" = 1
# The sync probe can create a missing record, so inspect persisted state first.
test "$(records hub)" = "$before"
probe sync
docker compose exec -T hub newt-hub db-check

# Hold the record table so a signed read waits after removing its challenge
# in an uncommitted transaction. Killing the Hub must roll that removal back.
wait_for_sql() {
    local timeout=$1 query=$2 value
    local deadline=$((SECONDS + timeout))
    while ((SECONDS < deadline)); do
        value=$(sql hub "$query") || return
        if [[ -n $value ]]; then
            printf '%s\n' "$value"
            return
        fi
        sleep 0.1
    done
    echo "Timed out after ${timeout}s waiting for PostgreSQL: $query" >&2
    return 1
}
docker compose exec -T -e PGAPPNAME=compose-shutdown-blocker db \
    psql -X --username=hub --dbname=hub --set=ON_ERROR_STOP=1 \
    --command='BEGIN; LOCK TABLE records IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(30)' \
    >"$scratch/blocker.log" 2>&1 &
blocker=$!
wait_for_sql 10 "SELECT 1 FROM pg_stat_activity
  WHERE application_name = 'compose-shutdown-blocker' AND wait_event = 'PgSleep'" >/dev/null
probe sync >"$scratch/interrupted.log" 2>&1 &
interrupted=$!
blocked=$(wait_for_sql 10 "SELECT extract(epoch FROM a.query_start), encode(c.nonce, 'hex')
  FROM pg_locks l JOIN pg_stat_activity a USING (pid) CROSS JOIN challenges c
  WHERE a.application_name = 'newt-hub' AND a.datname = current_database()
  AND l.relation = 'records'::regclass AND NOT l.granted")
IFS='|' read -r blocked_at challenge <<<"$blocked"
[[ $challenge =~ ^[[:xdigit:]]{64}$ ]]
stop_hub
stopped=$EPOCHREALTIME
wait_for_sql 3 "SELECT 1 WHERE NOT EXISTS (SELECT FROM pg_stat_activity
  WHERE datname = current_database() AND application_name = 'newt-hub')" >/dev/null
test "$(instance_locks)" = 0
# A lock timeout could also roll the transaction back. Require the backend
# and instance lock to disappear before the Hub session's 5s lock timeout.
blocked_elapsed=$(elapsed_since "$blocked_at")
echo "Compose PostgreSQL session and instance lock gone ${blocked_elapsed}s after the blocked statement began"
awk -v elapsed="$blocked_elapsed" 'BEGIN {exit !(elapsed < 4.5)}'
echo "Compose PostgreSQL session and instance lock gone $(elapsed_since "$stopped")s after Hub exit check"
test "$(sql hub "SELECT encode(nonce, 'hex') FROM challenges")" = "$challenge"
if wait "$interrupted"; then
    echo 'Interrupted sync unexpectedly succeeded' >&2
    exit 1
fi
test "$(sql hub "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
    WHERE application_name = 'compose-shutdown-blocker'")" = t
wait "$blocker" || true
docker compose up -d --no-build hub
ready
test "$(instance_locks)" = 1
test "$(records hub)" = "$before"
probe sync
docker compose exec -T hub newt-hub db-check
echo 'PASS SIGTERM rolled back the in-flight signed read and preserved committed records'

# Generate a disposable hybrid identity. The private scratch directory keeps
# the file private on the host while the postgres user reads it via the bind.
backup --entrypoint age-keygen backup -pq >"$scratch/identity"
chmod 644 "$scratch/identity"
identity_mount="$scratch/identity:/run/drill-identity:ro"
HUB_BACKUP_RECIPIENT=$(backup -v "$identity_mount" --entrypoint age-keygen backup -y /run/drill-identity)
export HUB_BACKUP_RECIPIENT
[[ $HUB_BACKUP_RECIPIENT == age1pq1* ]]
receipt=$(backup backup once)
printf '%s\n' "$receipt"
read -r object sha256 < <(python3 -c 'import json, sys
event = json.load(sys.stdin)
assert event["event"] == "backup_ok"
print(event["object"], event["sha256"])' <<<"$receipt")
archive="/backups/${object#backups/}"
[[ $archive == /backups/synthetic/*.pgdump.age ]]
test "$(backup --entrypoint head backup -n 1 "$archive")" = age-encryption.org/v1
test "$(backup --entrypoint sha256sum backup "$archive")" = "$sha256  $archive"
backup -v "$identity_mount" backup drill "$object" /run/drill-identity hub_drill "$sha256"
docker compose exec -T -e HUB_DATABASE_URL="postgres://hub:$HUB_DB_PASSWORD@db/hub_drill" \
    hub newt-hub db-check
test "$(records hub_drill)" = "$before"
echo 'PASS Compose backup profile published an encrypted archive and restored it to hub_drill'

# Rehearse the major upgrade with the pinned image and a fresh data volume.
test "$(control suspend-sync)" = closed
stop_hub
docker compose exec -T db pg_dump -Fc --username=hub --dbname=hub >"$scratch/upgrade.pgdump"
test "$(records hub)" = "$before"
docker compose stop db
cat >"$scratch/upgrade.yaml" <<'YAML'
services:
  db:
    volumes:
      - db-next:/var/lib/postgresql/data
volumes:
  db-next:
YAML
export COMPOSE_FILE="$COMPOSE_FILE:$scratch/upgrade.yaml"
docker compose up -d --wait db
test "$(sql hub "SELECT to_regclass('public.records') IS NULL")" = t
check_db_init
docker compose exec -T db pg_restore --exit-on-error --single-transaction \
    --username=hub --dbname=hub <"$scratch/upgrade.pgdump"
docker compose run --rm -T --no-deps hub migrate "$HUB_ORIGIN"
docker compose run --rm -T --no-deps hub db-check
test "$(records hub)" = "$before"
docker compose up -d --no-build hub
test "$(control status)" = closed
control resume-sync
ready
probe sync
echo 'PASS Compose fresh-volume upgrade rehearsal preserved the signed test record'
