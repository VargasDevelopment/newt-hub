#!/bin/bash
# Exercise the Railway images on a private, disposable Docker network.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
umask 077

scratch=$(mktemp -d)
network="newt-hub-db-test-${scratch##*.}"
db="$network-db"
hub="$network-hub"
volume="$network-pg"
mount="type=volume,source=$volume,target=/var/lib/postgresql/data"
origin=https://hub.example.com:8443
db_image=newt-hub-db:ci
runtime_image=newt-hub:runtime
verify_image=newt-hub:verify
trap 'echo "FAIL test-railway-db.sh at line $LINENO" >&2' ERR
cleanup() {
    docker rm -f "$hub" "$db" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    docker volume rm "$volume" >/dev/null 2>&1 || true
    rm -rf "$scratch"
}
trap cleanup EXIT

docker network create --internal "$network" >/dev/null
docker volume create "$volume" >/dev/null
docker run --rm --network none --mount "$mount" --entrypoint mkdir "$db_image" /var/lib/postgresql/data/lost+found
tools/dev-tls.sh "$scratch" hub.example.com
for role in POSTGRES HUB_OWNER HUB_APP HUB_BACKUP; do
    export "${role}_PASSWORD=$(openssl rand -hex 16)"
done
docker run -d --name "$db" --network "$network" --network-alias db \
    --mount "$mount" \
    -e POSTGRES_PASSWORD -e HUB_OWNER_PASSWORD -e HUB_APP_PASSWORD -e HUB_BACKUP_PASSWORD \
    "$db_image" >/dev/null

for ((attempt=0; attempt<50; attempt++)); do
    if docker exec "$db" pg_isready -q -h 127.0.0.1 -U postgres -d hub; then break; fi
    sleep 0.2
done
if ((attempt == 50)); then docker logs "$db"; exit 1; fi
docker exec "$db" test -s /var/lib/postgresql/data/pgdata/PG_VERSION
docker exec "$db" test -d /var/lib/postgresql/data/lost+found

sql() {
    local role=$1 password=$2
    shift 2
    docker run --rm --network "$network" -e "PGPASSWORD=$password" --entrypoint psql "$db_image" \
        -XAt -h db -U "$role" -d hub -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate "$@"
}
admin() { sql postgres "$POSTGRES_PASSWORD" "$@"; }
settings='64MB|20|4MB|64MB|256MB|minimal|0|on|250ms|on|on|on|on|UTF8|C|C'
test "$(admin -c "SELECT current_setting('shared_buffers'), current_setting('max_connections'),
    current_setting('work_mem'), current_setting('maintenance_work_mem'), current_setting('max_wal_size'),
    current_setting('wal_level'), current_setting('max_wal_senders'), current_setting('autovacuum'),
    current_setting('client_connection_check_interval'), current_setting('fsync'),
    current_setting('synchronous_commit'), current_setting('full_page_writes'),
    current_setting('data_checksums'), pg_encoding_to_char(encoding), datcollate, datctype
    FROM pg_database WHERE datname = current_database()")" = "$settings"
echo 'PASS: PostgreSQL initializes beside lost+found with all Railway settings, checksums and C/UTF-8'

owner_url="postgres://hub_owner:$HUB_OWNER_PASSWORD@db/hub"
app_url="postgres://hub_app:$HUB_APP_PASSWORD@db/hub"
docker run --rm --network "$network" -e "HUB_DATABASE_URL=$owner_url" \
    --entrypoint newt-hub "$runtime_image" migrate "$origin"
sql hub_owner "$HUB_OWNER_PASSWORD" --single-transaction -qf /usr/local/share/newt-hub/grant-roles.sql
docker run --rm --network "$network" -e "HUB_DATABASE_URL=$app_url" "$verify_image" \
    /src/target/release/examples/dev-seed --origin "$origin" --readers 1 >/dev/null
docker run -d --init --name "$hub" --network "$network" --network-alias hub.example.com \
    -e "HUB_DATABASE_URL=$app_url" -v "$scratch:/tls:ro" \
    --entrypoint newt-hub "$runtime_image" --origin "$origin" --bind '[::]:8443' \
    --cert /tls/hub.example.com.pem --key /tls/hub.example.com.key >/dev/null
probe() {
    docker run --rm --network "$network" -v "$scratch:/tls:ro" "$verify_image" \
        /src/target/release/examples/synthetic-probe "$1" "$origin" /tls/ca.pem
}
for ((attempt=0; attempt<15; attempt++)); do
    if probe tls; then break; fi
    sleep 0.2
done
if ((attempt == 15)); then docker logs "$hub"; exit 1; fi
test "$(admin -c "SELECT count(*) FROM pg_locks JOIN pg_stat_activity USING (pid)
    WHERE locktype = 'advisory' AND granted AND usename = 'hub_app'")" -ge 1
probe sync
docker stop "$hub" >/dev/null

test "$(sql hub_backup "$HUB_BACKUP_PASSWORD" -c 'SELECT count(*) FROM records')" -gt 0
docker run --rm --network "$network" -e "PGPASSWORD=$HUB_BACKUP_PASSWORD" --entrypoint pg_dump "$db_image" \
    -h db -U hub_backup --no-password --format=custom --no-owner --no-privileges \
    --serializable-deferrable hub > "$scratch/hub.pgdump"
docker run --rm -i --network none --entrypoint pg_restore "$db_image" --list < "$scratch/hub.pgdump" > "$scratch/toc"
if ! grep -q 'TABLE DATA public records hub_owner$' "$scratch/toc"; then cat "$scratch/toc"; exit 1; fi

require_denied() {
    local result
    if result=$(sql "$1" "$2" -c "BEGIN; $3; ROLLBACK" 2>&1); then
        echo "Unexpected privilege for $1: $3" >&2
        return 1
    fi
    [[ $result == *'ERROR:  42501'* ]] || { echo "$result" >&2; return 2; }
}

create='CREATE TABLE public.forbidden (id int)'
insert="INSERT INTO collections VALUES (decode(repeat('00', 32), 'hex'), ''::bytea, false)"
update='UPDATE collections SET fenced = true WHERE false'
delete='DELETE FROM collections WHERE false'
require_denied hub_app "$HUB_APP_PASSWORD" "$create"
require_denied hub_app "$HUB_APP_PASSWORD" 'CREATE TEMP TABLE forbidden (id int)'
for statement in "$create" "$insert" "$update" "$delete"; do
    require_denied hub_backup "$HUB_BACKUP_PASSWORD" "$statement"
done

# Give each role one forbidden privilege and prove the corresponding guard
# fails. The statements are wrapped in a transaction that always rolls back.
admin -qc 'GRANT CREATE ON SCHEMA public TO hub_app; GRANT UPDATE ON collections TO hub_backup'
status=0
require_denied hub_app "$HUB_APP_PASSWORD" "$create" 2>/dev/null || status=$?
test "$status" = 1
status=0
require_denied hub_backup "$HUB_BACKUP_PASSWORD" "$update" 2>/dev/null || status=$?
test "$status" = 1

# Reapply bootstrap on the initialized cluster and rotate the backup password.
admin -qc 'REVOKE SELECT ON records FROM hub_backup'
old_backup_password=$HUB_BACKUP_PASSWORD
HUB_BACKUP_PASSWORD=$(openssl rand -hex 16)
docker exec -e HUB_BACKUP_PASSWORD "$db" psql -Xq -U postgres -d hub -f /docker-entrypoint-initdb.d/init-roles.sql
if result=$(sql hub_backup "$old_backup_password" -c 'SELECT 1' 2>&1); then
    echo 'Old backup password still works' >&2
    exit 1
fi
[[ $result == *'password authentication failed for user "hub_backup"'* ]]
require_denied hub_app "$HUB_APP_PASSWORD" "$create"
require_denied hub_backup "$HUB_BACKUP_PASSWORD" "$update"
test "$(sql hub_backup "$HUB_BACKUP_PASSWORD" -c 'SELECT count(*) FROM records')" -gt 0
echo 'PASS: owner migration, app signed sync and advisory lock, authenticated read-only dump, privilege controls and password rotation'
