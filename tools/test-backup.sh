#!/bin/bash
# Run as postgres in the backup image, with the network disabled.
set -Eeuo pipefail
umask 077
trap 'echo "FAIL test-backup.sh at line $LINENO" >&2' ERR

fail() { echo "FAIL: $*" >&2; exit 1; }
check_fails() {
    local output
    if output=$("$@" 2>&1); then fail "unexpected success from $1"; fi
    printf '%s\n' "$output"
}

backup_failed() {
    local output
    output=$(check_fails backup.sh once)
    [[ $output == *'"event":"backup_failed"'* ]]
    [[ ! -e $stamp && ! -e $TEST_R2_OBJECT ]]
}

psql_db() { psql -XqwAt -v ON_ERROR_STOP=1 --dbname="$@"; }
digest() { sha256sum "$1" | cut -d ' ' -f 1; }
db_exists() {
    [[ $(psql_db postgres -c "SELECT count(*) FROM pg_database WHERE datname = '$1'") == 1 ]]
}
drill_fails() {
    local key=$1 identity=$2 name=$3 sha=$4
    local output
    if output=$(backup.sh drill "$key" "$identity" "$name" "$sha" 2>&1); then
        fail "${5:-drill accepted $name}"
    fi
    [[ $output == *'"event":"restore_drill_failed"'* ]]
    if db_exists "$name"; then fail "drill left database $name"; fi
    [[ ! -e "$HUB_BACKUP_LATCH_DIR/$name.restored-closed" ]]
}

workspace=$(mktemp -d)
cleanup() {
    pg_ctl -D "$workspace/pg" -m immediate stop >/dev/null 2>&1 || true
    rm -rf -- "$workspace"
}
trap cleanup EXIT
export PGHOST="$workspace" PGUSER=postgres PGPASSWORD='Synthetic Pg:pass@word'
printf '%s\n' "$PGPASSWORD" > "$workspace/password"
initdb -D "$workspace/pg" --no-locale --auth-local=scram-sha-256 \
    --auth-host=scram-sha-256 --pwfile="$workspace/password" >/dev/null
rm "$workspace/password"
pg_ctl -D "$workspace/pg" -l "$workspace/postgres.log" -w \
    -o "-c listen_addresses='' -c unix_socket_directories=$workspace" start >/dev/null
createdb source
# Socket path and escaped password exercise URL parsing and actual password auth.
url="postgresql://postgres:Synthetic%20Pg%3Apass%40word@/source?host=$workspace&sslmode=disable"
export HUB_BACKUP_DATABASE_URL="$url" HUB_DATABASE_URL="$url" HUB_ORIGIN=https://hub.example.com
export HUB_DATASET=synthetic HUB_BACKUP_TARGET=dir
export HUB_BACKUP_DIR="$workspace/backups" HUB_BACKUP_STATE_DIR="$workspace/state"
export HUB_BACKUP_LATCH_DIR="$workspace/latches" TEST_R2_OBJECT="$workspace/r2.age"
export HUB_R2_ACCOUNT=0123456789abcdef0123456789abcdef HUB_R2_BUCKET=test-bucket
export HUB_R2_ACCESS_KEY_ID=SyntheticKey HUB_R2_SECRET_ACCESS_KEY=SyntheticSecret
mkdir "$HUB_BACKUP_LATCH_DIR" "$workspace/bin"
stamp="$HUB_BACKUP_STATE_DIR/synthetic/backup-day"
[[ $(age --version) == v1.4.0 && $(age-keygen --version) == v1.4.0 ]]
age-keygen -pq -o "$workspace/identity" 2>/dev/null
HUB_BACKUP_RECIPIENT=$(age-keygen -y "$workspace/identity")
export HUB_BACKUP_RECIPIENT
cat > "$workspace/bin/pg_dump" <<'DUMP'
#!/bin/bash
set -eu
[[ ${PGPASSWORD:-} == 'Synthetic Pg:pass@word' ]]
[[ ! -v HUB_BACKUP_DATABASE_URL && ! -v HUB_DATABASE_URL && ! -v HUB_R2_SECRET_ACCESS_KEY ]]
for argument; do
    [[ $argument != *Synthetic* ]]
done
[[ $(ps -o args= -p "$$" -p "$PPID") != *Synthetic* ]]
[[ ! -e $PGHOST/fail-dump ]] || exit 1
exec /usr/lib/postgresql/17/bin/pg_dump "$@"
DUMP
cat > "$workspace/bin/pg_restore" <<'RESTORE'
#!/bin/bash
set -euo pipefail
if [[ $1 == --list && ${TEST_LIST_FAILURE:-} == yes ]]; then exit 1; fi
if [[ $1 == --list && ${TEST_OMIT_TABLE_DATA:-} == yes ]]; then
    /usr/lib/postgresql/17/bin/pg_restore "$@" | awk '!/ TABLE DATA public records /'
    exit
fi
exec /usr/lib/postgresql/17/bin/pg_restore "$@"
RESTORE
cat > "$workspace/bin/curl" <<'CURL'
#!/bin/bash
set -eu
[[ ! -v HUB_R2_SECRET_ACCESS_KEY && ! -v HUB_BACKUP_DATABASE_URL ]]
IFS= read -r auth
[[ $auth == 'user = "SyntheticKey:SyntheticSecret"' ]]
[[ $1 == --disable && $2 == --config && $3 == - ]]
while (( $# )); do
    case "$1" in
        --upload-file) upload=$2; shift ;;
        --output) output=$2; shift ;;
        --header)
            case "$2" in
                'x-amz-content-sha256: '*) checksum=$2 ;;
                'If-None-Match: *') create_only=1 ;;
            esac
            shift ;;
        *SyntheticSecret*|*Synthetic%20Pg*) exit 1 ;;
    esac
    shift
done
if [[ -v upload ]]; then
    [[ ${TEST_REJECT_UPLOAD:-} != yes ]] || exit 22
    read -r digest _ < <(sha256sum "$upload")
    [[ $checksum == "x-amz-content-sha256: $digest" ]]
    if [[ ${create_only:-} == 1 && -e "$TEST_R2_OBJECT" ]]; then printf 412; exit 22; fi
    cp "$upload" "$TEST_R2_OBJECT"
    printf 200
else
    [[ $checksum == 'x-amz-content-sha256: UNSIGNED-PAYLOAD' ]]
    cp "$TEST_R2_OBJECT" "$output"
fi
CURL
chmod +x "$workspace/bin/"*
export PATH="$workspace/bin:$PATH"

prepare_source() {
    newt-hub migrate "$HUB_ORIGIN" >/dev/null
    clear_status=$(newt-hub db-check)
    [[ $clear_status =~ ^schema_version=[0-9]+\ restore_latch=clear$ ]]
}

populate_source() {
    psql_db source -c "INSERT INTO collections VALUES (decode(repeat('01', 32), 'hex'), 'synthetic-canary', false)"
}

make_r2_backup() {
    local output
    export HUB_BACKUP_TARGET=s3 HUB_DATASET=synthetic
    output=$(backup.sh once)
    day=$(cat "$stamp")
    object="backups/synthetic/$day.pgdump.age"
    sha=$(digest "$TEST_R2_OBJECT")
    [[ $output =~ ^\{\"timestamp_unix_ms\":[0-9]+, &&
       $output == *"\"event\":\"backup_ok\",\"object\":\"$object\",\"sha256\":\"$sha\"}" ]]
}

make_dir_backup() {
    local output version stanza
    export HUB_BACKUP_TARGET=dir HUB_DATASET=live
    mkdir -p "$HUB_BACKUP_DIR/live"
    touch "$HUB_BACKUP_DIR/live/2000-01-01.pgdump.age" "$HUB_BACKUP_DIR/live/other.pgdump.age"
    touch "$HUB_BACKUP_DIR/live/.backup.staletmp"
    output=$(HUB_BACKUP_RETENTION_DAYS=1 backup.sh once)
    day=$(cat "$HUB_BACKUP_DIR/live/backup-day")
    object="backups/live/$day.pgdump.age"
    file="$HUB_BACKUP_DIR/live/$day.pgdump.age"
    sha=$(digest "$file")
    [[ $output == *"\"event\":\"backup_ok\",\"object\":\"$object\",\"sha256\":\"$sha\"}" &&
       $(stat -c %a "$file") == 600 ]]
    [[ ! -e "$HUB_BACKUP_DIR/live/2000-01-01.pgdump.age" &&
       ! -e "$HUB_BACKUP_DIR/live/.backup.staletmp" &&
       -e "$HUB_BACKUP_DIR/live/other.pgdump.age" ]]
    {
        IFS= read -r version
        IFS= read -r stanza
    } < "$file"
    [[ $version == age-encryption.org/v1 && $stanza == '-> mlkem768x25519 '* ]]
    if grep -a -q synthetic-canary "$file"; then fail "backup contains plaintext"; fi
}

# These cases are also run directly against the mutated script.
backup_drill_refuses_swapped_sha256() {
    local restore_key=$1
    # Encrypt a second valid snapshot for the same origin and recipient.
    local original="$workspace/original" changed="$workspace/changed"
    local expected
    expected=$(digest "$TEST_R2_OBJECT")
    cp "$TEST_R2_OBJECT" "$original"
    psql_db source -c "UPDATE collections SET genesis = 'swapped-snapshot'"
    /usr/lib/postgresql/17/bin/pg_dump --format=custom --dbname=source --file="$changed"
    psql_db source -c "UPDATE collections SET genesis = 'synthetic-canary'"
    rm "$TEST_R2_OBJECT"
    age -r "$HUB_BACKUP_RECIPIENT" -o "$TEST_R2_OBJECT" "$changed"
    [[ $(digest "$TEST_R2_OBJECT") != "$expected" ]]
    HUB_BACKUP_TARGET=s3 drill_fails "$restore_key" "$workspace/identity" swapped "$expected" \
        'backup_drill_refuses_swapped_sha256'
    mv "$original" "$TEST_R2_OBJECT"
}

live_restore_writes_latch() {
    local restore_key=$1 sha=$2
    local name=live_restore result
    if ! result=$(backup.sh drill "$restore_key" "$workspace/identity" "$name" "$sha"); then
        fail "live_restore_writes_latch"
    fi
    [[ $result == *'"event":"restore_drill_ok"'* ]]
    [[ $(psql_db "$name" -c "SELECT singleton || '|' || object || '|' || encode(ciphertext_sha256, 'hex') FROM restore_latch") == \
       "true|$restore_key|$sha" ]] || fail "live_restore_writes_latch"
    [[ $(cat "$HUB_BACKUP_LATCH_DIR/$name.restored-closed") == restored-closed &&
       $(stat -c %a "$HUB_BACKUP_LATCH_DIR/$name.restored-closed") == 600 ]]
    local url
    url="${HUB_DATABASE_URL}&dbname=$name"
    [[ $(HUB_DATABASE_URL="$url" newt-hub db-check --origin "$HUB_ORIGIN") == "${clear_status%clear}closed" ]]
    /dev-tls.sh "$workspace/tls" hub.example.com >/dev/null
    result=$(check_fails timeout 10s env HUB_DATABASE_URL="$url" newt-hub --origin "$HUB_ORIGIN" \
        --bind 127.0.0.1:0 --cert "$workspace/tls/hub.example.com.pem" --key "$workspace/tls/hub.example.com.key")
    [[ $result == *'latched closed (restore_latch)'* ]] || fail "latched database opened for serving"
}

r2_refuses_overwrite() {
    local output
    rm "$stamp"
    output=$(backup.sh daily) || fail r2_refuses_overwrite
    [[ $output == *"\"event\":\"backup_exists\",\"object\":\"$object\"}" &&
       $(digest "$TEST_R2_OBJECT") == "$sha" && $(cat "$stamp") == "$day" ]] ||
        fail r2_refuses_overwrite
    output=$(backup.sh once)
    [[ -z $output ]]
}

dir_refuses_overwrite() {
    local output
    rm "$HUB_BACKUP_DIR/live/backup-day"
    output=$(backup.sh once) || fail dir_refuses_overwrite
    [[ $output == *"\"event\":\"backup_exists\",\"object\":\"$object\"}" &&
       $(digest "$file") == "$sha" ]] || fail dir_refuses_overwrite
}

live_marker_refuses_overwrite() {
    local output marker="$HUB_BACKUP_LATCH_DIR/existing_latch.restored-closed"
    echo original > "$marker"
    if output=$(backup.sh drill "$object" "$workspace/identity" existing_latch "$sha"); then
        fail live_marker_refuses_overwrite
    fi
    [[ $output == *'"event":"restore_drill_failed"'* && $(cat "$marker") == original ]] ||
        fail live_marker_refuses_overwrite
    if db_exists existing_latch; then fail "drill left database existing_latch"; fi
}

backup_refuses_incomplete_table_list() {
    local output
    if output=$(HUB_BACKUP_TARGET=s3 TEST_OMIT_TABLE_DATA=yes backup.sh once); then
        fail backup_refuses_incomplete_table_list
    fi
    [[ $output == *'"stage":"snapshot"'* && ! -e $stamp && ! -e $TEST_R2_OBJECT ]] ||
        fail backup_refuses_incomplete_table_list
}

# After the last collection is purged only its markers remain. They are still
# Hub state: the job backs them up and the drill restores them.
backup_keeps_purge_markers() {
    local output sha
    psql_db source -c "INSERT INTO purged_ids VALUES ('collection', sha256('synthetic'))"
    output=$(HUB_BACKUP_TARGET=s3 backup.sh once) || fail backup_keeps_purge_markers
    [[ -s $TEST_R2_OBJECT && -e $stamp ]] || fail backup_keeps_purge_markers
    sha=$(digest "$TEST_R2_OBJECT")
    [[ $output == *'"event":"backup_ok"'*"\"sha256\":\"$sha\"}"* ]] || fail backup_keeps_purge_markers
    HUB_BACKUP_TARGET=s3 backup.sh drill "backups/synthetic/$(cat "$stamp").pgdump.age" \
        "$workspace/identity" purged_restore "$sha" >/dev/null || fail backup_keeps_purge_markers
    [[ $(psql_db purged_restore -c 'SELECT count(*) FROM collections') == 0 &&
       $(psql_db purged_restore -c "SELECT kind FROM purged_ids") == collection ]] ||
        fail backup_keeps_purge_markers
    psql_db source -c 'DELETE FROM purged_ids'
    rm -- "$stamp" "$TEST_R2_OBJECT"
}

backup_refuses_latched_source() {
    local output
    psql_db source -c "INSERT INTO restore_latch VALUES (true, 'synthetic', decode(repeat('01', 32), 'hex'))"
    if output=$(HUB_BACKUP_TARGET=s3 backup.sh once); then fail backup_refuses_latched_source; fi
    [[ $output == *'"stage":"source"'* && ! -e $stamp && ! -e $TEST_R2_OBJECT ]] ||
        fail backup_refuses_latched_source
    psql_db source -c 'DELETE FROM restore_latch'
}

drill_refuses_ciphertext_at_limit() {
    local output
    truncate -s 67108864 "$file"
    if output=$(backup.sh drill "$object" "$workspace/identity" limit "$(digest "$file")"); then
        fail drill_refuses_ciphertext_at_limit
    fi
    [[ $output == *'"stage":"ciphertext"'* ]] || fail drill_refuses_ciphertext_at_limit
    if db_exists limit; then fail "drill created a database for an oversized ciphertext"; fi
    [[ ! -e "$HUB_BACKUP_LATCH_DIR/limit.restored-closed" ]]
}

backup_receipt_survives_stamp_failure() {
    local output sha
    mkdir -p "$stamp"
    output=$(HUB_BACKUP_TARGET=s3 check_fails backup.sh once)
    sha=$(digest "$TEST_R2_OBJECT")
    [[ $output == *'"event":"backup_ok"'*"\"sha256\":\"$sha\"}"* &&
       $output == *'"event":"backup_failed","stage":"housekeeping"'* ]] ||
        fail backup_receipt_survives_stamp_failure
    rmdir "$stamp"
    rm "$TEST_R2_OBJECT"
}

test_backup_failures() {
    local classical
    export HUB_BACKUP_TARGET=s3
    age-keygen -pq=false -o "$workspace/classical" 2>/dev/null
    classical=$(age-keygen -y "$workspace/classical")
    HUB_BACKUP_RECIPIENT="$classical" backup_failed
    touch "$workspace/fail-dump"
    backup_failed
    rm "$workspace/fail-dump"
    TEST_LIST_FAILURE=yes backup_failed
    TEST_REJECT_UPLOAD=yes backup_failed
}

test_synthetic_drill() {
    local output
    age-keygen -pq -o "$workspace/wrong" 2>/dev/null
    drill_fails "$object" "$workspace/identity" invalid_sha 'not-a-sha'
    drill_fails "$object" "$workspace/wrong" wrong_identity "$sha"
    HUB_ORIGIN=https://another.example.com drill_fails "$object" "$workspace/identity" wrong_origin "$sha"
    backup.sh drill "$object" "$workspace/identity" synthetic_restore "$sha"
    [[ $(psql_db synthetic_restore -c 'SELECT genesis FROM collections') == '\x73796e7468657469632d63616e617279' ]]
    [[ $(psql_db synthetic_restore -c 'SELECT count(*) FROM restore_latch') == 0 &&
       ! -e "$HUB_BACKUP_LATCH_DIR/synthetic_restore.restored-closed" ]]
    output=$(check_fails backup.sh drill "$object" "$workspace/identity" synthetic_restore "$sha")
    [[ $output == *'"event":"restore_drill_failed"'* ]]
    db_exists synthetic_restore
    truncate -s -1 "$TEST_R2_OBJECT"
    drill_fails "$object" "$workspace/identity" tampered "$sha"
    drill_fails "$object" "$workspace/identity" truncated "$(digest "$TEST_R2_OBJECT")"
}

test_schema_drift() {
    local output bad
    export HUB_BACKUP_TARGET=dir
    psql_db source -c 'CREATE TABLE catalog_drift (id int)'
    output=$(check_fails newt-hub db-check)
    [[ $output == *'catalog is not the expected Hub schema'* ]]
    psql_db source -c 'DROP TABLE catalog_drift'
    # A failed db-check after restore must clean up the fresh database.
    psql_db source -c 'UPDATE schema_migrations SET version = version + 1
        WHERE version = (SELECT max(version) FROM schema_migrations)'
    output=$(backup.sh once)
    bad="$HUB_BACKUP_DIR/synthetic/$day.pgdump.age"
    [[ $output == *'"event":"backup_ok"'* ]]
    drill_fails "$object" "$workspace/identity" wrong_version "$(digest "$bad")"
    psql_db source -c 'UPDATE schema_migrations SET version = version - 1
        WHERE version = (SELECT max(version) FROM schema_migrations)'
}

test_all() {
    local output
    output=$(check_fails newt-hub db-check)
    [[ $output == *'left unchanged'* ]]
    prepare_source
    output=$(HUB_BACKUP_TARGET=s3 backup.sh once)
    [[ -z $output && ! -e $stamp && ! -e $TEST_R2_OBJECT ]]
    backup_keeps_purge_markers
    populate_source
    test_backup_failures
    backup_refuses_incomplete_table_list
    backup_refuses_latched_source
    backup_receipt_survives_stamp_failure
    make_r2_backup
    backup_drill_refuses_swapped_sha256 "$object"
    r2_refuses_overwrite
    test_synthetic_drill
    test_schema_drift
    make_dir_backup
    dir_refuses_overwrite
    live_restore_writes_latch "$object" "$sha"
    live_marker_refuses_overwrite
    drill_refuses_ciphertext_at_limit
    echo 'PASS encrypted PostgreSQL 17 backups and restore drills'
}

case "${1:-all}" in
    all)
        test_all
        ;;
    backup_drill_refuses_swapped_sha256|r2_refuses_overwrite)
        prepare_source
        populate_source
        make_r2_backup
        "$1" "$object"
        ;;
    backup_refuses_incomplete_table_list|backup_refuses_latched_source|backup_receipt_survives_stamp_failure)
        prepare_source
        populate_source
        "$1"
        ;;
    backup_keeps_purge_markers)
        prepare_source
        "$1"
        ;;
    live_restore_writes_latch|dir_refuses_overwrite|live_marker_refuses_overwrite|drill_refuses_ciphertext_at_limit)
        prepare_source
        populate_source
        make_dir_backup
        "$1" "$object" "$sha"
        ;;
    *) fail "unknown test case" ;;
esac
