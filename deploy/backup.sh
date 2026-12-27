#!/bin/bash
set -euo pipefail
umask 077
ulimit -c 0

max_snapshot_bytes=$((64 * 1024 * 1024))
target=${HUB_BACKUP_TARGET:-s3}
database_url=${HUB_BACKUP_DATABASE_URL:-}
export -n HUB_BACKUP_DATABASE_URL HUB_DATABASE_URL HUB_R2_SECRET_ACCESS_KEY

backup_log() {
    case $# in
        1) printf '{"timestamp_unix_ms":%s,"event":"%s"}\n' "$(date +%s%3N)" "$1" ;;
        2) printf '{"timestamp_unix_ms":%s,"event":"%s","object":"%s"}\n' "$(date +%s%3N)" "$1" "$2" ;;
        3) printf '{"timestamp_unix_ms":%s,"event":"%s","object":"%s","sha256":"%s"}\n' "$(date +%s%3N)" "$1" "$2" "$3" ;;
    esac
}

backup_failure() {
    printf '{"timestamp_unix_ms":%s,"event":"%s","stage":"%s"}\n' "$(date +%s%3N)" "$1" "$2"
}

pg() {
    HUB_BACKUP_DATABASE_URL="$database_url" backup-pg "$@"
}

sql() {
    pg psql --no-psqlrc --no-password --quiet --tuples-only --no-align \
        --set=ON_ERROR_STOP=1 "$@"
}

r2_object() {
    local object=$1
    shift
    [[ ${HUB_R2_ACCOUNT:-} =~ ^[0-9a-f]{32}$ &&
       ${HUB_R2_BUCKET:-} =~ ^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$ &&
       ${HUB_R2_ACCESS_KEY_ID:-} =~ ^[[:alnum:]]+$ &&
       ${HUB_R2_SECRET_ACCESS_KEY:-} =~ ^[[:alnum:]]+$ ]] || return 1
    # curl reads the signing key on stdin. Disable its rc file and proxies.
    printf 'user = "%s:%s"\n' "$HUB_R2_ACCESS_KEY_ID" "$HUB_R2_SECRET_ACCESS_KEY" |
        curl --disable --config - --silent --fail --proto '=https' --noproxy '*' \
            --connect-timeout 10 --max-time 300 --aws-sigv4 'aws:amz:auto:s3' "$@" \
            "https://$HUB_R2_ACCOUNT.r2.cloudflarestorage.com/$HUB_R2_BUCKET/$object"
}

bounded() (
    # Bash counts file size in KiB. The strict size check also rejects the
    # boundary itself, including a producer that stops exactly at the limit.
    ulimit -f "$((max_snapshot_bytes / 1024))"
    "$@"
)

check_size() {
    local size
    size=$(stat -c %s -- "$1")
    ((size > 0 && size < max_snapshot_bytes))
}

check_tables() {
    local listing=$1
    # Check table definitions and data entries, including empty tables. The
    # other TOC entries can change without changing the set of Hub tables.
    awk '
        FNR == NR { if ($1 == "relation" && $3 == "r") expected[$2] = 1; next }
        $4 == "TABLE" && $5 == "public" { schema[$6]++ }
        $4 == "TABLE" && $5 == "DATA" && $6 == "public" { data[$7]++ }
        END {
            if (!length(expected)) exit 1
            for (table in expected)
                if (schema[table] != 1 || data[table] != 1) exit 1
        }
    ' /usr/local/share/newt-hub/catalog.txt "$listing"
}

publish_s3() {
    local object=$1 ciphertext=$2 digest=$3 status
    if status=$(r2_object "$object" --header "x-amz-content-sha256: $digest" \
        --header 'If-None-Match: *' --upload-file "$ciphertext" --output /dev/null \
        --write-out '%{http_code}'); then
        [[ $status == 200 ]] || return 1
        printf 'created\n'
    else
        [[ $status == 412 ]] || return 1
        printf 'exists\n'
    fi
}

publish_dir() (
    set -e
    directory=$1 destination="$1/$2" ciphertext=$3
    staged=$(mktemp -- "$directory/.backup.XXXXXXXX")
    trap 'rm -f -- "$staged"' EXIT
    cat -- "$ciphertext" > "$staged"
    sync -- "$staged"
    if ln -T -- "$staged" "$destination"; then
        sync -- "$directory"
        printf 'created\n'
    else
        [[ -f $destination && ! -L $destination ]] || return 1
        printf 'exists\n'
    fi
)

prune() {
    local directory=$1 cutoff=$2 file
    for file in "$directory"/*.pgdump.age; do
        [[ -f $file && ! -L $file && ${file##*/} =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}[.]pgdump[.]age$ ]] ||
            continue
        if [[ ${file##*/} < "$cutoff.pgdump.age" ]]; then
            rm -- "$file"
        fi
    done
}

daily() (
    cutoff= work= published= stage=configuration
    cleanup_backup() {
        local status=$?
        # Once the object exists, keep the drill receipt even if recording
        # the completion stamp or pruning older objects failed.
        if [[ $published == created ]]; then
            backup_log backup_ok "$object" "$digest"
        elif [[ $published == exists && $status == 0 ]]; then
            backup_log backup_exists "$object"
        fi
        if ((status != 0)); then backup_failure backup_failed "$stage"; fi
        if [[ -n $work ]]; then rm -rf -- "$work"; fi
    }
    trap cleanup_backup EXIT
    trap 'exit 1' TERM INT
    [[ ${HUB_BACKUP_RECIPIENT:-} == age1pq1* ]] || return 1
    case "$target" in
        s3) directory="${HUB_BACKUP_STATE_DIR:-/data}/$HUB_DATASET" ;;
        dir) directory="${HUB_BACKUP_DIR:-/backups}/$HUB_DATASET" ;;
    esac
    mkdir -p -- "$directory"
    exec 9>"$directory/backup.lock"
    flock 9
    if [[ $target == dir ]]; then
        # A killed job can leave its encrypted staging file behind.
        for staged in "$directory"/.backup.????????; do
            if [[ -f $staged && ! -L $staged && -O $staged ]]; then rm -- "$staged"; fi
        done
    fi
    today=$(date -u +%F)
    if [[ -f $directory/backup-day && $(cat -- "$directory/backup-day") == "$today" ]]; then
        return
    fi
    if [[ $target == dir && -n ${HUB_BACKUP_RETENTION_DAYS:-} ]]; then
        [[ $HUB_BACKUP_RETENTION_DAYS =~ ^[1-9][0-9]{0,4}$ ]] || return 1
        cutoff=$(date -u -d "$today -$((HUB_BACKUP_RETENTION_DAYS - 1)) days" +%F)
    fi
    stage=source
    # Purge markers outlive the last collection; a backup must keep them.
    state=$(sql --command "SELECT CASE WHEN EXISTS (SELECT 1 FROM public.restore_latch)
        THEN 'latched' WHEN EXISTS (SELECT 1 FROM public.collections)
            OR EXISTS (SELECT 1 FROM public.purged_ids) THEN 'full' ELSE 'empty' END")
    case "$state" in
        empty) return 0 ;;
        full) ;;
        *) return 1 ;;
    esac
    stage=snapshot
    work=$(mktemp -d)
    object="backups/$HUB_DATASET/$today.pgdump.age"
    bounded pg pg_dump --no-password --format=custom --no-owner --no-privileges \
        --serializable-deferrable --file="$work/snapshot.pgdump"
    check_size "$work/snapshot.pgdump"
    pg_restore --list "$work/snapshot.pgdump" > "$work/toc"
    check_tables "$work/toc"
    stage=encryption
    bounded age -r "$HUB_BACKUP_RECIPIENT" -o "$work/snapshot.age" "$work/snapshot.pgdump"
    check_size "$work/snapshot.age"
    checksum=$(sha256sum -- "$work/snapshot.age")
    digest=${checksum%% *}
    stage=publication
    case "$target" in
        s3) published=$(publish_s3 "$object" "$work/snapshot.age" "$digest") ;;
        dir) published=$(publish_dir "$directory" "${object##*/}" "$work/snapshot.age") ;;
    esac
    stage=housekeeping
    if [[ -n $cutoff ]]; then prune "$directory" "$cutoff"; fi
    printf '%s\n' "$today" > "$directory/backup-day"
)

fetch() {
    local object=$1 output=$2
    case "$target" in
        s3)
            r2_object "$object" --header 'x-amz-content-sha256: UNSIGNED-PAYLOAD' \
                --max-filesize "$((max_snapshot_bytes - 1))" --output "$output"
            ;;
        dir)
            local source="${HUB_BACKUP_DIR:-/backups}/${object#backups/}"
            [[ -f $source && ! -L $source ]] || return 1
            check_size "$source"
            cat -- "$source" > "$output"
            ;;
    esac
}

restore_sql() {
    local archive=$1 expected_latch=$2
    # Commit only after pg_restore emits the complete dump and we insert
    # the latch. A broken stream ends without COMMIT and psql rolls back.
    printf 'BEGIN;\n'
    pg_restore --exit-on-error --no-owner --no-privileges --file=- "$archive" || return 1
    if [[ $expected_latch == closed ]]; then
        cat <<'SQL'
INSERT INTO public.restore_latch (singleton, object, ciphertext_sha256)
VALUES (true, :'object', decode(:'sha256', 'hex'));
SQL
    fi
    printf 'COMMIT;\n'
}

drill() (
    object=$1 identity=$2 name=$3 expected_sha256=${4,,}
    work= latch= marker= created=no expected_latch=clear stage=configuration
    cleanup_drill() {
        local status=$?
        if ((status != 0)); then
            if [[ $created == yes ]]; then
                if pg dropdb --no-password --force --maintenance-db=postgres -- "$name"; then
                    if [[ -n $marker && $marker -ef $latch ]]; then rm -- "$latch"; fi
                else
                    backup_log restore_drill_cleanup_failed
                fi
            fi
            backup_failure restore_drill_failed "$stage"
        fi
        if [[ -n $work ]]; then rm -rf -- "$work"; fi
        if [[ -n $marker ]]; then rm -f -- "$marker"; fi
    }
    trap cleanup_drill EXIT
    trap 'exit 1' TERM INT
    [[ $object =~ ^backups/(live|synthetic)/[0-9]{4}-[0-9]{2}-[0-9]{2}[.]pgdump[.]age$ ]] || exit 1
    [[ $expected_sha256 =~ ^[0-9a-f]{64}$ && $name =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || exit 1
    [[ -f $identity ]] || exit 1
    if [[ $object == backups/live/* ]]; then
        latch_dir=${HUB_BACKUP_LATCH_DIR:-}
        [[ -n $latch_dir ]] || exit 1
        expected_latch=closed
        latch="$latch_dir/$name.restored-closed"
        marker=$(mktemp -- "$latch_dir/.restore.XXXXXXXX")
        printf 'restored-closed\n' > "$marker"
        sync -- "$marker"
    fi
    stage=ciphertext
    work=$(mktemp -d)
    bounded fetch "$object" "$work/snapshot.age"
    check_size "$work/snapshot.age"
    checksum=$(sha256sum -- "$work/snapshot.age")
    [[ ${checksum%% *} == "$expected_sha256" ]] || exit 1
    stage=decryption
    bounded age -d -i "$identity" -o "$work/snapshot.pgdump" "$work/snapshot.age"
    check_size "$work/snapshot.pgdump"

    stage=restore
    pg createdb --no-password --maintenance-db=postgres --template=template0 -- "$name"
    created=yes
    if [[ $expected_latch == closed ]]; then
        ln -T -- "$marker" "$latch"
        sync -- "$latch_dir"
    fi
    restore_sql "$work/snapshot.pgdump" "$expected_latch" |
        sql --dbname="$name" --set="object=$object" --set="sha256=$expected_sha256" --file=- >/dev/null
    stage=verification
    result=$(pg db-check "$name")
    [[ $result == "schema_version="*" restore_latch=$expected_latch" ]] || exit 1
)

schedule() {
    trap 'exit 0' TERM INT
    while :; do
        # Launch separately so a failed backup cannot disable errexit.
        HUB_BACKUP_DATABASE_URL="$database_url" HUB_R2_SECRET_ACCESS_KEY="${HUB_R2_SECRET_ACCESS_KEY:-}" "$0" once || true
        sleep 900 &
        wait "$!"
    done
}

usage() {
    echo 'usage: backup.sh once | daily | schedule | drill OBJECT AGE_IDENTITY NEW_DB_NAME EXPECTED_SHA256' >&2
    exit 2
}

case "$target" in s3|dir) ;; *) usage ;; esac
case "${1:-}" in
    daily|once|schedule)
        [[ $# == 1 ]] || usage
        case "${HUB_DATASET:-}" in live|synthetic) ;; *) usage ;; esac
        if [[ $1 == schedule ]]; then schedule; fi
        daily 2>/dev/null
        ;;
    drill)
        [[ $# == 5 ]] || usage
        drill "$2" "$3" "$4" "$5" 2>/dev/null
        backup_log restore_drill_ok
        ;;
    *) usage ;;
esac
