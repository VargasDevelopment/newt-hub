#!/bin/bash
# Decision P's final SQLite snapshot: encrypt the frozen SQLite Hub database
# to its own create-only R2 key, read it back, and later prove offline that it
# decrypts to the exact source bytes. The SQLite Hub image does not carry this
# script, so operators pipe it in; docs/HUB-OPERATIONS.md has the commands.
#
#   snapshot                  in the offline SQLite hub-server container
#   verify OBJECT AGE_IDENTITY EXPECTED_SHA256
#                             where the age identity lives
#
# It must run on that image's tools alone (bash, coreutils, sqlite3, curl and
# an age with hybrid recipients), so it repeats backup.sh's R2 request rather
# than sourcing it.
set -euo pipefail
# A failed command inside $(...) must fail its caller, never yield an empty value.
shopt -s inherit_errexit
umask 077
ulimit -c 0

max_snapshot_bytes=$((64 * 1024 * 1024))
export -n HUB_R2_SECRET_ACCESS_KEY

receipt() {
    local json pair
    json="{\"timestamp_unix_ms\":$(date +%s%3N),\"event\":\"$1\""
    shift
    for pair; do json+=",\"${pair%%=*}\":\"${pair#*=}\""; done
    printf '%s}\n' "$json"
}

# Both commands check this before anything else, so missing R2 variables
# fail at configuration rather than after the database work.
r2_configured() {
    [[ ${HUB_R2_ACCOUNT:-} =~ ^[0-9a-f]{32}$ &&
       ${HUB_R2_BUCKET:-} =~ ^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$ &&
       ${HUB_R2_ACCESS_KEY_ID:-} =~ ^[[:alnum:]]+$ &&
       ${HUB_R2_SECRET_ACCESS_KEY:-} =~ ^[[:alnum:]]+$ ]]
}

r2_object() {
    # Not named object: on_exit would report this local if curl fails here.
    local path=$1
    shift
    # curl reads the signing key on stdin. Disable its rc file and proxies.
    printf 'user = "%s:%s"\n' "$HUB_R2_ACCESS_KEY_ID" "$HUB_R2_SECRET_ACCESS_KEY" |
        curl --disable --config - --silent --fail --proto '=https' --noproxy '*' \
            --connect-timeout 10 --max-time 300 --aws-sigv4 'aws:amz:auto:s3' "$@" \
            "https://$HUB_R2_ACCOUNT.r2.cloudflarestorage.com/$HUB_R2_BUCKET/$path"
}

fetch() {
    # R2 needs this header on a signed GET; bookworm's curl does not add it.
    r2_object "$1" --header 'x-amz-content-sha256: UNSIGNED-PAYLOAD' \
        --max-filesize "$((max_snapshot_bytes - 1))" --output "$2"
}

check_size() {
    local size
    size=$(stat -c %s -- "$1")
    ((size > 0 && size < max_snapshot_bytes))
}

sha256() {
    local checksum
    checksum=$(sha256sum -- "$1")
    printf '%s\n' "${checksum%% *}"
}

# Report a failure with its stage and, once snapshot has chosen a key, the
# object, so an operator can account for anything already written.
on_exit() {
    local status=$?
    if ((status != 0)); then
        receipt "$failure_event" "stage=$stage" ${object:+"object=$object"}
    fi
    if [[ -n $work ]]; then rm -rf -- "$work"; fi
}

snapshot() (
    failure_event=cutover_snapshot_failed stage=configuration object= work=
    trap on_exit EXIT
    trap 'exit 1' TERM INT
    [[ ${HUB_DATASET:-} =~ ^(live|synthetic)$ && -n ${HUB_ORIGIN:-} &&
       ${HUB_BACKUP_RECIPIENT:-} == age1pq1* ]] && r2_configured || exit 1
    stage=fence
    # The entrypoint found the offline marker at start, so this container's
    # Hub listener never ran and nothing else writes the database.
    [[ -e /data/control/offline && -e /run/hub/offline ]] || exit 1

    stage=source
    database="/data/$HUB_DATASET/hub.sqlite"
    [[ -f $database && ! -L $database && ! -s $database-journal ]] || exit 1
    # Check the database, its WAL included, without changing it. Only then
    # fold the WAL into the file: closing the last connection removes the
    # WAL, so the file alone is the database.
    checks=$(sqlite3 -batch -bail -readonly "$database" 'PRAGMA integrity_check;
        PRAGMA application_id; PRAGMA user_version; SELECT origin FROM hub;')
    [[ $checks == $'ok\n1313363266\n8\n'"$HUB_ORIGIN" ]] || exit 1
    checkpoint=$(sqlite3 -batch -bail "$database" 'PRAGMA wal_checkpoint(TRUNCATE);')
    [[ $checkpoint == '0|0|0' && ! -s $database-wal && ! -s $database-journal ]] || exit 1
    check_size "$database"
    source_sha256=$(sha256 "$database")

    stage=encryption
    work=$(mktemp -d)
    age -r "$HUB_BACKUP_RECIPIENT" -o "$work/snapshot.age" "$database"
    check_size "$work/snapshot.age"
    digest=$(sha256 "$work/snapshot.age")

    stage=publication
    # A new key per run, outside the daily backups/ prefix: the daily stamp
    # cannot skip it, a daily expiry rule cannot reach it, and If-None-Match
    # refuses to replace anything already there.
    object="cutover/$HUB_DATASET/$(date -u +%Y%m%dT%H%M%SZ)-$source_sha256.sqlite.age"
    status=$(r2_object "$object" --header "x-amz-content-sha256: $digest" \
        --header 'If-None-Match: *' --upload-file "$work/snapshot.age" --output /dev/null \
        --write-out '%{http_code}')
    [[ $status == 200 ]] || exit 1

    stage=readback
    fetch "$object" "$work/readback.age"
    [[ $(sha256 "$work/readback.age") == "$digest" ]] || exit 1
    receipt cutover_snapshot_ok "object=$object" "sha256=$digest" "source_sha256=$source_sha256"
)

verify() (
    failure_event=cutover_verify_failed stage=configuration object= work=
    key=$1 identity=$2 expected_sha256=${3,,}
    trap on_exit EXIT
    trap 'exit 1' TERM INT
    [[ $expected_sha256 =~ ^[0-9a-f]{64}$ && -f $identity ]] && r2_configured || exit 1
    [[ $key =~ ^cutover/(live|synthetic)/[0-9]{8}T[0-9]{6}Z-([0-9a-f]{64})[.]sqlite[.]age$ ]] || exit 1
    source_sha256=${BASH_REMATCH[2]}

    stage=ciphertext
    work=$(mktemp -d)
    fetch "$key" "$work/snapshot.age"
    check_size "$work/snapshot.age"
    [[ $(sha256 "$work/snapshot.age") == "$expected_sha256" ]] || exit 1

    stage=decryption
    age -d -i "$identity" -o "$work/hub.sqlite" "$work/snapshot.age"
    check_size "$work/hub.sqlite"
    # The key names the source file's hash, so matching it proves the object
    # holds exactly the frozen database.
    [[ $(sha256 "$work/hub.sqlite") == "$source_sha256" ]] || exit 1
    receipt cutover_snapshot_verified "object=$key" "sha256=$expected_sha256" \
        "source_sha256=$source_sha256"
)

main() {
    case "${1:-}:$#" in
        snapshot:1) snapshot ;;
        verify:4) verify "$2" "$3" "$4" ;;
        *)
            echo 'usage: sqlite-cutover-snapshot.sh snapshot | verify OBJECT AGE_IDENTITY EXPECTED_SHA256' >&2
            exit 2
            ;;
    esac
}

# Operators run this as `bash -s`, which reads the script from stdin. Keep
# every command away from the rest of it.
main "$@" </dev/null
