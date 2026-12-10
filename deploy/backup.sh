#!/bin/bash
set -euo pipefail
umask 077
# At most one object per UTC day per dataset. Bound the two prefixes to
# under 4 GiB at 30 days, before any delayed lifecycle cleanup.
max_snapshot_bytes=$((64 * 1024 * 1024))

backup_log() {
    case $# in
        1) printf '{"timestamp_unix_ms":%s,"event":"%s"}\n' "$(date +%s%3N)" "$1" ;;
        2) printf '{"timestamp_unix_ms":%s,"event":"%s","object":"%s"}\n' "$(date +%s%3N)" "$1" "$2" ;;
        3) printf '{"timestamp_unix_ms":%s,"event":"%s","object":"%s","sha256":"%s"}\n' "$(date +%s%3N)" "$1" "$2" "$3" ;;
        *) exit 1 ;;
    esac
}

# Each object is a complete age-encrypted snapshot, so R2 can expire it
# independently. The decryption identity stays offline, never on the Hub.
r2_object() {
    local object=$1
    shift
    [[ ${HUB_R2_ACCOUNT:-} =~ ^[0-9a-f]{32}$ &&
       ${HUB_R2_BUCKET:-} =~ ^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$ &&
       ${HUB_R2_ACCESS_KEY_ID:-} =~ ^[[:alnum:]]+$ &&
       ${HUB_R2_SECRET_ACCESS_KEY:-} =~ ^[[:alnum:]]+$ ]] || return 1
    # Supply the signing key over stdin, never through argv or curl output.
    printf 'user = "%s:%s"\n' "$HUB_R2_ACCESS_KEY_ID" "$HUB_R2_SECRET_ACCESS_KEY" |
        curl --disable --config - --silent --fail --proto '=https' --noproxy '*' \
            --connect-timeout 10 --max-time 300 --aws-sigv4 'aws:amz:auto:s3' "$@" \
            "https://$HUB_R2_ACCOUNT.r2.cloudflarestorage.com/$HUB_R2_BUCKET/$object"
}

snapshot() (
    set -e
    local database="$1" object="$2" checksum digest status
    [[ -s "$database" ]] || exit 1
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    cd "$work"
    sqlite3 -batch -bail -readonly -cmd '.timeout 5000' "$database" '.backup snapshot.sqlite'
    [[ $(sqlite3 -batch -bail -readonly snapshot.sqlite 'PRAGMA quick_check;') == ok ]] || exit 1
    [[ $(stat -c %s snapshot.sqlite) -lt $max_snapshot_bytes ]] || exit 1
    age -r "${HUB_BACKUP_RECIPIENT:?}" -o snapshot.age snapshot.sqlite
    [[ $(stat -c %s snapshot.age) -le $max_snapshot_bytes ]] || exit 1
    checksum=$(sha256sum snapshot.age)
    digest=${checksum%% *}
    # Protect the day's copy even when the local completion stamp is lost.
    if status=$(r2_object "$object" --header "x-amz-content-sha256: $digest" \
        --header 'If-None-Match: *' --upload-file snapshot.age --output /dev/null \
        --write-out '%{http_code}'); then
        [[ $status == 200 ]]
        printf '%s\n' "$digest"
    else
        [[ $status == 412 ]]
    fi
)

restore() (
    set -e
    local object="$1" identity="$2" output="$3" expected_sha256="$4" checksum
    [[ $object =~ ^backups/(live|synthetic)/[0-9]{4}-[0-9]{2}-[0-9]{2}[.]sqlite[.]age$ ]] || exit 1
    [[ $expected_sha256 =~ ^[0-9a-f]{64}$ ]] || exit 1
    work=$(mktemp -d -- "$(dirname -- "$output")/.restore.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    # R2 rejects a signed GET without this header. Newer curl adds it itself;
    # bookworm's curl 7.88, used by the Hub image, does not.
    r2_object "$object" --header 'x-amz-content-sha256: UNSIGNED-PAYLOAD' \
        --max-filesize "$max_snapshot_bytes" --output "$work/snapshot.age"
    checksum=$(sha256sum "$work/snapshot.age")
    [[ ${checksum%% *} == "$expected_sha256" ]] || exit 1
    age -d -i "$identity" -o "$work/hub.sqlite" "$work/snapshot.age"
    [[ $(sqlite3 -batch -bail -readonly "$work/hub.sqlite" 'PRAGMA integrity_check;') == ok &&
       $(sqlite3 -batch -bail -readonly "$work/hub.sqlite" 'PRAGMA application_id;') == 1313363266 &&
       $(sqlite3 -batch -bail -readonly "$work/hub.sqlite" 'SELECT origin FROM hub;') == "${HUB_ORIGIN:?}" ]] || exit 1
    # Refuse to overwrite any existing file. Publish only after the expected
    # ciphertext digest, decryption and all SQLite checks pass. Live restores
    # also publish a sibling closed-mode latch so they cannot be reopened
    # without independently retained suppression evidence.
    if [[ -e $output || -L $output ]]; then
        exit 1
    fi
    if [[ $object == backups/live/* ]]; then
        if [[ -e "${output}.restored-closed" || -L "${output}.restored-closed" ]]; then
            exit 1
        fi
        printf 'restored-closed\n' > "$work/restored-closed"
        ln -T -- "$work/restored-closed" "${output}.restored-closed"
    fi
    if ! ln -T -- "$work/hub.sqlite" "$output"; then
        if [[ $object == backups/live/* ]]; then
            rm -f -- "${output}.restored-closed"
        fi
        exit 1
    fi
)

daily() (
    set -e
    local directory="/data/$HUB_DATASET" today populated object digest
    exec 9>"$directory/backup.lock"
    flock -n 9
    today=$(date -u +%F)
    if [[ -f "$directory/backup-day" && $(cat "$directory/backup-day") == "$today" ]]; then
        exit 0
    fi
    populated=$(sqlite3 -batch -bail -readonly -cmd '.timeout 5000' \
        "$directory/hub.sqlite" 'SELECT EXISTS (SELECT 1 FROM collections);')
    [[ $populated == 1 ]] || exit 0
    object="backups/$HUB_DATASET/$today.sqlite.age"
    digest=$(snapshot "$directory/hub.sqlite" "$object")
    if [[ -n $digest ]]; then
        [[ $digest =~ ^[0-9a-f]{64}$ ]] || exit 1
        printf '%s\n' "$today" > "$directory/backup-day"
        backup_log backup_ok "$object" "$digest"
    else
        printf '%s\n' "$today" > "$directory/backup-day"
        backup_log backup_exists "$object"
    fi
)

case "${1:-}" in
    schedule|once)
        case "${HUB_DATASET:-}" in live|synthetic) ;; *) exit 2 ;; esac
        if [[ $1 == once ]]; then
            trap 'backup_log backup_failed' ERR
            (daily) 2>/dev/null
            exit
        fi
        while :; do
            # Use a separate shell so errexit stays active inside daily.
            if [[ -s "/data/$HUB_DATASET/hub.sqlite" ]]; then
                "$0" once || true
            fi
            sleep 900
        done
        ;;
    drill)
        [[ $# == 5 ]] || exit 2
        trap 'backup_log restore_drill_failed' ERR
        (restore "$2" "$3" "$4" "$5") 2>/dev/null
        backup_log restore_drill_ok
        ;;
    *) echo 'usage: backup.sh once | schedule | drill OBJECT AGE_IDENTITY NEW_OUTPUT EXPECTED_SHA256' >&2; exit 2 ;;
esac
