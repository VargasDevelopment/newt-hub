#!/bin/bash
# Run in the server image with /data disposable and network disabled.
set -euo pipefail
umask 077
workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
export TEST_R2_OBJECT="$workspace/r2.age"
export HUB_DATASET=synthetic HUB_ORIGIN=https://hub.example.com
export HUB_R2_ACCOUNT=0123456789abcdef0123456789abcdef HUB_R2_BUCKET=test-bucket
export HUB_R2_ACCESS_KEY_ID=SyntheticKey HUB_R2_SECRET_ACCESS_KEY=SyntheticSecret
age-keygen -o "$workspace/identity" 2>/dev/null
age-keygen -o "$workspace/wrong" 2>/dev/null
export HUB_BACKUP_RECIPIENT
HUB_BACKUP_RECIPIENT=$(age-keygen -y "$workspace/identity")
mkdir "$workspace/bin" /data/synthetic
cat > "$workspace/bin/curl" <<'CURL'
#!/bin/bash
set -eu
IFS= read -r auth
[[ $auth == 'user = "SyntheticKey:SyntheticSecret"' ]]
while (( $# )); do
    case "$1" in
        --upload-file) upload=$2; shift ;;
        --output) output=$2; shift ;;
        --header)
            case "$2" in
                'x-amz-content-sha256: '*) checksum=$2 ;;
                'If-None-Match: *') create_only=1 ;;
            esac
            shift
            ;;
        *SyntheticSecret*) exit 1 ;;
    esac
    shift
done
if [[ -v upload ]]; then
    [[ ${TEST_REJECT_UPLOAD:-} != yes ]] || exit 22
    [[ ${create_only:-} == 1 ]]
    if [[ -e "$TEST_R2_OBJECT" ]]; then
        printf 412
        exit 22
    fi
    read -r digest _ < <(sha256sum "$upload")
    [[ $checksum == "x-amz-content-sha256: $digest" ]]
    cp "$upload" "$TEST_R2_OBJECT"
    printf 200
else
    # Like R2, reject a signed download without the content hash header.
    [[ -v checksum ]] || exit 22
    cp "$TEST_R2_OBJECT" "$output"
fi
CURL
chmod +x "$workspace/bin/curl"
export PATH="$workspace/bin:$PATH"

# Keep the writer open and disable autocheckpoint so the snapshot needs the WAL.
mkfifo "$workspace/sql"
sqlite3 -batch -bail /data/synthetic/hub.sqlite < "$workspace/sql" >/dev/null &
writer=$!
exec 8>"$workspace/sql"
printf '%s\n' 'PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
    PRAGMA application_id=1313363266; CREATE TABLE hub (origin TEXT);
    INSERT INTO hub VALUES ("https://hub.example.com");
    CREATE TABLE collections (id BLOB);
    CREATE TABLE marker (value TEXT); INSERT INTO marker VALUES ("synthetic-canary");' >&8
for _ in {1..100}; do
    if [[ $(sqlite3 -batch -readonly /data/synthetic/hub.sqlite \
        'SELECT value FROM marker;' 2>/dev/null) == synthetic-canary ]]; then break; fi
    sleep 0.01
done
[[ -s /data/synthetic/hub.sqlite-wal ]]

backup.sh once
[[ ! -e /data/synthetic/backup-day && ! -e "$TEST_R2_OBJECT" ]]
printf '%s\n' "INSERT INTO collections VALUES (x'01');" >&8
for _ in {1..100}; do
    if [[ $(sqlite3 -batch -readonly /data/synthetic/hub.sqlite \
        'SELECT count(*) FROM collections;') == 1 ]]; then break; fi
    sleep 0.01
done
if TEST_REJECT_UPLOAD=yes backup.sh once; then exit 1; fi
[[ ! -e /data/synthetic/backup-day && ! -e "$TEST_R2_OBJECT" ]]
backup.sh once
[[ -f /data/synthetic/backup-day && -f "$TEST_R2_OBJECT" ]]
before=$(sha256sum "$TEST_R2_OBJECT")
rm /data/synthetic/backup-day
backup.sh once
[[ $(sha256sum "$TEST_R2_OBJECT") == "$before" ]]
exec 8>&-
wait "$writer"
! grep -a -q synthetic-canary "$TEST_R2_OBJECT"

object="backups/synthetic/$(cat /data/synthetic/backup-day).sqlite.age"
work_db="$workspace/restored.sqlite"
if backup.sh drill "$object" "$workspace/wrong" "$work_db"; then exit 1; fi
[[ ! -e "$work_db" ]]
if HUB_ORIGIN=https://unrelated.example.com backup.sh drill "$object" "$workspace/identity" "$work_db"; then exit 1; fi
[[ ! -e "$work_db" ]]
backup.sh drill "$object" "$workspace/identity" "$work_db"
[[ $(sqlite3 -batch -bail -readonly "$work_db" 'SELECT value FROM marker;') == synthetic-canary ]]
if backup.sh drill "$object" "$workspace/identity" "$work_db"; then exit 1; fi
truncate -s -1 "$TEST_R2_OBJECT"
if backup.sh drill "$object" "$workspace/identity" "$workspace/corrupt.sqlite"; then exit 1; fi
[[ ! -e "$workspace/corrupt.sqlite" ]]
echo 'PASS encrypted SQLite WAL backup and restore'
