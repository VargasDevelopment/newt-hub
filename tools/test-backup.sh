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
    if [[ $(sqlite3 -batch -readonly -cmd '.timeout 5000' /data/synthetic/hub.sqlite \
        'SELECT value FROM marker;' 2>/dev/null || true) == synthetic-canary ]]; then break; fi
    sleep 0.01
done
[[ -s /data/synthetic/hub.sqlite-wal ]]

backup.sh once
[[ ! -e /data/synthetic/backup-day && ! -e "$TEST_R2_OBJECT" ]]
printf '%s\n' "INSERT INTO collections VALUES (x'01');" >&8
for _ in {1..100}; do
    if [[ $(sqlite3 -batch -readonly -cmd '.timeout 5000' /data/synthetic/hub.sqlite \
        'SELECT count(*) FROM collections;' 2>/dev/null || true) == 1 ]]; then break; fi
    sleep 0.01
done
if TEST_REJECT_UPLOAD=yes backup.sh once; then exit 1; fi
[[ ! -e /data/synthetic/backup-day && ! -e "$TEST_R2_OBJECT" ]]
backup_log=$(backup.sh once)
[[ -f /data/synthetic/backup-day && -f "$TEST_R2_OBJECT" ]]
object="backups/synthetic/$(cat /data/synthetic/backup-day).sqlite.age"
before=$(sha256sum "$TEST_R2_OBJECT")
expected_sha256=${before%% *}
[[ $backup_log =~ ^\{\"timestamp_unix_ms\":[0-9]+,\"event\":\"backup_ok\",\"object\":\"backups/synthetic/[0-9]{4}-[0-9]{2}-[0-9]{2}[.]sqlite[.]age\",\"sha256\":\"[0-9a-f]{64}\"\}$ &&
   $backup_log == *"\"object\":\"$object\",\"sha256\":\"$expected_sha256\"}" ]]
rm /data/synthetic/backup-day
retry_log=$(backup.sh once)
[[ $(sha256sum "$TEST_R2_OBJECT") == "$before" ]]
[[ $retry_log =~ ^\{\"timestamp_unix_ms\":[0-9]+,\"event\":\"backup_exists\",\"object\":\"backups/synthetic/[0-9]{4}-[0-9]{2}-[0-9]{2}[.]sqlite[.]age\"\}$ &&
   $retry_log == *"\"object\":\"$object\"}" ]]
[[ $retry_log != *backup_ok* && $retry_log != *sha256* ]]
exec 8>&-
wait "$writer"
! grep -a -q synthetic-canary "$TEST_R2_OBJECT"

work_db="$workspace/restored.sqlite"
if backup.sh drill "$object" "$workspace/identity" "$work_db"; then exit 1; fi
[[ ! -e "$work_db" ]]
if backup.sh drill "$object" "$workspace/identity" "$work_db" not-a-sha; then exit 1; fi
[[ ! -e "$work_db" ]]
# A second valid snapshot encrypted to the same public recipient and origin
# must be refused when its ciphertext sha256 does not match backup_ok.
sqlite3 -batch -bail "$workspace/swapped.sqlite" \
    'PRAGMA application_id=1313363266; CREATE TABLE hub (origin TEXT);
     INSERT INTO hub VALUES ("https://hub.example.com");
     CREATE TABLE marker (value TEXT); INSERT INTO marker VALUES ("swapped-snapshot");'
age -r "$HUB_BACKUP_RECIPIENT" -o "$workspace/swapped.age" "$workspace/swapped.sqlite"
cp "$TEST_R2_OBJECT" "$workspace/original.age"
cp "$workspace/swapped.age" "$TEST_R2_OBJECT"
if backup.sh drill "$object" "$workspace/identity" "$work_db" "$expected_sha256"; then exit 1; fi
[[ ! -e "$work_db" ]]
cp "$workspace/original.age" "$TEST_R2_OBJECT"

if backup.sh drill "$object" "$workspace/wrong" "$work_db" "$expected_sha256"; then exit 1; fi
[[ ! -e "$work_db" ]]
if HUB_ORIGIN=https://unrelated.example.com backup.sh drill "$object" "$workspace/identity" "$work_db" "$expected_sha256"; then exit 1; fi
[[ ! -e "$work_db" ]]
backup.sh drill "$object" "$workspace/identity" "$work_db" "$expected_sha256"
[[ $(sqlite3 -batch -bail -readonly "$work_db" 'SELECT value FROM marker;') == synthetic-canary ]]
[[ ! -e "${work_db}.restored-closed" ]]
if backup.sh drill "$object" "$workspace/identity" "$work_db" "$expected_sha256"; then exit 1; fi
# Restoring a live snapshot must publish a sibling closed-mode latch alongside the DB.
live_object="backups/live/$(cat /data/synthetic/backup-day).sqlite.age"
live_db="$workspace/live-restored.sqlite"
backup.sh drill "$live_object" "$workspace/identity" "$live_db" "$expected_sha256"
[[ $(sqlite3 -batch -bail -readonly "$live_db" 'SELECT value FROM marker;') == synthetic-canary ]]
[[ -f "${live_db}.restored-closed" && $(cat "${live_db}.restored-closed") == restored-closed ]]
[[ $(stat -c %a "${live_db}.restored-closed") == 600 ]]
if backup.sh drill "$live_object" "$workspace/identity" "$live_db" "$expected_sha256"; then exit 1; fi
# Refuse to publish a live restore if only the sibling latch path already exists.
preexisting_latch="$workspace/preexisting-live.sqlite"
: > "${preexisting_latch}.restored-closed"
if backup.sh drill "$live_object" "$workspace/identity" "$preexisting_latch" "$expected_sha256"; then exit 1; fi
[[ ! -e "$preexisting_latch" ]]
truncate -s -1 "$TEST_R2_OBJECT"
if backup.sh drill "$object" "$workspace/identity" "$workspace/corrupt.sqlite" "$expected_sha256"; then exit 1; fi
[[ ! -e "$workspace/corrupt.sqlite" ]]

# Verify start-hub.sh keeps HUB_DATASET=live in offline maintenance when latched closed.
install -d -m 0700 /data/control
[[ $(newt-hub control mark-restored-closed /data/control) == closed ]]
if newt-hub control resume-sync /data/control 2>/dev/null; then exit 1; fi
if newt-hub control open /data/control 2>/dev/null; then exit 1; fi
offline_log="$workspace/start-hub.log"
HUB_DATASET=live /usr/local/bin/start-hub.sh > "$offline_log" 2>&1 &
start_pid=$!
for _ in {1..100}; do
    if [[ -f /run/hub/offline ]]; then break; fi
    sleep 0.05
done
[[ -f /run/hub/offline ]]
grep -qx '{"event":"offline_maintenance","reason":"restored_closed"}' "$offline_log"
kill "$start_pid" 2>/dev/null || true
wait "$start_pid" 2>/dev/null || true

echo 'PASS encrypted SQLite WAL backup and restore'
