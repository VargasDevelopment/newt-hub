#!/bin/bash
# Run in the server image with /data disposable and network disabled.
set -euo pipefail
umask 077

assert_backup_ok() {
    local log=$1 object=$2 sha256=$3
    [[ $log =~ ^\{\"timestamp_unix_ms\":[0-9]+,\"event\":\"backup_ok\",\"object\":\"backups/synthetic/[0-9]{4}-[0-9]{2}-[0-9]{2}[.]sqlite[.]age\",\"sha256\":\"[0-9a-f]{64}\"\}$ &&
       $log == *"\"object\":\"$object\",\"sha256\":\"$sha256\"}" ]]
}

assert_age_stanza() {
    local file=$1 stanza=$2 version_line stanza_line
    {
        IFS= read -r version_line
        IFS= read -r stanza_line
    } < "$file"
    [[ $version_line == 'age-encryption.org/v1' && $stanza_line == "-> $stanza "* ]]
    ! grep -a -q synthetic-canary "$file"
}

assert_drill_ok() {
    local object=$1 identity=$2 out=$3 sha256=$4 expect_latch=$5
    backup.sh drill "$object" "$identity" "$out" "$sha256"
    [[ $(sqlite3 -batch -bail -readonly "$out" 'SELECT value FROM marker;') == synthetic-canary ]]
    if [[ $expect_latch == yes ]]; then
        [[ -f "${out}.restored-closed" && $(cat "${out}.restored-closed") == restored-closed ]]
        [[ $(stat -c %a "${out}.restored-closed") == 600 ]]
    else
        [[ ! -e "${out}.restored-closed" ]]
    fi
}

assert_drill_fails() {
    local out=$1
    shift
    if backup.sh drill "$@"; then exit 1; fi
    [[ ! -e "$out" ]]
}

workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
export TEST_R2_OBJECT="$workspace/r2.age"
export HUB_DATASET=synthetic HUB_ORIGIN=https://hub.example.com
export HUB_R2_ACCOUNT=0123456789abcdef0123456789abcdef HUB_R2_BUCKET=test-bucket
export HUB_R2_ACCESS_KEY_ID=SyntheticKey HUB_R2_SECRET_ACCESS_KEY=SyntheticSecret
[[ $(age --version) == v1.4.0 && $(age-keygen --version) == v1.4.0 ]]
age-keygen -pq -o "$workspace/identity" 2>/dev/null
age-keygen -pq -o "$workspace/wrong" 2>/dev/null
export HUB_BACKUP_RECIPIENT
HUB_BACKUP_RECIPIENT=$(age-keygen -y "$workspace/identity")
[[ $HUB_BACKUP_RECIPIENT == age1pq1* ]]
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
day=$(cat /data/synthetic/backup-day)
object="backups/synthetic/${day}.sqlite.age"
before=$(sha256sum "$TEST_R2_OBJECT")
expected_sha256=${before%% *}
assert_backup_ok "$backup_log" "$object" "$expected_sha256"
rm /data/synthetic/backup-day
retry_log=$(backup.sh once)
[[ $(sha256sum "$TEST_R2_OBJECT") == "$before" ]]
[[ $retry_log =~ ^\{\"timestamp_unix_ms\":[0-9]+,\"event\":\"backup_exists\",\"object\":\"backups/synthetic/[0-9]{4}-[0-9]{2}-[0-9]{2}[.]sqlite[.]age\"\}$ &&
   $retry_log == *"\"object\":\"$object\"}" ]]
[[ $retry_log != *backup_ok* && $retry_log != *sha256* ]]
exec 8>&-
wait "$writer"
assert_age_stanza "$TEST_R2_OBJECT" mlkem768x25519

work_db="$workspace/restored.sqlite"
assert_drill_fails "$work_db" "$object" "$workspace/identity" "$work_db"
assert_drill_fails "$work_db" "$object" "$workspace/identity" "$work_db" not-a-sha
# A second valid snapshot encrypted to the same public recipient and origin
# must be refused when its ciphertext sha256 does not match backup_ok.
sqlite3 -batch -bail "$workspace/swapped.sqlite" \
    'PRAGMA application_id=1313363266; CREATE TABLE hub (origin TEXT);
     INSERT INTO hub VALUES ("https://hub.example.com");
     CREATE TABLE marker (value TEXT); INSERT INTO marker VALUES ("swapped-snapshot");'
age -r "$HUB_BACKUP_RECIPIENT" -o "$workspace/swapped.age" "$workspace/swapped.sqlite"
cp "$TEST_R2_OBJECT" "$workspace/original.age"
cp "$workspace/swapped.age" "$TEST_R2_OBJECT"
assert_drill_fails "$work_db" "$object" "$workspace/identity" "$work_db" "$expected_sha256"
cp "$workspace/original.age" "$TEST_R2_OBJECT"

assert_drill_fails "$work_db" "$object" "$workspace/wrong" "$work_db" "$expected_sha256"
HUB_ORIGIN=https://unrelated.example.com assert_drill_fails "$work_db" "$object" "$workspace/identity" "$work_db" "$expected_sha256"
assert_drill_ok "$object" "$workspace/identity" "$work_db" "$expected_sha256" no
if backup.sh drill "$object" "$workspace/identity" "$work_db" "$expected_sha256"; then exit 1; fi
# Restoring a live snapshot must publish a sibling closed-mode latch alongside the DB.
live_object="backups/live/${day}.sqlite.age"
live_db="$workspace/live-restored.sqlite"
assert_drill_ok "$live_object" "$workspace/identity" "$live_db" "$expected_sha256" yes
if backup.sh drill "$live_object" "$workspace/identity" "$live_db" "$expected_sha256"; then exit 1; fi
# Refuse to publish a live restore if only the sibling latch path already exists.
preexisting_latch="$workspace/preexisting-live.sqlite"
: > "${preexisting_latch}.restored-closed"
assert_drill_fails "$preexisting_latch" "$live_object" "$workspace/identity" "$preexisting_latch" "$expected_sha256"
truncate -s -1 "$TEST_R2_OBJECT"
assert_drill_fails "$workspace/corrupt.sqlite" "$object" "$workspace/identity" "$workspace/corrupt.sqlite" "$expected_sha256"

# Verify backward-compatible classical age1... backup and restore during key transition.
age-keygen -pq=false -o "$workspace/classic-identity" 2>/dev/null
age-keygen -pq=false -o "$workspace/classic-wrong" 2>/dev/null
classic_recipient=$(age-keygen -y "$workspace/classic-identity")
[[ $classic_recipient == age1* && $classic_recipient != age1pq1* ]]
rm -f /data/synthetic/backup-day "$TEST_R2_OBJECT"
classic_log=$(HUB_BACKUP_RECIPIENT="$classic_recipient" backup.sh once)
classic_day=$(cat /data/synthetic/backup-day)
classic_object="backups/synthetic/${classic_day}.sqlite.age"
classic_checksum=$(sha256sum "$TEST_R2_OBJECT")
classic_sha256=${classic_checksum%% *}
assert_backup_ok "$classic_log" "$classic_object" "$classic_sha256"
assert_age_stanza "$TEST_R2_OBJECT" X25519
classic_db="$workspace/classic-restored.sqlite"
assert_drill_fails "$classic_db" "$classic_object" "$workspace/identity" "$classic_db" "$classic_sha256"
assert_drill_fails "$classic_db" "$classic_object" "$workspace/classic-wrong" "$classic_db" "$classic_sha256"
assert_drill_ok "$classic_object" "$workspace/classic-identity" "$classic_db" "$classic_sha256" no
assert_drill_ok "backups/live/${classic_day}.sqlite.age" "$workspace/classic-identity" "$workspace/classic-live-restored.sqlite" "$classic_sha256" yes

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
