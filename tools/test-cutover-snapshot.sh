#!/bin/bash
# Test deploy/sqlite-cutover-snapshot.sh as root in the SQLite Hub tools image
# that tools/check.py builds, with the network disabled.
set -Eeuo pipefail
umask 077
trap 'echo "FAIL test-cutover-snapshot.sh at line $LINENO" >&2' ERR

helper=/sqlite-cutover-snapshot.sh
database=/data/synthetic/hub.sqlite
fail() { echo "FAIL: $*" >&2; exit 1; }
digest() { sha256sum "$1" | cut -d ' ' -f 1; }
# Pipe the helper in as operators do, which also proves that no command it
# runs reads the rest of the script from stdin.
run_helper() { bash -s -- "$@" < "$helper"; }
helper_fails() {
    local test=$1 stage=$2 output
    shift 2
    if output=$(run_helper "$@"); then fail "$test"; fi
    [[ $output == *"_failed\",\"stage\":\"$stage\""* ]] || fail "$test"
    printf '%s\n' "$output"
}

# The fixtures replace /data and /run/hub, so refuse anything but a fresh container.
[[ ! -e /data && ! -e /run/hub ]] || fail "run only in a disposable container"
workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
export HUB_DATASET=synthetic HUB_ORIGIN=https://hub.example.com TEST_R2="$workspace/r2"
export HUB_R2_ACCOUNT=0123456789abcdef0123456789abcdef HUB_R2_BUCKET=test-bucket
export HUB_R2_ACCESS_KEY_ID=SyntheticKey HUB_R2_SECRET_ACCESS_KEY=SyntheticSecret
[[ $(age --version) == v1.4.0 ]]
age-keygen -pq -o "$workspace/identity" 2>/dev/null
HUB_BACKUP_RECIPIENT=$(age-keygen -y "$workspace/identity")
export HUB_BACKUP_RECIPIENT
mkdir "$workspace/bin" "$TEST_R2"
cat > "$workspace/bin/curl" <<'CURL'
#!/bin/bash
# A create-only object store in $TEST_R2, keyed by the request's object path.
set -eu
[[ ! -v HUB_R2_SECRET_ACCESS_KEY ]]
IFS= read -r auth
[[ $auth == 'user = "SyntheticKey:SyntheticSecret"' ]]
[[ $1 == --disable && $2 == --config && $3 == - ]]
for url; do :; done
prefix="https://$HUB_R2_ACCOUNT.r2.cloudflarestorage.com/$HUB_R2_BUCKET/"
[[ $url == "$prefix"* ]]
stored="$TEST_R2/${url#"$prefix"}"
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
        *SyntheticSecret*) exit 1 ;;
    esac
    shift
done
if [[ -v upload ]]; then
    read -r digest _ < <(sha256sum "$upload")
    [[ $checksum == "x-amz-content-sha256: $digest" ]]
    mkdir -p "${stored%/*}"
    if [[ ${TEST_R2_COLLIDE:-} == yes && ! -e $stored ]]; then echo original > "$stored"; fi
    if [[ ${create_only:-} == 1 && -e $stored ]]; then printf 412; exit 22; fi
    cp "$upload" "$stored"
    printf 200
else
    [[ $checksum == 'x-amz-content-sha256: UNSIGNED-PAYLOAD' && -f $stored ]] || exit 22
    cp "$stored" "$output"
    if [[ ${TEST_R2_CORRUPT_READ:-} == yes ]]; then printf x >> "$output"; fi
fi
CURL
cat > "$workspace/bin/sha256sum" <<'SHA'
#!/bin/bash
# Fail on request for one file, as a read error would.
for argument; do
    [[ -z ${TEST_SHA256_FAIL:-} || $argument != "$TEST_SHA256_FAIL" ]] || exit 1
done
exec /usr/bin/sha256sum "$@"
SHA
chmod +x "$workspace/bin/curl" "$workspace/bin/sha256sum"
export PATH="$workspace/bin:$PATH"

# Wait for a background sqlite3 to reach its .shell step, then consume the marker.
wait_for() {
    for _ in {1..100}; do
        if [[ -e $1 ]]; then rm -- "$1"; return; fi
        sleep 0.1
    done
    fail "timed out waiting for $1"
}

# A frozen SQLite Hub: offline, with its last committed row still in the WAL
# as a killed writer leaves it.
make_source() {
    local writer
    rm -rf /data /run/hub "${TEST_R2:?}"/*
    mkdir -p /data/control /data/synthetic /run/hub
    touch /data/control/offline /run/hub/offline
    sqlite3 -batch -bail "$database" "PRAGMA journal_mode=WAL; PRAGMA application_id=1313363266;
        PRAGMA user_version=8; CREATE TABLE hub (origin TEXT NOT NULL);
        INSERT INTO hub VALUES ('$HUB_ORIGIN'); CREATE TABLE collections (genesis TEXT);" >/dev/null
    sqlite3 -batch "$database" 'PRAGMA wal_autocheckpoint=0;' \
        "INSERT INTO collections VALUES ('synthetic-canary');" \
        ".shell touch $workspace/committed; sleep 60" &
    writer=$!
    wait_for "$workspace/committed"
    { kill -9 "$writer" && wait "$writer"; } 2>/dev/null || true
    [[ -s $database-wal ]]
}


snapshot_ok() {
    local output
    output=$(run_helper snapshot)
    [[ $output =~ \"event\":\"cutover_snapshot_ok\",\"object\":\"(cutover/synthetic/[0-9]{8}T[0-9]{6}Z-([0-9a-f]{64})[.]sqlite[.]age)\",\"sha256\":\"([0-9a-f]{64})\",\"source_sha256\":\"([0-9a-f]{64})\"\}$ ]] ||
        fail "unexpected snapshot receipt: $output"
    object=${BASH_REMATCH[1]} sha=${BASH_REMATCH[3]} source_sha=${BASH_REMATCH[4]}
    [[ ${BASH_REMATCH[2]} == "$source_sha" ]]
}

snapshot_round_trip() {
    local daily version stanza output
    make_source
    # The daily job's stamp and object for today change nothing.
    daily="$TEST_R2/backups/synthetic/$(date -u +%F).sqlite.age"
    mkdir -p "${daily%/*}"
    echo daily > "$daily"
    date -u +%F > /data/synthetic/backup-day
    snapshot_ok
    [[ $(cat "$daily") == daily && $(digest "$TEST_R2/$object") == "$sha" ]] || fail snapshot_round_trip
    [[ ! -s $database-wal && $(digest "$database") == "$source_sha" ]] || fail snapshot_round_trip
    {
        IFS= read -r version
        IFS= read -r stanza
    } < "$TEST_R2/$object"
    [[ $version == age-encryption.org/v1 && $stanza == '-> mlkem768x25519 '* ]] || fail snapshot_round_trip
    if grep -a -q synthetic-canary "$TEST_R2/$object"; then fail "snapshot contains plaintext"; fi
    output=$(run_helper verify "$object" "$workspace/identity" "$sha")
    [[ $output == *"\"event\":\"cutover_snapshot_verified\",\"object\":\"$object\",\"sha256\":\"$sha\",\"source_sha256\":\"$source_sha\"}" ]] ||
        fail snapshot_round_trip
    # The row that was only in the WAL reached the snapshot.
    age -d -i "$workspace/identity" -o "$workspace/restored.sqlite" "$TEST_R2/$object"
    [[ $(sqlite3 -readonly "$workspace/restored.sqlite" 'SELECT genesis FROM collections') == synthetic-canary ]] ||
        fail snapshot_round_trip
    # A second run writes a second key and leaves the first in place.
    sleep 1
    snapshot_ok
    [[ $(find "$TEST_R2/cutover" -type f | wc -l) == 2 ]] || fail snapshot_round_trip
}

snapshot_requires_offline_fence() {
    local marker
    for marker in /run/hub/offline /data/control/offline; do
        make_source
        rm "$marker"
        helper_fails snapshot_requires_offline_fence fence snapshot
        [[ -s $database-wal && -z $(ls -A "$TEST_R2") ]] || fail snapshot_requires_offline_fence
    done
}

# A read-only check may leave an empty WAL behind; only the data must stay unchanged.
source_state() {
    { cat "$database"; [[ ! -e $database-wal ]] || cat "$database-wal"; } | sha256sum
}

# The helper refuses the source, leaving it, any WAL and R2 unchanged.
source_refused() {
    local test=$1 before
    before=$(source_state)
    helper_fails "$test" source snapshot
    [[ $(source_state) == "$before" && -z $(ls -A "$TEST_R2") ]] || fail "$test"
}

snapshot_refuses_unverified_source() {
    local reader
    make_source
    HUB_ORIGIN=https://another.example.com source_refused snapshot_refuses_unverified_source
    # A reader holding a snapshot open keeps the WAL from being folded in.
    make_source
    sqlite3 -batch "$database" 'BEGIN;' 'SELECT count(*) FROM collections;' \
        ".shell touch $workspace/reading; sleep 60" >/dev/null &
    reader=$!
    wait_for "$workspace/reading"
    helper_fails snapshot_refuses_unverified_source source snapshot
    { kill -9 "$reader" && wait "$reader"; } 2>/dev/null || true
    [[ -z $(ls -A "$TEST_R2") ]] || fail snapshot_refuses_unverified_source
}

# The migrate tool refuses a leftover rollback journal and a symlinked
# database, so the snapshot does too. SQLite itself would read through the link.
snapshot_refuses_unexpected_files() {
    make_source
    printf x > "$database-journal"
    source_refused snapshot_refuses_unexpected_files
    rm -- "$database-journal"
    mv -- "$database" "$database.real"
    mv -- "$database-wal" "$database.real-wal"
    ln -s hub.sqlite.real "$database"
    source_refused snapshot_refuses_unexpected_files
}

snapshot_refuses_overwrite() {
    local output stored
    make_source
    output=$(TEST_R2_COLLIDE=yes helper_fails snapshot_refuses_overwrite publication snapshot)
    [[ $output =~ \"object\":\"(cutover/synthetic/[^\"]+)\" ]] || fail snapshot_refuses_overwrite
    stored="$TEST_R2/${BASH_REMATCH[1]}"
    [[ $(cat "$stored") == original ]] || fail snapshot_refuses_overwrite
}

snapshot_verifies_readback() {
    local output
    make_source
    output=$(TEST_R2_CORRUPT_READ=yes helper_fails snapshot_verifies_readback readback snapshot)
    [[ $output == *'"object":"cutover/synthetic/'* ]] || fail snapshot_verifies_readback
}

verify_refuses_wrong_ciphertext() {
    make_source
    snapshot_ok
    age-keygen -pq -o "$workspace/wrong" 2>/dev/null
    helper_fails verify_refuses_wrong_ciphertext ciphertext verify "$object" "$workspace/identity" "$source_sha"
    helper_fails verify_refuses_wrong_ciphertext decryption verify "$object" "$workspace/wrong" "$sha"
    helper_fails verify_refuses_wrong_ciphertext configuration verify "$object" "$workspace/identity" not-a-sha
}

# A valid ciphertext of other bytes, stored under the source's key.
verify_proves_source_parity() {
    make_source
    snapshot_ok
    echo other > "$workspace/other"
    rm "$TEST_R2/$object"
    age -r "$HUB_BACKUP_RECIPIENT" -o "$TEST_R2/$object" "$workspace/other"
    helper_fails verify_proves_source_parity decryption verify "$object" "$workspace/identity" \
        "$(digest "$TEST_R2/$object")"
}

snapshot_refuses_other_databases() {
    make_source
    sqlite3 "$database" 'PRAGMA application_id=1' >/dev/null
    source_refused snapshot_refuses_other_databases
    make_source
    sqlite3 "$database" 'PRAGMA user_version=7' >/dev/null
    source_refused snapshot_refuses_other_databases
}

# Damage the collections table in the file itself, with the WAL folded in.
snapshot_checks_integrity() {
    local page
    make_source
    sqlite3 "$database" 'PRAGMA wal_checkpoint(TRUNCATE)' >/dev/null
    page=$(sqlite3 "$database" "SELECT rootpage FROM sqlite_schema WHERE name = 'collections'")
    printf '\xff%.0s' {1..64} | dd of="$database" bs=1 seek=$(((page - 1) * 4096 + 8)) conv=notrunc status=none
    source_refused snapshot_checks_integrity
}

snapshot_refuses_oversized_source() {
    make_source
    sqlite3 "$database" 'PRAGMA wal_checkpoint(TRUNCATE);
        INSERT INTO collections VALUES (zeroblob(64 * 1024 * 1024))' >/dev/null
    helper_fails snapshot_refuses_oversized_source source snapshot
    [[ -z $(ls -A "$TEST_R2") ]] || fail snapshot_refuses_oversized_source
}

snapshot_propagates_hash_failure() {
    make_source
    TEST_SHA256_FAIL=$database helper_fails snapshot_propagates_hash_failure source snapshot
    [[ -z $(ls -A "$TEST_R2") ]] || fail snapshot_propagates_hash_failure
}

test_configuration() {
    local classical source
    source=$(printf '0%.0s' {1..64})
    make_source
    age-keygen -pq=false -o "$workspace/classical" 2>/dev/null
    classical=$(age-keygen -y "$workspace/classical")
    HUB_BACKUP_RECIPIENT="$classical" helper_fails test_configuration configuration snapshot
    HUB_DATASET=other helper_fails test_configuration configuration snapshot
    HUB_R2_SECRET_ACCESS_KEY='' helper_fails test_configuration configuration snapshot
    HUB_R2_ACCOUNT=other helper_fails test_configuration configuration \
        verify "cutover/synthetic/20261215T120000Z-$source.sqlite.age" "$workspace/identity" "$source"
    if run_helper snapshot extra; then fail "accepted extra arguments"; fi
    if run_helper verify; then fail "accepted verify without arguments"; fi
    [[ -s $database-wal && -z $(ls -A "$TEST_R2") ]] || fail test_configuration
}

case "${1:-all}" in
    all)
        snapshot_round_trip
        snapshot_requires_offline_fence
        snapshot_refuses_unverified_source
        snapshot_refuses_other_databases
        snapshot_checks_integrity
        snapshot_refuses_oversized_source
        snapshot_propagates_hash_failure
        snapshot_refuses_unexpected_files
        snapshot_refuses_overwrite
        snapshot_verifies_readback
        verify_refuses_wrong_ciphertext
        verify_proves_source_parity
        test_configuration
        echo 'PASS SQLite cutover snapshot, readback and offline verification'
        ;;
    snapshot_requires_offline_fence|snapshot_refuses_unverified_source|snapshot_refuses_other_databases|\
    snapshot_checks_integrity|snapshot_refuses_oversized_source|snapshot_propagates_hash_failure|\
    snapshot_refuses_unexpected_files|snapshot_refuses_overwrite|snapshot_verifies_readback|\
    verify_refuses_wrong_ciphertext|verify_proves_source_parity|test_configuration)
        "$1"
        ;;
    *) fail "unknown test case" ;;
esac
