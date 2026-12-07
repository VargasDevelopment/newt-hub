use rusqlite::Connection;

const SCHEMA: &str = "
-- The one origin every stored grant, challenge and receipt belongs to.
CREATE TABLE hub (origin TEXT NOT NULL) STRICT;
CREATE TABLE collections (
    id BLOB PRIMARY KEY, genesis BLOB NOT NULL, fenced INTEGER NOT NULL
) STRICT;
CREATE TABLE successors (
    collection BLOB NOT NULL, position INTEGER NOT NULL, bytes BLOB NOT NULL,
    PRIMARY KEY (collection, position)
) STRICT;
-- A pairing grant has an expiry; a device grant has none.
CREATE TABLE grants (
    id BLOB PRIMARY KEY, collection BLOB NOT NULL, service_key BLOB NOT NULL,
    scope BLOB NOT NULL, expires INTEGER
) STRICT;
CREATE TABLE challenges (
    grant_id BLOB PRIMARY KEY, nonce BLOB NOT NULL, expires INTEGER NOT NULL
) STRICT;
-- Each wrap is kept under the successor head that issued it, until a later
-- head stops carrying it.
CREATE TABLE wraps (
    collection BLOB NOT NULL, issuing BLOB NOT NULL, recipient BLOB NOT NULL,
    bytes BLOB NOT NULL,
    PRIMARY KEY (collection, issuing, recipient)
) STRICT;
CREATE TABLE relays (
    collection BLOB PRIMARY KEY, attempt BLOB NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE TABLE relay_messages (
    collection BLOB NOT NULL, step INTEGER NOT NULL, message BLOB NOT NULL,
    PRIMARY KEY (collection, step)
) STRICT;
CREATE TABLE records (
    collection BLOB NOT NULL, book BLOB NOT NULL, revision INTEGER NOT NULL,
    digest BLOB NOT NULL, envelope BLOB NOT NULL,
    PRIMARY KEY (collection, book)
) STRICT;
CREATE TABLE receipts (
    grant_id BLOB NOT NULL, operation INTEGER NOT NULL, request BLOB NOT NULL,
    collection BLOB NOT NULL, epoch INTEGER NOT NULL, outcome INTEGER NOT NULL,
    identity BLOB, expires INTEGER NOT NULL,
    PRIMARY KEY (grant_id, operation, request)
) STRICT;
CREATE INDEX receipts_by_collection ON receipts (collection, expires);
";

const SETUP_SCHEMA: &str = "
CREATE TABLE setup_invite (
    slot INTEGER PRIMARY KEY CHECK (slot = 0), digest BLOB NOT NULL,
    collection BLOB, expires INTEGER NOT NULL
) STRICT;
CREATE TABLE pending_join (
    slot INTEGER PRIMARY KEY CHECK (slot = 0), collection BLOB NOT NULL,
    grant_id BLOB NOT NULL, expires INTEGER NOT NULL, descriptor BLOB NOT NULL
) STRICT;
CREATE TABLE setup_managed (
    collection BLOB PRIMARY KEY
) STRICT;
";

const CUTOVER_SCHEMA: &str = "
CREATE TABLE cutovers (
    collection BLOB PRIMARY KEY, intent BLOB NOT NULL, core BLOB NOT NULL
) STRICT;
CREATE TABLE retired_devices (
    collection BLOB NOT NULL, device BLOB NOT NULL, PRIMARY KEY (collection, device)
) STRICT;
CREATE TABLE staged_records (
    collection BLOB NOT NULL, book BLOB NOT NULL, revision INTEGER NOT NULL,
    digest BLOB NOT NULL, envelope BLOB NOT NULL, PRIMARY KEY (collection, book)
) STRICT;
";

const SETUP_JOIN_HISTORY_SCHEMA: &str = "
CREATE TABLE setup_joins (
    collection BLOB NOT NULL, descriptor BLOB NOT NULL,
    PRIMARY KEY (collection, descriptor)
) STRICT;
INSERT OR IGNORE INTO setup_joins (collection, descriptor)
SELECT collection, descriptor FROM pending_join;
";

// Older fences have no saved begin challenge. Their intent digest lets an
// authority abandon them after migration.
const FENCE_SCHEMA: &str = "
ALTER TABLE cutovers ADD COLUMN fence BLOB;
UPDATE cutovers SET fence = intent;
";

const RENDEZVOUS_SCHEMA: &str = "
CREATE TABLE pairing_rendezvous (
    collection BLOB PRIMARY KEY, attempt BLOB NOT NULL,
    code INTEGER NOT NULL UNIQUE CHECK (code BETWEEN 0 AND 999999),
    expires INTEGER NOT NULL, grant_id BLOB, descriptor BLOB,
    CHECK ((grant_id IS NULL) = (descriptor IS NULL))
) STRICT;
";

const MERKLE_SCHEMA: &str = "
ALTER TABLE cutovers ADD COLUMN inventory_root BLOB;
ALTER TABLE cutovers ADD COLUMN source_count INTEGER
    CHECK ((inventory_root IS NULL) = (source_count IS NULL));
CREATE TABLE manifest_versions (
    collection BLOB NOT NULL, version INTEGER NOT NULL,
    PRIMARY KEY (collection, version)
) STRICT;
CREATE TABLE manifest_rows (
    collection BLOB NOT NULL, version INTEGER NOT NULL, idx INTEGER NOT NULL,
    book BLOB NOT NULL, source_rev INTEGER NOT NULL, source_digest BLOB NOT NULL,
    replacement_digest BLOB NOT NULL,
    PRIMARY KEY (collection, version, idx),
    UNIQUE (collection, version, book)
) STRICT;
";

const MIGRATIONS: [(i64, &str); 7] = [
    (2, SCHEMA),
    (3, SETUP_SCHEMA),
    (4, CUTOVER_SCHEMA),
    (5, SETUP_JOIN_HISTORY_SCHEMA),
    (6, FENCE_SCHEMA),
    (7, RENDEZVOUS_SCHEMA),
    (8, MERKLE_SCHEMA),
];

pub(super) const VERSION: i64 = MIGRATIONS[MIGRATIONS.len() - 1].0;

pub(super) fn migrate(connection: &Connection, from: i64, to: i64) -> rusqlite::Result<()> {
    for (version, sql) in MIGRATIONS {
        if from < version && version <= to {
            connection.execute_batch(sql)?;
        }
    }
    Ok(())
}
