//! Synthetic prior-schema fixtures covering every upgrade path `2..=7 -> 8`.

use std::path::Path;

use newt_hub_protocol::{
    hub::storage::{
        Challenge, Collection, Cutover, Grant, ManifestEntry, Receipt, Record, Relay, Scope,
        Source, Storage, Transaction,
    },
    merkle::Root,
};
use newt_hub_server::sqlite::SqliteStorage;
use rusqlite::{Connection, params};

use crate::{BOOK, COLLECTION, KEY, ORIGIN, Scratch};

const APPLICATION_ID: i64 = 0x4e48_5542;
const CURRENT_VERSION: i64 = 8;

const DEVICE_GRANT_ID: [u8; 16] = [0x11; 16];
const PAIRING_GRANT_ID: [u8; 16] = [0x22; 16];
const DEVICE_ID: [u8; 16] = [0x33; 16];
const RETIRED_DEVICE_ID: [u8; 16] = [0x34; 16];
const PAIRING_ATTEMPT: [u8; 16] = [0x44; 16];
const RENDEZVOUS_ATTEMPT: [u8; 16] = [0x45; 16];
const RENDEZVOUS_CODE: u32 = 654_321;
const SERVICE_KEY: [u8; 65] = [0x55; 65];
const CHALLENGE_NONCE: [u8; 32] = [0x66; 32];
const WRAP_ISSUING: [u8; 32] = [0x77; 32];
const WRAP_RECIPIENT: [u8; 16] = [0x78; 16];
const INVITE_DIGEST: [u8; 32] = [0x88; 32];
const CUTOVER_INTENT: [u8; 32] = [0x91; 32];
const CUTOVER_CORE: [u8; 32] = [0x92; 32];
const CUTOVER_FENCE: [u8; 32] = [0x93; 32];
const PENDING_DESCRIPTOR: &[u8] = b"synthetic-pending-join-descriptor";
const PRIOR_JOIN_DESCRIPTOR: &[u8] = b"synthetic-prior-setup-join-descriptor";

// Exact historical schema DDL for versions 2 through 7.
const V2_DDL: &str = "
CREATE TABLE hub (origin TEXT NOT NULL) STRICT;
CREATE TABLE collections (
    id BLOB PRIMARY KEY, genesis BLOB NOT NULL, fenced INTEGER NOT NULL
) STRICT;
CREATE TABLE successors (
    collection BLOB NOT NULL, position INTEGER NOT NULL, bytes BLOB NOT NULL,
    PRIMARY KEY (collection, position)
) STRICT;
CREATE TABLE grants (
    id BLOB PRIMARY KEY, collection BLOB NOT NULL, service_key BLOB NOT NULL,
    scope BLOB NOT NULL, expires INTEGER
) STRICT;
CREATE TABLE challenges (
    grant_id BLOB PRIMARY KEY, nonce BLOB NOT NULL, expires INTEGER NOT NULL
) STRICT;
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

const V3_DDL: &str = "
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

const V4_DDL: &str = "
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

const V5_DDL: &str = "
CREATE TABLE setup_joins (
    collection BLOB NOT NULL, descriptor BLOB NOT NULL,
    PRIMARY KEY (collection, descriptor)
) STRICT;
";

const V6_DDL: &str = "
ALTER TABLE cutovers ADD COLUMN fence BLOB;
";

const V7_DDL: &str = "
CREATE TABLE pairing_rendezvous (
    collection BLOB PRIMARY KEY, attempt BLOB NOT NULL,
    code INTEGER NOT NULL UNIQUE CHECK (code BETWEEN 0 AND 999999),
    expires INTEGER NOT NULL, grant_id BLOB, descriptor BLOB,
    CHECK ((grant_id IS NULL) = (descriptor IS NULL))
) STRICT;
";

const PRIOR_STEPS: [(i64, &str); 6] = [
    (2, V2_DDL),
    (3, V3_DDL),
    (4, V4_DDL),
    (5, V5_DDL),
    (6, V6_DDL),
    (7, V7_DDL),
];

pub(crate) fn schema_entries(conn: &Connection) -> Vec<(String, String, Option<String>)> {
    let mut stmt = conn
        .prepare("SELECT type, name, sql FROM sqlite_schema ORDER BY type, name")
        .unwrap();
    stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

pub(crate) fn pragma_i64(conn: &Connection, name: &str) -> i64 {
    conn.pragma_query_value(None, name, |row| row.get(0))
        .unwrap()
}

pub(crate) fn seed_prior_database(path: &Path, version: i64) {
    assert!((2..CURRENT_VERSION).contains(&version), "v{version}");
    let conn = Connection::open(path).unwrap();
    for (step, ddl) in PRIOR_STEPS {
        if step <= version {
            conn.execute_batch(ddl).unwrap();
        }
    }
    conn.execute("INSERT INTO hub (origin) VALUES (?1)", [ORIGIN])
        .unwrap();

    // v2 rows: every core table and the receipts_by_collection index.
    conn.execute(
        "INSERT INTO collections (id, genesis, fenced) VALUES (?1, ?2, ?3)",
        params![COLLECTION, vec![0x1a_u8; 64], i64::from(version >= 4)],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO successors (collection, position, bytes) VALUES (?1, 0, ?2)",
        params![COLLECTION, vec![0x1b_u8; 32]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO grants (id, collection, service_key, scope, expires)
         VALUES (?1, ?2, ?3, ?4, NULL)",
        params![DEVICE_GRANT_ID, COLLECTION, SERVICE_KEY, DEVICE_ID],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO grants (id, collection, service_key, scope, expires)
         VALUES (?1, ?2, ?3, ?4, 900)",
        params![PAIRING_GRANT_ID, COLLECTION, SERVICE_KEY, PAIRING_ATTEMPT],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO challenges (grant_id, nonce, expires) VALUES (?1, ?2, 700)",
        params![DEVICE_GRANT_ID, CHALLENGE_NONCE],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO wraps (collection, issuing, recipient, bytes) VALUES (?1, ?2, ?3, ?4)",
        params![COLLECTION, WRAP_ISSUING, WRAP_RECIPIENT, vec![0x2a_u8; 24]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO relays (collection, attempt, expires) VALUES (?1, ?2, 800)",
        params![COLLECTION, PAIRING_ATTEMPT],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO relay_messages (collection, step, message) VALUES (?1, 0, ?2)",
        params![COLLECTION, vec![0x3a_u8; 16]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO records (collection, book, revision, digest, envelope)
         VALUES (?1, ?2, 3, ?3, ?4)",
        params![COLLECTION, BOOK, [0x4a_u8; 32], vec![0x4b_u8; 48]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO receipts
         (grant_id, operation, request, collection, epoch, outcome, identity, expires)
         VALUES (?1, ?2, ?3, ?4, 2, 1, ?5, 1200)",
        params![
            KEY.grant,
            i64::try_from(KEY.operation).unwrap(),
            KEY.request,
            COLLECTION,
            [0x5a_u8; 32],
        ],
    )
    .unwrap();

    if version >= 3 {
        conn.execute(
            "INSERT INTO setup_invite (slot, digest, collection, expires)
             VALUES (0, ?1, ?2, 1500)",
            params![INVITE_DIGEST, COLLECTION],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO pending_join (slot, collection, grant_id, expires, descriptor)
             VALUES (0, ?1, ?2, 1600, ?3)",
            params![COLLECTION, PAIRING_GRANT_ID, PENDING_DESCRIPTOR],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO setup_managed (collection) VALUES (?1)",
            [COLLECTION],
        )
        .unwrap();
    }

    if version >= 4 {
        if version >= 6 {
            conn.execute(
                "INSERT INTO cutovers (collection, intent, core, fence)
                 VALUES (?1, ?2, ?3, ?4)",
                params![COLLECTION, CUTOVER_INTENT, CUTOVER_CORE, CUTOVER_FENCE],
            )
            .unwrap();
        } else {
            conn.execute(
                "INSERT INTO cutovers (collection, intent, core) VALUES (?1, ?2, ?3)",
                params![COLLECTION, CUTOVER_INTENT, CUTOVER_CORE],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO retired_devices (collection, device) VALUES (?1, ?2)",
            params![COLLECTION, RETIRED_DEVICE_ID],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO staged_records (collection, book, revision, digest, envelope)
             VALUES (?1, ?2, 4, ?3, ?4)",
            params![COLLECTION, BOOK, [0x6a_u8; 32], vec![0x6b_u8; 56]],
        )
        .unwrap();
    }

    if version >= 5 {
        conn.execute(
            "INSERT INTO setup_joins (collection, descriptor) VALUES (?1, ?2), (?1, ?3)",
            params![COLLECTION, PENDING_DESCRIPTOR, PRIOR_JOIN_DESCRIPTOR],
        )
        .unwrap();
    }

    if version >= 7 {
        conn.execute(
            "INSERT INTO pairing_rendezvous
             (collection, attempt, code, expires, grant_id, descriptor)
             VALUES (?1, ?2, ?3, 1900, NULL, NULL)",
            params![COLLECTION, RENDEZVOUS_ATTEMPT, i64::from(RENDEZVOUS_CODE)],
        )
        .unwrap();
    }

    conn.pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    conn.pragma_update(None, "user_version", version).unwrap();
}

fn assert_metadata_and_schema(upgraded_path: &Path, fresh_path: &Path) {
    let fresh = Connection::open(fresh_path).unwrap();
    assert_eq!(pragma_i64(&fresh, "application_id"), APPLICATION_ID);
    assert_eq!(
        pragma_i64(&fresh, "user_version"),
        CURRENT_VERSION,
        "schema version changed: add a migration fixture test for the new prior version"
    );

    let upgraded = Connection::open(upgraded_path).unwrap();
    let integrity: String = upgraded
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    let journal_mode: String = upgraded
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(pragma_i64(&upgraded, "application_id"), APPLICATION_ID);
    assert_eq!(pragma_i64(&upgraded, "user_version"), CURRENT_VERSION);
    assert_eq!(integrity, "ok");
    assert!(journal_mode.eq_ignore_ascii_case("wal"), "{journal_mode}");

    let fresh_schema = schema_entries(&fresh);
    let upgraded_schema = schema_entries(&upgraded);
    assert_eq!(upgraded_schema, fresh_schema);
    assert!(
        upgraded_schema
            .iter()
            .any(|(kind, name, _)| kind == "index" && name == "receipts_by_collection"),
        "receipts_by_collection index missing after upgrade"
    );
}

fn assert_preserved_rows(store: &mut SqliteStorage, version: i64) {
    store
        .transaction(|tx| {
            assert_eq!(
                tx.collection(&COLLECTION)?,
                Some(Collection {
                    genesis: vec![0x1a; 64],
                    successors: vec![vec![0x1b; 32]],
                    fenced: version >= 4,
                })
            );
            assert_eq!(
                tx.grant(&DEVICE_GRANT_ID)?,
                Some(Grant {
                    collection: COLLECTION,
                    service_key: SERVICE_KEY,
                    scope: Scope::Device(DEVICE_ID),
                })
            );
            assert_eq!(
                tx.grant(&PAIRING_GRANT_ID)?,
                Some(Grant {
                    collection: COLLECTION,
                    service_key: SERVICE_KEY,
                    scope: Scope::Pairing {
                        attempt: PAIRING_ATTEMPT,
                        expires: 900,
                    },
                })
            );
            assert_eq!(
                tx.challenge(&DEVICE_GRANT_ID)?,
                Some(Challenge {
                    nonce: CHALLENGE_NONCE,
                    expires: 700,
                })
            );
            assert_eq!(
                tx.wrap(&COLLECTION, &WRAP_ISSUING, &WRAP_RECIPIENT)?,
                Some(vec![0x2a; 24])
            );
            assert_eq!(
                tx.relay(&COLLECTION)?,
                Some(Relay {
                    attempt: PAIRING_ATTEMPT,
                    expires: 800,
                    messages: vec![vec![0x3a; 16]],
                })
            );
            assert_eq!(
                tx.record(&COLLECTION, &BOOK)?,
                Some(Record {
                    revision: 3,
                    digest: [0x4a; 32],
                    envelope: vec![0x4b; 48],
                })
            );
            assert_eq!(
                tx.receipt(&KEY)?,
                Some(Receipt {
                    collection: COLLECTION,
                    epoch: 2,
                    outcome: 1,
                    identity: Some([0x5a; 32]),
                    expires: 1200,
                })
            );

            if version >= 3 {
                let invite = tx.invite()?.expect("v3+ invite must survive upgrade");
                assert_eq!(invite.digest, INVITE_DIGEST);
                assert_eq!(invite.collection, Some(COLLECTION));
                assert_eq!(invite.expires, 1500);

                let pending = tx
                    .pending_join()?
                    .expect("v3+ pending_join must survive upgrade");
                assert_eq!(pending.collection, COLLECTION);
                assert_eq!(pending.grant, PAIRING_GRANT_ID);
                assert_eq!(pending.expires, 1600);
                assert_eq!(pending.descriptor, PENDING_DESCRIPTOR);

                assert_eq!(tx.setup_collection()?, Some(COLLECTION));
                // v3/v4: proves the v5 backfill; v5+: proves preservation.
                assert!(tx.has_setup_join(&COLLECTION, PENDING_DESCRIPTOR)?);
                assert!(!tx.has_setup_join(&COLLECTION, b"unknown-descriptor")?);
            } else {
                assert!(tx.invite()?.is_none());
                assert!(tx.pending_join()?.is_none());
                assert_eq!(tx.setup_collection()?, Some(COLLECTION));
                assert!(!tx.has_setup_join(&COLLECTION, PENDING_DESCRIPTOR)?);
            }

            if version >= 4 {
                let expected_fence = if version >= 6 {
                    CUTOVER_FENCE
                } else {
                    // v6 migration backfills fence from intent on pre-v6 cutovers.
                    CUTOVER_INTENT
                };
                assert_eq!(
                    tx.cutover(&COLLECTION)?,
                    Some(Cutover {
                        intent: CUTOVER_INTENT,
                        core: CUTOVER_CORE,
                        fence: expected_fence,
                        inventory: None,
                    })
                );
                assert!(tx.retired(&COLLECTION, &RETIRED_DEVICE_ID)?);
                assert_eq!(
                    tx.staged_record(&COLLECTION, &BOOK)?,
                    Some(Record {
                        revision: 4,
                        digest: [0x6a; 32],
                        envelope: vec![0x6b; 56],
                    })
                );
            } else {
                assert_eq!(tx.cutover(&COLLECTION)?, None);
                assert!(!tx.retired(&COLLECTION, &RETIRED_DEVICE_ID)?);
                assert_eq!(tx.staged_record(&COLLECTION, &BOOK)?, None);
            }

            assert_eq!(
                tx.has_setup_join(&COLLECTION, PRIOR_JOIN_DESCRIPTOR)?,
                version >= 5
            );

            if version >= 7 {
                let rendezvous = tx
                    .rendezvous_by_code(RENDEZVOUS_CODE)?
                    .expect("v7 pairing_rendezvous must survive upgrade");
                assert_eq!(rendezvous.collection, COLLECTION);
                assert_eq!(rendezvous.attempt, RENDEZVOUS_ATTEMPT);
                assert_eq!(rendezvous.code, RENDEZVOUS_CODE);
                assert_eq!(rendezvous.expires, 1900);
                assert!(rendezvous.joiner.is_none());
            } else {
                assert!(tx.rendezvous_by_code(RENDEZVOUS_CODE)?.is_none());
            }
            Ok(())
        })
        .unwrap();
}

fn assert_upgrades_from(version: i64) {
    let dir = Scratch::new();
    let fresh_path = dir.0.join("fresh-v8.sqlite");
    drop(SqliteStorage::create(&fresh_path, ORIGIN).unwrap());

    let path = dir.0.join(format!("prior-v{version}.sqlite"));
    seed_prior_database(&path, version);

    {
        let before = Connection::open(&path).unwrap();
        assert_eq!(pragma_i64(&before, "application_id"), APPLICATION_ID);
        assert_eq!(pragma_i64(&before, "user_version"), version);
    }

    let mut upgraded = SqliteStorage::open(&path, ORIGIN).unwrap();
    assert_metadata_and_schema(&path, &fresh_path);
    assert_preserved_rows(&mut upgraded, version);

    // Exercise v8-only schema objects on the upgraded database.
    let second_collection = [0xcc; 32];
    let manifest_entry = ManifestEntry {
        source: Source {
            book: BOOK,
            revision: 3,
            digest: [0x4a; 32],
        },
        replacement: [0xdd; 32],
    };
    let v8_cutover = Cutover {
        intent: [0xe1; 32],
        core: [0xe2; 32],
        fence: [0xe3; 32],
        inventory: Some(Root {
            count: 1,
            hash: [0xe4; 32],
        }),
    };
    upgraded
        .transaction(|tx| {
            tx.save_manifest(COLLECTION, 1, vec![manifest_entry])?;
            let rows = tx.manifest(&COLLECTION, 1)?;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].source.book, manifest_entry.source.book);
            assert_eq!(rows[0].source.revision, manifest_entry.source.revision);
            assert_eq!(rows[0].source.digest, manifest_entry.source.digest);
            assert_eq!(rows[0].replacement, manifest_entry.replacement);
            tx.save_cutover(second_collection, Some(v8_cutover))?;
            assert_eq!(tx.cutover(&second_collection)?, Some(v8_cutover));
            Ok(())
        })
        .unwrap();
    drop(upgraded);

    // Non-migrating open accepts the upgraded database at exact current version.
    let (mut reopened, origin) = SqliteStorage::open_existing(&path).unwrap();
    assert_eq!(origin, ORIGIN);
    assert_preserved_rows(&mut reopened, version);
    drop(reopened);

    // Reopening via the migrating path is idempotent, and backfilled setup_joins can be cleared.
    let mut idempotent = SqliteStorage::open(&path, ORIGIN).unwrap();
    assert_metadata_and_schema(&path, &fresh_path);
    assert_preserved_rows(&mut idempotent, version);
    if version >= 3 {
        idempotent
            .transaction(|tx| {
                tx.clear_setup_join(&COLLECTION, PENDING_DESCRIPTOR)?;
                assert!(!tx.has_setup_join(&COLLECTION, PENDING_DESCRIPTOR)?);
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn migrates_v2_to_current() {
    assert_upgrades_from(2);
}

#[test]
fn migrates_v3_to_current() {
    assert_upgrades_from(3);
}

#[test]
fn migrates_v4_to_current() {
    assert_upgrades_from(4);
}

#[test]
fn migrates_v5_to_current() {
    assert_upgrades_from(5);
}

#[test]
fn migrates_v6_to_current() {
    assert_upgrades_from(6);
}

#[test]
fn migrates_v7_to_current() {
    assert_upgrades_from(7);
}
