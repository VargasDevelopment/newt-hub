//! Offline rollback preserves every table and row understood by v6.

mod support;

use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    process::{Command, Output},
};

use newt_hub_server::sqlite::SqliteStorage;
use rusqlite::{Connection, config::DbConfig, types::Value};
use support::Scratch;

const ORIGIN: &str = "https://hub.example.com";

fn hub(path: &Path) {
    drop(SqliteStorage::create(path, ORIGIN).unwrap());
}

fn downgrade(path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_newt-hub"))
        .arg("downgrade-v6")
        .arg(path)
        .output()
        .unwrap()
}

fn refused(path: &Path, reason: &str) {
    let before = fs::read(path).unwrap();
    let output = downgrade(path);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(reason),
        "{output:?}"
    );
    assert_eq!(fs::read(path).unwrap(), before);
}

fn rows(db: &Connection) -> BTreeMap<String, Vec<Vec<Value>>> {
    let mut tables = db
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table'")
        .unwrap();
    tables
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|name| {
            let name = name.unwrap();
            let mut statement = db
                .prepare(&format!("SELECT * FROM {name} ORDER BY rowid"))
                .unwrap();
            let columns = statement.column_count();
            let data = statement
                .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            (name, data)
        })
        .collect()
}

#[test]
fn preserves_every_v6_table_and_row() {
    let dir = Scratch::new();
    let path = dir.0.join("hub.sqlite");
    hub(&path);
    let db = Connection::open(&path).unwrap();
    let genesis = support::fixture("genesis");
    let first_add = support::fixture("first-add");
    let collection = newt_hub_protocol::crypto::sha256(&genesis);
    let r1 = newt_hub_protocol::roster::VerifiedRoster::genesis(
        newt_hub_protocol::roster::P256::HOST,
        &collection,
        &genesis,
    )
    .unwrap()
    .advance(&first_add)
    .unwrap();
    let ordinary_id = [2u8; 16];
    let mut core_buf = [0u8; 2048];
    let removal_core =
        newt_hub_protocol::crypto::sha256(r1.remove_core(&ordinary_id, &mut core_buf).unwrap());
    let mut commitment_step4 = vec![0x58u8, 0x20u8];
    commitment_step4.extend([0x33u8; 32]);

    db.execute_batch("
        INSERT INTO collections VALUES (x'aa', x'bb', 0);
        INSERT INTO grants VALUES (x'01', x'aa', x'cc', x'11', NULL), (x'02', x'aa', x'dd', x'22', 600);
        INSERT INTO successors VALUES (x'aa', 1, x'bb');
        INSERT INTO challenges VALUES (x'01', x'22', 600);
        INSERT INTO wraps VALUES (x'aa', x'33', x'44', x'55');
        INSERT INTO relays VALUES (x'aa', x'22', 600);
        INSERT INTO relay_messages VALUES (x'aa', 0, x'33');
        INSERT INTO receipts VALUES (x'01', 1, x'22', x'aa', 0, 1, NULL, 600);
        INSERT INTO setup_invite VALUES (0, x'aa', NULL, 600);
        INSERT INTO pending_join VALUES (0, x'aa', x'02', 600, x'ee');
        INSERT INTO setup_managed VALUES (x'aa');
        INSERT INTO cutovers (collection, intent, core, fence) VALUES (x'aa', x'22', x'33', x'44');
        INSERT INTO retired_devices VALUES (x'aa', x'44');
        INSERT INTO staged_records VALUES (x'aa', x'33', 1, x'44', x'55');
        INSERT INTO setup_joins VALUES (x'aa', x'ee');
        INSERT INTO records VALUES (x'aa', x'33', 1, x'44', x'55');
        INSERT INTO pairing_rendezvous VALUES (x'aa', x'22', 123456, 600, x'02', x'ff');
    ").unwrap();
    db.execute(
        "UPDATE collections SET id = ?1, genesis = ?2",
        rusqlite::params![collection.as_slice(), &genesis],
    )
    .unwrap();
    db.execute(
        "UPDATE successors SET collection = ?1, bytes = ?2",
        rusqlite::params![collection.as_slice(), &first_add],
    )
    .unwrap();
    db.execute("UPDATE wraps SET bytes = ?1", [support::vector("Wrap")])
        .unwrap();
    db.execute(
        "UPDATE relay_messages SET collection = ?1, message = ?2 WHERE step = 0",
        rusqlite::params![collection.as_slice(), support::vector("PairingHello")],
    )
    .unwrap();
    db.execute(
        "INSERT INTO relay_messages VALUES (?1, 2, ?2), (?1, 3, ?3)",
        rusqlite::params![
            collection.as_slice(),
            support::vector("PairStart"),
            &commitment_step4,
        ],
    )
    .unwrap();
    db.execute(
        "UPDATE cutovers SET collection = ?1, core = ?2",
        rusqlite::params![collection.as_slice(), removal_core.as_slice()],
    )
    .unwrap();
    db.execute(
        "UPDATE pending_join SET descriptor = ?1",
        [support::vector("Device")],
    )
    .unwrap();
    db.execute(
        "UPDATE setup_joins SET descriptor = ?1",
        [support::vector("Device")],
    )
    .unwrap();
    let mut expected = rows(&db);
    assert_eq!(expected.remove("pairing_rendezvous").unwrap().len(), 1);
    assert!(expected.remove("manifest_rows").unwrap().is_empty());
    for row in expected.get_mut("cutovers").unwrap() {
        row.truncate(4);
    }
    assert_eq!(expected.len(), 17);
    assert!(expected.values().all(|rows| !rows.is_empty()));
    drop(db);

    let output = downgrade(&path);
    assert!(output.status.success(), "{output:?}");
    let db = Connection::open(&path).unwrap();
    assert_eq!(rows(&db), expected);
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        6
    );
    assert_eq!(
        db.pragma_query_value(None, "integrity_check", |row| row.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
}

#[test]
fn refuses_state_that_v6_cannot_preserve() {
    let dir = Scratch::new();
    for (name, sql, reason) in [
        (
            "pairing",
            "INSERT INTO pairing_rendezvous VALUES (x'aa', x'bb', 123456, unixepoch()+600, NULL, NULL)",
            "active file-free pairing",
        ),
        (
            "fence",
            "INSERT INTO cutovers VALUES (x'aa', x'bb', x'cc', x'dd', x'ee', 1)",
            "Merkle cutover state",
        ),
        (
            "unreadable-roster",
            "INSERT INTO successors VALUES (x'aa', 1, x'ff')",
            "invalid stored roster successor",
        ),
    ] {
        let path = dir.0.join(format!("{name}.sqlite"));
        hub(&path);
        let db = Connection::open(&path).unwrap();
        db.execute_batch(sql).unwrap();
        drop(db);
        refused(&path, reason);
    }
}

#[test]
fn refuses_collection_above_the_v6_record_limit() {
    let dir = Scratch::new();
    let path = dir.0.join("oversized.sqlite");
    hub(&path);
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "WITH RECURSIVE seq(n) AS (
             VALUES(1) UNION ALL SELECT n + 1 FROM seq WHERE n < 201
         )
         INSERT INTO records SELECT x'aa', CAST(n AS BLOB), 1, x'cc', x'dd' FROM seq;",
    )
    .unwrap();
    drop(db);
    refused(&path, "v6 inline cutover limit");
    let db = Connection::open(&path).unwrap();
    db.execute("DELETE FROM records WHERE book = CAST(201 AS BLOB)", [])
        .unwrap();
    drop(db);
    assert!(downgrade(&path).status.success());
}

#[test]
fn refuses_non_unified_versions_even_with_unified_schema() {
    let dir = Scratch::new();
    for version in [5, 6, 7, 9] {
        let path = dir.0.join(format!("v{version}.sqlite"));
        hub(&path);
        let db = Connection::open(&path).unwrap();
        db.pragma_update(None, "user_version", version).unwrap();
        drop(db);
        refused(
            &path,
            &format!("expected schema version 8, found {version}"),
        );
    }

    let path = dir.0.join("v6.sqlite");
    let db = Connection::open(&path).unwrap();
    db.execute_batch("DROP TABLE pairing_rendezvous").unwrap();
    drop(db);
    refused(&path, "expected schema version 8, found 6");
}

#[test]
fn refuses_missing_empty_and_foreign_files() {
    let dir = Scratch::new();
    let path = dir.0.join("db.sqlite");
    assert_eq!(downgrade(&path).status.code(), Some(1));
    assert!(!path.exists());
    drop(Connection::open(&path).unwrap());
    refused(&path, "not a Newt Hub database");
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE unrelated (id INTEGER); PRAGMA user_version = 7;")
        .unwrap();
    drop(db);
    refused(&path, "not a Newt Hub database");
}

#[test]
fn refuses_schema_drift() {
    let dir = Scratch::new();
    for (i, ddl) in [
        "ALTER TABLE pairing_rendezvous ADD COLUMN extra TEXT;",
        "CREATE TABLE unexpected (id INTEGER);",
        "CREATE INDEX extra ON pairing_rendezvous (expires);",
        "ALTER TABLE records ADD COLUMN extra TEXT;",
    ]
    .into_iter()
    .enumerate()
    {
        let path = dir.0.join(format!("drift-{i}.sqlite"));
        hub(&path);
        let db = Connection::open(&path).unwrap();
        db.execute_batch(ddl).unwrap();
        drop(db);
        refused(&path, "unexpected schema");
    }
}

#[test]
fn refuses_failed_integrity_check() {
    let dir = Scratch::new();
    let path = dir.0.join("hub.sqlite");
    hub(&path);
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "
        PRAGMA ignore_check_constraints = ON;
        INSERT INTO pairing_rendezvous VALUES (x'aa', x'bb', 1000000, 600, NULL, NULL);
    ",
    )
    .unwrap();
    drop(db);
    refused(&path, "SQLite integrity_check failed");
}

#[test]
fn refuses_wal_reader_and_leaves_wal_unchanged() {
    let dir = Scratch::new();
    let path = dir.0.join("hub.sqlite");
    hub(&path);
    let before = fs::read(&path).unwrap();
    let db = Connection::open(&path).unwrap();
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .unwrap();
    db.execute_batch("INSERT INTO collections VALUES (x'aa', x'bb', 0); BEGIN;")
        .unwrap();
    assert_eq!(
        db.query_one("SELECT count(*) FROM collections", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    let wal_path = dir.0.join("hub.sqlite-wal");
    let wal = fs::read(&wal_path).unwrap();
    let output = downgrade(&path);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("locked"),
        "{output:?}"
    );
    drop(db);
    assert_eq!(fs::read(path).unwrap(), before);
    assert_eq!(fs::read(wal_path).unwrap(), wal);
}

#[test]
#[ignore = "child process of refuses_hot_rollback_journal_without_replaying_it"]
fn spill_rollback_journal() {
    let path = std::env::var_os("NEWT_DOWNGRADE_JOURNAL_TEST_DB").unwrap();
    let db = Connection::open(path).unwrap();
    db.execute_batch(
        "PRAGMA cache_size = 10; BEGIN IMMEDIATE; UPDATE payload SET bytes = zeroblob(5000);",
    )
    .unwrap();
    // Simulate power loss after SQLite has spilled pages but before commit.
    std::process::exit(0);
}

#[test]
fn refuses_hot_rollback_journal_without_replaying_it() {
    let dir = Scratch::new();
    let path = dir.0.join("foreign.sqlite");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "
        CREATE TABLE payload (bytes BLOB);
        WITH RECURSIVE numbers(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM numbers WHERE n < 100)
        INSERT INTO payload SELECT randomblob(5000) FROM numbers;
    ",
    )
    .unwrap();
    drop(db);
    let clean = fs::read(&path).unwrap();

    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "spill_rollback_journal"])
        .env("NEWT_DOWNGRADE_JOURNAL_TEST_DB", &path)
        .output()
        .unwrap();
    assert!(child.status.success(), "{child:?}");
    assert_ne!(fs::read(&path).unwrap(), clean);
    let journal = dir.0.join("foreign.sqlite-journal");
    let journal_bytes = fs::read(&journal).unwrap();
    refused(&path, "rollback journal present");
    assert_eq!(fs::read(journal).unwrap(), journal_bytes);
}

#[test]
fn refuses_suite2_genesis_successor_and_wrap_without_modifying_database() {
    use newt_hub_protocol::{
        Encoder,
        crypto::{NetworkEntropy, TryCryptoRng, TryRng, sha256, wrap_public, xwing},
        roster::{
            MAX_ROTATION_WRAP_V2, P256, UpgradePlan, VerifiedRoster, encode_device, encode_genesis,
            signed_successor,
        },
        verify::p256_point,
        wire::{Codec, Form, Suite, V1Bounds},
    };
    use p256::{
        SecretKey,
        ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner},
        elliptic_curve::sec1::ToSec1Point,
    };

    struct DetRng(u64);
    impl TryRng for DetRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            self.0 += 1;
            Ok(self.0 as u32)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.0 += 1;
            Ok(self.0)
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(32) {
                self.0 += 1;
                let h = sha256(&self.0.to_le_bytes());
                chunk.copy_from_slice(&h[..chunk.len()]);
            }
            Ok(())
        }
    }
    impl TryCryptoRng for DetRng {}

    let codec = Codec::new(&V1Bounds, p256_point);
    let sign_secret = sha256(b"downgrade-s2-sign");
    let serv_secret = sha256(b"downgrade-s2-serv");
    let x25519_secret = sha256(b"downgrade-s2-x25519");
    let xwing_seed = sha256(b"downgrade-s2-xwing");
    let sign_key = SigningKey::from_slice(&sign_secret).unwrap();
    let sign_pub: [u8; 65] = SecretKey::from_slice(&sign_secret)
        .unwrap()
        .public_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    let serv_pub: [u8; 65] = SecretKey::from_slice(&serv_secret)
        .unwrap()
        .public_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    let x25519_pub = wrap_public(&x25519_secret);
    let mut scratch = vec![0u8; 20_480];
    let xwing_pub = xwing::public_key(&xwing_seed, &mut scratch).unwrap();
    let dev_id = [0x41u8; 16];

    let mut dev_v1_buf = [0u8; 512];
    let dev_v1 = encode_device(
        &codec,
        &dev_id,
        1,
        &sign_pub,
        &serv_pub,
        &x25519_pub,
        &mut dev_v1_buf,
    )
    .unwrap()
    .to_vec();
    let mut g1_buf = [0u8; 512];
    let genesis_v1 = encode_genesis(&codec, Suite::V1, Suite::V1, &dev_v1, &mut g1_buf)
        .unwrap()
        .to_vec();

    let mut dev_v2_buf = vec![0u8; 2048];
    let dev_v2 = encode_device(
        &codec,
        &dev_id,
        1,
        &sign_pub,
        &serv_pub,
        &xwing_pub,
        &mut dev_v2_buf,
    )
    .unwrap()
    .to_vec();
    let mut g2_buf = vec![0u8; 2048];
    let genesis_v2 = encode_genesis(&codec, Suite::V2, Suite::V2, &dev_v2, &mut g2_buf)
        .unwrap()
        .to_vec();

    // Build a real kind = 8 Suite 1 -> Suite 2 upgrade successor + Suite 2 wrap!
    let r0 = VerifiedRoster::genesis(P256::HOST, &sha256(&genesis_v1), &genesis_v1).unwrap();
    let mut empty_m = [0u8; 8];
    {
        let mut enc = Encoder::new(&mut empty_m);
        enc.array(2).unwrap();
        enc.uint(Form::RotationManifest as u64).unwrap();
        enc.array(0).unwrap();
    }
    let manifest = &empty_m[..4];
    let plan = UpgradePlan {
        new_suite: Suite::V2,
        new_min_suite: Suite::V2,
        devices: &[(&dev_id, &xwing_pub)],
        recovery: None,
    };
    let mut up_body = vec![0u8; 8192];
    let mut up_wraps = vec![[0u8; MAX_ROTATION_WRAP_V2]; 2];
    let mut rng = NetworkEntropy::from_ready_source(DetRng(1));
    let up = r0
        .upgrade_suite(
            &plan,
            manifest,
            &mut rng,
            (&[0x11; 32], &[0x22; 32]),
            &mut scratch,
            (&mut up_body, &mut up_wraps),
        )
        .unwrap();
    let sig: Signature = sign_key.sign_prehash(&sha256(up.body)).unwrap();
    let sig_bytes: [u8; 64] = sig.normalize_s().to_bytes().as_slice().try_into().unwrap();
    let mut succ_buf = vec![0u8; up.body.len() + 80];
    let k8_successor = signed_successor(up.body, &sig_bytes, &mut succ_buf)
        .unwrap()
        .to_vec();
    let s2_wrap = up.issued().next().unwrap().to_vec();

    let dir = Scratch::new();

    // Case 1: Suite 2 genesis alone (0 successors, 0 wraps)
    let p_gen = dir.0.join("s2-genesis.sqlite");
    hub(&p_gen);
    let db = Connection::open(&p_gen).unwrap();
    db.execute(
        "INSERT INTO collections VALUES (?1, ?2, 0)",
        rusqlite::params![sha256(&genesis_v2).as_slice(), &genesis_v2],
    )
    .unwrap();
    drop(db);
    refused(&p_gen, "Suite 2 or higher genesis");

    // Case 2: Suite 1 genesis + kind = 8 Suite 2 successor (0 wraps)
    let p_succ = dir.0.join("s2-successor.sqlite");
    hub(&p_succ);
    let db = Connection::open(&p_succ).unwrap();
    let c1 = sha256(&genesis_v1);
    db.execute(
        "INSERT INTO collections VALUES (?1, ?2, 0)",
        rusqlite::params![c1.as_slice(), &genesis_v1],
    )
    .unwrap();
    db.execute(
        "INSERT INTO successors VALUES (?1, 0, ?2)",
        rusqlite::params![c1.as_slice(), &k8_successor],
    )
    .unwrap();
    drop(db);
    refused(&p_succ, "Suite 2 or higher successor");

    // Case 3: Suite 1 genesis + Suite 1 successor + Suite 2 wrap
    let p_wrap = dir.0.join("s2-wrap.sqlite");
    hub(&p_wrap);
    let db = Connection::open(&p_wrap).unwrap();
    db.execute(
        "INSERT INTO collections VALUES (?1, ?2, 0)",
        rusqlite::params![c1.as_slice(), &genesis_v1],
    )
    .unwrap();
    db.execute(
        "INSERT INTO wraps VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![c1.as_slice(), c1.as_slice(), dev_id.as_slice(), &s2_wrap],
    )
    .unwrap();
    drop(db);
    refused(&p_wrap, "Suite 2 or higher wrap");

    // Case 4: Suite 2 relay message > 2048 B
    let p_relay = dir.0.join("s2-relay.sqlite");
    hub(&p_relay);
    let db = Connection::open(&p_relay).unwrap();
    db.execute(
        "INSERT INTO relay_messages VALUES (?1, 10, ?2)",
        rusqlite::params![c1.as_slice(), vec![0xAAu8; 4096]],
    )
    .unwrap();
    drop(db);
    refused(&p_relay, "Suite 2 relay message");

    // Case 5: Suite 2 join descriptor in setup_joins
    let p_join = dir.0.join("s2-join.sqlite");
    hub(&p_join);
    let db = Connection::open(&p_join).unwrap();
    db.execute(
        "INSERT INTO setup_joins VALUES (?1, ?2)",
        rusqlite::params![c1.as_slice(), &dev_v2],
    )
    .unwrap();
    drop(db);
    refused(&p_join, "Suite 2 or higher join descriptor");

    // Case 6: corrupt / unknown-suite join descriptor in pending_join fails closed
    let p_bad_join = dir.0.join("bad-join.sqlite");
    hub(&p_bad_join);
    let db = Connection::open(&p_bad_join).unwrap();
    db.execute(
        "INSERT INTO pending_join VALUES (0, ?1, x'02', 600, x'deadbeef')",
        rusqlite::params![c1.as_slice()],
    )
    .unwrap();
    drop(db);
    refused(&p_bad_join, "invalid or unsupported stored join descriptor");

    // Case 7: agile 17-element PairStart written through SqliteStorage::save_relay
    // (protocol step 3 -> 0-indexed DB step = 2, <= 2048 B) fails closed!
    let p_agile = dir.0.join("agile-relay.sqlite");
    hub(&p_agile);
    {
        use newt_hub_protocol::hub::storage::{Relay, Storage, Transaction};
        let mut store = SqliteStorage::open(&p_agile, ORIGIN).unwrap();
        let mut fake_agile = vec![0x91]; // 17-element CBOR array header
        fake_agile.extend(std::iter::repeat_n(0x00u8, 17));
        store
            .transaction(|tx| {
                tx.save_relay(
                    c1,
                    Relay {
                        attempt: [0x11; 16],
                        expires: 600,
                        messages: vec![
                            support::vector("PairingHello"),
                            support::vector("PairingHello"),
                            fake_agile,
                        ],
                    },
                )
            })
            .unwrap();
    }
    refused(&p_agile, "agile or Suite 2 PairStart relay");

    // Case 8: Suite 2 PairingHello (~1,412 B <= 2048 B) written via save_relay
    // (protocol step 1 -> 0-indexed DB step = 0) fails closed!
    let p_hello = dir.0.join("s2-hello-relay.sqlite");
    hub(&p_hello);
    {
        use newt_hub_protocol::device::pairing::{Peer, Role};
        use newt_hub_protocol::hub::storage::{Relay, Storage, Transaction};
        let peer = Peer {
            challenge: &[0x44; 32],
            descriptor: &dev_v2,
        };
        let mut hbuf = vec![0u8; 2048];
        let hello_v2 = peer
            .write_hello(Role::Inviter, &codec, &mut hbuf)
            .unwrap()
            .to_vec();
        assert!(
            hello_v2.len() <= 2048,
            "Suite 2 PairingHello fits <= 2048 B"
        );
        let mut store = SqliteStorage::open(&p_hello, ORIGIN).unwrap();
        store
            .transaction(|tx| {
                tx.save_relay(
                    c1,
                    Relay {
                        attempt: [0x22; 16],
                        expires: 600,
                        messages: vec![hello_v2],
                    },
                )
            })
            .unwrap();
    }
    refused(&p_hello, "Suite 2 PairingHello relay");

    // Case 9: agile / invalid Evidence (<= 2048 B) at protocol step 11 (DB step = 10) fails closed!
    let p_ev = dir.0.join("agile-evidence-relay.sqlite");
    hub(&p_ev);
    {
        use newt_hub_protocol::hub::storage::{Relay, Storage, Transaction};
        let mut msgs: Vec<Vec<u8>> = vec![
            support::vector("PairingHello"),
            support::vector("PairingHello"),
            support::vector("PairStart"),
        ];
        // Protocol steps 4..=10 (DB steps 3..=9)
        let mut b32 = vec![0x58u8, 0x20u8];
        b32.extend([0x55u8; 32]);
        for _ in 3..10 {
            msgs.push(b32.clone());
        }
        // Protocol step 11 (DB step 10): agile/non-v6 Evidence <= 2048 B
        msgs.push(vec![0x82, 0x00, 0x00]);
        let mut store = SqliteStorage::open(&p_ev, ORIGIN).unwrap();
        store
            .transaction(|tx| {
                tx.save_relay(
                    c1,
                    Relay {
                        attempt: [0x33; 16],
                        expires: 600,
                        messages: msgs,
                    },
                )
            })
            .unwrap();
    }
    refused(&p_ev, "agile or Suite 2 Evidence relay");

    // Case 10: pending inline kind = 8 upgrade cutover on a Suite 1 collection
    // (inventory_root IS NULL, core does not match any Suite 1 single-device removal) fails closed!
    let p_k8_cutover = dir.0.join("pending-k8-cutover.sqlite");
    hub(&p_k8_cutover);
    let db = Connection::open(&p_k8_cutover).unwrap();
    db.execute(
        "INSERT INTO collections VALUES (?1, ?2, 1)",
        rusqlite::params![c1.as_slice(), &genesis_v1],
    )
    .unwrap();
    db.execute(
        "INSERT INTO cutovers (collection, intent, core, fence) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![
            c1.as_slice(),
            [0x11u8; 32].as_slice(),
            [0x99u8; 32].as_slice(),
            [0x22u8; 32].as_slice(),
        ],
    )
    .unwrap();
    drop(db);
    refused(
        &p_k8_cutover,
        "non-removal or Suite 2 pending cutover prevents downgrade",
    );

    // Control: pure Suite 1 genesis + Suite 1 successor + Suite 1 wrap + legacy
    // 15-element pairing through protocol step 4 (DB step 3 commitment!) succeeds!
    let p_v1 = dir.0.join("pure-v1.sqlite");
    hub(&p_v1);
    let db = Connection::open(&p_v1).unwrap();
    db.execute(
        "INSERT INTO collections VALUES (?1, ?2, 0)",
        rusqlite::params![c1.as_slice(), &genesis_v1],
    )
    .unwrap();
    db.execute(
        "INSERT INTO successors VALUES (?1, 0, ?2)",
        rusqlite::params![c1.as_slice(), support::fixture("first-add")],
    )
    .unwrap();
    db.execute(
        "INSERT INTO wraps VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![
            c1.as_slice(),
            c1.as_slice(),
            dev_id.as_slice(),
            support::vector("Wrap"),
        ],
    )
    .unwrap();
    drop(db);
    {
        use newt_hub_protocol::hub::storage::{Relay, Storage, Transaction};
        let mut commitment = vec![0x58u8, 0x20u8];
        commitment.extend([0x77u8; 32]);
        let mut store = SqliteStorage::open(&p_v1, ORIGIN).unwrap();
        store
            .transaction(|tx| {
                tx.save_relay(
                    c1,
                    Relay {
                        attempt: [0x44; 16],
                        expires: 600,
                        messages: vec![
                            support::vector("PairingHello"),
                            support::vector("PairingHello"),
                            support::vector("PairStart"),
                            commitment,
                        ],
                    },
                )
            })
            .unwrap();
    }
    assert!(downgrade(&p_v1).status.success());
}
