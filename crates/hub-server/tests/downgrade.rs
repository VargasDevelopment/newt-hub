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

fn hub(path: &Path) {
    drop(SqliteStorage::create(path, "https://hub.example.com").unwrap());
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
    db.execute_batch("
        INSERT INTO collections VALUES (x'aa', x'bb', 0);
        INSERT INTO grants VALUES (x'01', x'aa', x'cc', x'11', NULL), (x'02', x'aa', x'dd', x'22', 600);
        INSERT INTO successors VALUES (x'aa', 1, x'bb');
        INSERT INTO challenges VALUES (x'01', x'22', 600);
        INSERT INTO wraps VALUES (x'aa', x'33', x'44', x'55');
        INSERT INTO relays VALUES (x'aa', x'22', 600);
        INSERT INTO relay_messages VALUES (x'aa', 1, x'33');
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
        "UPDATE successors SET bytes = ?1",
        [support::fixture("first-add")],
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
