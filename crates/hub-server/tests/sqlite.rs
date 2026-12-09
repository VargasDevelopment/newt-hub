//! SQLite storage: crash atomicity and agreement with the reference store.

mod support;

use std::{
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Command, Stdio},
};

use newt_hub_protocol::hub::{
    self, Hash,
    storage::{
        Challenge, Collection, Cutover, Grant, MemoryStorage, PendingJoin, Receipt, ReceiptKey,
        Record, Relay, Scope, Storage, Transaction,
    },
};
use newt_hub_server::sqlite::{OpenError, SqliteStorage};
use support::Scratch;

const CHILD_DATABASE: &str = "NEWT_HUB_CRASH_DATABASE";
const CHILD_STOP: &str = "NEWT_HUB_CRASH_STOP";
const ORIGIN: &str = "https://hub.example.com";
const SIGKILL: i32 = 9;
const COLLECTION: Hash = [3; 32];
const BOOK: [u8; 16] = [5; 16];
const KEY: ReceiptKey = ReceiptKey {
    grant: [7; 16],
    operation: 8,
    request: [9; 32],
};

type State = (Option<Collection>, Option<Record>, Option<Receipt>);

fn old() -> State {
    let collection = Collection {
        genesis: vec![1; 64],
        successors: Vec::new(),
        fenced: false,
    };
    let record = Record {
        revision: 1,
        digest: [1; 32],
        envelope: vec![1; 600],
    };
    (Some(collection), Some(record), None)
}

/// About 4 MiB, more than SQLite's page cache, so pages reach the WAL file
/// before the commit.
fn new() -> State {
    let collection = Collection {
        genesis: vec![1; 64],
        successors: (0..64).map(|index| vec![index; 64 * 1024]).collect(),
        fenced: true,
    };
    let record = Record {
        revision: 2,
        digest: [2; 32],
        envelope: vec![2; 600],
    };
    let receipt = Receipt {
        collection: COLLECTION,
        epoch: 0,
        outcome: 1,
        identity: Some([2; 32]),
        expires: 100,
    };
    (Some(collection), Some(record), Some(receipt))
}

fn write(tx: &mut impl Transaction, (collection, record, receipt): State) -> hub::Result<()> {
    tx.save_collection(COLLECTION, collection.unwrap())?;
    tx.save_record(COLLECTION, BOOK, record.unwrap())?;
    if let Some(receipt) = receipt {
        tx.save_receipt(KEY, receipt, 0)?;
    }
    Ok(())
}

fn read(path: &Path) -> State {
    SqliteStorage::open(path, ORIGIN)
        .unwrap()
        .transaction(|tx| {
            Ok((
                tx.collection(&COLLECTION)?,
                tx.record(&COLLECTION, &BOOK)?,
                tx.receipt(&KEY)?,
            ))
        })
        .unwrap()
}

/// Tell the parent how far the child got. The harness may print a test
/// name before it on the same line.
fn reached(step: &str) {
    let mut out = io::stdout();
    writeln!(out, "{step}").unwrap();
    out.flush().unwrap();
}

/// Block until the parent kills the child.
fn wait_for_kill() -> ! {
    let _ = io::stdin().read(&mut [0]);
    unreachable!("the parent kills the child first");
}

/// Runs only as the child of the crash test: write the new state, report
/// it, and wait inside the transaction or after the commit.
#[test]
#[ignore = "child process of a_killed_transaction_leaves_the_old_or_the_new_state"]
fn crash_child() {
    let path = env::var_os(CHILD_DATABASE).unwrap();
    let before_commit = env::var(CHILD_STOP).unwrap() == "before-commit";
    let mut storage = SqliteStorage::open(Path::new(&path), ORIGIN).unwrap();
    storage
        .transaction(|tx| {
            write(tx, new())?;
            reached("written");
            if before_commit {
                wait_for_kill();
            }
            Ok(())
        })
        .unwrap();
    reached("committed");
    wait_for_kill();
}

#[test]
fn a_killed_transaction_leaves_the_old_or_the_new_state() {
    let dir = Scratch::new();
    let path = dir.0.join("hub.sqlite");
    let wal = dir.0.join("hub.sqlite-wal");
    SqliteStorage::open(&path, ORIGIN)
        .unwrap()
        .transaction(|tx| write(tx, old()))
        .unwrap();
    for (stop, last, expected) in [
        ("before-commit", "written", old()),
        ("after-commit", "committed", new()),
    ] {
        let mut child = Command::new(env::current_exe().unwrap())
            .args(["crash_child", "--exact", "--ignored", "--nocapture"])
            .env(CHILD_DATABASE, &path)
            .env(CHILD_STOP, stop)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let reached = output
            .lines()
            .map(Result::unwrap)
            .find(|line| line.ends_with(last));
        assert!(reached.is_some(), "the child reached {last}");
        // Uncommitted pages spilled past the page cache into the WAL.
        assert!(fs::metadata(&wal).unwrap().len() > 1 << 20, "{stop}");
        child.kill().unwrap();
        assert_eq!(child.wait().unwrap().signal(), Some(SIGKILL), "{stop}");

        assert!(read(&path) == expected, "{stop}");
        let check = rusqlite::Connection::open(&path).unwrap();
        let integrity: String = check
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
        let mode: String = check
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }
}

// Opening refuses a non-SQLite file, another application's database and a
// Hub database for another origin, and leaves each file as it was.
#[test]
fn open_refuses_foreign_or_rebound_databases_unchanged() {
    let dir = Scratch::new();
    let file = |name: &str| dir.0.join(name);
    fs::write(file("text"), b"not a database").unwrap();
    let setup = |name, sql: &str| {
        rusqlite::Connection::open(file(name))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    };
    setup(
        "tables",
        "CREATE TABLE notes (text TEXT); INSERT INTO notes VALUES ('kept');",
    );
    setup(
        "tagged",
        "PRAGMA application_id = 7; PRAGMA user_version = 1;",
    );
    for (name, version) in [("older", 1), ("future", 9)] {
        setup(
            name,
            &format!(
                "PRAGMA application_id = 1313363266; PRAGMA user_version = {version}; \
                 CREATE TABLE hub (origin TEXT);"
            ),
        );
    }
    for name in ["text", "tables", "tagged", "older", "future"] {
        let before = fs::read(file(name)).unwrap();
        let refused = SqliteStorage::open(&file(name), ORIGIN).err().unwrap();
        assert!(
            matches!(
                (name, &refused),
                ("text", OpenError::Sqlite(_)) | (_, OpenError::Foreign)
            ),
            "{name}: {refused}"
        );
        assert_eq!(fs::read(file(name)).unwrap(), before, "{name}");
        assert!(!file(&format!("{name}-wal")).exists(), "{name}");
    }

    // A rollback-journal Hub file shows whether the refusal switched it to WAL.
    let hub = file("hub.sqlite");
    drop(SqliteStorage::open(&hub, ORIGIN).unwrap());
    setup("hub.sqlite", "PRAGMA journal_mode = DELETE;");
    let before = fs::read(&hub).unwrap();
    let other = SqliteStorage::open(&hub, "https://hub.example.com:8443")
        .err()
        .unwrap();
    assert!(
        matches!(&other, OpenError::Origin(bound) if bound == ORIGIN),
        "{other}"
    );
    assert_eq!(fs::read(&hub).unwrap(), before);
    let mode: String = rusqlite::Connection::open(&hub)
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    assert!(SqliteStorage::open(&hub, ORIGIN).is_ok());
}

// A name starting with `file:` is a path, never a URI that reaches another
// file, and `create` refuses a file that already exists. The existing file
// is empty, so opening it by mistake would initialize it.
#[test]
fn names_are_paths_and_create_refuses_existing_files() {
    let dir = Scratch::new();
    let existing = dir.0.join("existing.sqlite");
    fs::write(&existing, b"").unwrap();
    let uri = format!("file:{}", existing.display());
    let uri = Path::new(&uri);
    let refused = SqliteStorage::open(uri, ORIGIN).err().unwrap();
    assert!(matches!(refused, OpenError::Sqlite(_)), "{refused}");
    let refused = SqliteStorage::create(uri, ORIGIN).err().unwrap();
    assert!(matches!(refused, OpenError::Io(_)), "{refused}");
    let refused = SqliteStorage::create(&existing, ORIGIN).err().unwrap();
    assert!(
        matches!(&refused, OpenError::Io(error) if error.kind() == io::ErrorKind::AlreadyExists),
        "{refused}"
    );
    assert_eq!(fs::metadata(&existing).unwrap().len(), 0);

    let fresh = dir.0.join("fresh.sqlite");
    drop(SqliteStorage::create(&fresh, ORIGIN).unwrap());
    assert!(SqliteStorage::open(&fresh, ORIGIN).is_ok());

    let missing = dir.0.join("missing.sqlite");
    assert!(SqliteStorage::open_existing(&missing).is_err());
    assert!(!missing.exists());
    assert!(matches!(
        SqliteStorage::open_existing(&existing),
        Err(OpenError::Foreign)
    ));
    assert_eq!(fs::metadata(&existing).unwrap().len(), 0);
    assert!(!dir.0.join("existing.sqlite-wal").exists());
    let (_, origin) = SqliteStorage::open_existing(&fresh).unwrap();
    assert_eq!(origin, ORIGIN);
}

/// One script of writes and reads, logged so two stores can be compared.
fn script<S: Storage>(store: &mut S) -> Vec<String> {
    let mut log = Vec::new();
    let mut step = |result: hub::Result<String>| log.push(format!("{result:?}"));
    let (c1, c2) = ([1; 32], [2; 32]);
    let collection = |successors: usize, fenced| Collection {
        genesis: vec![9; 40],
        successors: (0..successors).map(|index| vec![index as u8; 8]).collect(),
        fenced,
    };
    step(store.transaction(|tx| {
        tx.save_collection(c1, collection(3, false))?;
        tx.save_collection(c1, collection(1, true))?;
        Ok(format!(
            "{:?} {:?}",
            tx.collection(&c1)?,
            tx.collection(&c2)?
        ))
    }));

    let device = Grant {
        collection: c1,
        service_key: [4; 65],
        scope: Scope::Device([1; 16]),
    };
    let pairing = Grant {
        scope: Scope::Pairing {
            attempt: [2; 16],
            expires: 600,
        },
        ..device
    };
    step(store.transaction(|tx| {
        tx.save_grant([1; 16], device)?;
        tx.save_grant([2; 16], pairing)?;
        Ok(format!(
            "{:?} {:?} {} {} {} {}",
            tx.grant(&[1; 16])?,
            tx.grant(&[2; 16])?,
            tx.has_device_grant(&c1, &[1; 16], &[4; 65])?,
            tx.has_device_grant(&c1, &[2; 16], &[4; 65])?,
            tx.has_device_grant(&c1, &[1; 16], &[5; 65])?,
            tx.has_device_grant(&c2, &[1; 16], &[4; 65])?,
        ))
    }));
    step(store.transaction(|tx| tx.save_grant([1; 16], pairing).map(|()| String::new())));

    let challenge = Challenge {
        nonce: [5; 32],
        expires: 60,
    };
    step(store.transaction(|tx| {
        tx.save_challenge([1; 16], Some(challenge))?;
        let saved = tx.challenge(&[1; 16])?;
        tx.save_challenge([1; 16], None)?;
        Ok(format!("{saved:?} {:?}", tx.challenge(&[1; 16])?))
    }));

    let relay = |attempt, steps: u8| Relay {
        attempt,
        expires: 600,
        messages: (1..=steps).map(|step| vec![step; 4]).collect(),
    };
    step(store.transaction(|tx| {
        tx.save_relay(c1, relay([1; 16], 3))?;
        tx.save_relay(c1, relay([2; 16], 1))?;
        Ok(format!("{:?} {:?}", tx.relay(&c1)?, tx.relay(&c2)?))
    }));

    let record = |revision| Record {
        revision,
        digest: [revision as u8; 32],
        envelope: vec![revision as u8; 16],
    };
    step(store.transaction(|tx| {
        tx.save_record(c1, [1; 16], record(1))?;
        tx.save_record(c1, [1; 16], record(2))?;
        tx.save_record(c1, [2; 16], record(1))?;
        tx.save_record(c2, [1; 16], record(7))?;
        Ok(format!(
            "{:?} {:?} {} {}",
            tx.record(&c1, &[1; 16])?,
            tx.record(&c2, &[2; 16])?,
            tx.record_count(&c1)?,
            tx.record_count(&c2)?
        ))
    }));

    let (h1, h2, r) = ([5; 32], [6; 32], [1; 16]);
    step(store.transaction(|tx| {
        tx.save_wrap(c1, h1, r, vec![1; 8])?;
        tx.save_wrap(c1, h2, r, vec![2; 8])?;
        tx.save_wrap(c2, h1, r, vec![3; 8])?;
        tx.delete_wrap(&c1, &h1, &r)?;
        Ok(format!(
            "{:?} {:?} {:?}",
            tx.wrap(&c1, &h1, &r)?,
            tx.wrap(&c1, &h2, &r)?,
            tx.wrap(&c2, &h1, &r)?
        ))
    }));

    // 300 receipts with tied expiries in c1 and a few in c2, then a later
    // save that expires the oldest: eviction order and scope must agree.
    let key = |index: u16| ReceiptKey {
        grant: [(index % 7) as u8; 16],
        operation: 8,
        request: sha(index),
    };
    let receipt = |collection, expires| Receipt {
        collection,
        epoch: 1,
        outcome: 1,
        identity: Some([1; 32]),
        expires,
    };
    let all = |tx: &mut S::Tx<'_>| -> hub::Result<String> {
        let mut present = Vec::new();
        for index in 0..310 {
            if tx.receipt(&key(index))?.is_some() {
                present.push(index);
            }
        }
        Ok(format!("{} {present:?}", present.len()))
    };
    step(store.transaction(|tx| {
        for index in 0..300 {
            tx.save_receipt(key(index), receipt(c1, 2000 + u64::from(index % 150)), 0)?;
        }
        for index in 300..310 {
            tx.save_receipt(key(index), receipt(c2, 2000), 0)?;
        }
        tx.save_receipt(key(5), receipt(c1, 5000), 0)?;
        all(tx)
    }));
    step(store.transaction(|tx| {
        tx.save_receipt(key(400), receipt(c1, 9000), 2100)?;
        all(tx)
    }));
    log
}

fn sha(index: u16) -> Hash {
    let mut bytes = [0; 32];
    bytes[..2].copy_from_slice(&index.to_be_bytes());
    bytes[31] = (index % 3) as u8;
    bytes
}

#[test]
fn sqlite_and_memory_stores_agree() {
    let dir = Scratch::new();
    let mut sqlite = SqliteStorage::open(&dir.0.join("hub.sqlite"), ORIGIN).unwrap();
    let expected = script(&mut MemoryStorage::default());
    // Only the reused grant ID fails, and the receipt bound held.
    let failed: Vec<_> = expected
        .iter()
        .filter(|line| line.starts_with("Err"))
        .collect();
    assert_eq!(failed, ["Err(Entropy)"]);
    assert!(expected[7].starts_with("Ok(\"266 "), "{}", expected[7]);
    assert_eq!(script(&mut sqlite), expected);
}

#[test]
fn pairing_v7_upgrade_preserves_rendezvous() {
    let dir = Scratch::new();
    let path = dir.0.join("pairing-v7.sqlite");
    drop(SqliteStorage::open(&path, ORIGIN).unwrap());
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "DROP TABLE manifest_rows;
         ALTER TABLE cutovers DROP COLUMN source_count;
         ALTER TABLE cutovers DROP COLUMN inventory_root;
         PRAGMA user_version = 7;",
    )
    .unwrap();
    db.execute(
        "INSERT INTO pairing_rendezvous VALUES (?1, ?2, 123456, 600, NULL, NULL)",
        rusqlite::params![COLLECTION, [8u8; 16]],
    )
    .unwrap();
    drop(db);
    let mut upgraded = SqliteStorage::open(&path, ORIGIN).unwrap();
    upgraded
        .transaction(|tx| {
            let rendezvous = tx.rendezvous_by_code(123456)?.unwrap();
            assert_eq!(rendezvous.collection, COLLECTION);
            assert_eq!(rendezvous.attempt, [8; 16]);
            assert_eq!(rendezvous.expires, 600);
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_cutover_fence_and_its_staging_survive_reopening_the_database() {
    let dir = Scratch::new();
    let path = dir.0.join("cutover.sqlite");
    let mut store = SqliteStorage::open(&path, ORIGIN).unwrap();
    let (collection, source, _) = old();
    let (mut frozen, staged, _) = new();
    let mut frozen = frozen.take().unwrap();
    frozen.successors.clear();
    let source = source.unwrap();
    let staged = staged.unwrap();
    let cutover = Cutover {
        intent: [11; 32],
        core: [12; 32],
        fence: [13; 32],
        inventory: None,
    };
    store
        .transaction(|tx| {
            tx.save_collection(COLLECTION, collection.unwrap())?;
            tx.save_record(COLLECTION, BOOK, source.clone())?;
            tx.save_collection(COLLECTION, frozen)?;
            tx.save_cutover(COLLECTION, Some(cutover))?;
            tx.retire(COLLECTION, [7; 16])?;
            tx.stage_record(COLLECTION, BOOK, staged.clone())
        })
        .unwrap();
    drop(store);
    let mut store = SqliteStorage::open(&path, ORIGIN).unwrap();
    store
        .transaction(|tx| {
            assert!(tx.collection(&COLLECTION)?.unwrap().fenced);
            assert!(tx.retired(&COLLECTION, &[7; 16])?);
            assert_eq!(tx.cutover(&COLLECTION)?, Some(cutover));
            assert_eq!(tx.record(&COLLECTION, &BOOK)?, Some(source.clone()));
            assert_eq!(tx.staged_record(&COLLECTION, &BOOK)?, Some(staged.clone()));
            Ok(())
        })
        .unwrap();
    drop(store);

    let old = rusqlite::Connection::open(&path).unwrap();
    old.execute_batch(
        "DROP TABLE pairing_rendezvous; DROP TABLE manifest_rows;
         ALTER TABLE cutovers DROP COLUMN source_count;
         ALTER TABLE cutovers DROP COLUMN inventory_root;
         PRAGMA user_version = 6;",
    )
    .unwrap();
    drop(old);
    let mut upgraded = SqliteStorage::open(&path, ORIGIN).unwrap();
    upgraded
        .transaction(|tx| {
            assert_eq!(tx.cutover(&COLLECTION)?, Some(cutover));
            assert_eq!(tx.staged_record(&COLLECTION, &BOOK)?, Some(staged.clone()));
            Ok(())
        })
        .unwrap();
    drop(upgraded);

    let old = rusqlite::Connection::open(&path).unwrap();
    old.execute_batch("DROP TABLE pairing_rendezvous; DROP TABLE manifest_rows; ALTER TABLE cutovers DROP COLUMN source_count; ALTER TABLE cutovers DROP COLUMN inventory_root; ALTER TABLE cutovers DROP COLUMN fence; PRAGMA user_version = 5;")
        .unwrap();
    drop(old);

    let mut store = SqliteStorage::open(&path, ORIGIN).unwrap();
    store
        .transaction(|tx| {
            assert!(tx.collection(&COLLECTION)?.unwrap().fenced);
            assert_eq!(
                tx.cutover(&COLLECTION)?,
                Some(Cutover {
                    fence: cutover.intent,
                    ..cutover
                })
            );
            assert_eq!(tx.record(&COLLECTION, &BOOK)?, Some(source));
            assert_eq!(tx.staged_record(&COLLECTION, &BOOK)?, Some(staged));
            tx.save_cutover(COLLECTION, None)?;
            assert!(tx.retired(&COLLECTION, &[7; 16])?);
            assert!(tx.staged_record(&COLLECTION, &BOOK)?.is_none());
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_v2_database_keeps_its_collection_when_setup_tables_are_added() {
    let dir = Scratch::new();
    let path = dir.0.join("old.sqlite");
    let input = old();
    let mut store = SqliteStorage::open(&path, ORIGIN).unwrap();
    store.transaction(|tx| write(tx, input)).unwrap();
    drop(store);
    let before = read(&path);
    let old = rusqlite::Connection::open(&path).unwrap();
    old.execute_batch(
        "DROP TABLE setup_invite; DROP TABLE pending_join; DROP TABLE setup_managed;
         DROP TABLE manifest_rows; DROP TABLE cutovers; DROP TABLE retired_devices; DROP TABLE staged_records;
         DROP TABLE setup_joins; DROP TABLE pairing_rendezvous;
         PRAGMA user_version = 2;",
    )
    .unwrap();
    drop(old);
    let mut store = SqliteStorage::open(&path, ORIGIN).unwrap();
    store
        .transaction(|tx| {
            assert!(tx.setup_collection()?.is_some());
            assert!(tx.invite()?.is_none());
            assert!(tx.pending_join()?.is_none());
            assert!(!tx.has_setup_join(&COLLECTION, b"never")?);
            Ok(())
        })
        .unwrap();
    assert!(read(&path) == before);
}

#[test]
fn a_v4_database_backfills_pending_join_into_setup_joins() {
    let dir = Scratch::new();
    let path = dir.0.join("v4.sqlite");
    let mut store = SqliteStorage::open(&path, ORIGIN).unwrap();
    let descriptor = b"pending-device-descriptor".to_vec();
    store
        .transaction(|tx| {
            tx.set_pending_join(Some(PendingJoin {
                collection: COLLECTION,
                grant: [9; 16],
                expires: 100,
                descriptor: descriptor.clone(),
            }))?;
            Ok(())
        })
        .unwrap();
    drop(store);
    let old = rusqlite::Connection::open(&path).unwrap();
    old.execute_batch("DROP TABLE setup_joins; DROP TABLE pairing_rendezvous; DROP TABLE manifest_rows; ALTER TABLE cutovers DROP COLUMN source_count; ALTER TABLE cutovers DROP COLUMN inventory_root; ALTER TABLE cutovers DROP COLUMN fence; PRAGMA user_version = 4;")
        .unwrap();
    drop(old);
    let mut store = SqliteStorage::open(&path, ORIGIN).unwrap();
    store
        .transaction(|tx| {
            assert!(tx.has_setup_join(&COLLECTION, &descriptor)?);
            assert!(!tx.has_setup_join(&COLLECTION, b"other")?);
            tx.clear_setup_join(&COLLECTION, &descriptor)?;
            assert!(!tx.has_setup_join(&COLLECTION, &descriptor)?);
            Ok(())
        })
        .unwrap();
}

type LogicalSnapshot = (
    i64,
    i64,
    Vec<(String, String, Option<String>)>,
    Vec<(String, Vec<String>)>,
);

fn logical_snapshot(path: &Path) -> LogicalSnapshot {
    use rusqlite::types::ValueRef;

    let conn = rusqlite::Connection::open(path).unwrap();
    let app_id: i64 = conn
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .unwrap();
    let user_version: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    let mut stmt = conn
        .prepare("SELECT type, name, sql FROM sqlite_schema ORDER BY type, name")
        .unwrap();
    let schema: Vec<(String, String, Option<String>)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut tables = Vec::new();
    for (kind, name, _) in &schema {
        if kind != "table" || name.starts_with("sqlite_") {
            continue;
        }
        let mut q = conn.prepare(&format!("SELECT * FROM \"{name}\"")).unwrap();
        let cols = q.column_count();
        let mut rows: Vec<String> = q
            .query_map([], |row| {
                let mut parts = Vec::with_capacity(cols);
                for idx in 0..cols {
                    let cell = match row.get_ref(idx)? {
                        ValueRef::Null => "N".into(),
                        ValueRef::Integer(v) => format!("I:{v}"),
                        ValueRef::Real(v) => format!("R:{v:?}"),
                        ValueRef::Text(v) => format!("T:{}", String::from_utf8_lossy(v)),
                        ValueRef::Blob(v) => {
                            let hex: String = v.iter().map(|b| format!("{b:02x}")).collect();
                            format!("B:{hex}")
                        }
                    };
                    parts.push(cell);
                }
                Ok(parts.join("|"))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows.sort();
        tables.push((name.clone(), rows));
    }
    (app_id, user_version, schema, tables)
}

#[test]
fn refused_retire_makes_no_logical_change_to_v4_or_current_wal_databases() {
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let dir = Scratch::new();
    let control_dir = dir.0.join("control");
    fs::create_dir(&control_dir).unwrap();

    // Case 1: a v4 database in WAL mode is refused before any write with no
    // migration, schema change or row change.
    let v4_path = dir.0.join("v4.sqlite");
    drop(SqliteStorage::open(&v4_path, ORIGIN).unwrap());
    let conn = rusqlite::Connection::open(&v4_path).unwrap();
    conn.execute_batch("DROP TABLE setup_joins; DROP TABLE pairing_rendezvous; DROP TABLE manifest_rows; ALTER TABLE cutovers DROP COLUMN source_count; ALTER TABLE cutovers DROP COLUMN inventory_root; ALTER TABLE cutovers DROP COLUMN fence; PRAGMA user_version = 4;")
        .unwrap();
    let v4_mode: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert!(v4_mode.eq_ignore_ascii_case("wal"), "{v4_mode}");
    drop(conn);
    let v4_before = logical_snapshot(&v4_path);
    assert_eq!(v4_before.1, 4);
    let err = newt_hub_server::retire(&control_dir, &v4_path, &"11".repeat(32), &"22".repeat(16))
        .unwrap_err();
    assert!(err.to_string().contains("schema version 4"), "{err}");
    assert_eq!(logical_snapshot(&v4_path), v4_before);

    // Case 2: on a current database in WAL mode, unknown collection,
    // unknown device and authority refusals roll back with no logical change.
    let current_path = dir.0.join("current.sqlite");
    let genesis = support::fixture("genesis");
    let collection = support::provision(&current_path, ORIGIN, |hub| {
        hub.install_collection(&genesis).unwrap()
    });
    let current_mode: String = rusqlite::Connection::open(&current_path)
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert!(current_mode.eq_ignore_ascii_case("wal"), "{current_mode}");
    let current_before = logical_snapshot(&current_path);
    assert_eq!(current_before.1, 8);
    let collection_hex = hex(&collection);

    let err_col = newt_hub_server::retire(
        &control_dir,
        &current_path,
        &"aa".repeat(32),
        &"01".repeat(16),
    )
    .unwrap_err();
    assert_eq!(err_col.kind(), io::ErrorKind::NotFound);
    assert_eq!(logical_snapshot(&current_path), current_before);

    let err_dev = newt_hub_server::retire(
        &control_dir,
        &current_path,
        &collection_hex,
        &"bb".repeat(16),
    )
    .unwrap_err();
    assert_eq!(err_dev.kind(), io::ErrorKind::NotFound);
    assert_eq!(logical_snapshot(&current_path), current_before);

    let err_auth = newt_hub_server::retire(
        &control_dir,
        &current_path,
        &collection_hex,
        &"01".repeat(16),
    )
    .unwrap_err();
    assert_eq!(err_auth.kind(), io::ErrorKind::InvalidInput);
    assert!(
        err_auth
            .to_string()
            .contains("refusing to retire the collection authority"),
        "{err_auth}"
    );
    assert_eq!(logical_snapshot(&current_path), current_before);
}
