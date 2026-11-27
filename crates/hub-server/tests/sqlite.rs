//! SQLite storage: crash atomicity and agreement with the reference store.

mod support;

use std::{
    env,
    path::Path,
    process::{self, Command, Stdio},
};

use newt_hub_protocol::hub::{
    self, Hash,
    storage::{
        Challenge, Collection, Grant, MemoryStorage, Receipt, ReceiptKey, Record, Relay, Scope,
        Storage, Transaction,
    },
};
use newt_hub_server::sqlite::SqliteStorage;
use support::Scratch;

const CHILD_DATABASE: &str = "NEWT_HUB_CRASH_DATABASE";
const CHILD_STOP: &str = "NEWT_HUB_CRASH_STOP";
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
    SqliteStorage::open(path)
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

/// Runs only as the child of the crash test: write the new state, then die
/// before or after the commit without unwinding.
#[test]
#[ignore = "child process of a_killed_transaction_leaves_the_old_or_the_new_state"]
fn crash_child() {
    let path = env::var_os(CHILD_DATABASE).unwrap();
    let before_commit = env::var(CHILD_STOP).unwrap() == "before-commit";
    let mut storage = SqliteStorage::open(Path::new(&path)).unwrap();
    let _ = storage.transaction(|tx| {
        write(tx, new())?;
        if before_commit {
            process::abort();
        }
        Ok(())
    });
    process::abort();
}

#[test]
fn a_killed_transaction_leaves_the_old_or_the_new_state() {
    let dir = Scratch::new();
    let path = dir.0.join("hub.sqlite");
    SqliteStorage::open(&path)
        .unwrap()
        .transaction(|tx| write(tx, old()))
        .unwrap();
    for (stop, expected) in [("before-commit", old()), ("after-commit", new())] {
        let status = Command::new(env::current_exe().unwrap())
            .args(["crash_child", "--exact", "--ignored", "--test-threads=1"])
            .env(CHILD_DATABASE, &path)
            .env(CHILD_STOP, stop)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success(), "the child dies {stop}");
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
            "{:?} {:?}",
            tx.grant(&[1; 16])?,
            tx.grant(&[2; 16])?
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
    let mut sqlite = SqliteStorage::open(&dir.0.join("hub.sqlite")).unwrap();
    let expected = script(&mut MemoryStorage::default());
    // Only the reused grant ID fails, and the receipt bound held.
    let failed: Vec<_> = expected
        .iter()
        .filter(|line| line.starts_with("Err"))
        .collect();
    assert_eq!(failed, ["Err(Entropy)"]);
    assert!(expected[6].starts_with("Ok(\"266 "), "{}", expected[6]);
    assert_eq!(script(&mut sqlite), expected);
}
