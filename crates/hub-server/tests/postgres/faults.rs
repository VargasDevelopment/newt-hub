//! Faults: lost connections and commits, lock and statement timeouts,
//! serialization errors and outages. None may leave a partial write or
//! acknowledge a write that was not saved.

use std::{
    thread,
    time::{Duration, Instant},
};

use newt_hub_protocol::{
    crypto::sha256,
    hub::{
        Error, Hub, Operation,
        client::{self, Client, Outcome},
        storage::{Collection, Storage, Transaction},
    },
};
use newt_hub_server::{
    SystemEntropy,
    pg::{Fault, Limits, PgStorage, WRITE_KEY},
};

use crate::{
    BOOK, COLLECTION, Direct, ORIGIN, record, revision, serve,
    support::{
        Key, ca_trust, fixture,
        pg::{Cluster, Cut, Proxy},
        seal, state,
    },
};

fn collection() -> Collection {
    Collection {
        genesis: vec![1; 64],
        successors: Vec::new(),
        fenced: false,
    }
}

/// Write a collection and a record, then fail at `fault`; return the result
/// and the fault the store reports.
fn interrupted(
    store: &mut PgStorage,
    fault: impl FnOnce(&mut newt_hub_server::pg::PgTx<'_>) -> Result<(), Error>,
) -> (Result<(), Error>, Option<Fault>) {
    let result = store.transaction(|tx| {
        tx.save_collection(COLLECTION, collection())?;
        tx.save_record(COLLECTION, BOOK, record(1))?;
        fault(tx)
    });
    (result, store.take_fault())
}

fn nothing_saved(store: &mut PgStorage) {
    let saved = store
        .transaction(|tx| Ok((tx.collection_count()?, tx.record(&COLLECTION, &BOOK)?)))
        .unwrap();
    assert_eq!(saved, (0, None));
}

#[test]
fn a_terminated_backend_fails_the_transaction_and_the_next_one_reconnects() {
    let cluster = Cluster::start();
    let name = cluster.database();
    let mut store = serve(&cluster.url(&name));
    let mut admin = cluster.admin(&name);
    let outcome = interrupted(&mut store, |tx| {
        admin
            .execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                 WHERE application_name = 'newt-hub' AND datname = current_database()",
                &[],
            )
            .unwrap();
        tx.record_count(&COLLECTION).map(drop)
    });
    assert_eq!(outcome, (Err(Error::Storage), Some(Fault::Unavailable)));
    cluster.settle();
    nothing_saved(&mut store);
}

#[test]
fn a_commit_lost_before_or_after_the_server_reads_it_is_not_acknowledged() {
    let cluster = Cluster::start();
    let name = cluster.database();
    let proxy = Proxy::start(cluster.socket(), Duration::ZERO);
    let mut store = serve(&proxy.url(&name));
    let mut direct = PgStorage::open_existing(&cluster.url(&name), Limits::default())
        .unwrap()
        .0;
    for (cut, saved) in [(Cut::BeforeCommit, None), (Cut::AfterCommit, Some(1))] {
        // Reconnect first, so the cut meets this transaction's commit.
        assert_eq!(store.transaction(|tx| tx.record_count(&COLLECTION)), Ok(0));
        proxy.arm(cut);
        let outcome = store.transaction(|tx| tx.save_record(COLLECTION, BOOK, record(1)));
        assert_eq!(
            (outcome, store.take_fault()),
            (Err(Error::Storage), Some(Fault::Unavailable)),
            "{cut:?}"
        );
        assert!(!proxy.armed(), "{cut:?}");
        proxy.settle();
        assert_eq!(revision(&mut direct), saved, "{cut:?}");
    }
    // The next transaction reconnects through the proxy.
    store
        .transaction(|tx| tx.save_record(COLLECTION, BOOK, record(2)))
        .unwrap();
    assert_eq!(revision(&mut direct), Some(2));
}

// The client retries a write whose reply was lost. A commit the server never
// read leaves no receipt, so the retry applies the write; a commit it read
// leaves one, so the retry replays the outcome. Either way the write is
// applied once.
#[test]
fn a_retried_write_after_a_lost_commit_is_applied_once() {
    let cluster = Cluster::start();
    let name = cluster.database();
    let proxy = Proxy::start(cluster.socket(), Duration::ZERO);
    let storage = serve(&proxy.url(&name));
    let mut hub = Hub::new(ORIGIN, storage, SystemEntropy).unwrap();
    let collection = hub.install_collection(&fixture("genesis")).unwrap();
    let grant = hub.issue_grant(collection, [1; 16]).unwrap();
    let a = Client::new(
        ORIGIN,
        &ca_trust("hub.example.com"),
        grant,
        collection,
        Key::new(2),
    )
    .unwrap();
    let mut net = Direct::new(hub, Some(&proxy));
    let added = state(&fixture("genesis"), &["first-add"]);
    let commit = client::roster_commit(&fixture("first-add"), &[fixture("first-wrap")]).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RosterCommit, &commit),
        Ok(Outcome::Committed(added.head))
    );
    let mut admin = cluster.admin(&name);
    for (cut, book) in [
        (Cut::BeforeCommit, [0x41; 16]),
        (Cut::AfterCommit, [0x42; 16]),
    ] {
        let envelope = seal(added, book, 0x11);
        let request = client::record_cas(None, &envelope).unwrap();
        net.cut = Some(cut);
        net.timings.clear();
        assert_eq!(
            a.mutate(&mut net, Operation::RecordCas, &request),
            Ok(Outcome::Committed(sha256(&envelope))),
            "{cut:?}"
        );
        assert_eq!(net.timings.len(), 2, "{cut:?}");
        assert!(!proxy.armed(), "{cut:?}");
        let receipts: i64 = admin
            .query_one(
                "SELECT count(*) FROM receipts WHERE request = $1",
                &[&&sha256(&request)[..]],
            )
            .unwrap()
            .get(0);
        assert_eq!(receipts, 1, "{cut:?}");
        let revisions: Vec<i64> = admin
            .query(
                "SELECT revision FROM records WHERE book = $1",
                &[&&book[..]],
            )
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(revisions, [1], "{cut:?}");
    }
}

// Another session holds the write lock: the transaction gives up after the
// five-second lock timeout instead of queueing behind it.
#[test]
fn a_held_write_lock_times_out_after_five_seconds() {
    let cluster = Cluster::start();
    let name = cluster.database();
    let mut store = serve(&cluster.url(&name));
    let mut admin = cluster.admin(&name);
    admin
        .execute("SELECT pg_advisory_lock($1)", &[&WRITE_KEY])
        .unwrap();
    let started = Instant::now();
    let outcome = interrupted(&mut store, |_| Ok(()));
    let waited = started.elapsed();
    assert_eq!(outcome, (Err(Error::Storage), Some(Fault::Unavailable)));
    assert!(
        (Duration::from_millis(4_900)..Duration::from_secs(7)).contains(&waited),
        "{waited:?}"
    );
    admin
        .execute("SELECT pg_advisory_unlock($1)", &[&WRITE_KEY])
        .unwrap();
    nothing_saved(&mut store);
}

// An injected 40001 or 40P01 fails the transaction as a serialization fault,
// which the write lock otherwise rules out.
#[test]
fn injected_serialization_failures_and_deadlocks_are_reported_apart() {
    let cluster = Cluster::start();
    let name = cluster.database();
    let mut store = serve(&cluster.url(&name));
    let mut admin = cluster.admin(&name);
    for code in ["40001", "40P01"] {
        admin
            .batch_execute(&format!(
                "CREATE OR REPLACE FUNCTION fail() RETURNS trigger LANGUAGE plpgsql AS
                 $$ BEGIN RAISE EXCEPTION 'injected' USING ERRCODE = '{code}'; END $$;
                 CREATE OR REPLACE TRIGGER fail BEFORE INSERT ON records
                 FOR EACH ROW EXECUTE FUNCTION fail();"
            ))
            .unwrap();
        let outcome = interrupted(&mut store, |_| Ok(()));
        assert_eq!(
            outcome,
            (Err(Error::Storage), Some(Fault::Serialization)),
            "{code}"
        );
        nothing_saved(&mut store);
    }
}

// Statement, transaction and idle timeouts end the work at the server; none
// commits part of it. The statement case waits on a row another session
// inserted but has not committed.
#[test]
fn statement_transaction_and_idle_timeouts_commit_nothing() {
    let cluster = Cluster::start();
    let name = cluster.database();
    let url = cluster.url(&name);
    drop(serve(&url));
    let short = Duration::from_millis(300);
    let limits = [
        Limits {
            statement: short,
            ..Limits::default()
        },
        Limits {
            transaction: short,
            ..Limits::default()
        },
        Limits {
            idle_in_transaction: short,
            ..Limits::default()
        },
    ];
    let mut admin = cluster.admin(&name);
    for (index, limits) in limits.into_iter().enumerate() {
        let mut store = PgStorage::open_existing(&url, limits).unwrap().0;
        let mut blocker = admin.transaction().unwrap();
        if index == 0 {
            blocker
                .execute(
                    "INSERT INTO records VALUES ($1, $2, 9, $3, '')",
                    &[&&COLLECTION[..], &&BOOK[..], &&[9_u8; 32][..]],
                )
                .unwrap();
        }
        let outcome = interrupted(&mut store, |tx| {
            if index > 0 {
                thread::sleep(Duration::from_secs(1));
            }
            tx.record_count(&COLLECTION).map(drop)
        });
        blocker.rollback().unwrap();
        assert_eq!(
            outcome,
            (Err(Error::Storage), Some(Fault::Unavailable)),
            "{index}"
        );
        nothing_saved(&mut store);
    }
}

// While the server is down, transactions fail at once and at most one per
// second tries to reconnect. The first one after the server returns succeeds.
#[test]
fn an_outage_fails_fast_and_recovers() {
    let cluster = Cluster::start();
    let name = cluster.database();
    let proxy = Proxy::start(cluster.socket(), Duration::ZERO);
    let mut store = serve(&proxy.url(&name));
    cluster.stop("fast");
    let started = Instant::now();
    let before = proxy.accepted();
    let mut attempts = 0;
    while started.elapsed() < Duration::from_millis(900) {
        let outcome = store.transaction(|tx| tx.collection_count());
        assert_eq!(
            (outcome, store.take_fault()),
            (Err(Error::Storage), Some(Fault::Unavailable))
        );
        attempts += 1;
    }
    assert!(attempts > 10, "{attempts}");
    assert!(
        proxy.accepted() - before <= 1,
        "{}",
        proxy.accepted() - before
    );
    assert!(matches!(
        PgStorage::serve(&cluster.url(&name), ORIGIN, Limits::default()),
        Err(newt_hub_server::pg::OpenError::Postgres(_))
    ));

    cluster.resume();
    thread::sleep(Duration::from_millis(1_100));
    assert_eq!(store.transaction(|tx| tx.collection_count()), Ok(0));
}
