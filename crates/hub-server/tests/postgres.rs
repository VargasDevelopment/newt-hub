//! PostgreSQL storage: agreement with the reference store, serialized
//! transactions, startup refusals and faults. Each test runs its own cluster.

#[path = "postgres/cutover.rs"]
mod cutover;
#[path = "postgres/faults.rs"]
mod faults;
#[path = "postgres/startup.rs"]
mod startup;
mod support;

use std::{
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};

use newt_hub_protocol::hub::{
    Error, Hash, Hub, Id, Operation,
    client::{Failure, Transport},
    storage::{MemoryStorage, Record, Storage, Transaction},
};
use newt_hub_server::{
    SystemEntropy,
    pg::{Fault, Limits, OpenError, PgStorage},
};
use support::{
    pg::{Cluster, Cut, Proxy},
    script::script,
};

const ORIGIN: &str = "https://hub.example.com";
const COLLECTION: Hash = [3; 32];
const BOOK: Id = [5; 16];

/// Open for serving. A dropped store's backend ends after its client closed,
/// so an open waits for it to release the instance lock.
fn open(url: &postgres::Config) -> Result<PgStorage, OpenError> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match PgStorage::serve(url, ORIGIN, Limits::default()) {
            Err(OpenError::InstanceHeld) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
}

fn serve(url: &postgres::Config) -> PgStorage {
    open(url).unwrap()
}

/// Calls the Hub in process, times each signed request, and can arm a
/// proxy cut before the next one.
struct Direct<'a> {
    hub: Hub<PgStorage, SystemEntropy>,
    proxy: Option<&'a Proxy>,
    cut: Option<Cut>,
    timings: Vec<(Operation, Duration)>,
}

impl<'a> Direct<'a> {
    fn new(hub: Hub<PgStorage, SystemEntropy>, proxy: Option<&'a Proxy>) -> Self {
        Self {
            hub,
            proxy,
            cut: None,
            timings: Vec::new(),
        }
    }
}

impl Transport for Direct<'_> {
    fn post(&mut self, operation: Operation, body: &[u8]) -> Result<Vec<u8>, Failure> {
        if let (Some(cut), Some(proxy)) = (self.cut, self.proxy)
            && operation != Operation::Challenge
        {
            self.cut = None;
            proxy.arm(cut);
        }
        let started = Instant::now();
        let reply = self.hub.handle(operation, body, 1_000);
        if operation != Operation::Challenge {
            self.timings.push((operation, started.elapsed()));
        }
        reply.map_err(|error| match error {
            Error::Refused => Failure::Refused,
            Error::Invalid => Failure::Invalid,
            _ => Failure::Retryable,
        })
    }

    // Retry at once, but only after a cut connection's backend is gone, so the
    // retry does not meet its instance lock.
    fn pause(&mut self, _: u64) {
        if let Some(proxy) = self.proxy {
            proxy.settle();
        }
    }
}

fn record(revision: u32) -> Record {
    Record {
        revision,
        digest: [revision as u8; 32],
        envelope: vec![revision as u8; 64],
    }
}

fn revision(store: &mut PgStorage) -> Option<u32> {
    store
        .transaction(|tx| tx.record(&COLLECTION, &BOOK))
        .unwrap()
        .map(|record| record.revision)
}

#[test]
fn postgres_and_memory_stores_agree() {
    let cluster = Cluster::start();
    let mut store = serve(&cluster.url(&cluster.database()));
    let expected = script(&mut MemoryStorage::default());
    let failed: Vec<_> = expected
        .iter()
        .filter(|line| line.starts_with("Err"))
        .collect();
    assert_eq!(
        failed,
        [
            "Err(Entropy)",
            "Err(Refused)",
            "Err(Storage)",
            "Err(Refused)",
            "Err(Refused)",
            "Err(Refused)",
            "Err(Refused)",
            "Err(Refused)",
            "Err(Refused)",
            "Err(Refused)",
            "Err(Refused)",
            "Err(Refused)",
            "Err(Refused)",
            "Err(Refused)"
        ]
    );
    // Every leftover probe after the purge reaches the retry and fails it.
    let leftovers = expected
        .iter()
        .filter(|line| line.ends_with(" Some(Err(Inconsistent))\")"))
        .count();
    assert_eq!(leftovers, 13);
    assert_eq!(script(&mut store), expected);
}

// PostgreSQL aborts a transaction at its first failed statement and answers
// a later COMMIT with a rollback. A caller that ignores the failure must not
// see its earlier writes acknowledged.
#[test]
fn a_failed_statement_poisons_the_transaction() {
    let cluster = Cluster::start();
    let mut store = serve(&cluster.url(&cluster.database()));
    let wrap =
        |tx: &mut newt_hub_server::pg::PgTx<'_>| tx.save_wrap(COLLECTION, [1; 32], BOOK, vec![1]);
    store.transaction(wrap).unwrap();
    let ignored = store.transaction(|tx| {
        tx.save_record(COLLECTION, BOOK, record(1))?;
        assert_eq!(wrap(tx), Err(Error::Storage));
        assert_eq!(tx.record(&COLLECTION, &BOOK), Err(Error::Storage));
        Ok(())
    });
    assert_eq!(ignored, Err(Error::Storage));
    assert_eq!(store.take_fault(), Some(Fault::Unavailable));
    assert_eq!(revision(&mut store), None);

    // So does a value that cannot be stored, though no statement ran, and
    // a staged row read before the failure is not served after it.
    store
        .transaction(|tx| tx.stage_record(COLLECTION, BOOK, record(1)))
        .unwrap();
    let ignored = store.transaction(|tx| {
        tx.save_record(COLLECTION, BOOK, record(1))?;
        assert!(tx.staged_record(&COLLECTION, &BOOK)?.is_some());
        assert_eq!(tx.prune_rendezvous(u64::MAX), Err(Error::Storage));
        assert_eq!(tx.staged_record(&COLLECTION, &BOOK), Err(Error::Storage));
        Ok(())
    });
    assert_eq!(ignored, Err(Error::Storage));
    assert_eq!(store.take_fault(), Some(Fault::Unavailable));
    assert_eq!(revision(&mut store), None);
}

// Two connections read and then write the same row. The write lock orders
// them, and each reads after the lock was granted, so neither update is lost
// and neither fails.
#[test]
fn transactions_on_two_connections_run_one_at_a_time() {
    let cluster = Cluster::start();
    let name = cluster.database();
    let url = cluster.url(&name);
    let mut first = serve(&url);
    first
        .transaction(|tx| tx.save_record(COLLECTION, BOOK, record(0)))
        .unwrap();
    let (mut second, _) = PgStorage::open_existing(&url, Limits::default()).unwrap();
    let reading = Arc::new(Barrier::new(2));
    let mut admin = cluster.admin(&name);
    let holder = Arc::clone(&reading);
    let worker = thread::spawn(move || {
        let result = first.transaction(|tx| {
            let current = tx.record(&COLLECTION, &BOOK)?.unwrap().revision;
            holder.wait();
            // Write only once the second transaction waits for the lock.
            let deadline = Instant::now() + Duration::from_secs(5);
            while admin
                .query(
                    "SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted",
                    &[],
                )
                .unwrap()
                .is_empty()
            {
                assert!(Instant::now() < deadline, "the second never waited");
                thread::sleep(Duration::from_millis(10));
            }
            tx.save_record(COLLECTION, BOOK, record(current + 1))
        });
        (result, first.take_fault())
    });
    reading.wait();
    // The first transaction holds the lock and has read revision 0.
    let late = second.transaction(|tx| {
        let current = tx.record(&COLLECTION, &BOOK)?.unwrap().revision;
        tx.save_record(COLLECTION, BOOK, record(current + 1))
    });
    let (early, fault) = worker.join().unwrap();
    assert_eq!((early, fault), (Ok(()), None));
    assert_eq!((late, second.take_fault()), (Ok(()), None));
    assert_eq!(revision(&mut second), Some(2));
}
