//! Full 4,096-record Merkle cutovers on PostgreSQL: a server crash during the
//! commit, and the G-3 latency budget.

use std::{
    thread,
    time::{Duration, Instant},
};

use newt_hub_protocol::{
    crypto::sha256,
    hub::{
        Hub, Id, MAX_RECORDS, Operation,
        client::{self, Client, Error, Outcome},
        storage::{Collection, Record, Storage, Transaction},
    },
    roster::{P256, VerifiedRoster},
};
use newt_hub_server::{
    SystemEntropy,
    pg::{Limits, PgStorage},
};

use crate::{
    Direct, ORIGIN, serve,
    support::{
        Key, ca_trust,
        cutover::{Attempt, book, stage_all, three_devices},
        pg::{Cluster, Proxy},
        seal,
    },
};

const DEVICES: [(Id, u8); 3] = [([1; 16], 2), ([2; 16], 4), ([3; 16], 32)];

struct Setup<'a> {
    net: Direct<'a>,
    parent: VerifiedRoster,
    grants: Vec<Id>,
    main: Client<Key>,
}

/// A three-device collection with `records` places, seeded over the
/// cluster's socket, and a Hub that serves it at `url`.
fn setup<'a>(
    cluster: &Cluster,
    name: &str,
    url: &postgres::Config,
    proxy: Option<&'a Proxy>,
) -> Setup<'a> {
    let (genesis, successors, parent) = three_devices();
    let collection = parent.checkpoint().collection;
    serve(&cluster.url(name))
        .transaction(|tx| {
            tx.save_collection(
                collection,
                Collection {
                    genesis,
                    successors,
                    fenced: false,
                },
            )
        })
        .unwrap();
    let mut hub = Hub::new(ORIGIN, serve(url), SystemEntropy).unwrap();
    let grants: Vec<Id> = DEVICES
        .iter()
        .map(|(device, _)| hub.issue_grant(collection, *device).unwrap())
        .collect();
    let main = Client::new(
        ORIGIN,
        &ca_trust("hub.example.com"),
        grants[0],
        collection,
        Key::new(DEVICES[0].1),
    )
    .unwrap();
    Setup {
        net: Direct::new(hub, proxy),
        parent,
        grants,
        main,
    }
}

fn seed_records(cluster: &Cluster, name: &str, parent: &VerifiedRoster) {
    let (mut store, _) = PgStorage::open_existing(&cluster.url(name), Limits::default()).unwrap();
    let at = parent.checkpoint();
    store
        .transaction(|tx| {
            for index in 0..MAX_RECORDS {
                let envelope = seal(at, book(index), index as u8);
                let record = Record {
                    revision: 1,
                    digest: sha256(&envelope),
                    envelope,
                };
                tx.save_record(at.collection, book(index), record)?;
            }
            Ok(())
        })
        .unwrap();
}

/// Begin the removal of the second device and stage every replacement.
/// Returns the commit request and the roster it leads to.
fn prepare(setup: &mut Setup<'_>) -> (Vec<u8>, VerifiedRoster) {
    let attempt = Attempt::new(&setup.parent, DEVICES[1].0);
    let (fence, inventory) = attempt.begin(&setup.main, &mut setup.net, &setup.grants[0]);
    assert_eq!(inventory.count, MAX_RECORDS);
    let manifest = stage_all(
        &setup.main,
        &mut setup.net,
        &attempt,
        fence,
        inventory,
        None,
    );
    let (signed, wraps) = attempt.package(&setup.parent, manifest);
    let commit = client::cutover_commit(&fence.intent, &signed, &wraps).unwrap();
    (commit, setup.parent.advance(&signed).unwrap())
}

// `pg_ctl stop -m immediate` while the commit transaction waits in a
// test trigger after its last write: the new manifest, retirement and cutover
// changes and all 4,096 replacement records. After crash recovery the
// database holds the old state, an open cutover over the original places,
// and its roster chain verifies.
#[test]
fn a_crash_during_a_4096_record_cutover_commit_leaves_the_old_state() {
    let cluster = Cluster::start();
    let name = cluster.database();
    let url = cluster.url(&name);
    let mut setup = setup(&cluster, &name, &url, None);
    seed_records(&cluster, &name, &setup.parent);
    let (commit, _) = prepare(&mut setup);
    let Setup {
        mut net,
        parent,
        main,
        ..
    } = setup;
    let mut admin = cluster.admin(&name);
    admin
        .batch_execute(
            "SELECT pg_advisory_lock(7);
             CREATE FUNCTION hold() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN PERFORM pg_advisory_xact_lock(7); RETURN NULL; END $$;
             CREATE TRIGGER hold AFTER INSERT ON records
             FOR EACH STATEMENT EXECUTE FUNCTION hold();",
        )
        .unwrap();
    let committing =
        thread::spawn(move || main.mutate(&mut net, Operation::CutoverCommit, &commit));
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let held: i64 = admin
            .query_one(
                "SELECT count(*) FROM pg_locks
                 WHERE locktype = 'advisory' AND objid = 7 AND NOT granted",
                &[],
            )
            .unwrap()
            .get(0);
        if held > 0 {
            break;
        }
        assert!(!committing.is_finished() && Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
    cluster.stop("immediate");
    let outcome = committing.join().unwrap();
    cluster.resume();
    cluster
        .admin(&name)
        .batch_execute("DROP TRIGGER hold ON records; DROP FUNCTION hold()")
        .unwrap();

    let collection = parent.checkpoint().collection;
    let (mut store, _) = PgStorage::open_existing(&url, Limits::default()).unwrap();
    let (stored, cutover, inventory) = store
        .transaction(|tx| {
            Ok((
                tx.collection(&collection)?.unwrap(),
                tx.cutover(&collection)?,
                tx.inventory(&collection)?,
            ))
        })
        .unwrap();
    let mut roster = VerifiedRoster::genesis(P256::HOST, &collection, &stored.genesis).unwrap();
    for successor in &stored.successors {
        roster = roster.advance(successor).unwrap();
    }
    assert_eq!(roster.checkpoint().head, parent.checkpoint().head);
    assert_eq!(outcome, Err(Error::Pending));
    assert!(cutover.is_some() && stored.fenced);
    assert_eq!(inventory.len(), MAX_RECORDS as usize);
    assert!(inventory.iter().all(|source| source.revision == 1));
}

fn percentile(timings: &mut [Duration], percent: usize) -> Duration {
    timings.sort();
    timings[(timings.len() * percent).div_ceil(100) - 1]
}

// G-3: a signed record write within 50 ms at p99 and a 4,096-record Merkle
// cutover commit within 5 s, over the local socket and with 1 ms added to
// every round trip. Run in release:
// cargo test --release -p newt-hub-server --test postgres -- --ignored --nocapture g3
#[test]
#[ignore = "latency benchmark: run in release with --ignored"]
fn g3_record_writes_and_cutover_commits_fit_the_budget() {
    for round_trip in [Duration::ZERO, Duration::from_millis(1)] {
        let cluster = Cluster::start();
        let proxy = Proxy::start(cluster.socket(), round_trip);

        let name = cluster.database();
        let mut writes = setup(&cluster, &name, &proxy.url(&name), Some(&proxy));
        let at = writes.parent.checkpoint();
        for index in 0..500 {
            let envelope = seal(at, book(index), 1);
            let request = client::record_cas(None, &envelope).unwrap();
            assert_eq!(
                writes
                    .main
                    .mutate(&mut writes.net, Operation::RecordCas, &request),
                Ok(Outcome::Committed(sha256(&envelope)))
            );
        }
        let mut timings: Vec<_> = writes.net.timings.iter().map(|(_, time)| *time).collect();
        let (p50, p99) = (percentile(&mut timings, 50), percentile(&mut timings, 99));
        drop(writes);

        let name = cluster.database();
        let mut cutover = setup(&cluster, &name, &proxy.url(&name), Some(&proxy));
        seed_records(&cluster, &name, &cutover.parent);
        let (commit, next) = prepare(&mut cutover);
        cutover.net.timings.clear();
        assert_eq!(
            cutover
                .main
                .mutate(&mut cutover.net, Operation::CutoverCommit, &commit),
            Ok(Outcome::Committed(next.checkpoint().head))
        );
        let [(Operation::CutoverCommit, commit)] = cutover.net.timings[..] else {
            panic!("one commit attempt: {:?}", cutover.net.timings);
        };
        eprintln!(
            "G-3 round trip +{round_trip:?}: RecordCas p50 {p50:?} p99 {p99:?}; \
             4,096-record cutover commit {commit:?}"
        );
        assert!(p99 < Duration::from_millis(50), "{p99:?}");
        assert!(commit < Duration::from_secs(5), "{commit:?}");
    }
}
