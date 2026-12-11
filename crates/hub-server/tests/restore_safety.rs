//! Synthetic restore & rollback safety drill over real HTTPS and PostgreSQL.
//!
//! Verifies that a restored pre-retirement snapshot latched closed via
//! `newt-hub control mark-restored-closed` refuses reopening (`resume-sync`,
//! `open`, or manual `mode` edits) and serves 503 to both retired and active
//! devices, that a snapshot whose database holds a `restore_latch` row is
//! never served or changed, while an unlatched disposable copy (negative
//! control) demonstrates that reopening without suppression evidence
//! resurrects the retired grant and rolls back the book position revision.

mod support;

use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::Command,
    time::Duration,
};

use hyper::StatusCode;
use newt_hub_protocol::{
    crypto::sha256,
    hub::{
        Id, Operation,
        client::{self, Binding, Client, Outcome, Position},
    },
};
use newt_hub_server::{Config, DATABASE_URL, Deadlines, Instance, StartError, pg::OpenError};
use support::{
    Https, Key, Scratch, ca_trust, certificates, entropy, fixture, pg::Cluster, provision, seal,
    state, vector,
};

const A: Id = [1; 16];
const B: Id = [2; 16];
const HUB_A: (&str, &str) = ("https://hub-a.example.com", "hub-a.example.com");

fn config(dir: &Path, database: postgres::Config, (origin, host): (&str, &str)) -> Config {
    Config {
        control_directory: None,
        trusted_proxy: None,
        log_device_key: None,
        enrollment_capacity: None,
        origin: origin.into(),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        certificate: dir.join(format!("{host}.pem")),
        private_key: dir.join(format!("{host}.key")),
        database,
        instance_wait: Duration::from_secs(5),
        deadlines: Deadlines::default(),
        max_records: newt_hub_protocol::hub::MAX_RECORDS.try_into().unwrap(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn control_on(database: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_newt-hub"))
        .env(DATABASE_URL, database)
        .arg("control")
        .args(args)
        .output()
        .unwrap()
}

/// A copy of `source` as a new database. PostgreSQL copies a database only
/// while no session uses it, so the source's Hub must be stopped.
fn snapshot(cluster: &Cluster, source: &str, copy: &str) -> String {
    cluster
        .admin("postgres")
        .batch_execute(&format!(
            "CREATE DATABASE {copy} TEMPLATE {source} OWNER hub"
        ))
        .unwrap();
    copy.into()
}

#[test]
fn restored_live_snapshot_stays_latched_closed_while_unlatched_copy_proves_rollback_hazard() {
    let dir = Scratch::new();
    let cluster = Cluster::start();
    let live = cluster.database();
    let live_url = cluster.url_text(&live);
    let run_control = |args: &[&str]| control_on(&live_url, args);
    certificates(&dir.0, &[HUB_A.1]);
    let trust = ca_trust(HUB_A.1);
    let genesis = fixture("genesis");
    let first_add = fixture("first-add");
    let added = state(&genesis, &["first-add"]);
    let book = [0x42; 16];
    let read_book = client::record_read(&book);

    // 1. Live Hub: enroll A + B and commit rev 1.
    let mut live_config = config(&dir.0, cluster.url(&live), HUB_A);
    let live_control = dir.0.join("control-live");
    fs::create_dir(&live_control).unwrap();
    live_config.control_directory = Some(live_control.clone());

    let (collection, grant_a) = provision(&live_config.database, HUB_A.0, |hub| {
        let collection = hub.install_collection(&genesis).unwrap();
        (collection, hub.issue_grant(collection, A).unwrap())
    });
    let live_instance = Instance::start(&live_config).unwrap();
    let mut live_net = Https::new(live_instance.address(), HUB_A.1, &dir.0.join("ca.pem"));
    let live_control_str = live_control.to_str().unwrap();
    assert!(
        run_control(&["resume-sync", live_control_str])
            .status
            .success()
    );

    let a = Client::new(HUB_A.0, &trust, grant_a, collection, Key::new(2)).unwrap();
    assert_eq!(
        a.mutate(
            &mut live_net,
            Operation::RosterCommit,
            &client::roster_commit(&first_add, &[fixture("first-wrap")]).unwrap(),
        ),
        Ok(Outcome::Committed(added.head))
    );
    let grant_b = provision(&live_config.database, HUB_A.0, |hub| {
        hub.issue_grant(collection, B).unwrap()
    });
    let b = Client::new(HUB_A.0, &trust, grant_b, collection, Key::new(4)).unwrap();

    let rev1 = seal(added, book, 0x11);
    let rev1_hash = sha256(&rev1);
    assert_eq!(
        a.mutate(
            &mut live_net,
            Operation::RecordCas,
            &client::record_cas(None, &rev1).unwrap(),
        ),
        Ok(Outcome::Committed(rev1_hash))
    );
    assert_eq!(
        b.call(&mut live_net, Operation::RecordRead, &read_book),
        Ok(rev1.clone())
    );

    // 2. Capture a snapshot BEFORE retiring B and BEFORE rev 2.
    drop((live_net, live_instance));
    let pre_retire_snapshot = snapshot(&cluster, &live, "pre_retire");
    let live_instance = Instance::start(&live_config).unwrap();
    let mut live_net = Https::new(live_instance.address(), HUB_A.1, &dir.0.join("ca.pem"));

    // 3. Advance the live Hub: retire B and commit rev 2.
    let collection_hex = hex(&collection);
    let b_hex = hex(&B);
    let retired = run_control(&["retire", &collection_hex, &b_hex, live_control_str]);
    assert!(
        retired.status.success(),
        "{}",
        String::from_utf8_lossy(&retired.stderr)
    );
    assert_eq!(retired.stdout, b"retired\n");
    assert_eq!(
        b.call(&mut live_net, Operation::RecordRead, &read_book),
        Err(client::Error::Refused)
    );

    let rev2 = client::seal_position(
        &mut entropy(0x22),
        &[2; 32],
        &Position {
            book,
            revision: 2,
            predecessor: Some(rev1_hash),
            binding: Binding::Writer(added),
            locator: &vector("Locator"),
        },
    )
    .unwrap();
    assert_eq!(
        a.mutate(
            &mut live_net,
            Operation::RecordCas,
            &client::record_cas(Some(1), &rev2).unwrap(),
        ),
        Ok(Outcome::Committed(sha256(&rev2)))
    );
    assert_eq!(
        a.call(&mut live_net, Operation::RecordRead, &read_book),
        Ok(rev2.clone())
    );
    drop(live_instance);

    // 4. Safeguard: restored snapshot with mark-restored-closed stays closed even
    //    if reopen commands are run or the mode file is overwritten directly.
    let latched_db = snapshot(&cluster, &pre_retire_snapshot, "latched");
    let latched_control = dir.0.join("control-latched");
    fs::create_dir(&latched_control).unwrap();
    let latched_control_str = latched_control.to_str().unwrap();

    let mark = run_control(&["mark-restored-closed", latched_control_str]);
    assert!(
        mark.status.success(),
        "{}",
        String::from_utf8_lossy(&mark.stderr)
    );
    assert_eq!(mark.stdout, b"closed\n");
    assert!(latched_control.join("restored-closed").is_file());

    let reopen_sync = run_control(&["resume-sync", latched_control_str]);
    assert!(!reopen_sync.status.success());
    assert!(String::from_utf8_lossy(&reopen_sync.stderr).contains("latched closed"));
    let reopen_open = run_control(&["open", latched_control_str]);
    assert!(!reopen_open.status.success());
    assert!(String::from_utf8_lossy(&reopen_open.stderr).contains("latched closed"));

    // Direct tampering with the mode file cannot bypass the latch.
    fs::write(latched_control.join("mode"), b"open\n").unwrap();
    assert_eq!(
        run_control(&["status", latched_control_str]).stdout,
        b"closed\n"
    );

    let mut latched_config = config(&dir.0, cluster.url(&latched_db), HUB_A);
    latched_config.control_directory = Some(latched_control.clone());
    let latched_instance = Instance::start(&latched_config).unwrap();
    let mut latched_net = Https::new(latched_instance.address(), HUB_A.1, &dir.0.join("ca.pem"));
    let cbor = "application/cbor";
    let challenge_a = [0x81, 0x50].into_iter().chain(grant_a).collect::<Vec<_>>();
    let challenge_b = [0x81, 0x50].into_iter().chain(grant_b).collect::<Vec<_>>();
    assert_eq!(
        latched_net
            .send("challenge", &[cbor], challenge_b.clone())
            .unwrap()
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        latched_net
            .send("challenge", &[cbor], challenge_a)
            .unwrap()
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(latched_instance);

    // 5. Safeguard: a snapshot whose database holds the restore latch is
    //    refused even with an open control directory, by the Hub and by the
    //    retire tool, and stays unchanged.
    let db_latched = snapshot(&cluster, &pre_retire_snapshot, "db_latched");
    let latch = "INSERT INTO restore_latch (object, ciphertext_sha256)
                 VALUES ('synthetic-snapshot', sha256('x'))";
    cluster.admin(&db_latched).batch_execute(latch).unwrap();
    let db_latched_control = dir.0.join("control-db-latched");
    fs::create_dir(&db_latched_control).unwrap();
    let db_latched_control = db_latched_control.to_str().unwrap();
    assert!(run_control(&["open", db_latched_control]).status.success());
    let mut db_latched_config = config(&dir.0, cluster.url(&db_latched), HUB_A);
    db_latched_config.control_directory = Some(db_latched_control.into());
    assert!(matches!(
        Instance::start(&db_latched_config),
        Err(StartError::Database(OpenError::Restored))
    ));
    let retire = control_on(
        &cluster.url_text(&db_latched),
        &["retire", &collection_hex, &b_hex, db_latched_control],
    );
    assert!(!retire.status.success());
    assert!(String::from_utf8_lossy(&retire.stderr).contains("restore_latch"));
    let retired_b: bool = cluster
        .admin(&db_latched)
        .query_one("SELECT EXISTS (SELECT 1 FROM retired_devices)", &[])
        .unwrap()
        .get(0);
    assert!(!retired_b, "a latched database must stay unchanged");

    // 6. Negative control: an unlatched disposable copy reopened without
    //    suppression evidence resurrects retired secondary B and rolls back rev 2 -> rev 1.
    let unlatched_db = snapshot(&cluster, &pre_retire_snapshot, "unlatched");
    let unlatched_control = dir.0.join("control-unlatched");
    fs::create_dir(&unlatched_control).unwrap();
    assert!(
        run_control(&["resume-sync", unlatched_control.to_str().unwrap()])
            .status
            .success()
    );
    let mut unlatched_config = config(&dir.0, cluster.url(&unlatched_db), HUB_A);
    unlatched_config.control_directory = Some(unlatched_control);
    let unlatched_instance = Instance::start(&unlatched_config).unwrap();
    let mut unlatched_net =
        Https::new(unlatched_instance.address(), HUB_A.1, &dir.0.join("ca.pem"));
    assert_eq!(
        unlatched_net
            .send("challenge", &[cbor], challenge_b)
            .unwrap()
            .0,
        StatusCode::OK
    );
    assert_eq!(
        b.call(&mut unlatched_net, Operation::RecordRead, &read_book),
        Ok(rev1),
        "negative control must prove that reopening an unlatched snapshot resurrects B and stale rev 1"
    );
}
