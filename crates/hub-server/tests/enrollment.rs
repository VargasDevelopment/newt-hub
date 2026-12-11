//! Synthetic enrollment boundaries, durable retries and concurrent capacity.
#[path = "enrollment/rendezvous.rs"]
mod rendezvous;
mod support;

use newt_hub_protocol::{
    client,
    crypto::sha256,
    hub::{
        Error, Hub, Operation,
        storage::{Storage, Transaction},
    },
};
use newt_hub_server::{
    SystemEntropy,
    pg::{Limits, PgStorage},
};
use support::{
    Key, Scratch, enrollment_genesis as genesis, fixture, pg::Database,
    public_setup_request as request,
};

const ORIGIN: &str = "https://hub.example.com";
const PUBLIC: Operation = Operation::SetupPublicFirst;

fn store(database: &Database) -> PgStorage {
    PgStorage::open(&database.url(), ORIGIN, Limits::default()).unwrap()
}

fn hub(database: &Database, capacity: Option<usize>) -> Hub<PgStorage, SystemEntropy> {
    let mut hub = Hub::new(ORIGIN, store(database), SystemEntropy).unwrap();
    hub.set_enrollment_capacity(capacity);
    hub
}

#[test]
fn enrollment_proof_and_identity_are_required_before_any_write() {
    let database = Database::new();
    let mut server = hub(&database, None);
    let valid = request(ORIGIN, 10, &genesis(1), 2);
    assert_eq!(
        server.handle(PUBLIC, &valid, 0),
        Err(Error::EnrollmentPaused)
    );
    server.set_enrollment_capacity(Some(1));
    for bytes in [
        request(ORIGIN, 10, &genesis(1), 3),
        request("https://other.example.com", 10, &genesis(1), 2),
    ] {
        assert_eq!(server.handle(PUBLIC, &bytes, 0), Err(Error::Refused));
    }
    let mut trailing = valid.clone();
    trailing.push(0);
    assert_eq!(server.handle(PUBLIC, &trailing, 0), Err(Error::Invalid));
    assert_eq!(
        server.handle(PUBLIC, &request(ORIGIN, 0, &genesis(1), 2), 0),
        Err(Error::Invalid)
    );
    let mut store = store(&database);
    store
        .transaction(|tx| {
            assert_eq!(tx.collection_count()?, 0);
            assert!(tx.grant(&[10; 16])?.is_none());
            Ok(())
        })
        .unwrap();
    assert!(server.handle(PUBLIC, &valid, 0).is_ok());
    assert_eq!(
        server.handle(PUBLIC, &request(ORIGIN, 11, &genesis(1), 2), 0),
        Err(Error::Refused)
    );
    assert_eq!(
        server.handle(PUBLIC, &request(ORIGIN, 10, &genesis(2), 2), 0),
        Err(Error::Refused)
    );
}

#[test]
fn last_slot_is_atomic_across_connections_and_retry_survives_restart() {
    let database = Database::new();
    let mut first = hub(&database, Some(1));
    let mut second = hub(&database, Some(1));
    let a = request(ORIGIN, 10, &genesis(1), 2);
    let b = request(ORIGIN, 11, &genesis(2), 2);
    let barrier = std::sync::Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let left = scope.spawn(|| {
            barrier.wait();
            first.handle(PUBLIC, &a, 0)
        });
        let right = scope.spawn(|| {
            barrier.wait();
            second.handle(PUBLIC, &b, 0)
        });
        [left.join().unwrap(), right.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(Error::EnrollmentCapacity))
            .count(),
        1
    );
    drop((first, second));
    let winner = usize::from(results[1].is_ok());
    let (bytes, id) = if winner == 0 { (&a, 1) } else { (&b, 2) };
    let mut server = hub(&database, Some(0));
    assert_eq!(server.handle(PUBLIC, bytes, 100), results[winner]);
    let mut store = store(&database);
    store
        .transaction(|tx| {
            assert_eq!(tx.collection_count()?, 1);
            tx.retire(sha256(&genesis(id)), [id; 16])
        })
        .unwrap();
    assert_eq!(server.handle(PUBLIC, bytes, 101), Err(Error::Refused));
}

#[test]
fn failed_grant_write_rolls_back_collection_and_capacity() {
    let database = Database::new();
    let mut server = hub(&database, Some(1));
    // Opened first: the startup check refuses a schema with a test trigger.
    let mut store = store(&database);
    // The grant insert writes nothing, as when a reused grant ID conflicts.
    let mut admin = database.admin();
    admin
        .batch_execute(
            "CREATE FUNCTION skip() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN RETURN NULL; END $$;
             CREATE TRIGGER fail_grant BEFORE INSERT ON grants
               FOR EACH ROW EXECUTE FUNCTION skip();",
        )
        .unwrap();
    let bytes = request(ORIGIN, 10, &genesis(1), 2);
    assert_eq!(server.handle(PUBLIC, &bytes, 0), Err(Error::Entropy));
    store
        .transaction(|tx| {
            assert_eq!(tx.collection_count()?, 0);
            assert!(tx.grant(&[10; 16])?.is_none());
            Ok(())
        })
        .unwrap();
    admin
        .batch_execute("DROP TRIGGER fail_grant ON grants; DROP FUNCTION skip()")
        .unwrap();
    assert!(server.handle(PUBLIC, &bytes, 1).is_ok());
}

#[test]
fn https_policy_errors_and_signed_reconcile_leave_existing_readers_working() {
    use std::time::Duration;

    use hyper::StatusCode;
    use newt_hub_protocol::hub::client::Client;
    use newt_hub_server::{Config, Deadlines, Instance, control};
    use support::{Https, ca_trust, certificates};
    let dir = Scratch::new();
    let database = Database::new();
    certificates(&dir.0, &["hub.example.com"]);
    let controls = dir.0.join("controls");
    std::fs::create_dir(&controls).unwrap();
    control(&controls, "open").unwrap();
    let mut config = Config {
        origin: ORIGIN.into(),
        enrollment_capacity: None,
        bind: "127.0.0.1:0".parse().unwrap(),
        certificate: dir.0.join("hub.example.com.pem"),
        private_key: dir.0.join("hub.example.com.key"),
        database: database.url(),
        instance_wait: Duration::from_secs(5),
        deadlines: Deadlines::default(),
        control_directory: Some(controls.clone()),
        trusted_proxy: None,
        log_device_key: None,
        max_records: newt_hub_protocol::hub::MAX_RECORDS.try_into().unwrap(),
    };
    let bytes = request(ORIGIN, 10, &genesis(1), 2);
    let instance = Instance::start(&config).unwrap();
    let mut net = Https::new(instance.address(), "hub.example.com", &dir.0.join("ca.pem"));
    assert_eq!(
        net.send(PUBLIC.suffix(), &["application/cbor"], bytes.clone())
            .unwrap(),
        (StatusCode::SERVICE_UNAVAILABLE, vec![0x81, 2])
    );
    drop((net, instance));
    config.enrollment_capacity = Some(1);
    let instance = Instance::start(&config).unwrap();
    let mut net = Https::new(instance.address(), "hub.example.com", &dir.0.join("ca.pem"));
    assert_eq!(
        net.send(PUBLIC.suffix(), &["application/cbor"], bytes.clone())
            .unwrap()
            .0,
        StatusCode::OK
    );
    assert_eq!(
        net.send(
            PUBLIC.suffix(),
            &["application/cbor"],
            request(ORIGIN, 11, &genesis(2), 2)
        )
        .unwrap(),
        (StatusCode::SERVICE_UNAVAILABLE, vec![0x81, 1])
    );
    // Treat the first reply as lost. Reconcile with the already durable grant
    // and service key after enrollment is closed.
    control(&controls, "pause-enrollment").unwrap();
    assert_eq!(
        net.send(PUBLIC.suffix(), &["application/cbor"], bytes)
            .unwrap(),
        (StatusCode::SERVICE_UNAVAILABLE, vec![0x81, 2])
    );
    let collection = sha256(&genesis(1));
    let reader = Client::new(
        ORIGIN,
        &ca_trust("hub.example.com"),
        [10; 16],
        collection,
        Key::new(2),
    )
    .unwrap();
    let reply = reader
        .call(&mut net, Operation::SetupReconcile, &[0x80])
        .unwrap();
    assert_eq!(client::setup_collection(&reply).unwrap(), collection);
    assert!(
        reader
            .call(&mut net, Operation::RosterRead, &[0x81, 0xf6])
            .is_ok()
    );
    drop((net, instance));
    // A clean process with public enrollment off still serves that grant.
    config.enrollment_capacity = None;
    let instance = Instance::start(&config).unwrap();
    let mut net = Https::new(instance.address(), "hub.example.com", &dir.0.join("ca.pem"));
    assert!(
        reader
            .call(&mut net, Operation::SetupReconcile, &[0x80])
            .is_ok()
    );
}
