//! Per-collection stolen-main containment on shared multi-tenant Hub
//! infrastructure (`newt-hub control retire-collection`).
//!
//! Proves that retiring one compromised collection atomically blocks its
//! authority, secondaries, active pairing joiners, pairing codes, pre-issued
//! signed calls, and enrollment replays with uniform HTTP 403 while unrelated
//! collections on the same Hub continue syncing and pairing uninterrupted, and
//! a fresh recovery collection can still enroll cleanly.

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
    client::{
        self as wire_client, Service,
        pairing::{Opened, PairingRequest, Redeemed, redeem_code},
    },
    crypto::sha256,
    hub::{
        Id, Operation,
        client::{self, Client, Outcome, Signer, Transport},
        storage::{Storage, Transaction},
    },
    verify::p256_point,
    wire::{Codec, Form, Name, V1Bounds},
};
use newt_hub_server::{
    Config, DATABASE_URL, Deadlines, Instance,
    pg::{Limits, PgStorage},
};
use support::{
    Https, Key, Scratch, Unsent, ca_trust, certificates, fixture,
    pg::{Database, snapshot},
    provision, seal, state,
};

const A: Id = [1; 16];
const B: Id = [2; 16];
const O: Id = [70; 16];
const HUB_A: (&str, &str) = ("https://hub-a.example.com", "hub-a.example.com");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn config(dir: &Path, database: &Database, (origin, host): (&str, &str)) -> Config {
    Config {
        control_directory: None,
        trusted_proxy: None,
        log_device_key: None,
        enrollment_capacity: Some(3),
        origin: origin.into(),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        certificate: dir.join(format!("{host}.pem")),
        private_key: dir.join(format!("{host}.key")),
        database: database.url(),
        instance_wait: Duration::from_secs(5),
        deadlines: Deadlines::default(),
        max_records: newt_hub_protocol::hub::MAX_RECORDS.try_into().unwrap(),
    }
}

fn control_on(database: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_newt-hub"))
        .env(DATABASE_URL, database)
        .arg("control")
        .args(args)
        .output()
        .unwrap()
}

fn member_b() -> Vec<u8> {
    let bytes = fixture("first-add");
    let codec = Codec::new(&V1Bounds, p256_point);
    let signed = codec.decode(Form::SignedSuccessor, &bytes).unwrap();
    let body = codec
        .decode(Form::SignedBody, signed.field(0).unwrap().encoded())
        .unwrap();
    let core = codec
        .decode(Form::Core, body.field(0).unwrap().encoded())
        .unwrap();
    core.named(Name::Devices)
        .unwrap()
        .items()
        .unwrap()
        .nth(1)
        .unwrap()
        .unwrap()
        .encoded()
        .to_vec()
}

fn public_first_request(origin: &str, grant: Id, genesis: &[u8], key: u8) -> Vec<u8> {
    let mut payload = [0; 512];
    let payload = wire_client::public_setup_payload(&grant, genesis, &mut payload).unwrap();
    let mut proof = [0; 512];
    let collection = sha256(genesis);
    let service = Service {
        origin,
        grant: &grant,
        collection: &collection,
    };
    let proof = wire_client::service_proof(
        &service,
        Operation::SetupPublicFirst,
        &[0; 32],
        &sha256(payload),
        &mut proof,
    )
    .unwrap();
    let signature = Key::new(key).sign_prehash(&sha256(proof));
    wire_client::public_setup_request(payload, &signature, &mut [0; 1024])
        .unwrap()
        .to_vec()
}

fn open_pairing(net: &mut impl Transport, authority: &Client<Key>) -> Opened {
    let mut scratch = [0; 1];
    let req = PairingRequest::Open.encode(&mut scratch).unwrap();
    let reply = authority.call(net, Operation::PairingOpen, req).unwrap();
    Opened::decode(&reply).unwrap()
}

#[test]
fn retire_collection_contains_stolen_main_without_interrupting_other_collections() {
    let dir = Scratch::new();
    let database = Database::new();
    certificates(&dir.0, &[HUB_A.1]);
    let mut cfg = config(&dir.0, &database, HUB_A);
    let control_dir = dir.0.join("control");
    fs::create_dir(&control_dir).unwrap();
    cfg.control_directory = Some(control_dir.clone());

    let genesis_1 = fixture("genesis");
    let first_add = fixture("first-add");
    let added_1 = state(&genesis_1, &["first-add"]);
    let genesis_2 = fixture("other-genesis");
    let state_2 = state(&genesis_2, &[]);

    let (c1, c2, grant_a, grant_o) = provision(&cfg.database, HUB_A.0, |hub| {
        let c1 = hub.install_collection(&genesis_1).unwrap();
        let c2 = hub.install_collection(&genesis_2).unwrap();
        let grant_a = hub.issue_grant(c1, A).unwrap();
        let grant_o = hub.issue_grant(c2, O).unwrap();
        (c1, c2, grant_a, grant_o)
    });

    let instance = Instance::start(&cfg).unwrap();
    let mut net = Https::new(instance.address(), HUB_A.1, &dir.0.join("ca.pem"));
    let trust = ca_trust(HUB_A.1);
    let control_path = control_dir.to_str().unwrap();
    let url = database.url_text();
    let run_control = |args: &[&str]| control_on(&url, args);
    assert!(run_control(&["open", control_path]).status.success());

    // Collection 1: add secondary B, commit a record, and open + redeem a live pairing.
    let a = Client::new(HUB_A.0, &trust, grant_a, c1, Key::new(2)).unwrap();
    assert_eq!(
        a.mutate(
            &mut net,
            Operation::RosterCommit,
            &client::roster_commit(&first_add, &[fixture("first-wrap")]).unwrap(),
        ),
        Ok(Outcome::Committed(added_1.head))
    );
    let grant_b = provision(&cfg.database, HUB_A.0, |hub| {
        hub.issue_grant(c1, B).unwrap()
    });
    let b = Client::new(HUB_A.0, &trust, grant_b, c1, Key::new(4)).unwrap();

    let book_1 = [0x15; 16];
    let read_1 = client::record_read(&book_1);
    let pos_1 = seal(added_1, book_1, 0x31);
    assert_eq!(
        a.mutate(
            &mut net,
            Operation::RecordCas,
            &client::record_cas(None, &pos_1).unwrap(),
        ),
        Ok(Outcome::Committed(sha256(&pos_1)))
    );

    let opened_1 = open_pairing(&mut net, &a);
    let redeem_1_req = redeem_code(opened_1.code, &member_b(), &mut [0; 512])
        .unwrap()
        .to_vec();
    let redeemed_1 =
        Redeemed::decode(&net.post(Operation::PairingRedeem, &redeem_1_req).unwrap()).unwrap();
    let joiner_1 = Client::new(HUB_A.0, &trust, redeemed_1.grant, c1, Key::new(4)).unwrap();
    let relay_read_1 = client::relay(&redeemed_1.attempt, 1, None).unwrap();
    assert!(
        joiner_1
            .call(&mut net, Operation::Relay, &relay_read_1)
            .is_ok()
    );

    // Pre-sign requests for A, B, and active pairing joiner BEFORE containment.
    let pre_signed_a = {
        let mut unsent = Unsent(&mut net, None);
        assert!(a.call(&mut unsent, Operation::RecordRead, &read_1).is_err());
        unsent.1.unwrap()
    };
    let pre_signed_b = {
        let mut unsent = Unsent(&mut net, None);
        assert!(b.call(&mut unsent, Operation::RecordRead, &read_1).is_err());
        unsent.1.unwrap()
    };
    let pre_signed_joiner = {
        let mut unsent = Unsent(&mut net, None);
        assert!(
            joiner_1
                .call(&mut unsent, Operation::Relay, &relay_read_1)
                .is_err()
        );
        unsent.1.unwrap()
    };

    // Collection 2 (unrelated): commit a record and open its own pairing code.
    let o = Client::new(HUB_A.0, &trust, grant_o, c2, Key::new(72)).unwrap();
    let book_2 = [0x25; 16];
    let read_2 = client::record_read(&book_2);
    let pos_2 = seal(state_2, book_2, 0x41);
    assert_eq!(
        o.mutate(
            &mut net,
            Operation::RecordCas,
            &client::record_cas(None, &pos_2).unwrap(),
        ),
        Ok(Outcome::Committed(sha256(&pos_2)))
    );
    let opened_2 = open_pairing(&mut net, &o);

    // Input validation & no-op refusal checks.
    let c1_hex = hex(&c1);
    let empty = database.cluster.database();
    let empty_url = database.cluster.url_text(&empty);
    assert_eq!(
        run_control(&["retire-collection", &c1_hex]).status.code(),
        Some(2)
    );
    assert!(
        !run_control(&["retire-collection", "not-hex", control_path])
            .status
            .success()
    );
    assert!(
        !control_on(&empty_url, &["retire-collection", &c1_hex, control_path])
            .status
            .success()
    );
    assert_eq!(
        database.cluster.tables(&empty),
        0,
        "retire-collection must never initialize a database"
    );
    let unknown = run_control(&["retire-collection", &"aa".repeat(32), control_path]);
    assert!(!unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown collection"));
    let before = snapshot(&mut database.admin());
    let wrong_origin = run_control(&[
        "retire-collection",
        &c1_hex,
        control_path,
        "--expected-origin",
        "https://other.example.com",
    ]);
    let error = String::from_utf8_lossy(&wrong_origin.stderr);
    assert_eq!(wrong_origin.status.code(), Some(1), "{error}");
    assert!(error.contains("the database belongs to"), "{error}");
    assert_eq!(snapshot(&mut database.admin()), before);

    // Retire Collection 1 (and verify idempotent uppercase repeat).
    let first = run_control(&[
        "retire-collection",
        &c1_hex,
        control_path,
        "--expected-origin",
        HUB_A.0,
    ]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, b"retired\n");
    let second = run_control(&["retire-collection", &c1_hex.to_uppercase(), control_path]);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(second.stdout, b"retired\n");

    // Control mode stays open so unrelated collections experience zero downtime.
    assert_eq!(run_control(&["status", control_path]).stdout, b"open\n");

    // Every route for Collection 1 now returns uniform 403.
    let cbor = "application/cbor";
    let refused = (StatusCode::FORBIDDEN, Vec::new());
    assert_eq!(
        net.send("record/read", &[cbor], pre_signed_a).unwrap(),
        refused
    );
    assert_eq!(
        net.send("record/read", &[cbor], pre_signed_b).unwrap(),
        refused
    );
    assert_eq!(
        net.send(Operation::Relay.suffix(), &[cbor], pre_signed_joiner)
            .unwrap(),
        refused
    );

    for grant in [grant_a, grant_b, redeemed_1.grant] {
        let ch = [0x81, 0x50].into_iter().chain(grant).collect::<Vec<_>>();
        assert_eq!(net.send("challenge", &[cbor], ch).unwrap(), refused);
    }
    assert_eq!(
        a.call(&mut net, Operation::RecordRead, &read_1),
        Err(client::Error::Refused)
    );
    assert_eq!(
        b.call(&mut net, Operation::RecordRead, &read_1),
        Err(client::Error::Refused)
    );
    assert_eq!(
        a.call(&mut net, Operation::RosterRead, &client::roster_read(None)),
        Err(client::Error::Refused)
    );
    let mut scratch = [0; 1];
    let open_req = PairingRequest::Open.encode(&mut scratch).unwrap();
    assert_eq!(
        a.call(&mut net, Operation::PairingOpen, open_req),
        Err(client::Error::Refused)
    );
    assert_eq!(
        net.send("pairing/redeem", &[cbor], redeem_1_req).unwrap(),
        refused
    );
    let public_first = Operation::SetupPublicFirst.suffix();
    let replay_c1 = public_first_request(HUB_A.0, grant_a, &genesis_1, 2);
    assert_eq!(net.send(public_first, &[cbor], replay_c1).unwrap(), refused);
    let fresh_grant_c1 = public_first_request(HUB_A.0, [0x99; 16], &genesis_1, 2);
    assert_eq!(
        net.send(public_first, &[cbor], fresh_grant_c1).unwrap(),
        refused
    );

    // Collection 2 continues syncing and pairing completely uninterrupted!
    assert_eq!(o.call(&mut net, Operation::RecordRead, &read_2), Ok(pos_2));
    let book_2b = [0x26; 16];
    let pos_2b = seal(state_2, book_2b, 0x42);
    assert_eq!(
        o.mutate(
            &mut net,
            Operation::RecordCas,
            &client::record_cas(None, &pos_2b).unwrap(),
        ),
        Ok(Outcome::Committed(sha256(&pos_2b)))
    );
    let redeem_2_req = redeem_code(opened_2.code, &member_b(), &mut [0; 512])
        .unwrap()
        .to_vec();
    assert!(net.post(Operation::PairingRedeem, &redeem_2_req).is_ok());

    // An honest reader recovering after Forget can enroll a fresh Collection 3.
    let mut genesis_3 = genesis_1.clone();
    assert_eq!(&genesis_3[6..22], &[1; 16]);
    genesis_3[6..22].fill(0x33);
    let enroll_c3 = public_first_request(HUB_A.0, [0x33; 16], &genesis_3, 2);
    assert_eq!(
        net.send(public_first, &[cbor], enroll_c3).unwrap().0,
        StatusCode::OK
    );

    // Durable DB state: C1 fenced + A & B retired + rendezvous/cutover cleared; C2 unfenced.
    let (mut store, _) = PgStorage::open_existing(&cfg.database, Limits::default()).unwrap();
    store
        .transaction(|tx| {
            assert!(tx.collection(&c1)?.unwrap().fenced);
            assert!(tx.retired(&c1, &A)?);
            assert!(tx.retired(&c1, &B)?);
            assert!(tx.rendezvous(&c1)?.is_none());
            assert!(tx.cutover(&c1)?.is_none());
            assert!(!tx.collection(&c2)?.unwrap().fenced);
            assert!(!tx.retired(&c2, &O)?);
            assert!(tx.rendezvous(&c2)?.is_some());
            Ok(())
        })
        .unwrap();
}
