//! TEST-S4-01 over real HTTPS on loopback, against two independently
//! configured instances, each with its own origin, certificate and database.

mod support;

use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
    sync::{Arc, Barrier},
    thread,
    time::Duration,
};

use hyper::StatusCode;
use newt_hub_protocol::{
    crypto::sha256,
    hub::{
        Hash, Id, MAX_BODY, Operation,
        client::{self, Client, Outcome},
    },
};
use newt_hub_server::{Config, DATABASE_URL, Deadlines, Instance, StartError, pg::OpenError};
use support::{
    Https, Key, Scratch, Unsent, ca_trust, certificates, fixture,
    pg::{Database, snapshot},
    provision, seal, state,
};

const A: Id = [1; 16];
const B: Id = [2; 16];
const HUB_A: (&str, &str) = ("https://hub-a.example.com", "hub-a.example.com");
// The origin port is what devices dial; the test binds an ephemeral port.
const HUB_B: (&str, &str) = ("https://hub-b.example.com:8443", "hub-b.example.com");

struct Provisioned {
    instance: Instance,
    database: postgres::Config,
    collection: Hash,
    other: Hash,
    a: Id,
    o: Id,
}

/// Install the genesis collection with A's grant and a second collection
/// with its own device grant, then start the instance on loopback.
fn config(dir: &Path, database: &Database, (origin, host): (&str, &str)) -> Config {
    Config {
        control_directory: None,
        trusted_proxy: None,
        log_device_key: None,
        enrollment_capacity: None,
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

fn start(dir: &Path, database: &Database, hub: (&str, &str)) -> Provisioned {
    let config = config(dir, database, hub);
    let database = config.database.clone();
    let (collection, other, a, o) = provision(&database, hub.0, |hub| {
        let collection = hub.install_collection(&fixture("genesis")).unwrap();
        let other = hub.install_collection(&fixture("other-genesis")).unwrap();
        let a = hub.issue_grant(collection, A).unwrap();
        let o = hub.issue_grant(other, [70; 16]).unwrap();
        (collection, other, a, o)
    });
    let instance = Instance::start(&config).unwrap();
    Provisioned {
        instance,
        database,
        collection,
        other,
        a,
        o,
    }
}

#[test]
fn an_expired_pairing_grant_gets_403_at_challenge() {
    use newt_hub_protocol::hub::storage::{Collection, Grant, Scope, Storage, Transaction};
    use newt_hub_server::pg::{Limits, PgStorage};

    let dir = Scratch::new();
    let database = Database::new();
    let (origin, host) = HUB_A;
    certificates(&dir.0, &[host]);
    let config = config(&dir.0, &database, HUB_A);
    let mut store = PgStorage::open(&config.database, origin, Limits::default()).unwrap();
    let grant = [0x35; 16];
    store
        .transaction(|tx| {
            // A live, unfenced collection, so only the expiry can refuse.
            tx.save_collection(
                [0x36; 32],
                Collection {
                    genesis: Vec::new(),
                    successors: Vec::new(),
                    fenced: false,
                },
            )?;
            tx.save_grant(
                grant,
                Grant {
                    collection: [0x36; 32],
                    service_key: [0; 65],
                    scope: Scope::Pairing {
                        attempt: grant,
                        expires: 1,
                    },
                },
            )
        })
        .unwrap();
    drop(store);

    let instance = Instance::start(&config).unwrap();
    let mut net = Https::new(instance.address(), host, &dir.0.join("ca.pem"));
    let body = [&[0x81, 0x50][..], &grant].concat();
    assert_eq!(
        net.send("challenge", &["application/cbor"], body).unwrap(),
        (StatusCode::FORBIDDEN, Vec::new()),
    );
}

// TEST-S4-01. The same client and transport code serves two independent
// Hubs: A adds B with B's wrap, which B reads back from storage, writes a
// position B reads back, and a grant for another
// collection sees an absent book and the same refusal as for an unknown head.
#[test]
fn one_client_reaches_two_independent_https_hubs() {
    let dir = Scratch::new();
    certificates(&dir.0, &[HUB_A.1, HUB_B.1]);
    let genesis = fixture("genesis");
    let added = state(&genesis, &["first-add"]);
    for hub in [HUB_A, HUB_B] {
        let (origin, host) = hub;
        let database = Database::new();
        let served = start(&dir.0, &database, hub);
        let mut net = Https::new(served.instance.address(), host, &dir.0.join("ca.pem"));
        let trust = ca_trust(host);
        let client = |grant, collection, scalar| {
            Client::new(origin, &trust, grant, collection, Key::new(scalar)).unwrap()
        };
        let a = client(served.a, served.collection, 2);
        assert_eq!(
            a.mutate(
                &mut net,
                Operation::RosterCommit,
                &client::roster_commit(&fixture("first-add"), &[fixture("first-wrap")]).unwrap()
            ),
            Ok(Outcome::Committed(added.head)),
            "{origin}"
        );
        // Provision B's grant while the instance serves.
        let b_grant = provision(&served.database, origin, |hub| {
            hub.issue_grant(served.collection, B).unwrap()
        });
        let b = client(b_grant, served.collection, 4);
        assert_eq!(
            b.call(
                &mut net,
                Operation::WrapRead,
                &client::wrap_read(&added.head, &B)
            ),
            Ok(fixture("first-wrap"))
        );
        let sealed = seal(added, [5; 16], 0x5a);
        assert_eq!(
            a.mutate(
                &mut net,
                Operation::RecordCas,
                &client::record_cas(None, &sealed).unwrap()
            ),
            Ok(Outcome::Committed(sha256(&sealed)))
        );
        let read = |net: &mut Https, who: &Client<Key>, book: &Id| {
            who.call(net, Operation::RecordRead, &client::record_read(book))
        };
        assert_eq!(read(&mut net, &b, &[5; 16]), Ok(sealed));

        let o = client(served.o, served.other, 72);
        assert_eq!(read(&mut net, &o, &[5; 16]), Ok(vec![0xf6]));
        let after = |net: &mut Https, head: &Hash| {
            o.call(net, Operation::RosterRead, &client::roster_read(Some(head)))
        };
        assert_eq!(after(&mut net, &added.head), Err(client::Error::Refused));
        assert_eq!(after(&mut net, &[0xaa; 32]), Err(client::Error::Refused));
        assert!(net.pauses.is_empty());
    }
}

// TEST-S4-01. A wrong CA, a certificate for another host and a proof for
// another origin fail closed. Replayed proofs and unknown grants get the same
// 403; oversized, mistyped and unknown requests are rejected before the core;
// a stopped Hub leaves the call pending after the 1, 2 and 4 s retries.
#[test]
fn https_trust_and_refusals_fail_closed() {
    let dir = Scratch::new();
    certificates(&dir.0, &[HUB_A.1, HUB_B.1]);
    let other_ca = Scratch::new();
    certificates(&other_ca.0, &[HUB_B.1]);
    let (origin, host) = HUB_B;
    let database = Database::new();
    let served = start(&dir.0, &database, HUB_B);
    let address = served.instance.address();
    let trust = ca_trust(host);
    let a = Client::new(origin, &trust, served.a, served.collection, Key::new(2)).unwrap();
    let read = client::record_read(&[5; 16]);

    for (label, mut net) in [
        (
            "wrong CA",
            Https::new(address, host, &other_ca.0.join("ca.pem")),
        ),
        (
            "other host",
            Https::new(address, HUB_A.1, &dir.0.join("ca.pem")),
        ),
    ] {
        assert_eq!(
            a.call(&mut net, Operation::RecordRead, &read),
            Err(client::Error::Invalid),
            "{label}"
        );
        assert!(net.pauses.is_empty(), "{label} is not retried");
    }

    let mut net = Https::new(address, host, &dir.0.join("ca.pem"));
    let portless = Client::new(
        "https://hub-b.example.com",
        &trust,
        served.a,
        served.collection,
        Key::new(2),
    )
    .unwrap();
    assert_eq!(
        portless.call(&mut net, Operation::RecordRead, &read),
        Err(client::Error::Refused),
        "proof for another origin"
    );

    assert_eq!(
        a.call(&mut net, Operation::RecordRead, &read),
        Ok(vec![0xf6])
    );
    let replay = net.sent.last().unwrap().clone();
    let refused = (StatusCode::FORBIDDEN, Vec::new());
    let cbor = "application/cbor";
    assert_eq!(net.send("record/read", &[cbor], replay).unwrap(), refused);
    let unknown = [0x81, 0x50].into_iter().chain([0xee; 16]).collect();
    assert_eq!(net.send("challenge", &[cbor], unknown).unwrap(), refused);

    // 400 means the request reached the core.
    for (suffix, content_types, body, status) in [
        (
            "record/read",
            &[cbor][..],
            vec![0; MAX_BODY + 1],
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            "record/read",
            &["application/json"],
            vec![0x80],
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            "record/read",
            &[cbor, "application/json"],
            vec![0x80],
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            "record/read",
            &[],
            vec![0x80],
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        ("setup", &[cbor], vec![0x80], StatusCode::NOT_FOUND),
        ("record/read", &[cbor], vec![0x80], StatusCode::BAD_REQUEST),
        (
            "record/read",
            &["Application/CBOR; q=1"],
            vec![0x80],
            StatusCode::BAD_REQUEST,
        ),
        (
            "record/read",
            &[cbor, cbor],
            vec![0x80],
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            net.send(suffix, content_types, body).unwrap().0,
            status,
            "{suffix} {content_types:?}"
        );
    }

    drop(served);
    assert_eq!(
        a.call(&mut net, Operation::RecordRead, &read),
        Err(client::Error::Pending)
    );
    assert_eq!(net.pauses, [1, 2, 4]);
}

// A connection carries no identity: two grants of two collections take turns
// on one, with their challenges open at once, and each request is answered
// for its own grant only.
#[test]
fn a_kept_connection_authorizes_each_request() {
    let dir = Scratch::new();
    certificates(&dir.0, &[HUB_A.1]);
    let (origin, host) = HUB_A;
    let database = Database::new();
    let served = start(&dir.0, &database, HUB_A);
    let trust = ca_trust(host);
    let client = |grant, collection, scalar| {
        Client::new(origin, &trust, grant, collection, Key::new(scalar)).unwrap()
    };
    let a = client(served.a, served.collection, 2);
    let o = client(served.o, served.other, 72);
    let mut net = Https::new(served.instance.address(), host, &dir.0.join("ca.pem"));
    net.keep = true;
    let sealed = seal(state(&fixture("genesis"), &[]), [5; 16], 0x5a);
    let request = client::record_cas(None, &sealed).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(sha256(&sealed)))
    );
    let read = client::record_read(&[5; 16]);
    let [for_a, for_o] = [&a, &o].map(|client| {
        let mut unsent = Unsent(&mut net, None);
        assert!(
            client
                .call(&mut unsent, Operation::RecordRead, &read)
                .is_err()
        );
        unsent.1.unwrap()
    });
    let mut send = |body: &[u8]| {
        net.send("record/read", &["application/cbor"], body.to_vec())
            .unwrap()
    };
    let refused = (StatusCode::FORBIDDEN, Vec::new());
    assert_eq!(send(&for_o), (StatusCode::OK, vec![0xf6]));
    assert_eq!(send(&for_a), (StatusCode::OK, sealed));
    assert_eq!(send(&for_a), refused, "a replay after its own reply");
    // A's grant with another device's key, right after A was answered.
    let forged = client(served.a, served.collection, 72);
    assert_eq!(
        forged.call(&mut net, Operation::RecordRead, &read),
        Err(client::Error::Refused)
    );
    assert_eq!(net.opened, 1);
}

// Two connections send the same signed request at once: the challenge is
// consumed by exactly one. Two grants race first writes of one book from
// their own connections: exactly one commits and the other conflicts.
#[test]
fn racing_requests_commit_exactly_once() {
    let dir = Scratch::new();
    certificates(&dir.0, &[HUB_A.1]);
    let (origin, host) = HUB_A;
    let database = Database::new();
    let served = start(&dir.0, &database, HUB_A);
    let trust = ca_trust(host);
    let a = Client::new(origin, &trust, served.a, served.collection, Key::new(2)).unwrap();
    let https = || Https::new(served.instance.address(), host, &dir.0.join("ca.pem"));

    let mut first = https();
    let mut unsent = Unsent(&mut first, None);
    let read = client::record_read(&[5; 16]);
    assert_eq!(
        a.call(&mut unsent, Operation::RecordRead, &read),
        Err(client::Error::Refused)
    );
    let body = unsent.1.unwrap();
    let gate = Barrier::new(2);
    let mut statuses: Vec<_> = thread::scope(|scope| {
        let racers: Vec<_> = (0..2)
            .map(|_| {
                let (body, gate) = (body.clone(), &gate);
                scope.spawn(move || {
                    let mut net = https();
                    gate.wait();
                    net.send("record/read", &["application/cbor"], body)
                        .unwrap()
                        .0
                })
            })
            .collect();
        racers
            .into_iter()
            .map(|racer| racer.join().unwrap())
            .collect()
    });
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::FORBIDDEN]);

    // A grant holds one live challenge, so each writer has its own grant.
    let second = provision(&served.database, origin, |hub| {
        hub.issue_grant(served.collection, A).unwrap()
    });
    let writers = [
        &a,
        &Client::new(origin, &trust, second, served.collection, Key::new(2)).unwrap(),
    ];
    let writer = state(&fixture("genesis"), &[]);
    let sealed = [seal(writer, [6; 16], 1), seal(writer, [6; 16], 2)];
    let gate = Arc::new(Barrier::new(2));
    let outcomes: Vec<_> = thread::scope(|scope| {
        let racers: Vec<_> = writers
            .into_iter()
            .zip(&sealed)
            .map(|(a, sealed)| {
                let gate = gate.clone();
                scope.spawn(move || {
                    let mut net = https();
                    net.gate = Some(gate);
                    let request = client::record_cas(None, sealed).unwrap();
                    a.mutate(&mut net, Operation::RecordCas, &request)
                })
            })
            .collect();
        racers
            .into_iter()
            .map(|racer| racer.join().unwrap())
            .collect()
    });
    let winner = match outcomes[..] {
        [Ok(Outcome::Committed(digest)), Ok(Outcome::Conflict)]
        | [Ok(Outcome::Conflict), Ok(Outcome::Committed(digest))] => digest,
        _ => panic!("{outcomes:?}"),
    };
    let mut net = https();
    let stored = a
        .call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&[6; 16]),
        )
        .unwrap();
    assert_eq!(sha256(&stored), winner);
}

// A bad origin, certificate or address fails before the database is
// opened, so a failed start never initializes or changes it.
#[test]
fn failed_starts_leave_the_database_untouched() {
    let dir = Scratch::new();
    let database = Database::new();
    certificates(&dir.0, &[HUB_B.1]);
    let busy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let good = config(&dir.0, &database, HUB_B);
    let cases = [
        Config {
            origin: "https://Hub-B.example.com".into(),
            ..good.clone()
        },
        Config {
            certificate: dir.0.join("missing.pem"),
            ..good.clone()
        },
        Config {
            bind: busy.local_addr().unwrap(),
            ..good.clone()
        },
    ];
    for config in cases {
        let error = Instance::start(&config).err().unwrap();
        assert!(
            matches!(
                (
                    &error,
                    config.origin == good.origin,
                    config.bind == good.bind
                ),
                (StartError::Origin, false, true)
                    | (StartError::Tls(_), true, true)
                    | (StartError::Io(_), true, false)
            ),
            "{error}"
        );
        assert_eq!(database.tables(), 0, "{error}");
    }
    assert!(Instance::start(&good).is_ok());
    assert_ne!(database.tables(), 0);
}

// A replacement started while the old instance still drains waits for its
// database, up to `instance_wait`, instead of failing the deployment.
#[test]
fn a_second_instance_waits_for_the_first_to_release_the_database() {
    let dir = Scratch::new();
    let database = Database::new();
    certificates(&dir.0, &[HUB_B.1]);
    let good = config(&dir.0, &database, HUB_B);
    let first = Instance::start(&good).unwrap();
    let impatient = Config {
        instance_wait: Duration::ZERO,
        ..good.clone()
    };
    assert!(matches!(
        Instance::start(&impatient),
        Err(StartError::Database(OpenError::InstanceHeld))
    ));
    // A migration would change the schema under the serving Hub.
    let refused = newt_hub_server::migrate(&good.database, &good.origin).unwrap_err();
    assert!(refused.contains("another Hub instance"), "{refused}");
    let patient = thread::spawn(move || Instance::start(&good).map(drop));
    thread::sleep(Duration::from_secs(1));
    // Still waiting: it cannot start while the first holds the database.
    assert!(!patient.is_finished());
    drop(first);
    patient.join().unwrap().unwrap();
}

// add-a-newt runs beside a serving Hub, so it never initializes a database,
// and a setup file names its origin, so it is never issued for another Hub's
// database.
#[test]
fn a_setup_file_needs_a_database_bound_to_its_origin() {
    let dir = Scratch::new();
    let database = Database::new();
    let config = config(
        &dir.0,
        &database,
        ("https://hub.readnewt.com", "hub.readnewt.com"),
    );
    let setup = dir.0.join("newt-sync.txt");
    assert!(newt_hub_server::add_a_newt(&config, &setup).is_err());
    assert_eq!(database.tables(), 0);
    newt_hub_server::migrate(&config.database, HUB_A.0).unwrap();
    let refused = newt_hub_server::add_a_newt(&config, &setup).unwrap_err();
    assert!(refused.contains("belongs to"), "{refused}");
    assert!(!setup.exists());
}

#[test]
fn official_setup_file_names_the_ca_profile_instead_of_the_private_listener_pin() {
    let dir = Scratch::new();
    let database = Database::new();
    let config = config(
        &dir.0,
        &database,
        ("https://hub.readnewt.com", "hub.readnewt.com"),
    );
    let setup = dir.0.join("newt-sync.txt");
    newt_hub_server::migrate(&config.database, &config.origin).unwrap();
    newt_hub_server::add_a_newt(&config, &setup).unwrap();
    let text = std::fs::read_to_string(setup).unwrap();
    let lines = text.lines().collect::<Vec<_>>();
    assert_eq!(
        &lines[..4],
        &["newt-sync 1", "first", "https://hub.readnewt.com", "ca"]
    );
    assert_eq!(lines[4].len(), 64);
}

#[test]
fn a_first_file_claims_one_empty_collection_across_concurrent_https_requests() {
    let dir = Scratch::new();
    let database = Database::new();
    certificates(&dir.0, &[HUB_A.1]);
    let config = config(&dir.0, &database, HUB_A);
    let instance = Instance::start(&config).unwrap();
    let address = instance.address();
    let setup = dir.0.join("newt-sync.txt");
    newt_hub_server::add_a_newt(&config, &setup).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&setup).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(newt_hub_server::add_a_newt(&config, &setup).is_err());
    let text = std::fs::read_to_string(&setup).unwrap();
    let lines = text.lines().collect::<Vec<_>>();
    assert_eq!(&lines[..3], &["newt-sync 1", "first", HUB_A.0]);
    assert_eq!(lines[3].len(), 64);
    let token =
        std::array::from_fn(|i| u8::from_str_radix(&lines[4][2 * i..2 * i + 2], 16).unwrap());
    let ca = dir.0.join("ca.pem");
    let start = Barrier::new(2);
    let results = thread::scope(|scope| {
        let claim = |n, fixture_name| {
            let mut net = Https::new(address, HUB_A.1, &ca);
            let genesis = fixture(fixture_name);
            let mut scratch = [0; 512];
            let request =
                newt_hub_protocol::client::setup_request(&token, &[n; 16], &genesis, &mut scratch)
                    .unwrap();
            start.wait();
            net.send("setup/first", &["application/cbor"], request.to_vec())
                .unwrap()
                .0
        };
        let a = scope.spawn(move || claim(20, "genesis"));
        let b = scope.spawn(move || claim(21, "other-genesis"));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(
        results
            .iter()
            .filter(|&&status| status == StatusCode::OK)
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|&&status| status == StatusCode::FORBIDDEN)
            .count(),
        1
    );

    let join = dir.0.join("join.txt");
    newt_hub_server::add_a_newt(&config, &join).unwrap();
    let text = std::fs::read_to_string(join).unwrap();
    assert_eq!(text.lines().nth(1), Some("join"));
}

#[test]
fn local_control_fences_setup_and_sync_on_a_running_hub() {
    use std::{fs, process::Command};

    let dir = Scratch::new();
    let database = Database::new();
    certificates(&dir.0, &[HUB_A.1]);
    let mut config = config(&dir.0, &database, HUB_A);
    let control_dir = dir.0.join("control");
    fs::create_dir(&control_dir).unwrap();
    config.control_directory = Some(control_dir.clone());
    let (collection, grant) = provision(&config.database, HUB_A.0, |hub| {
        let collection = hub.install_collection(&fixture("genesis")).unwrap();
        (collection, hub.issue_grant(collection, A).unwrap())
    });
    let instance = Instance::start(&config).unwrap();
    let mut net = Https::new(instance.address(), HUB_A.1, &dir.0.join("ca.pem"));
    let challenge = [0x81, 0x50].into_iter().chain(grant).collect::<Vec<_>>();
    let post = |net: &mut Https, op, bytes: &[u8]| {
        net.send(op, &["application/cbor"], bytes.to_vec())
            .unwrap()
            .0
    };
    let command = |command, expected: &[u8]| {
        let output = Command::new(env!("CARGO_BIN_EXE_newt-hub"))
            .args(["control", command])
            .arg(&control_dir)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, expected);
        output.stderr
    };
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    assert_eq!(post(&mut net, "challenge", &challenge), unavailable);
    command("pause-enrollment", b"closed\n");
    assert_eq!(post(&mut net, "challenge", &challenge), unavailable);

    command("open", b"open\n");
    let invite = dir.0.join("newt-sync.txt");
    assert!(newt_hub_server::add_a_newt(&config, &invite).is_ok());
    assert_eq!(post(&mut net, "challenge", &challenge), StatusCode::OK);
    assert_eq!(post(&mut net, "setup/first", &[]), StatusCode::BAD_REQUEST);

    command("pause-enrollment", b"sync-only\n");
    assert_eq!(post(&mut net, "setup/first", &[]), unavailable);
    assert_eq!(post(&mut net, "setup/join", &[]), StatusCode::BAD_REQUEST);
    command("pause-pairing", b"paused\n");
    assert_eq!(
        command("status", b"sync-only\n"),
        b"pairing control: paused\n"
    );
    assert_eq!(post(&mut net, "setup/join", &[]), unavailable);
    command("resume-pairing", b"enabled\n");
    assert_eq!(
        command("status", b"sync-only\n"),
        b"pairing control: enabled\n"
    );
    assert!(newt_hub_server::add_a_newt(&config, &dir.0.join("second")).is_err());
    assert!(!dir.0.join("second").exists());
    assert_eq!(post(&mut net, "challenge", &challenge), StatusCode::OK);
    let reader = Client::new(HUB_A.0, &ca_trust(HUB_A.1), grant, collection, Key::new(2)).unwrap();
    assert_eq!(
        reader.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&[5; 16])
        ),
        Ok(vec![0xf6])
    );

    command("suspend-sync", b"closed\n");
    assert_eq!(post(&mut net, "record/read", &[]), unavailable);
    command("resume-sync", b"sync-only\n");
    assert_eq!(post(&mut net, "challenge", &challenge), StatusCode::OK);
    fs::write(control_dir.join("mode"), b"open\ninvalid").unwrap();
    assert_eq!(post(&mut net, "challenge", &challenge), unavailable);
    drop(instance);
    let restarted = Instance::start(&config).unwrap();
    let mut net = Https::new(restarted.address(), HUB_A.1, &dir.0.join("ca.pem"));
    assert_eq!(
        net.send("challenge", &["application/cbor"], challenge)
            .unwrap()
            .0,
        unavailable
    );
}

#[test]
fn local_control_retire_denies_a_stolen_device_without_fencing_the_collection() {
    use std::{fs, process::Command};

    use newt_hub_protocol::hub::storage::{Storage, Transaction};

    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();

    let dir = Scratch::new();
    let database = Database::new();
    certificates(&dir.0, &[HUB_A.1]);
    let mut config = config(&dir.0, &database, HUB_A);
    let control_dir = dir.0.join("control");
    fs::create_dir(&control_dir).unwrap();
    config.control_directory = Some(control_dir.clone());
    let genesis = fixture("genesis");
    let first_add = fixture("first-add");
    let added = state(&genesis, &["first-add"]);
    let (collection, grant_a) = provision(&config.database, HUB_A.0, |hub| {
        let collection = hub.install_collection(&genesis).unwrap();
        (collection, hub.issue_grant(collection, A).unwrap())
    });
    let instance = Instance::start(&config).unwrap();
    let mut net = Https::new(instance.address(), HUB_A.1, &dir.0.join("ca.pem"));
    let trust = ca_trust(HUB_A.1);
    let run_control_on = |url: &str, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_newt-hub"))
            .env(DATABASE_URL, url)
            .arg("control")
            .args(args)
            .output()
            .unwrap()
    };
    let url = database.url_text();
    let run_control = |args: &[&str]| run_control_on(&url, args);
    let control_path = control_dir.to_str().unwrap();
    assert!(run_control(&["resume-sync", control_path]).status.success());
    assert!(
        run_control(&["pause-pairing", control_path])
            .status
            .success()
    );

    let a = Client::new(HUB_A.0, &trust, grant_a, collection, Key::new(2)).unwrap();
    assert_eq!(
        a.mutate(
            &mut net,
            Operation::RosterCommit,
            &client::roster_commit(&first_add, &[fixture("first-wrap")]).unwrap()
        ),
        Ok(Outcome::Committed(added.head))
    );
    let grant_b = provision(&config.database, HUB_A.0, |hub| {
        hub.issue_grant(collection, B).unwrap()
    });
    let b = Client::new(HUB_A.0, &trust, grant_b, collection, Key::new(4)).unwrap();
    let read = client::record_read(&[5; 16]);
    assert_eq!(
        b.call(&mut net, Operation::RecordRead, &read),
        Ok(vec![0xf6])
    );

    // Obtain a live challenge and signed request for B before retiring it.
    let pre_signed = {
        let mut unsent = Unsent(&mut net, None);
        assert!(b.call(&mut unsent, Operation::RecordRead, &read).is_err());
        unsent.1.unwrap()
    };

    let collection_hex = hex(&collection);
    let b_hex = hex(&B);
    assert_eq!(
        run_control(&["retire", &collection_hex]).status.code(),
        Some(2)
    );
    assert!(
        !run_control(&["retire", "not-hex", &b_hex, control_path])
            .status
            .success()
    );
    let empty = database.cluster.database();
    let missing = run_control_on(
        &database.cluster.url_text(&empty),
        &["retire", &collection_hex, &b_hex, control_path],
    );
    assert!(!missing.status.success());
    assert_eq!(
        database.cluster.tables(&empty),
        0,
        "retire must never initialize a database"
    );
    // Each refusal rolls back: no row changes.
    let before = snapshot(&mut database.admin());
    for (origin, message) in [
        ("http://hub-a.example.com", "needs a canonical HTTPS origin"),
        ("https://other.example.com", "the database belongs to"),
    ] {
        let refused = run_control(&[
            "retire",
            &collection_hex,
            &b_hex,
            control_path,
            "--expected-origin",
            origin,
        ]);
        let error = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(1), "{error}");
        assert!(error.contains(message), "{error}");
        assert_eq!(snapshot(&mut database.admin()), before);
    }
    let bad_collection = run_control(&["retire", &"aa".repeat(32), &b_hex, control_path]);
    assert!(!bad_collection.status.success());
    assert!(String::from_utf8_lossy(&bad_collection.stderr).contains("unknown collection"));
    assert_eq!(snapshot(&mut database.admin()), before);
    let bad_device = run_control(&["retire", &collection_hex, &"bb".repeat(16), control_path]);
    assert!(!bad_device.status.success());
    assert!(String::from_utf8_lossy(&bad_device.stderr).contains("unknown device"));
    assert_eq!(snapshot(&mut database.admin()), before);
    let a_hex = hex(&A);
    let authority = run_control(&["retire", &collection_hex, &a_hex, control_path]);
    assert!(!authority.status.success());
    assert!(
        String::from_utf8_lossy(&authority.stderr)
            .contains("refusing to retire the collection authority")
    );
    assert_eq!(snapshot(&mut database.admin()), before);

    // Retire B inside the control fence; second run (uppercase hex) is idempotent.
    let first = run_control(&[
        "retire",
        &collection_hex,
        &b_hex,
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
    let second = run_control(&[
        "retire",
        &collection_hex.to_uppercase(),
        &b_hex.to_uppercase(),
        control_path,
    ]);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(second.stdout, b"retired\n");
    assert_eq!(
        run_control(&["status", control_path]).stdout,
        b"sync-only\n"
    );

    // B is denied on its pre-issued signed call and on new challenges.
    let refused = (StatusCode::FORBIDDEN, Vec::new());
    let cbor = "application/cbor";
    assert_eq!(
        net.send("record/read", &[cbor], pre_signed).unwrap(),
        refused
    );
    let b_challenge = [0x81, 0x50].into_iter().chain(grant_b).collect::<Vec<_>>();
    assert_eq!(
        net.send("challenge", &[cbor], b_challenge).unwrap(),
        refused
    );
    assert_eq!(
        b.call(&mut net, Operation::RecordRead, &read),
        Err(client::Error::Refused)
    );

    // Unretired device A keeps syncing; no cutover fence was started.
    let sealed = seal(added, [5; 16], 0x5a);
    assert_eq!(
        a.mutate(
            &mut net,
            Operation::RecordCas,
            &client::record_cas(None, &sealed).unwrap()
        ),
        Ok(Outcome::Committed(sha256(&sealed)))
    );
    assert_eq!(a.call(&mut net, Operation::RecordRead, &read), Ok(sealed));

    let (mut store, _) = newt_hub_server::pg::PgStorage::open_existing(
        &config.database,
        newt_hub_server::pg::Limits::default(),
    )
    .unwrap();
    store
        .transaction(|tx| {
            assert!(tx.retired(&collection, &B)?);
            assert!(!tx.collection(&collection)?.unwrap().fenced);
            assert!(tx.cutover(&collection)?.is_none());
            Ok(())
        })
        .unwrap();
}

#[test]
fn https_negotiates_x25519mlkem768_and_interoperates_with_classical_tls() {
    use tokio_rustls::rustls::{
        DEFAULT_VERSIONS, NamedGroup, ProtocolVersion, SupportedProtocolVersion,
        crypto::{CryptoProvider, aws_lc_rs},
        version::{TLS12, TLS13},
    };

    assert_eq!(
        aws_lc_rs::default_provider()
            .kx_groups
            .first()
            .map(|group| group.name()),
        Some(NamedGroup::X25519MLKEM768),
        "default aws-lc-rs provider must prioritize X25519MLKEM768"
    );

    let dir = Scratch::new();
    let database = Database::new();
    let (_, host) = HUB_A;
    certificates(&dir.0, &[host]);
    let instance = Instance::start(&config(&dir.0, &database, HUB_A)).unwrap();
    let address = instance.address();
    let ca = dir.0.join("ca.pem");

    let negotiate = |provider: CryptoProvider, versions: &[&'static SupportedProtocolVersion]| {
        let mut net = Https::with_tls(address, host, &ca, provider, versions);
        let (status, _) = net
            .send("challenge", &["application/cbor"], Vec::new())
            .unwrap();
        let (version, group) = net.negotiated.unwrap();
        (version, group, status)
    };

    // Dual-version PQ-capable client negotiates TLS 1.3 with hybrid X25519MLKEM768.
    assert_eq!(
        negotiate(aws_lc_rs::default_provider(), DEFAULT_VERSIONS),
        (
            ProtocolVersion::TLSv1_3,
            NamedGroup::X25519MLKEM768,
            StatusCode::BAD_REQUEST,
        )
    );

    // Classical-only TLS 1.3 client still interoperates cleanly.
    let classical_tls13 = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1],
        ..aws_lc_rs::default_provider()
    };
    assert_eq!(
        negotiate(classical_tls13, &[&TLS13]),
        (
            ProtocolVersion::TLSv1_3,
            NamedGroup::X25519,
            StatusCode::BAD_REQUEST,
        )
    );

    // Classical TLS 1.2 client (matching X3 Mbed TLS 3.6.5) still interoperates.
    let classical_tls12 = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::SECP256R1, aws_lc_rs::kx_group::X25519],
        ..aws_lc_rs::default_provider()
    };
    assert_eq!(
        negotiate(classical_tls12, &[&TLS12]),
        (
            ProtocolVersion::TLSv1_2,
            NamedGroup::secp256r1,
            StatusCode::BAD_REQUEST,
        )
    );
}
