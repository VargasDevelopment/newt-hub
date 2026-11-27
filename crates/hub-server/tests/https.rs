//! TEST-S4-01 over real HTTPS on loopback, against two independently
//! configured instances, each with its own origin, certificate and database.

mod support;

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
};

use hyper::StatusCode;
use newt_hub_protocol::{
    crypto::sha256,
    hub::{
        Hash, Id, MAX_BODY, Operation,
        client::{self, Client, Outcome},
    },
};
use newt_hub_server::{Config, Instance};
use support::{Https, Key, Scratch, ca_trust, certificates, fixture, provision, seal, state};

const A: Id = [1; 16];
const B: Id = [2; 16];
const HUB_A: (&str, &str) = ("https://hub-a.example.com", "hub-a.example.com");
// The origin port is what devices dial; the test binds an ephemeral port.
const HUB_B: (&str, &str) = ("https://hub-b.example.com:8443", "hub-b.example.com");

struct Provisioned {
    instance: Instance,
    database: std::path::PathBuf,
    collection: Hash,
    other: Hash,
    a: Id,
    o: Id,
}

/// Install the genesis collection with A's grant and a second collection
/// with its own device grant, then start the instance on loopback.
fn start(dir: &Path, (origin, host): (&str, &str)) -> Provisioned {
    let database = dir.join(format!("{host}.sqlite"));
    let (collection, other, a, o) = provision(&database, origin, |hub| {
        let collection = hub.install_collection(&fixture("genesis")).unwrap();
        let other = hub.install_collection(&fixture("other-genesis")).unwrap();
        let a = hub.issue_grant(collection, A).unwrap();
        let o = hub.issue_grant(other, [70; 16]).unwrap();
        (collection, other, a, o)
    });
    let instance = Instance::start(&Config {
        origin: origin.into(),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        certificate: dir.join(format!("{host}.pem")),
        private_key: dir.join(format!("{host}.key")),
        database: database.clone(),
    })
    .unwrap();
    Provisioned {
        instance,
        database,
        collection,
        other,
        a,
        o,
    }
}

// TEST-S4-01. The same client and transport code serves two independent
// Hubs: A adds B, writes a position B reads back, and a grant for another
// collection sees an absent book and the same refusal as for an unknown head.
#[test]
fn one_client_reaches_two_independent_https_hubs() {
    let dir = Scratch::new();
    certificates(&dir.0, &[HUB_A.1, HUB_B.1]);
    let genesis = fixture("genesis");
    let added = state(&genesis, &["first-add"]);
    for hub in [HUB_A, HUB_B] {
        let (origin, host) = hub;
        let served = start(&dir.0, hub);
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
                &client::roster_commit(&fixture("first-add"))
            ),
            Ok(Outcome::Committed(added.head)),
            "{origin}"
        );
        // Provision B's grant while the instance serves.
        let b_grant = provision(&served.database, origin, |hub| {
            hub.issue_grant(served.collection, B).unwrap()
        });
        let b = client(b_grant, served.collection, 4);
        let sealed = seal(added, [5; 16]);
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
    let served = start(&dir.0, HUB_B);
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
    assert_eq!(net.send("record/read", cbor, replay).unwrap(), refused);
    let unknown = [0x81, 0x50].into_iter().chain([0xee; 16]).collect();
    assert_eq!(net.send("challenge", cbor, unknown).unwrap(), refused);

    for (suffix, content_type, body, status) in [
        (
            "record/read",
            cbor,
            vec![0; MAX_BODY + 1],
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            "record/read",
            "application/json",
            vec![0x80],
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        ("setup", cbor, vec![0x80], StatusCode::NOT_FOUND),
        ("record/read", cbor, vec![0x80], StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            net.send(suffix, content_type, body).unwrap().0,
            status,
            "{suffix} {content_type}"
        );
    }

    drop(served);
    assert_eq!(
        a.call(&mut net, Operation::RecordRead, &read),
        Err(client::Error::Pending)
    );
    assert_eq!(net.pauses, [1, 2, 4]);
}
