use std::{path::Path, sync::Barrier, time::Duration};

use newt_hub_protocol::{
    client::pairing::{Opened, PairingRequest, Redeemed, redeem_code},
    hub::{
        RELAY_TTL,
        client::{self as host, Client, Failure, Outcome, Transport},
        pairing::{Endpoint, Identity, Inviter, Joiner, Wraps, approve},
    },
    roster::durable::DurableRoster,
    verify::p256_point,
    wire::{Codec, Form, Name, V1Bounds},
};
use newt_hub_server::{Config, Deadlines, Instance};

use super::*;
use crate::support::{Https, Unsent, ca_trust, certificates, entropy, hex, seal, state};
use hyper::StatusCode;

const HOST: &str = "hub.example.com";
const MAIN: u8 = 42;
const INDEX: u8 = 10;

fn enrollment(net: &mut impl Transport, id: u8, grant: u8) -> Client<Key> {
    let genesis = genesis(id);
    net.post(PUBLIC, &request(ORIGIN, grant, &genesis, 2))
        .unwrap();
    Client::new(
        ORIGIN,
        &ca_trust(HOST),
        [grant; 16],
        sha256(&genesis),
        Key::new(2),
    )
    .unwrap()
}

fn open(net: &mut impl Transport, main: &Client<Key>) -> Opened {
    let mut scratch = [0; 1];
    let request = PairingRequest::Open.encode(&mut scratch).unwrap();
    let reply = main.call(net, Operation::PairingOpen, request).unwrap();
    Opened::decode(&reply).unwrap()
}

fn member() -> Vec<u8> {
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

fn redeem_request(code: u32) -> Vec<u8> {
    redeem_code(code, &member(), &mut [0; 512])
        .unwrap()
        .to_vec()
}

fn redeem(net: &mut impl Transport, code: u32) -> Redeemed {
    let reply = net
        .post(Operation::PairingRedeem, &redeem_request(code))
        .unwrap();
    Redeemed::decode(&reply).unwrap()
}

fn joining(redeemed: &Redeemed) -> Client<Key> {
    Client::new(
        ORIGIN,
        &ca_trust(HOST),
        redeemed.grant,
        redeemed.collection,
        Key::new(4),
    )
    .unwrap()
}

fn cancel(net: &mut impl Transport, reader: &Client<Key>, opened: &Opened) {
    let mut scratch = [0; 20];
    let body = PairingRequest::Cancel(&opened.attempt)
        .encode(&mut scratch)
        .unwrap();
    assert_eq!(
        reader.call(net, Operation::PairingCancel, body),
        Ok(vec![0xf6])
    );
}

fn relay(
    net: &mut impl Transport,
    reader: &Client<Key>,
    opened: &Opened,
    step: usize,
    message: Option<&[u8]>,
) -> host::Result<Vec<u8>> {
    reader.call(
        net,
        Operation::Relay,
        &host::relay(&opened.attempt, step, message).unwrap(),
    )
}

fn https_config(dir: &Path, database: &Database) -> Config {
    certificates(dir, &[HOST]);
    Config {
        origin: ORIGIN.into(),
        enrollment_capacity: Some(2),
        bind: "127.0.0.1:0".parse().unwrap(),
        certificate: dir.join(format!("{HOST}.pem")),
        private_key: dir.join(format!("{HOST}.key")),
        database: database.url(),
        instance_wait: Duration::from_secs(5),
        deadlines: Deadlines::default(),
        control_directory: None,
        trusted_proxy: None,
        log_device_key: None,
        max_records: newt_hub_protocol::hub::MAX_RECORDS.try_into().unwrap(),
    }
}

#[test]
fn two_public_collections_pair_independently_over_https_after_a_restart() {
    let dir = Scratch::new();
    let database = Database::new();
    let config = https_config(&dir.0, &database);
    let instance = Instance::start(&config).unwrap();
    let mut net = Https::new(instance.address(), HOST, &dir.0.join("ca.pem"));
    let a = enrollment(&mut net, 42, 10);
    let book = [1; 16];
    let write = |net: &mut Https, main: &Client<Key>, id| {
        let sealed = seal(state(&genesis(id), &[]), book, id);
        assert_eq!(
            main.mutate(
                net,
                Operation::RecordCas,
                &host::record_cas(None, &sealed).unwrap()
            ),
            Ok(Outcome::Committed(sha256(&sealed))),
        );
    };
    write(&mut net, &a, 42);
    drop((net, instance));

    let instance = Instance::start(&config).unwrap();
    let mut net = Https::new(instance.address(), HOST, &dir.0.join("ca.pem"));
    let b = enrollment(&mut net, 43, 11);
    write(&mut net, &b, 43);
    let a_open = open(&mut net, &a);
    let b_open = open(&mut net, &b);
    assert_ne!(a_open.code, b_open.code);
    for (main, id, opened) in [(&b, 43, b_open), (&a, 42, a_open)] {
        pair_and_sync(&mut net, main, id, &opened, book);
    }
}

fn pair_and_sync(net: &mut Https, main: &Client<Key>, id: u8, opened: &Opened, book: [u8; 16]) {
    let genesis = genesis(id);
    let collection = sha256(&genesis);
    let redeemed = redeem(net, opened.code);
    assert_eq!(redeemed.collection, collection);
    assert_eq!(redeemed.attempt, opened.attempt);
    let joining = joining(&redeemed);
    let read = host::record_read(&book);
    let attempt_write = host::record_cas(None, &seal(state(&genesis, &[]), [2; 16], 9)).unwrap();
    assert_eq!(
        joining.call(net, Operation::RecordRead, &read),
        Err(host::Error::Refused)
    );
    assert_eq!(
        joining.call(net, Operation::RecordCas, &attempt_write),
        Err(host::Error::Refused)
    );
    assert_eq!(
        joining.call(net, Operation::PairingOpen, &[0x80]),
        Err(host::Error::Refused)
    );

    let main_dir = Scratch::new();
    let join_dir = Scratch::new();
    let mut roster = DurableRoster::initialize(&main_dir.0, &collection, &genesis).unwrap();
    let trust = ca_trust(HOST);
    let endpoint = Endpoint {
        origin: ORIGIN,
        trust: &trust,
    };
    let primary = Codec::new(&V1Bounds, p256_point)
        .decode(Form::Genesis, &genesis)
        .unwrap()
        .named(Name::Initial)
        .unwrap();
    let signing = Key::new(1);
    let main_service = Key::new(2);
    let join_signing = Key::new(3);
    let join_service = Key::new(4);
    let member = member();
    let wrap_key = hex("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8")
        .try_into()
        .unwrap();
    let (mut a, hello) = Inviter::open(
        &mut entropy(5),
        &roster,
        Identity {
            descriptor: primary.encoded(),
            signing: &signing,
            service: &main_service,
        },
        &endpoint,
        0,
    )
    .unwrap();
    let mut b = Joiner::open(
        &mut entropy(6),
        Identity {
            descriptor: &member,
            signing: &join_signing,
            service: &join_service,
        },
        &wrap_key,
        &endpoint,
        &join_dir.0,
        0,
    )
    .unwrap();

    let mut message = Some(hello);
    for step in 1..=11 {
        let (writer, reader) = if step % 2 == 1 {
            (main, &joining)
        } else {
            (&joining, main)
        };
        if step == 2 {
            let mut mismatched = message.clone().unwrap();
            let at = mismatched
                .windows(member.len())
                .position(|bytes| bytes == member)
                .unwrap();
            // The descriptor starts with its array header and the b16 ID header.
            mismatched[at + 2] ^= 1;
            assert_eq!(
                relay(net, writer, opened, step, Some(&mismatched)),
                Err(host::Error::Refused)
            );
        }
        relay(net, writer, opened, step, message.as_deref()).unwrap();
        let reply = relay(net, reader, opened, step, None).unwrap();
        let received = host::relay_message(&reply).unwrap().unwrap();
        message = if step % 2 == 1 {
            b.receive(step, received, 0)
        } else {
            a.receive(step, received, 0)
        }
        .unwrap();
        if step == 6 {
            let digits = a.digits().unwrap();
            assert_eq!(b.digits(), Some(digits));
            assert!(digits.iter().all(|group| (1000..=9191).contains(group)));
            assert_eq!(b.confirm(0), Ok(None));
            message = Some(a.confirm(0).unwrap());
        }
    }

    let evidence = relay(net, main, opened, 11, None).unwrap();
    approve(
        &mut roster,
        &endpoint,
        host::relay_message(&evidence).unwrap().unwrap(),
        &mut entropy(7),
        &[1; 32],
        &[2; 32],
        &signing,
    )
    .unwrap();
    let package = roster.retry().unwrap().unwrap();
    let head = roster
        .verified()
        .unwrap()
        .advance(&package.successor)
        .unwrap()
        .checkpoint();
    assert_eq!(
        joining.call(net, Operation::RecordRead, &read),
        Err(host::Error::Refused)
    );
    let signed_read = {
        let mut unsent = Unsent(net, None);
        assert_eq!(
            joining.call(&mut unsent, Operation::RecordRead, &read),
            Err(host::Error::Refused)
        );
        unsent.1.unwrap()
    };
    assert_eq!(
        main.mutate(
            net,
            Operation::RosterCommit,
            &host::roster_commit(&package.successor, &package.wraps).unwrap()
        ),
        Ok(Outcome::Committed(head.head)),
    );

    let (status, position) = net
        .send(
            Operation::RecordRead.suffix(),
            &["application/cbor"],
            signed_read,
        )
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    let chain = joining
        .call(net, Operation::RosterRead, &host::roster_read(None))
        .unwrap();
    let wrap = joining
        .call(
            net,
            Operation::WrapRead,
            &host::wrap_read(&head.head, &[2; 16]),
        )
        .unwrap();
    let active = b
        .activate(
            &chain,
            Wraps {
                enrollment: host::wrap(&wrap).unwrap().unwrap(),
                head: None,
            },
        )
        .unwrap();
    host::open_position(&active.roster, &active.content_key, &book, &position).unwrap();

    let written_book = [2; 16];
    let sealed = seal(head, written_book, 16);
    assert_eq!(
        joining.mutate(
            net,
            Operation::RecordCas,
            &host::record_cas(None, &sealed).unwrap()
        ),
        Ok(Outcome::Committed(sha256(&sealed))),
    );
    let reply = main
        .call(
            net,
            Operation::RecordRead,
            &host::record_read(&written_book),
        )
        .unwrap();
    host::open_position(&active.roster, &active.content_key, &written_book, &reply).unwrap();
}

struct Direct {
    hub: Hub<PgStorage, SystemEntropy>,
    now: u64,
}

impl Direct {
    fn new(database: &Database) -> Self {
        Self {
            hub: hub(database, Some(2)),
            now: 1_000,
        }
    }

    fn redeem_raw(&mut self, code: u32) -> Result<Vec<u8>, Error> {
        self.hub
            .handle(Operation::PairingRedeem, &redeem_request(code), self.now)
    }
}

impl Transport for Direct {
    fn post(&mut self, operation: Operation, body: &[u8]) -> Result<Vec<u8>, Failure> {
        self.hub
            .handle(operation, body, self.now)
            .map_err(|error| match error {
                Error::Refused => Failure::Refused,
                Error::Invalid => Failure::Invalid,
                _ => Failure::Retryable,
            })
    }

    fn pause(&mut self, _: u64) {}
}

#[test]
fn expired_and_unknown_codes_have_the_same_refusal() {
    let database = Database::new();
    let mut net = Direct::new(&database);
    let main = enrollment(&mut net, MAIN, INDEX);
    let opened = open(&mut net, &main);
    assert_eq!(opened.expires_at, net.now + RELAY_TTL);
    let wrong = (opened.code + 1) % 1_000_000;
    assert_eq!(net.redeem_raw(wrong), Err(Error::Refused));
    net.now = opened.expires_at;
    assert_eq!(net.redeem_raw(opened.code), Err(Error::Refused));
    let other_main = enrollment(&mut net, MAIN + 1, INDEX + 1);
    open(&mut net, &other_main);
    let mut store = store(&database);
    store
        .transaction(|tx| {
            assert!(tx.rendezvous(&sha256(&genesis(MAIN)))?.is_none());
            Ok(())
        })
        .unwrap();
}

#[test]
fn exactly_one_joiner_can_redeem_across_two_connections() {
    let database = Database::new();
    let mut first = Direct::new(&database);
    let mut second = Direct::new(&database);
    let main = enrollment(&mut first, MAIN, INDEX);
    let code = open(&mut first, &main).code;
    let barrier = Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let left = scope.spawn(|| {
            barrier.wait();
            first.redeem_raw(code)
        });
        let right = scope.spawn(|| {
            barrier.wait();
            second.redeem_raw(code)
        });
        [left.join().unwrap(), right.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(Error::Refused))
            .count(),
        1
    );
}

#[test]
fn main_cancels_an_unredeemed_code_and_its_relay() {
    let database = Database::new();
    let mut net = Direct::new(&database);
    let main = enrollment(&mut net, MAIN, INDEX);
    let opened = open(&mut net, &main);
    cancel(&mut net, &main, &opened);
    assert_eq!(net.redeem_raw(opened.code), Err(Error::Refused));
    assert_eq!(
        relay(&mut net, &main, &opened, 1, None),
        Err(host::Error::Refused)
    );
}

#[test]
fn joining_newt_cancels_its_attempt_and_main_can_try_again() {
    let database = Database::new();
    let mut net = Direct::new(&database);
    let main = enrollment(&mut net, MAIN, INDEX);
    let opened = open(&mut net, &main);
    let joining = joining(&redeem(&mut net, opened.code));
    cancel(&mut net, &joining, &opened);
    assert_eq!(net.redeem_raw(opened.code), Err(Error::Refused));
    assert_eq!(
        relay(&mut net, &main, &opened, 1, None),
        Err(host::Error::Refused)
    );
    assert_eq!(
        relay(&mut net, &joining, &opened, 1, None),
        Err(host::Error::Refused)
    );
    let next = open(&mut net, &main);
    assert_eq!(redeem(&mut net, next.code).attempt, next.attempt);
}

#[test]
fn opening_again_revokes_the_previous_code_and_attempt() {
    let database = Database::new();
    let mut net = Direct::new(&database);
    let main = enrollment(&mut net, MAIN, INDEX);
    let first = open(&mut net, &main);
    let second = open(&mut net, &main);
    assert_ne!(first.code, second.code);
    assert_eq!(net.redeem_raw(first.code), Err(Error::Refused));
    assert_eq!(
        relay(&mut net, &main, &first, 1, None),
        Err(host::Error::Refused)
    );
    let joining = joining(&redeem(&mut net, second.code));
    let third = open(&mut net, &main);
    assert_eq!(
        relay(&mut net, &joining, &second, 1, None),
        Err(host::Error::Refused)
    );
    assert_eq!(redeem(&mut net, third.code).attempt, third.attempt);
}

#[test]
fn file_and_code_enrollment_cannot_reserve_the_same_relay() {
    let database = Database::new();
    let mut net = Direct::new(&database);
    let main = enrollment(&mut net, MAIN, INDEX);
    let mut invite = [0; 32];
    assert_eq!(net.hub.new_invite(&mut invite, net.now), Ok(false));
    let opened = open(&mut net, &main);
    let file = client::setup_request(&invite, &[23; 16], &member(), &mut [0; 512])
        .unwrap()
        .to_vec();
    assert_eq!(
        net.hub.new_invite(&mut [0; 32], net.now),
        Err(Error::Refused)
    );
    assert_eq!(
        net.hub.handle(Operation::SetupJoin, &file, net.now),
        Err(Error::Refused)
    );
    cancel(&mut net, &main, &opened);
    assert!(net.hub.handle(Operation::SetupJoin, &file, net.now).is_ok());
    assert_eq!(
        main.call(&mut net, Operation::PairingOpen, &[0x80]),
        Err(host::Error::Refused)
    );
    let request = PairingRequest::Cancel(&[23; 16])
        .encode(&mut [0; 20])
        .unwrap()
        .to_vec();
    main.call(&mut net, Operation::PairingCancel, &request)
        .unwrap();
    open(&mut net, &main);
}

#[test]
fn a_signed_add_can_reconcile_after_closure_without_activating_the_grant() {
    for cancel_attempt in [false, true] {
        let database = Database::new();
        let mut net = Direct::new(&database);
        let main = enrollment(&mut net, 1, INDEX);
        let commit = host::roster_commit(&fixture("first-add"), &[fixture("first-wrap")]).unwrap();
        assert_eq!(
            main.mutate(&mut net, Operation::RosterCommit, &commit),
            Err(host::Error::Refused)
        );
        let opened = open(&mut net, &main);
        let redeemed = redeem(&mut net, opened.code);
        let joining = joining(&redeemed);
        assert_eq!(
            main.mutate(&mut net, Operation::RosterCommit, &commit),
            Err(host::Error::Refused)
        );
        if cancel_attempt {
            cancel(&mut net, &main, &opened);
        } else {
            net.now = opened.expires_at;
        }
        assert!(matches!(
            main.mutate(&mut net, Operation::RosterCommit, &commit),
            Ok(Outcome::Committed(_))
        ));
        assert_eq!(
            joining.call(
                &mut net,
                Operation::RecordRead,
                &host::record_read(&[1; 16])
            ),
            Err(host::Error::Refused)
        );
    }
}

#[test]
fn https_limits_guesses_before_testing_the_code() {
    let dir = Scratch::new();
    let database = Database::new();
    let config = https_config(&dir.0, &database);
    let instance = Instance::start(&config).unwrap();
    let mut net = Https::new(instance.address(), HOST, &dir.0.join("ca.pem"));
    let main = enrollment(&mut net, MAIN, INDEX);
    let opened = open(&mut net, &main);
    for guess in 1..=4 {
        let wrong = (opened.code + guess) % 1_000_000;
        let status = if guess <= 3 {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        assert_eq!(
            net.send_with_headers(
                Operation::PairingRedeem.suffix(),
                &["application/cbor"],
                &[("CF-Connecting-IP", &format!("192.0.2.{guess}"))],
                redeem_request(wrong),
            )
            .unwrap(),
            (status, Vec::new()),
        );
    }
    assert_eq!(
        net.send(
            Operation::PairingRedeem.suffix(),
            &["application/cbor"],
            redeem_request(opened.code)
        )
        .unwrap(),
        (StatusCode::TOO_MANY_REQUESTS, Vec::new()),
    );
}

#[test]
fn a_verified_proxy_addresses_each_client_bucket() {
    let dir = Scratch::new();
    let database = Database::new();
    let mut config = https_config(&dir.0, &database);
    config.trusted_proxy = Some((
        "127.0.0.1".into(),
        hyper::header::HeaderName::from_static("cf-connecting-ip"),
    ));
    let instance = Instance::start(&config).unwrap();
    let mut net = Https::new(instance.address(), HOST, &dir.0.join("ca.pem"));
    let mut guess = |ip| {
        net.send_with_headers(
            Operation::PairingRedeem.suffix(),
            &["application/cbor"],
            &[("CF-Connecting-IP", ip)],
            redeem_request(0),
        )
        .unwrap()
    };
    for _ in 0..3 {
        assert_eq!(guess("192.0.2.1"), (StatusCode::FORBIDDEN, Vec::new()));
    }
    assert_eq!(
        guess("192.0.2.1"),
        (StatusCode::TOO_MANY_REQUESTS, Vec::new())
    );
    assert_eq!(guess("192.0.2.2"), (StatusCode::FORBIDDEN, Vec::new()));
}

#[test]
fn pairing_pause_is_independent_of_enrollment_and_sync() {
    use std::{fs, os::unix::fs::symlink};

    use newt_hub_server::{add_a_newt, control};

    let dir = Scratch::new();
    let database = Database::new();
    let mut config = https_config(&dir.0, &database);
    let controls = dir.0.join("controls");
    fs::create_dir(&controls).unwrap();
    control(&controls, "open").unwrap();
    config.control_directory = Some(controls.clone());
    let instance = Instance::start(&config).unwrap();
    let mut net = Https::new(instance.address(), HOST, &dir.0.join("ca.pem"));
    let main = enrollment(&mut net, MAIN, INDEX);
    let file = dir.0.join("join.txt");
    add_a_newt(&config, &file).unwrap();
    let invite = fs::read_to_string(file).unwrap();
    let token = hex(invite.lines().nth(4).unwrap()).try_into().unwrap();
    let attempt = [23; 16];
    let mut scratch = [0; 512];
    let join = client::setup_request(&token, &attempt, &member(), &mut scratch).unwrap();
    let opened = open(&mut net, &main);

    let assert_fenced = |net: &mut Https| {
        for (operation, body) in [
            (Operation::PairingOpen, &[0x80][..]),
            (Operation::PairingRedeem, &redeem_request(opened.code)),
            (Operation::SetupJoin, join),
        ] {
            assert_eq!(
                net.send(operation.suffix(), &["application/cbor"], body.to_vec())
                    .unwrap(),
                (StatusCode::SERVICE_UNAVAILABLE, Vec::new()),
                "{operation:?}"
            );
        }
    };
    let assert_sync_and_cutover = |net: &mut Https| {
        assert_eq!(
            main.call(net, Operation::RecordRead, &host::record_read(&[1; 16])),
            Ok(vec![0xf6])
        );
        assert_eq!(
            net.send(
                Operation::CutoverBegin.suffix(),
                &["application/cbor"],
                Vec::new(),
            )
            .unwrap()
            .0,
            StatusCode::BAD_REQUEST,
        );
    };

    control(&controls, "pause-pairing").unwrap();
    assert_fenced(&mut net);
    assert_sync_and_cutover(&mut net);

    control(&controls, "pause-enrollment").unwrap();
    assert_fenced(&mut net);
    assert_sync_and_cutover(&mut net);
    control(&controls, "resume-pairing").unwrap();

    assert_eq!(redeem(&mut net, opened.code).attempt, opened.attempt);
    cancel(&mut net, &main, &opened);
    let next = open(&mut net, &main);
    assert_eq!(redeem(&mut net, next.code).attempt, next.attempt);
    control(&controls, "pause-pairing").unwrap();
    cancel(&mut net, &main, &next);
    control(&controls, "resume-pairing").unwrap();
    net.post(Operation::SetupJoin, join).unwrap();

    // Even a dangling symlink counts as a pause. A following stat would miss it.
    let latch = controls.join("pairing-paused");
    symlink("absent", &latch).unwrap();
    assert_fenced(&mut net);
    assert_sync_and_cutover(&mut net);

    control(&controls, "suspend-sync").unwrap();
    control(&controls, "resume-pairing").unwrap();
    assert_fenced(&mut net);
    control(&controls, "open").unwrap();
    control(&controls, "mark-restored-closed").unwrap();
    fs::write(controls.join("mode"), b"open\n").unwrap();
    control(&controls, "resume-pairing").unwrap();
    assert_fenced(&mut net);
}
