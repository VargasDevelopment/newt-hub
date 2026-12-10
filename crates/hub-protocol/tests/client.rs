//! The device's client against the host client: same inputs, same bytes.
#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

#[allow(dead_code)]
mod support;

use newt_hub_protocol::{
    client::{
        self, Binding, Body, CHALLENGE_REPLY, Challenge, Cites, Error, MAX_ORDINARY_ENVELOPE,
        MAX_RECEIPT, Operation, Outcome, Position, RECORD_BODY, Read, Request, Service, Writer,
    },
    crypto::{TryCryptoRng, TryRng, sha256},
    ecdsa::{self, SignError},
    hub::{
        self,
        client::{self as host, Client, Failure, Signer, Transport},
        service_proof,
    },
    roster::{Checkpoint, P256},
    verify::HostPort,
    wire::{MAX_ORIGIN, RECORD_BUCKET},
};
use support::hub::*;

const BOOK: [u8; 16] = [5; 16];
const CONTENT: [u8; 32] = [2; 32];
const REVISIONS: [u32; 8] = [1, 23, 24, 255, 256, 65_535, 65_536, u32::MAX];
const VERSIONS: [u64; 4] = [0, 1, 24, 64];

#[test]
fn the_abort_signature_pins_its_tag_and_version() {
    // Canonical [49, 1, b32(0x11...), b32(0x22...)].
    let preimage = [
        &[0x84, 0x18, 0x31, 0x01, 0x58, 0x20][..],
        &[0x11; 32],
        &[0x58, 0x20],
        &[0x22; 32],
    ]
    .concat();
    let form = newt_hub_protocol::wire::Form::CutoverAbort;
    codec().validate(form, &preimage).unwrap();
    assert_eq!(
        client::cutover::abort_digest(&[0x11; 32], &[0x22; 32]).unwrap(),
        sha256(&preimage),
    );
}

fn checkpoint(version: u64, epoch: u64) -> Checkpoint {
    Checkpoint {
        collection: [0xcc; 32],
        head: sha256(&version.to_be_bytes()),
        version,
        epoch,
    }
}

/// Every revision width, writer version, epoch width, predecessor and
/// locator, and both bindings.
fn positions(mut each: impl FnMut(u64, &Position<'_>)) {
    let locators = [vector("Locator", 0), vector("Locator", 1)];
    let mut seed = 0;
    for revision in REVISIONS {
        for version in VERSIONS {
            for epoch in [0, 24] {
                let predecessor = (revision != 1).then(|| sha256(&revision.to_be_bytes()));
                let writer = Binding::Writer(checkpoint(version, epoch));
                let migration = Binding::Migration {
                    parent: checkpoint(version, epoch),
                    target: checkpoint(version + 1, epoch + 1),
                    core: [0xab; 32],
                };
                for binding in [writer, migration] {
                    if matches!(binding, Binding::Migration { .. }) && predecessor.is_none() {
                        continue;
                    }
                    for locator in &locators {
                        seed += 1;
                        each(
                            seed,
                            &Position {
                                book: BOOK,
                                revision,
                                predecessor,
                                binding,
                                locator,
                            },
                        );
                    }
                }
            }
        }
    }
}

/// Answers every challenge and keeps what it was sent.
struct Sent(Vec<Vec<u8>>);

impl Transport for Sent {
    fn post(&mut self, operation: Operation, body: &[u8]) -> Result<Vec<u8>, Failure> {
        let challenge = sha256(&self.0.len().to_be_bytes());
        self.0.push(body.to_vec());
        Ok(match operation {
            Operation::Challenge => [&[0x81, 0x58, 0x20][..], &challenge].concat(),
            _ => vec![0xf6],
        })
    }

    fn pause(&mut self, _: u64) {}
}

fn origins() -> [String; 3] {
    [
        ORIGIN.into(),
        "https://a.example.com:65535".into(),
        // The longest host a descriptor can name.
        format!(
            "https://{}example.com:65535",
            format!("{}.", "a".repeat(59)).repeat(4)
        ),
    ]
}

/// Folds each item, with its length, into one digest.
#[derive(Default)]
struct Fold([u8; 32], usize);

impl Fold {
    fn add(&mut self, bytes: &[u8]) {
        let item = [&self.0[..], &bytes.len().to_be_bytes(), bytes].concat();
        self.0 = sha256(&item);
        self.1 += 1;
    }
}

fn text(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// B's fixture service key.
const SERVICE: [u8; 32] = {
    let mut scalar = [0; 32];
    scalar[31] = 4;
    scalar
};

fn sign(digest: &[u8; 32]) -> Result<[u8; 64], SignError> {
    ecdsa::sign::<HostPort>(&SERVICE, digest, &mut fresh(1))
}

fn ordinary() -> Position<'static> {
    static LOCATOR: std::sync::LazyLock<Vec<u8>> =
        std::sync::LazyLock::new(|| vector("Locator", 0));
    Position {
        book: BOOK,
        revision: 7,
        predecessor: Some([6; 32]),
        binding: Binding::Writer(checkpoint(3, 0)),
        locator: &LOCATOR,
    }
}

fn seal(position: &Position<'_>) -> Vec<u8> {
    let mut out = [0; MAX_ORDINARY_ENVELOPE];
    client::seal_position(&mut fresh(1), &CONTENT, position, &mut out)
        .unwrap()
        .to_vec()
}

fn open(reply: &[u8], key: &[u8; 32], bucket: &mut [u8; RECORD_BUCKET]) -> Result<Vec<u8>, Error> {
    let head = checkpoint(3, 0);
    let Read::Record(envelope) = Read::decode(P256::HOST, reply, &head.collection, &BOOK)? else {
        panic!("not a record");
    };
    let record = envelope.admit(&head, |_| Ok(checkpoint(3, 0)))?;
    record.open(key, bucket).map(<[u8]>::to_vec)
}

// The pins are the bytes the host client wrote before it shared these
// writers, so sharing them changed no form.
#[test]
fn both_clients_write_the_bytes_the_host_client_always_wrote() {
    let mut sealed = Fold::default();
    positions(|seed, position| {
        let envelope = host::seal_position(&mut fresh(seed), &CONTENT, position).unwrap();
        sealed.add(&envelope);
        let mut out = [0xee; MAX_ORDINARY_ENVELOPE + 128];
        let ours = client::seal_position(&mut fresh(seed), &CONTENT, position, &mut out);
        assert_eq!(ours.unwrap(), envelope);
        if matches!(position.binding, Binding::Writer(_)) {
            assert!(envelope.len() <= MAX_ORDINARY_ENVELOPE);
        }
    });
    let envelope = vector("Envelope", 0);
    let mut requests = Fold::default();
    let mut array = |request: Request<'_>, expected: Vec<u8>| {
        requests.add(&expected);
        let mut buffer = [0xee; RECORD_BODY];
        let body = Body::new(&request, &mut buffer).unwrap();
        assert_eq!(*body.digest(), sha256(&expected));
        assert_eq!(buffer[52..][..expected.len()], expected);
    };
    let after = [0x5a; 32];
    array(
        Request::RecordRead { book: &BOOK },
        host::record_read(&BOOK),
    );
    array(Request::RosterRead { after: None }, host::roster_read(None));
    array(
        Request::RosterRead {
            after: Some(&after),
        },
        host::roster_read(Some(&after)),
    );
    for base in [None].into_iter().chain(REVISIONS.map(Some)) {
        array(
            Request::RecordCas {
                base,
                envelope: &envelope,
            },
            host::record_cas(base, &envelope).unwrap(),
        );
    }
    let mut posted = Fold::default();
    for origin in origins() {
        let collection = sha256(origin.as_bytes());
        let grant = [0x9a; 16];
        let service = Service {
            origin: &origin,
            grant: &grant,
            collection: &collection,
        };
        let client = Client::new(&origin, &pin(&origin), grant, collection, Key::new(4)).unwrap();
        for request in [
            Request::RecordRead { book: &BOOK },
            Request::RosterRead { after: None },
            Request::RecordCas {
                base: Some(7),
                envelope: &envelope,
            },
        ] {
            let mut sent = Sent(Vec::new());
            let bytes = match request {
                Request::SetupReconcile => vec![0x80],
                Request::RecordRead { book } => host::record_read(book),
                Request::RosterRead { after } => host::roster_read(after),
                Request::WrapRead { head, device } => host::wrap_read(head, device),
                Request::RecordCas { base, envelope } => host::record_cas(base, envelope).unwrap(),
            };
            client.call(&mut sent, request.operation(), &bytes).unwrap();
            sent.0.iter().for_each(|body| posted.add(body));
            posted.add(
                &service_proof(
                    &origin,
                    &grant,
                    &collection,
                    request.operation(),
                    &[3; 32],
                    &sha256(&bytes),
                )
                .unwrap(),
            );
            assert_eq!(sent.0[0], service.ask());
            let reply = Sent(Vec::new())
                .post(Operation::Challenge, &service.ask())
                .unwrap();
            assert_eq!(reply.len(), CHALLENGE_REPLY);
            let mut buffer = [0xee; RECORD_BODY];
            let mut body = Body::new(&request, &mut buffer).unwrap();
            let challenge = Challenge::decode(&reply).unwrap();
            assert_eq!(body.sign(&service, challenge, sign).unwrap(), sent.0[1]);
        }
    }
    for (fold, count, pin) in [
        (
            sealed,
            240,
            "bd5861ac0810ccf751efb6135f3a56fafa01e1e2b68b5315b310bc10fcef758e",
        ),
        (
            requests,
            12,
            "b3c1fb09383e775c6e6e00defca42694bc36729c9ecc98de9946adc444390c20",
        ),
        (
            posted,
            27,
            "c272c78b8332a7a6a59baac2b3270b89ac57dccd1e6a0a72ec0729d6e1fce8f4",
        ),
    ] {
        assert_eq!((fold.1, text(&fold.0).as_str()), (count, pin));
    }
}

// One device creates, replaces and reads a record with fixed buffers against
// the Hub core. A body is accepted once, and a receipt answers one request.
#[test]
fn a_body_is_served_once_and_its_receipt_answers_only_it() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, named(&["first-add"]), false);
    let grant = net.hub.issue_grant(collection, B).unwrap();
    let service = Service {
        origin: ORIGIN,
        grant: &grant,
        collection: &collection,
    };
    let head = state(&genesis, &["first-add"]);
    let locator = vector("Locator", 0);
    let position = |revision, predecessor| Position {
        book: BOOK,
        revision,
        predecessor,
        binding: Binding::Writer(head),
        locator: &locator,
    };
    let mut first = [0; MAX_ORDINARY_ENVELOPE];
    let first =
        client::seal_position(&mut fresh(1), &CONTENT, &position(1, None), &mut first).unwrap();
    let next = position(2, Some(sha256(first)));
    let mut second = [0; MAX_ORDINARY_ENVELOPE];
    let second = client::seal_position(&mut fresh(2), &CONTENT, &next, &mut second).unwrap();

    let send = |net: &mut Net, body: &mut Body<'_>, service: &Service<'_>| {
        let ask = net
            .hub
            .handle(Operation::Challenge, &service.ask(), net.now)
            .unwrap();
        let challenge = Challenge::decode(&ask).unwrap();
        let operation = body.operation();
        let body = body
            .sign_p256::<HostPort>(service, challenge, &SERVICE, &mut fresh(1))
            .unwrap()
            .to_vec();
        (net.hub.handle(operation, &body, net.now), body)
    };
    let mut buffer = [0; RECORD_BODY];
    let mut create = Body::new(
        &Request::RecordCas {
            base: None,
            envelope: first,
        },
        &mut buffer,
    )
    .unwrap();
    let created = *create.digest();
    let (reply, sent) = send(&mut net, &mut create, &service);
    let reply = reply.unwrap();
    assert!(reply.len() <= MAX_RECEIPT);
    let outcome =
        |reply: &[u8], digest: &[u8; 32]| service.outcome(reply, Operation::RecordCas, digest);
    assert_eq!(
        outcome(&reply, &created),
        Ok(Outcome::Committed(sha256(first)))
    );
    assert_eq!(
        net.hub.handle(Operation::RecordCas, &sent, net.now),
        Err(hub::Error::Refused),
        "replayed"
    );
    // A retry is the same request under a fresh proof, and gets its receipt.
    let (retried, again) = send(&mut net, &mut create, &service);
    assert_eq!(retried, Ok(reply.clone()));
    assert_eq!(again[52..again.len() - 66], sent[52..sent.len() - 66]);
    assert_ne!(again[19..52], sent[19..52]);

    let mut other = [0; RECORD_BODY];
    let mut replace = Body::new(
        &Request::RecordCas {
            base: Some(1),
            envelope: second,
        },
        &mut other,
    )
    .unwrap();
    let replaced = *replace.digest();
    assert_eq!(
        outcome(&reply, &replaced),
        Err(Error::Invalid),
        "another request"
    );
    let (second_reply, _) = send(&mut net, &mut replace, &service);
    assert_eq!(
        outcome(&second_reply.unwrap(), &replaced),
        Ok(Outcome::Committed(sha256(second)))
    );
    for (other, label) in [
        (
            Service {
                origin: "https://other.example.com",
                ..service
            },
            "origin",
        ),
        (
            Service {
                grant: &[9; 16],
                ..service
            },
            "grant",
        ),
        (
            Service {
                collection: &[9; 32],
                ..service
            },
            "collection",
        ),
    ] {
        assert_eq!(
            other.outcome(&reply, Operation::RecordCas, &created),
            Err(Error::Invalid),
            "{label}"
        );
    }
    assert_eq!(
        service.outcome(&reply, Operation::RosterCommit, &created),
        Err(Error::Invalid),
        "operation"
    );

    let read = Request::RecordRead { book: &BOOK };
    let mut buffer = [0; Body::OVERHEAD + 18];
    let mut read = Body::new(&read, &mut buffer).unwrap();
    // A proof for another origin or collection does not open the route.
    for wrong in [
        Service {
            origin: "https://other.example.com",
            ..service
        },
        Service {
            collection: &[9; 32],
            ..service
        },
    ] {
        assert_eq!(
            send(&mut net, &mut read, &wrong).0,
            Err(hub::Error::Refused)
        );
    }
    let reply = send(&mut net, &mut read, &service).0.unwrap();
    let Read::Record(envelope) = Read::decode(P256::HOST, &reply, &collection, &BOOK).unwrap()
    else {
        panic!("not a record");
    };
    assert_eq!(envelope.revision(), Ok(2));
    assert_eq!(envelope.predecessor(), Ok(Some(sha256(first))));
    assert_eq!(envelope.digest(), sha256(second));
    let record = envelope.admit(&head, |_| Ok(head)).unwrap();
    let mut bucket = [0; RECORD_BUCKET];
    assert_eq!(record.open(&CONTENT, &mut bucket).unwrap(), locator);
}

#[test]
fn a_challenge_has_exactly_one_form() {
    let reply = [&[0x81, 0x58, 0x20][..], &[7; 32]].concat();
    assert!(Challenge::decode(&reply).is_ok());
    for length in 0..reply.len() {
        assert!(Challenge::decode(&reply[..length]).is_err(), "{length}");
    }
    let mut longer = reply.clone();
    longer.push(0);
    assert!(Challenge::decode(&longer).is_err());
    for (at, value) in [(0, 0x82), (1, 0x78), (2, 0x1f), (2, 0x21)] {
        let mut other = reply.clone();
        other[at] = value;
        assert!(Challenge::decode(&other).is_err(), "{at}");
    }
}

// Every buffer is the caller's: one byte short is refused, never truncated.
#[test]
fn a_short_buffer_refuses_and_keeps_no_plaintext() {
    const SPACE: Error = Error::Wire(newt_hub_protocol::Error::Space);
    let envelope = seal(&ordinary());
    let cas = Request::RecordCas {
        base: Some(6),
        envelope: &envelope,
    };
    let size = Body::OVERHEAD + 2 + envelope.len();
    let mut buffer = vec![0; size];
    assert!(Body::new(&cas, &mut buffer).is_ok());
    for short in [0, 51, 52, 117, 118, size - 1] {
        assert_eq!(
            Body::new(&cas, &mut buffer[..short]).err(),
            Some(SPACE),
            "{short}"
        );
    }
    let mut out = vec![0; envelope.len()];
    client::seal_position(&mut fresh(1), &CONTENT, &ordinary(), &mut out).unwrap();
    for short in 0..envelope.len() {
        let out = &mut out[..short];
        out.fill(0xee);
        let sealed = client::seal_position(&mut fresh(1), &CONTENT, &ordinary(), out);
        assert_eq!(sealed, Err(SPACE), "{short}");
        assert!(out.iter().all(|&byte| byte == 0), "{short}");
    }
}

// The longest origin a descriptor can name, over a real commit: a device's
// fixed buffers hold the largest reply and body.
#[test]
fn the_largest_forms_fit_their_constants_exactly() {
    let host = [
        "a".repeat(61),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(51),
    ]
    .join(".");
    let origin = format!("https://{host}.example.com:65535");
    assert_eq!(origin.len(), MAX_ORIGIN);
    let genesis = fixture("genesis");
    let mut net = Net::new(&origin);
    let collection = net.preload(&genesis, named(&["first-add"]), false);
    let grant = net.hub.issue_grant(collection, B).unwrap();
    let service = Service {
        origin: &origin,
        grant: &grant,
        collection: &collection,
    };
    let envelope = seal(&Position {
        revision: 1,
        predecessor: None,
        binding: Binding::Writer(state(&genesis, &["first-add"])),
        ..ordinary()
    });
    let create = Request::RecordCas {
        base: None,
        envelope: &envelope,
    };
    let mut buffer = [0; RECORD_BODY];
    let mut body = Body::new(&create, &mut buffer).unwrap();
    let digest = *body.digest();
    let ask = net
        .hub
        .handle(Operation::Challenge, &service.ask(), net.now)
        .unwrap();
    assert_eq!(ask.len(), CHALLENGE_REPLY);
    let challenge = Challenge::decode(&ask).unwrap();
    let body = body.sign(&service, challenge, sign).unwrap();
    let receipt = net.hub.handle(Operation::RecordCas, body, net.now).unwrap();
    assert_eq!(receipt.len(), MAX_RECEIPT - 1);
    assert_eq!(
        service.outcome(&receipt, Operation::RecordCas, &digest),
        Ok(Outcome::Committed(sha256(&envelope)))
    );
    // Batch staging uses a two-byte operation in the same receipt scope.
    let mut batch_receipt = [0; MAX_RECEIPT];
    let mut out = newt_hub_protocol::Encoder::new(&mut batch_receipt);
    out.array(10).unwrap();
    for tag in [32, 1, 1] {
        out.uint(tag).unwrap();
    }
    out.text(service.origin).unwrap();
    out.bytes(service.grant).unwrap();
    out.bytes(service.collection).unwrap();
    out.uint(Operation::CutoverStageBatch as u64).unwrap();
    out.bytes(&digest).unwrap();
    out.uint(1).unwrap();
    out.bytes(&sha256(&envelope)).unwrap();
    let batch_receipt = out.finish();
    assert_eq!(batch_receipt.len(), MAX_RECEIPT);
    assert_eq!(
        service.outcome(batch_receipt, Operation::CutoverStageBatch, &digest),
        Ok(Outcome::Committed(sha256(&envelope)))
    );

    // No Hub holds a roster this old; the codec bounds it all the same.
    let envelope = seal(&Position {
        revision: u32::MAX,
        binding: Binding::Writer(checkpoint(u64::MAX, u64::MAX)),
        ..ordinary()
    });
    assert_eq!(envelope.len(), MAX_ORDINARY_ENVELOPE);
    let replace = Request::RecordCas {
        base: Some(u32::MAX),
        envelope: &envelope,
    };
    let mut body = Body::new(&replace, &mut buffer).unwrap();
    let challenge = Challenge::decode(&ask).unwrap();
    let body = body.sign(&service, challenge, sign).unwrap();
    assert_eq!(body.len(), RECORD_BODY);

    let authority = net.hub.issue_grant(collection, A).unwrap();
    let main = Service {
        grant: &authority,
        ..service
    };
    let challenge = net
        .hub
        .handle(Operation::Challenge, &main.ask(), net.now)
        .unwrap();
    let mut request = [0; Body::OVERHEAD + 1];
    let mut open = client::pairing::PairingRequest::Open
        .body(&mut request)
        .unwrap();
    let signed = open
        .sign(&main, Challenge::decode(&challenge).unwrap(), |digest| {
            Ok(Key::new(2).sign_prehash(digest))
        })
        .unwrap();
    let reply = net
        .hub
        .handle(Operation::PairingOpen, signed, net.now)
        .unwrap();
    assert_eq!(
        client::pairing::Opened::decode(&reply).unwrap().expires_at,
        net.now + hub::RELAY_TTL
    );
    // RecordCas uses a one-byte operation. CutoverAbort needs two.
    assert_eq!(receipt.len() + 1, MAX_RECEIPT);
}

#[test]
fn widest_migration_batches_fit_the_device_and_server_body_bounds() {
    use client::merkle::{BATCH, Fence, MAX_MIGRATION_ENVELOPE, read_capacity, stage_batch};
    use newt_hub_protocol::merkle::Root;

    let mut buffer = [0; 16_000];
    for (version, envelope_size, post_size) in [(64, 750, 12_188), (u64::MAX, 771, 12_524)] {
        let target = checkpoint(version, version);
        let parent = checkpoint(version - 1, version - 1);
        let mut envelope_bytes = [0; MAX_MIGRATION_ENVELOPE];
        let envelope = client::seal_position(
            &mut fresh(1),
            &CONTENT,
            &Position {
                revision: u32::MAX,
                predecessor: Some([9; 32]),
                binding: Binding::Migration {
                    parent,
                    target,
                    core: [7; 32],
                },
                ..ordinary()
            },
            &mut envelope_bytes,
        )
        .unwrap();
        assert_eq!(envelope.len(), envelope_size);
        let batch = stage_batch(
            Fence {
                intent: [1; 32],
                fence: [2; 32],
            },
            [envelope; BATCH].into_iter(),
            &mut buffer,
        )
        .unwrap();
        assert_eq!(batch.request().len() + Body::OVERHEAD, post_size);
    }
    assert_eq!(MAX_MIGRATION_ENVELOPE, 771);
    for count in [4_096, 65_536] {
        let root = Root {
            count,
            hash: [3; 32],
        };
        assert_eq!(read_capacity(root, Some(root)), BATCH);
    }
    let biggest = Root {
        count: u32::MAX,
        hash: [3; 32],
    };
    assert!((1..BATCH).contains(&read_capacity(biggest, Some(biggest))));
}

#[test]
fn a_receipt_names_an_identity_only_when_it_committed() {
    let service = Service {
        origin: ORIGIN,
        grant: &[9; 16],
        collection: &[8; 32],
    };
    let read = |outcome: u64, identity: Option<[u8; 32]>| {
        let mut out = [0; MAX_RECEIPT];
        let mut out = newt_hub_protocol::Encoder::new(&mut out);
        out.array(10).unwrap();
        [32, 1, 1]
            .iter()
            .for_each(|&value| out.uint(value).unwrap());
        out.text(service.origin).unwrap();
        out.bytes(service.grant).unwrap();
        out.bytes(service.collection).unwrap();
        out.uint(Operation::RecordCas as u64).unwrap();
        out.bytes(&[7; 32]).unwrap();
        out.uint(outcome).unwrap();
        match identity {
            Some(digest) => out.bytes(&digest).unwrap(),
            None => out.null().unwrap(),
        }
        service.outcome(out.finish(), Operation::RecordCas, &[7; 32])
    };
    let digest = [6; 32];
    assert_eq!(read(1, Some(digest)), Ok(Outcome::Committed(digest)));
    assert_eq!(read(2, None), Ok(Outcome::Conflict));
    assert_eq!(read(3, None), Ok(Outcome::Pending));
    assert_eq!(read(4, None), Err(Error::Refused));
    assert_eq!(read(1, None), Err(Error::Invalid));
    for outcome in 2..=4 {
        assert_eq!(read(outcome, Some(digest)), Err(Error::Invalid));
    }
}

#[test]
fn an_absent_reply_is_one_byte() {
    let read = |reply: &'static [u8]| {
        Read::decode(P256::HOST, reply, &[8; 32], &BOOK).map(|read| matches!(read, Read::Absent))
    };
    assert_eq!(read(&[0xf6]), Ok(true));
    assert!(read(&[0xf6, 0]).is_err());
    assert!(read(&[]).is_err());
}

#[test]
fn a_request_the_hub_would_refuse_is_not_written() {
    const SCHEMA: Error = Error::Wire(newt_hub_protocol::Error::Schema);
    let envelope = seal(&ordinary());
    let write = |base, envelope: &[u8]| {
        Body::new(
            &Request::RecordCas { base, envelope },
            &mut [0; RECORD_BODY],
        )
        .map(drop)
    };
    assert_eq!(write(Some(1), &envelope), Ok(()));
    assert_eq!(write(Some(0), &envelope), Err(SCHEMA));
    for other in [&[][..], &[0xf6], &vector("Locator", 0), &envelope[1..]] {
        assert!(write(Some(1), other).is_err());
    }
    assert!(write(Some(1), &[&envelope[..], &[0]].concat()).is_err());
    for (revision, predecessor) in [(1, Some([6; 32])), (2, None), (0, None), (0, Some([6; 32]))] {
        let position = Position {
            revision,
            predecessor,
            ..ordinary()
        };
        let mut out = [0xee; MAX_ORDINARY_ENVELOPE];
        let sealed = client::seal_position(&mut fresh(1), &CONTENT, &position, &mut out);
        assert!(sealed.is_err(), "{revision}");
        assert_eq!(out, [0; MAX_ORDINARY_ENVELOPE]);
    }
}

struct NoEntropy;

impl TryRng for NoEntropy {
    type Error = std::io::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("wrappers use byte draws")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("wrappers use byte draws")
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        Err(std::io::Error::other("injected entropy failure"))
    }
}

impl TryCryptoRng for NoEntropy {}

// The locator is padded in the caller's buffer before it is sealed there.
#[test]
fn a_failed_seal_leaves_no_locator_behind() {
    let mut out = [0xee; MAX_ORDINARY_ENVELOPE];
    let mut entropy = newt_hub_protocol::crypto::NetworkEntropy::from_ready_source(NoEntropy);
    let sealed = client::seal_position(&mut entropy, &CONTENT, &ordinary(), &mut out);
    assert_eq!(sealed, Err(Error::Crypto));
    assert_eq!(out, [0; MAX_ORDINARY_ENVELOPE]);
}

#[test]
fn a_record_opens_only_whole_in_scope_by_an_adopted_writer_and_with_its_key() {
    let envelope = seal(&ordinary());
    let mut bucket = [0; RECORD_BUCKET];
    assert_eq!(
        open(&envelope, &CONTENT, &mut bucket).unwrap(),
        ordinary().locator
    );

    for length in 0..envelope.len() {
        assert!(
            open(&envelope[..length], &CONTENT, &mut bucket).is_err(),
            "{length}"
        );
    }
    assert!(open(&[&envelope[..], &[0]].concat(), &CONTENT, &mut bucket).is_err());
    for at in 0..envelope.len() {
        let mut forged = envelope.clone();
        forged[at] ^= 1;
        assert!(open(&forged, &CONTENT, &mut bucket).is_err(), "{at}");
    }
    bucket.fill(0xee);
    assert_eq!(open(&envelope, &[3; 32], &mut bucket), Err(Error::Crypto));
    assert_eq!(bucket, [0; RECORD_BUCKET], "a wrong key leaves nothing");

    let head = checkpoint(3, 0);
    let decode =
        |collection: &[u8; 32], book| Read::decode(P256::HOST, &envelope, collection, book);
    assert!(matches!(decode(&[0; 32], &BOOK), Err(Error::Refused)));
    assert!(matches!(
        decode(&head.collection, &[6; 16]),
        Err(Error::Refused)
    ));

    let admit = |head: &Checkpoint, adopted: Result<Checkpoint, Error>| {
        let Ok(Read::Record(envelope)) = decode(&head.collection, &BOOK) else {
            panic!("not a record");
        };
        assert!(matches!(
            envelope.cites(),
            Ok(Cites::Writer(Writer { version: 3, head })) if head == checkpoint(3, 0).head
        ));
        envelope.admit(head, |_| adopted).err()
    };
    assert_eq!(admit(&head, Ok(head)), None);
    assert_eq!(admit(&head, Err(Error::Ahead)), Some(Error::Ahead));
    for wrong in [
        Checkpoint { version: 2, ..head },
        Checkpoint {
            head: [0; 32],
            ..head
        },
        Checkpoint { epoch: 1, ..head },
        Checkpoint {
            collection: [0; 32],
            ..head
        },
    ] {
        assert_eq!(admit(&head, Ok(wrong)), Some(Error::Refused));
    }
    let rotated = Checkpoint { epoch: 1, ..head };
    assert_eq!(
        admit(&rotated, Ok(head)),
        Some(Error::Refused),
        "an older epoch"
    );

    for epoch in [1, 24] {
        let newer = seal(&Position {
            binding: Binding::Writer(checkpoint(3, epoch)),
            ..ordinary()
        });
        assert_eq!(open(&newer, &CONTENT, &mut bucket), Err(Error::Ahead));
    }
    let mut out = [0; MAX_ORDINARY_ENVELOPE + 128];
    let migrated = Position {
        binding: Binding::Migration {
            parent: checkpoint(2, 0),
            target: checkpoint(3, 0),
            core: [0xab; 32],
        },
        ..ordinary()
    };
    let migrated = client::seal_position(&mut fresh(1), &CONTENT, &migrated, &mut out).unwrap();
    assert_eq!(open(migrated, &CONTENT, &mut bucket), Err(Error::Refused));
}

// Authentic contents that are not a padded locator clear the bucket too.
#[test]
fn an_authentic_record_without_a_locator_does_not_open() {
    let mut envelope = seal(&ordinary());
    let sealed = envelope.len() - 17 - RECORD_BUCKET;
    let header = envelope[1..sealed - 3 - 13].to_vec();
    let mut contents = [0xff; RECORD_BUCKET];
    let seal =
        newt_hub_protocol::crypto::seal_record(&mut fresh(9), &CONTENT, &header, &mut contents)
            .unwrap();
    envelope[sealed - 3 - 12..sealed - 3].copy_from_slice(&seal.nonce);
    envelope[sealed..][..RECORD_BUCKET].copy_from_slice(&contents);
    envelope[sealed + RECORD_BUCKET + 1..].copy_from_slice(&seal.tag);
    let mut bucket = [0xee; RECORD_BUCKET];
    assert!(matches!(
        open(&envelope, &CONTENT, &mut bucket),
        Err(Error::Wire(_))
    ));
    assert_eq!(bucket, [0; RECORD_BUCKET]);
}

#[test]
fn a_replacement_must_open_to_the_original_locator_under_the_issued_key() {
    let at = checkpoint(3, 1);
    let position = Position {
        binding: Binding::Migration {
            parent: checkpoint(2, 0),
            target: at,
            core: [0xab; 32],
        },
        ..ordinary()
    };
    let mut bytes = [0; MAX_ORDINARY_ENVELOPE + 128];
    let envelope = client::seal_position(&mut fresh(1), &CONTENT, &position, &mut bytes).unwrap();
    let mut bucket = [0; RECORD_BUCKET];
    let expected = sha256(position.locator);
    let verify =
        |bytes: &[u8], key: &[u8; 32], digest: &[u8; 32], bucket: &mut [u8; RECORD_BUCKET]| {
            client::cutover::verify_replacement(P256::HOST, bytes, &at, &BOOK, key, digest, bucket)
        };
    assert_eq!(verify(envelope, &CONTENT, &expected, &mut bucket), Ok(()));
    assert_eq!(bucket, [0; RECORD_BUCKET]);
    assert_eq!(
        verify(envelope, &CONTENT, &[0; 32], &mut bucket),
        Err(Error::Invalid)
    );
    assert_eq!(
        verify(envelope, &[1; 32], &expected, &mut bucket),
        Err(Error::Crypto)
    );
    let mut changed = envelope.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify(&changed, &CONTENT, &expected, &mut bucket),
        Err(Error::Crypto)
    );
    assert_eq!(bucket, [0; RECORD_BUCKET]);
}

#[test]
fn a_chain_reply_yields_its_objects_and_nothing_after_a_bad_one() {
    let objects = named(&["genesis", "first-add", "transfer"]);
    let reply = |count: u8, objects: &[Vec<u8>]| {
        [
            &[0x82][..],
            &objects[0],
            &[0x80 | count],
            &objects[1..].concat(),
        ]
        .concat()
    };
    let collect = |reply: &[u8]| {
        client::chain(P256::HOST, reply).map(|chain| {
            chain
                .map(|item| item.map(|signed| signed.encoded().to_vec()))
                .collect::<Vec<_>>()
        })
    };
    let whole = reply(2, &objects);
    let good: Vec<_> = objects[1..].iter().cloned().map(Ok).collect();
    assert_eq!(collect(&whole), Ok(good));
    for length in 0..whole.len() {
        let items = collect(&whole[..length]);
        assert!(
            items.is_err() || items.unwrap().last().unwrap().is_err(),
            "{length}"
        );
    }
    assert!(collect(&[&whole[..], &[0]].concat()).unwrap()[1].is_err());
    assert!(collect(&[&reply(0, &objects[..1])[..], &[0]].concat()).is_err());
    let mut broken = whole.clone();
    broken[2 + objects[0].len()] = 0;
    let items = collect(&broken).unwrap();
    assert_eq!(items.len(), 1, "stops at the first bad object");
    assert!(
        collect(&[&[0x82, 0xf6, 0x98, 65][..]].concat()).is_err(),
        "over the bound"
    );
}

#[test]
fn setup_reconciliation_signs_the_empty_request_without_a_collection() {
    let origin = "https://hub.example.com";
    let grant = [4; 16];
    let collection = [7; 32];
    let digest = sha256(&[0x80]);
    let challenge = [3; 32];
    let mut scratch = [0; 512];
    let scope = Service {
        origin,
        grant: &grant,
        collection: &[0; 32],
    };
    let mut body = Body::new(&Request::SetupReconcile, &mut scratch).unwrap();
    assert_eq!(body.digest(), &digest);
    let reply = [&[0x81, 0x58, 0x20][..], &challenge].concat();
    let signed = body
        .sign(&scope, Challenge::decode(&reply).unwrap(), |hash| {
            Ok(host::Signer::sign_prehash(&Key::new(4), hash))
        })
        .unwrap();
    assert_eq!(signed[52], 0x80);
    let proof = service_proof(
        origin,
        &grant,
        &collection,
        Operation::SetupReconcile,
        &challenge,
        &digest,
    )
    .unwrap();
    let at = proof.iter().position(|b| *b == 0xf6).unwrap();
    assert_eq!(&proof[at..at + 2], &[0xf6, Operation::SetupReconcile as u8]);

    let mut result = [&[0x58, 0x20][..], &collection].concat();
    assert_eq!(client::setup_collection(&result), Ok(collection));
    result.push(0);
    assert!(client::setup_collection(&result).is_err());
}

#[test]
fn pairing_requests_sign_the_exact_bounded_relay_bytes() {
    use newt_hub_protocol::client::pairing::{MAX_MESSAGE, PairingRequest, pending, relay_message};
    let attempt = [3; 16];
    let mut scratch = [0; MAX_MESSAGE + 256];
    for request in [
        PairingRequest::Pending,
        PairingRequest::Cancel(&attempt),
        PairingRequest::Relay {
            attempt: &attempt,
            step: 2,
            message: None,
        },
        PairingRequest::Relay {
            attempt: &attempt,
            step: 11,
            message: Some(&[7; MAX_MESSAGE]),
        },
    ] {
        let digest = sha256(request.encode(&mut scratch).unwrap());
        assert_eq!(*request.body(&mut scratch).unwrap().digest(), digest);
    }
    let too_long = [0; MAX_MESSAGE + 1];
    let rejected = PairingRequest::Relay {
        attempt: &attempt,
        step: 2,
        message: Some(&too_long),
    };
    assert!(rejected.body(&mut scratch).is_err());
    let rejected = PairingRequest::Relay {
        attempt: &attempt,
        step: 12,
        message: None,
    };
    assert!(rejected.body(&mut scratch).is_err());
    let encoded_id = [&[0x50][..], &attempt].concat();
    assert_eq!(pending(&encoded_id), Ok(Some(attempt)));
    assert_eq!(relay_message(&[0x42, 4, 5]), Ok(Some(&[4, 5][..])));
    assert_eq!(pending(&[0xf6]), Ok(None));
    assert!(pending(&[0xf6, 0]).is_err());
    assert!(relay_message(&[0x42, 4, 5, 0]).is_err());
}

#[test]
fn device_can_publish_reconcile_and_read_the_enrollment_package() {
    use newt_hub_protocol::client::pairing;

    let successor = vector("SignedSuccessor", 0);
    let wrap = vector("Wrap", 0);
    let mut scratch = [0; 4096];
    let commit = pairing::commit(P256::HOST, &successor, &[&wrap], &mut scratch).unwrap();
    assert_eq!(commit.operation(), Operation::RosterCommit);
    let digest = *commit.digest();
    assert_eq!(
        digest,
        sha256(&host::roster_commit(&successor, &[&wrap]).unwrap())
    );

    let status = pairing::commit_status(&digest, &mut scratch).unwrap();
    assert_eq!(status.operation(), Operation::MutationStatus);
    assert_eq!(
        *status.digest(),
        sha256(&cbor(|out| {
            out.array(2)?;
            out.uint(Operation::RosterCommit as u64)?;
            out.bytes(&digest)
        }))
    );

    let (head, recipient) = ([7; 32], [8; 16]);
    let read = pairing::read_wrap(&head, &recipient, &mut scratch).unwrap();
    assert_eq!(read.operation(), Operation::WrapRead);
    assert_eq!(*read.digest(), sha256(&host::wrap_read(&head, &recipient)));
    assert_eq!(pairing::wrap(&wrap), Ok(Some(wrap.as_slice())));
    assert!(pairing::commit(P256::HOST, &[0xf6], &[&wrap], &mut scratch).is_err());
    assert!(pairing::commit(P256::HOST, &successor, &[&[0xf6]], &mut scratch).is_err());
}

#[test]
fn paginated_roster_read_enforces_bounds_and_rejects_malformed_pages() {
    use newt_hub_protocol::client::roster;

    let mut scratch = [0u8; 256];
    let after = [0x42u8; 32];
    assert!(roster::read_page(None, 0, &mut scratch).is_err());
    assert!(roster::read_page(None, roster::MAX_PAGE + 1, &mut scratch).is_err());
    assert!(host::roster_read_page(None, 0).is_err());
    assert!(host::roster_read_page(None, roster::MAX_PAGE + 1).is_err());

    let body = roster::read_page(Some(&after), 1, &mut scratch).unwrap();
    assert_eq!(body.operation(), Operation::RosterRead);
    assert_eq!(
        body.request(),
        host::roster_read_page(Some(&after), 1).unwrap().as_slice()
    );

    let genesis = vector("Genesis", 0);
    let successor = vector("SignedSuccessor", 0);
    let make_reply = |genesis: Option<&[u8]>, succs: &[&[u8]], has_more: u64| {
        let mut out = vec![0x83];
        match genesis {
            Some(g) => out.extend_from_slice(g),
            None => out.push(0xf6),
        }
        out.push(0x80 + succs.len() as u8);
        for s in succs {
            out.extend_from_slice(s);
        }
        out.push(has_more as u8);
        out
    };

    let page_bytes = make_reply(Some(&genesis), &[&successor], 1);
    let mut page = roster::chain_page(P256::HOST, &page_bytes).unwrap();
    assert_eq!(page.genesis, Some(genesis.as_slice()));
    assert!(page.has_more);
    assert_eq!(page.remaining(), 1);
    assert_eq!(
        page.next().unwrap().unwrap().encoded(),
        successor.as_slice()
    );
    assert!(page.next().is_none());

    // Empty page with has_more = 0 is valid (caught up).
    let done_empty = make_reply(None, &[], 0);
    let mut done = roster::chain_page(P256::HOST, &done_empty).unwrap();
    assert!(!done.has_more);
    assert!(done.next().is_none());

    // Empty page claiming has_more = 1 must be rejected (infinite-loop guard).
    let loop_page = make_reply(None, &[], 1);
    assert!(roster::chain_page(P256::HOST, &loop_page).is_err());

    // Invalid has_more value (2) must be rejected.
    let bad_flag = make_reply(None, &[&successor], 2);
    assert!(roster::chain_page(P256::HOST, &bad_flag).is_err());

    // Trailing byte must be rejected.
    let mut trailing = page_bytes;
    trailing.push(0);
    assert!(roster::chain_page(P256::HOST, &trailing).is_err());

    // Deeply nested untrusted CBOR arrays must be rejected cleanly by depth
    // bound without stack overflow (regression guard for RV32IMC firmware).
    let mut deep = vec![0x83, 0xf6, 0x81];
    deep.extend(std::iter::repeat_n(0x81u8, 64));
    deep.push(0x00);
    deep.push(0x00);
    assert!(roster::chain_page(P256::HOST, &deep).is_err());
}
