#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

mod support;

use std::{
    cell::RefCell,
    collections::VecDeque,
    fs,
    path::PathBuf,
    rc::Rc,
    sync::atomic::{AtomicUsize, Ordering},
};

use newt_hub_protocol::{
    Encoder,
    crypto::{hmac_sha256, open_wrap, sha256},
    hub::{
        self, CHALLENGE_TTL, Entropy, Error, Hash, Hub, Id, MAX_BODY, MAX_RELAY_MESSAGE, Operation,
        RELAY_TTL,
        client::{self, Client, Failure, Outcome, Position, Signer, Transport},
        service_proof,
        storage::{Collection, Grant, MemoryStorage, Record, Scope, Storage, Transaction},
    },
    roster::{
        Checkpoint, P256, VerifiedRoster,
        durable::{DurableRoster, Observation},
    },
    verify::p256_point,
    wire::{Codec, Form, V1Bounds},
};
use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};

const ORIGIN: &str = "https://example.com";
const A: Id = [1; 16];
const B: Id = [2; 16];
const X: Id = [6; 16];
// RFC 9180 Appendix A.1.1 recipient, B's synthetic wrap secret.
const B_WRAP: &str = "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8";

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn fixture(name: &str) -> Vec<u8> {
    hex(include_str!("fixtures/roster.txt")
        .lines()
        .find_map(|line| line.split_once(' ').filter(|(label, _)| *label == name))
        .unwrap()
        .1)
}

fn vector(form: &str, index: usize) -> Vec<u8> {
    hex(include_str!("fixtures/wire.txt")
        .lines()
        .filter_map(|line| line.split_once(' ').filter(|(name, _)| *name == form))
        .nth(index)
        .unwrap()
        .1
        .split_once(' ')
        .unwrap()
        .0)
}

fn codec() -> Codec<'static> {
    Codec::new(&V1Bounds, p256_point)
}

fn ca() -> Vec<u8> {
    vector("CaTrust", 0)
}

fn pin(origin: &str) -> Vec<u8> {
    cbor(|out| {
        out.array(3)?;
        out.uint(27)?;
        out.text(origin)?;
        out.bytes(&[9; 32])
    })
}

fn cbor(write: impl FnOnce(&mut Encoder<'_>) -> Result<(), newt_hub_protocol::Error>) -> Vec<u8> {
    let mut bytes = vec![0; 4096];
    let mut out = Encoder::new(&mut bytes);
    write(&mut out).unwrap();
    let len = out.finish().len();
    bytes.truncate(len);
    bytes
}

/// A fixture device key. Fixture scalars are small integers.
struct Key(SigningKey);

impl Key {
    fn new(scalar: u8) -> Self {
        let mut bytes = [0; 32];
        bytes[31] = scalar;
        Self(SigningKey::from_slice(&bytes).unwrap())
    }

    fn public(&self) -> [u8; 65] {
        self.0
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .try_into()
            .unwrap()
    }
}

impl Signer for Key {
    fn sign_prehash(&self, digest: &Hash) -> [u8; 64] {
        let signature: Signature = self.0.sign_prehash(digest).unwrap();
        signature
            .normalize_s()
            .to_bytes()
            .as_slice()
            .try_into()
            .unwrap()
    }
}

/// Scripted draws first, then distinct counter-derived bytes.
#[derive(Default)]
struct Draws {
    script: VecDeque<Vec<u8>>,
    count: u64,
}

impl Entropy for Draws {
    fn fill(&mut self, output: &mut [u8]) -> hub::Result<()> {
        if let Some(bytes) = self.script.pop_front() {
            output.copy_from_slice(&bytes);
        } else {
            self.count += 1;
            output.copy_from_slice(&sha256(&self.count.to_be_bytes())[..output.len()]);
        }
        Ok(())
    }
}

/// Lets a test reach the Hub's store to stage state the routes cannot make
/// yet, such as a rotation or a fence.
#[derive(Clone, Default)]
struct Shared(Rc<RefCell<MemoryStorage>>);

impl Storage for Shared {
    type Tx<'a> = MemoryStorage;

    fn transaction<T>(
        &mut self,
        operation: impl FnOnce(&mut MemoryStorage) -> hub::Result<T>,
    ) -> hub::Result<T> {
        self.0.borrow_mut().transaction(operation)
    }
}

/// Direct-call transport with a simulated clock and injected faults.
struct Net {
    hub: Hub<Shared, Draws>,
    store: Shared,
    now: u64,
    pauses: Vec<u64>,
    challenges: Vec<Hash>,
    requests: Vec<Vec<u8>>,
    replies: Vec<Vec<u8>>,
    // Drop this many requests before they reach the Hub.
    fail_before: usize,
    // Drop this many replies after the Hub served the request.
    lose_replies: usize,
    // Answer with these bytes instead of the Hub's reply.
    forged: Option<Vec<u8>>,
}

impl Net {
    fn new(origin: &str) -> Self {
        Self::scripted(origin, Vec::new())
    }

    fn scripted(origin: &str, script: Vec<Vec<u8>>) -> Self {
        let store = Shared::default();
        let draws = Draws {
            script: script.into(),
            count: 0,
        };
        Self {
            hub: Hub::new(origin, store.clone(), draws).unwrap(),
            store,
            now: 1_000_000,
            pauses: Vec::new(),
            challenges: Vec::new(),
            requests: Vec::new(),
            replies: Vec::new(),
            fail_before: 0,
            lose_replies: 0,
            forged: None,
        }
    }

    fn store<T>(&self, operation: impl FnOnce(&mut MemoryStorage) -> hub::Result<T>) -> T {
        self.store.clone().transaction(operation).unwrap()
    }

    /// Stage a collection's stored chain directly.
    fn preload(&self, genesis: &[u8], successors: Vec<Vec<u8>>, fenced: bool) -> Hash {
        let collection = sha256(genesis);
        let value = Collection {
            genesis: genesis.into(),
            successors,
            fenced,
        };
        self.store(|tx| tx.save_collection(collection, value));
        collection
    }

    fn device(&mut self, collection: Hash, device: Id, scalar: u8) -> Client<Key> {
        let grant = self.hub.issue_grant(collection, device).unwrap();
        Client::new(ORIGIN, &ca(), grant, collection, Key::new(scalar)).unwrap()
    }

    fn challenge(&mut self, grant: &Id) -> Hash {
        let reply = self
            .hub
            .handle(
                Operation::Challenge,
                &[&[0x81, 0x50][..], grant].concat(),
                self.now,
            )
            .unwrap();
        reply[3..].try_into().unwrap()
    }
}

impl Transport for Net {
    fn post(&mut self, operation: Operation, body: &[u8]) -> Result<Vec<u8>, Failure> {
        let challenge = operation == Operation::Challenge;
        if !challenge {
            // Grant (17 B), challenge (34 B) and signature (66 B) wrap the request.
            self.requests
                .push(body[1 + 17 + 34..body.len() - 66].to_vec());
            if self.fail_before > 0 {
                self.fail_before -= 1;
                return Err(Failure::Retryable);
            }
        }
        let reply = self
            .hub
            .handle(operation, body, self.now)
            .map_err(|error| match error {
                Error::Refused => Failure::Refused,
                Error::Invalid => Failure::Invalid,
                Error::Entropy | Error::Storage => Failure::Retryable,
            })?;
        if challenge {
            self.challenges.push(reply[3..].try_into().unwrap());
            return Ok(reply);
        }
        self.replies.push(reply.clone());
        if self.lose_replies > 0 {
            self.lose_replies -= 1;
            return Err(Failure::Retryable);
        }
        Ok(self.forged.clone().unwrap_or(reply))
    }

    fn pause(&mut self, seconds: u64) {
        self.pauses.push(seconds);
        self.now += seconds;
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "newt-hub-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn named(names: &[&str]) -> Vec<Vec<u8>> {
    names.iter().map(|name| fixture(name)).collect()
}

/// The verified checkpoint after the named successors.
fn state(genesis: &[u8], successors: &[&str]) -> Checkpoint {
    successors
        .iter()
        .fold(
            VerifiedRoster::genesis(P256::HOST, &sha256(genesis), genesis).unwrap(),
            |state, name| state.advance(&fixture(name)).unwrap(),
        )
        .checkpoint()
}

fn book_id(id_key: &[u8; 32]) -> Id {
    hmac_sha256(id_key, &vector("BookId", 0))[..16]
        .try_into()
        .unwrap()
}

fn envelope(
    writer: Checkpoint,
    book: Id,
    revision: u32,
    predecessor: Option<Hash>,
    locator: usize,
) -> Vec<u8> {
    client::seal_position(
        &mut support::entropy(&[revision as u8; 12]),
        &[2; 32],
        &Position {
            book,
            revision,
            predecessor,
            writer,
            locator: &vector("Locator", locator),
        },
    )
    .unwrap()
}

/// Open B's committed wrap as B would, after verifying it against B's head.
fn open_committed_wrap(roster: &DurableRoster, bytes: &[u8]) -> ([u8; 32], [u8; 32]) {
    let head = roster.verified().unwrap();
    head.verify_wrap(&head, &B, bytes).unwrap();
    let wrap = codec().decode(Form::Wrap, bytes).unwrap();
    let header = wrap.field(0).unwrap().encoded();
    let mut info = header.to_vec();
    info[1] = Form::WrapInfo as u8;
    let sealed = wrap.field(2).unwrap().bytes().unwrap();
    let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
    let mut payload = ciphertext.to_vec();
    open_wrap(
        &hex(B_WRAP).try_into().unwrap(),
        wrap.field(1).unwrap().bytes().unwrap().try_into().unwrap(),
        &info,
        header,
        tag.try_into().unwrap(),
        &mut payload,
    )
    .unwrap();
    let payload = codec().decode(Form::WrapPayload, &payload).unwrap();
    let key = |index| {
        payload
            .field(index)
            .unwrap()
            .bytes()
            .unwrap()
            .try_into()
            .unwrap()
    };
    (key(0), key(1))
}

// MILESTONE. Each device keeps its own durable roster. A commits B's add,
// B verifies the chain from the Hub and opens its committed wrap, and A's
// sealed position reaches B. A's first CAS reply is lost; the retry gets the
// saved receipt instead of writing twice.
#[test]
fn two_devices_exchange_one_reading_position_through_the_hub() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.hub.install_collection(&genesis).unwrap();
    let (dir_a, dir_b) = (Scratch::new(), Scratch::new());

    // A created the collection, so it holds the ID and content keys from setup.
    let mut roster_a = DurableRoster::initialize(&dir_a.0, &collection, &genesis).unwrap();
    let a = net.device(collection, A, 2);
    roster_a.stage(|_| Ok(fixture("first-add"))).unwrap();
    let add = roster_a.retry().unwrap().unwrap().to_vec();
    let head = roster_a
        .verified()
        .unwrap()
        .advance(&add)
        .unwrap()
        .checkpoint();
    assert_eq!(
        a.mutate(
            &mut net,
            Operation::RosterCommit,
            &client::roster_commit(&add)
        ),
        Ok(Outcome::Committed(head.head))
    );
    assert_eq!(roster_a.observe(&add).unwrap(), Observation::Adopted);

    // B pinned the genesis while pairing and adopts only verified successors.
    let b = net.device(collection, B, 4);
    let mut roster_b = DurableRoster::initialize(&dir_b.0, &collection, &genesis).unwrap();
    let reply = b
        .call(&mut net, Operation::RosterRead, &client::roster_read(None))
        .unwrap();
    let chain = client::chain(&reply).unwrap();
    assert_eq!(chain.genesis, Some(genesis.as_slice()));
    for successor in &chain.successors {
        assert_eq!(roster_b.observe(successor).unwrap(), Observation::Adopted);
    }
    let (id_key, content_key) = open_committed_wrap(&roster_b, &fixture("first-wrap"));

    let book = book_id(&[1; 32]);
    let locator = vector("Locator", 0);
    let sealed = client::seal_position(
        &mut support::entropy(&[9; 12]),
        &[2; 32],
        &Position {
            book,
            revision: 1,
            predecessor: None,
            writer: roster_a.verified().unwrap().checkpoint(),
            locator: &locator,
        },
    )
    .unwrap();
    let request = client::record_cas(None, &sealed).unwrap();
    net.lose_replies = 1;
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(sha256(&sealed)))
    );
    assert_eq!(net.pauses, [1]);

    // B reboots, derives the same book ID and opens A's position.
    drop(roster_b);
    let roster_b = DurableRoster::open(&dir_b.0, &collection).unwrap();
    assert_eq!(book_id(&id_key), book);
    let reply = b
        .call(&mut net, Operation::RecordRead, &client::record_read(&book))
        .unwrap();
    assert_eq!(reply, sealed);
    let opened = client::open_position(&roster_b, &content_key, &book, &reply).unwrap();
    assert_eq!(opened.locator, locator);
    assert_eq!((opened.revision, opened.predecessor), (1, None));
    assert_eq!(opened.writer, head);
}

// TEST-S4-01. Two independent Hub configurations, CA and pin trust, serve the
// same client calls. A client configured for one origin is refused by the other.
#[test]
fn one_client_serves_two_hub_configurations_and_both_trust_modes() {
    let genesis = fixture("genesis");
    let pinned = "https://hub.example.com:8443";
    for (origin, trust) in [(ORIGIN, ca()), (pinned, pin(pinned))] {
        let mut net = Net::new(origin);
        let collection = net.preload(&genesis, named(&["first-add"]), false);
        let grant = net.hub.issue_grant(collection, B).unwrap();
        let b = Client::new(origin, &trust, grant, collection, Key::new(4)).unwrap();
        let sealed = envelope(state(&genesis, &["first-add"]), [5; 16], 1, None, 0);
        let request = client::record_cas(None, &sealed).unwrap();
        assert_eq!(
            b.mutate(&mut net, Operation::RecordCas, &request),
            Ok(Outcome::Committed(sha256(&sealed)))
        );
        let receipt = codec().decode(Form::Receipt, &net.replies[0]).unwrap();
        assert_eq!(receipt.field(2).unwrap().text().unwrap(), origin);
        let other = if origin == ORIGIN { pinned } else { ORIGIN };
        let other_trust = if origin == ORIGIN { pin(pinned) } else { ca() };
        let elsewhere = Client::new(other, &other_trust, grant, collection, Key::new(4)).unwrap();
        assert_eq!(
            elsewhere.call(
                &mut net,
                Operation::RecordRead,
                &client::record_read(&[5; 16])
            ),
            Err(client::Error::Refused)
        );
    }
    // A CA descriptor names the hostname; a pin names the exact origin.
    for (origin, trust) in [(pinned, ca()), (ORIGIN, pin(pinned))] {
        assert!(Client::new(origin, &trust, B, [0; 32], Key::new(4)).is_err());
    }
}

fn signed_body(
    key: &Key,
    grant: &Id,
    collection: &Hash,
    challenge: &Hash,
    proof: (Operation, &[u8]),
    request: &[u8],
) -> Vec<u8> {
    let preimage = service_proof(
        ORIGIN,
        grant,
        collection,
        proof.0,
        challenge,
        &sha256(proof.1),
    )
    .unwrap();
    let signature = key.sign_prehash(&sha256(&preimage));
    let mut body = cbor(|out| {
        out.array(4)?;
        out.bytes(grant)?;
        out.bytes(challenge)
    });
    body.extend_from_slice(request);
    body.extend(cbor(|out| out.bytes(&signature)));
    body
}

// TEST-S4-01. A proof covers the origin, operation and exact request, and its
// challenge is used once within 60 s.
#[test]
fn a_proof_binds_its_operation_body_and_one_fresh_challenge() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let grant = net.hub.issue_grant(collection, A).unwrap();
    let key = Key::new(2);
    let read = client::record_read(&[5; 16]);
    let other = client::record_read(&[6; 16]);
    let now = net.now;
    let send = |net: &mut Net, proof: (Operation, &[u8]), at: u64| {
        let challenge = net.challenge(&grant);
        let body = signed_body(&key, &grant, &collection, &challenge, proof, &read);
        let result = net.hub.handle(Operation::RecordRead, &body, now + at);
        (result, body)
    };
    let (accepted, body) = send(&mut net, (Operation::RecordRead, &read), CHALLENGE_TTL - 1);
    assert_eq!(accepted, Ok(vec![0xf6]));
    assert_eq!(
        net.hub.handle(Operation::RecordRead, &body, now),
        Err(Error::Refused),
        "replayed"
    );
    for (proof, at, label) in [
        (
            (Operation::RecordRead, read.as_slice()),
            CHALLENGE_TTL,
            "expired",
        ),
        (
            (Operation::RosterRead, read.as_slice()),
            0,
            "other operation",
        ),
        ((Operation::RecordRead, other.as_slice()), 0, "other body"),
    ] {
        assert_eq!(send(&mut net, proof, at).0, Err(Error::Refused), "{label}");
    }
    assert_eq!(
        net.hub.handle(
            Operation::Challenge,
            &[&[0x81, 0x50][..], &[9; 16]].concat(),
            now
        ),
        Err(Error::Refused),
        "unknown grant"
    );
    assert_eq!(
        net.hub
            .handle(Operation::RecordRead, &vec![0; MAX_BODY + 1], now),
        Err(Error::Invalid),
        "oversized"
    );
}

// TEST-S4-01. Two grants in two collections: a book, a head and a grant from
// the other scope look exactly like unknown ones.
#[test]
fn cross_collection_reads_lists_and_existence_refuse_uniformly() {
    let (genesis, other_genesis) = (fixture("genesis"), fixture("other-genesis"));
    let mut net = Net::new(ORIGIN);
    let mine = net.preload(&genesis, Vec::new(), false);
    let theirs = net.preload(&other_genesis, Vec::new(), false);
    let a = net.device(mine, A, 2);
    let o_grant = net.hub.issue_grant(theirs, [70; 16]).unwrap();
    let o = Client::new(ORIGIN, &ca(), o_grant, theirs, Key::new(72)).unwrap();
    let their_state = state(&other_genesis, &[]);
    let sealed = envelope(their_state, [5; 16], 1, None, 0);
    let request = client::record_cas(None, &sealed).unwrap();
    assert!(matches!(
        o.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(_))
    ));

    let read = |net: &mut Net, book| a.call(net, Operation::RecordRead, &client::record_read(book));
    assert_eq!(read(&mut net, &[5; 16]), Ok(vec![0xf6]));
    assert_eq!(read(&mut net, &[5; 16]), read(&mut net, &[6; 16]));
    let after =
        |net: &mut Net, head| a.call(net, Operation::RosterRead, &client::roster_read(Some(head)));
    assert_eq!(
        after(&mut net, &their_state.head),
        Err(client::Error::Refused)
    );
    assert_eq!(
        after(&mut net, &their_state.head),
        after(&mut net, &[7; 32])
    );
    assert_eq!(
        a.call(&mut net, Operation::RosterList, &[0x80]),
        Ok(genesis)
    );
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &request),
        Err(client::Error::Refused)
    );
    // Another collection's grant ID fails like an unknown one.
    for grant in [o_grant, [9; 16]] {
        let impostor = Client::new(ORIGIN, &ca(), grant, mine, Key::new(2)).unwrap();
        assert_eq!(
            impostor.call(
                &mut net,
                Operation::RecordRead,
                &client::record_read(&[5; 16])
            ),
            Err(client::Error::Refused)
        );
    }
}

// TEST-S4-01. roster/read returns the genesis and every successor for a null
// head, only the suffix after a known head, and refuses an unknown head. The
// chain holds its 64-successor bound, so the Hub refuses a 65th.
#[test]
fn roster_read_returns_the_full_chain_or_the_suffix_after_a_known_head() {
    let genesis = fixture("genesis");
    let limit: Vec<_> = include_str!("fixtures/roster-limit.txt")
        .lines()
        .map(hex)
        .collect();
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, limit[..64].to_vec(), false);
    // At version 64 B holds authority.
    let b = net.device(collection, B, 4);
    let reply = b
        .call(&mut net, Operation::RosterRead, &client::roster_read(None))
        .unwrap();
    let full = client::chain(&reply).unwrap();
    assert_eq!(full.genesis, Some(genesis.as_slice()));
    assert_eq!(
        full.successors,
        limit[..64].iter().map(Vec::as_slice).collect::<Vec<_>>()
    );
    let mut state = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).unwrap();
    let mut heads = vec![state.checkpoint().head];
    for signed in &limit[..64] {
        state = state.advance(signed).unwrap();
        heads.push(state.checkpoint().head);
    }
    for (after, expected) in [(&heads[63], &limit[63..64]), (&heads[64], &limit[..0])] {
        let reply = b
            .call(
                &mut net,
                Operation::RosterRead,
                &client::roster_read(Some(after)),
            )
            .unwrap();
        let suffix = client::chain(&reply).unwrap();
        assert_eq!(suffix.genesis, None);
        assert_eq!(
            suffix.successors,
            expected.iter().map(Vec::as_slice).collect::<Vec<_>>()
        );
    }
    assert_eq!(
        b.call(
            &mut net,
            Operation::RosterRead,
            &client::roster_read(Some(&[7; 32]))
        ),
        Err(client::Error::Refused)
    );
    assert_eq!(
        b.mutate(
            &mut net,
            Operation::RosterCommit,
            &client::roster_commit(&limit[64])
        ),
        Err(client::Error::Refused)
    );
}

fn relay(attempt: &Id, step: u64, message: Option<&[u8]>) -> Vec<u8> {
    cbor(|out| {
        out.array(3)?;
        out.bytes(attempt)?;
        out.uint(step)?;
        match message {
            Some(message) => out.bytes(message),
            None => out.null(),
        }
    })
}

// TEST-S4-01. A challenge lasts 60 s. A pairing relay and its temporary grant
// last 10 min from creation; A writes odd steps, B even steps, once and in
// order.
#[test]
fn challenges_expire_after_sixty_seconds_and_relays_after_ten_minutes() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let a = net.device(collection, A, 2);
    let grant = net.hub.issue_grant(collection, A).unwrap();
    let challenge = net.challenge(&grant);
    let body = |challenge| {
        let read = client::record_read(&[5; 16]);
        signed_body(
            &Key::new(2),
            &grant,
            &collection,
            &challenge,
            (Operation::RecordRead, &read),
            &read,
        )
    };
    let issued = net.now;
    assert_eq!(
        net.hub.handle(
            Operation::RecordRead,
            &body(challenge),
            issued + CHALLENGE_TTL
        ),
        Err(Error::Refused)
    );
    let challenge = net.challenge(&grant);
    assert!(
        net.hub
            .handle(
                Operation::RecordRead,
                &body(challenge),
                issued + CHALLENGE_TTL - 1
            )
            .is_ok()
    );

    let (attempt, hello) = ([40; 16], vec![0xa1; 8]);
    let call = |net: &mut Net, client: &Client<Key>, step, message: Option<&[u8]>| {
        client.call(net, Operation::Relay, &relay(&attempt, step, message))
    };
    let created = net.now;
    assert_eq!(call(&mut net, &a, 1, Some(&hello)), Ok(vec![0xf6]));
    assert_eq!(
        call(&mut net, &a, 1, Some(&hello)),
        Ok(vec![0xf6]),
        "exact duplicate"
    );
    assert_eq!(
        call(&mut net, &a, 1, Some(&[0; 8])),
        Err(client::Error::Refused)
    );
    assert_eq!(
        call(&mut net, &a, 3, Some(&[0; MAX_RELAY_MESSAGE + 1])),
        Err(client::Error::Invalid),
        "oversized message"
    );
    let joiner_key = Key::new(50);
    let joiner = net
        .hub
        .issue_pairing_grant(collection, attempt, joiner_key.public(), net.now)
        .unwrap();
    let b = Client::new(ORIGIN, &ca(), joiner, collection, joiner_key).unwrap();
    assert_eq!(
        call(&mut net, &b, 1, None),
        Ok(cbor(|out| out.bytes(&hello)))
    );
    assert_eq!(call(&mut net, &b, 2, Some(&[0xb2; 8])), Ok(vec![0xf6]));
    assert_eq!(
        call(&mut net, &b, 3, Some(&[0xb3; 8])),
        Err(client::Error::Refused),
        "A's step"
    );
    assert_eq!(
        call(&mut net, &a, 5, Some(&[0xa5; 8])),
        Err(client::Error::Refused),
        "out of order"
    );
    assert_eq!(call(&mut net, &a, 4, None), Ok(vec![0xf6]), "unwritten");
    assert_eq!(
        b.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&[5; 16])
        ),
        Err(client::Error::Refused),
        "ceremony only"
    );
    let other = client::Client::new(ORIGIN, &ca(), joiner, collection, Key::new(50)).unwrap();
    assert_eq!(
        other.call(&mut net, Operation::Relay, &relay(&[41; 16], 1, None)),
        Err(client::Error::Refused),
        "other attempt"
    );
    assert_eq!(
        a.call(
            &mut net,
            Operation::Relay,
            &relay(&[41; 16], 1, Some(&hello))
        ),
        Err(client::Error::Refused),
        "one live relay"
    );
    net.now = created + RELAY_TTL - 1;
    assert_eq!(
        call(&mut net, &b, 2, None),
        Ok(cbor(|out| out.bytes(&[0xb2; 8])))
    );
    net.now = created + RELAY_TTL;
    assert_eq!(call(&mut net, &b, 1, None), Err(client::Error::Refused));
    assert_eq!(call(&mut net, &a, 1, None), Err(client::Error::Refused));
    assert_eq!(
        call(&mut net, &a, 1, Some(&hello)),
        Ok(vec![0xf6]),
        "a new relay that reuses the attempt ID"
    );
    assert_eq!(
        call(&mut net, &b, 1, None),
        Err(client::Error::Refused),
        "the old pairing grant stays expired"
    );
}

// TEST-S4-01. Retries wait 1, 2 and 4 s, each with a fresh challenge and the
// identical request, then leave the call pending.
#[test]
fn retries_wait_one_two_and_four_seconds_with_fresh_challenges() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let a = net.device(collection, A, 2);
    let read = client::record_read(&[5; 16]);
    net.fail_before = 3;
    assert_eq!(
        a.call(&mut net, Operation::RecordRead, &read),
        Ok(vec![0xf6])
    );
    assert_eq!(net.pauses, [1, 2, 4]);
    net.fail_before = 4;
    assert_eq!(
        a.call(&mut net, Operation::RecordRead, &read),
        Err(client::Error::Pending)
    );
    assert_eq!(net.pauses, [1, 2, 4, 1, 2, 4]);
    let mut fresh = net.challenges.clone();
    fresh.sort();
    fresh.dedup();
    assert_eq!((net.challenges.len(), fresh.len()), (8, 8));
    assert!(net.requests.iter().all(|request| request == &read));
    assert_eq!(net.requests.len(), 8);
}

// TEST-S4-01. Route names, the proof preimage and the receipt are checked
// against the independent vectors. The client refuses a receipt that differs
// from its request in origin, grant, collection, operation or request digest.
#[test]
fn routes_proof_and_receipt_match_the_independent_vectors() {
    for (suffix, operation) in [
        ("challenge", Operation::Challenge),
        ("pairing/relay", Operation::Relay),
        ("roster/read", Operation::RosterRead),
        ("roster/commit", Operation::RosterCommit),
        ("record/read", Operation::RecordRead),
        ("record/cas", Operation::RecordCas),
        ("mutation/status", Operation::MutationStatus),
        ("roster/list", Operation::RosterList),
    ] {
        assert_eq!(Operation::from_suffix(suffix), Some(operation));
        assert_eq!(operation.suffix(), suffix);
    }
    assert_eq!(Operation::from_suffix("setup"), None);

    let genesis = fixture("genesis");
    let envelope = vector("Envelope", 0);
    let request = client::record_cas(None, &envelope).unwrap();
    let mut net = Net::scripted(ORIGIN, vec![vec![19; 16], vec![20; 32]]);
    let collection = net.preload(&genesis, named(&["first-add"]), false);
    assert_eq!(
        service_proof(
            ORIGIN,
            &[19; 16],
            &collection,
            Operation::RecordCas,
            &[20; 32],
            &sha256(&request)
        ),
        Ok(vector("ServiceProof", 0))
    );
    let grant = net.hub.issue_grant(collection, B).unwrap();
    assert_eq!(grant, [19; 16]);
    let b = Client::new(ORIGIN, &ca(), grant, collection, Key::new(4)).unwrap();
    assert_eq!(
        b.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(sha256(&envelope)))
    );
    assert_eq!(net.replies, [vector("Receipt", 0)]);

    let receipt = vector("Receipt", 0);
    net.forged = Some(receipt.clone());
    let a = net.device(collection, A, 2);
    // A valid request the Hub serves, with a different digest.
    let other = client::record_cas(Some(1), &envelope).unwrap();
    for (client, request, field) in [(&a, &request, "grant"), (&b, &other, "request")] {
        assert_eq!(
            client.mutate(&mut net, Operation::RecordCas, request),
            Err(client::Error::Invalid),
            "{field}"
        );
    }
    let find = |needle: &[u8]| {
        receipt
            .windows(needle.len())
            .position(|bytes| bytes == needle)
            .unwrap()
    };
    let (origin_end, collection_at) = (find(ORIGIN.as_bytes()) + ORIGIN.len(), find(&collection));
    for (field, at, replacement) in [
        ("origin", origin_end - 3, b"org".as_slice()),
        ("collection", collection_at, &[0xcc; 32]),
        // The operation uint follows the collection.
        (
            "operation",
            collection_at + 32,
            &[Operation::RosterCommit as u8],
        ),
    ] {
        let mut forged = receipt.clone();
        forged[at..at + replacement.len()].copy_from_slice(replacement);
        net.forged = Some(forged);
        assert_eq!(
            b.mutate(&mut net, Operation::RecordCas, &request),
            Err(client::Error::Invalid),
            "{field}"
        );
    }
}

// TEST-S4-02. A cutover fence stops enrollment: relay reads and writes from
// either side and new or existing pairing grants are refused until it lifts.
#[test]
fn a_fence_stops_pairing_relays_and_grants() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let a = net.device(collection, A, 2);
    let (attempt, hello) = ([40; 16], [0xa1; 8]);
    let call = |net: &mut Net, client: &Client<Key>, step, message: Option<&[u8]>| {
        client.call(net, Operation::Relay, &relay(&attempt, step, message))
    };
    assert_eq!(call(&mut net, &a, 1, Some(&hello)), Ok(vec![0xf6]));
    let joiner = net
        .hub
        .issue_pairing_grant(collection, attempt, Key::new(50).public(), net.now)
        .unwrap();
    let b = Client::new(ORIGIN, &ca(), joiner, collection, Key::new(50)).unwrap();
    let fence = |net: &mut Net, fenced: bool| {
        net.store(|tx| {
            let mut stored = tx.collection(&collection)?.unwrap();
            stored.fenced = fenced;
            tx.save_collection(collection, stored)
        })
    };
    fence(&mut net, true);
    for (client, step, message, who) in [
        (&a, 1, Some(hello.as_slice()), "enrolled write"),
        (&a, 1, None, "enrolled read"),
        (&b, 2, Some(&[0xb2; 8]), "joiner write"),
        (&b, 1, None, "joiner read"),
    ] {
        assert_eq!(
            call(&mut net, client, step, message),
            Err(client::Error::Refused),
            "{who}"
        );
    }
    assert_eq!(
        net.hub
            .issue_pairing_grant(collection, attempt, Key::new(51).public(), net.now),
        Err(Error::Refused)
    );
    fence(&mut net, false);
    assert_eq!(call(&mut net, &b, 2, Some(&[0xb2; 8])), Ok(vec![0xf6]));
}

// TEST-S4-02. A roster commit whose reply was lost reconciles by exact retry
// after its receipt expired, even once the commit handed authority away.
#[test]
fn roster_retries_reconcile_after_receipts_expire_and_a_transfer() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let a = net.device(collection, A, 2);
    let commit = |net: &mut Net, name| {
        a.mutate(
            net,
            Operation::RosterCommit,
            &client::roster_commit(&fixture(name)),
        )
    };
    let added = state(&genesis, &["first-add"]).head;
    let transferred = state(&genesis, &["first-add", "transfer"]).head;
    assert_eq!(commit(&mut net, "first-add"), Ok(Outcome::Committed(added)));
    net.lose_replies = 4;
    assert_eq!(commit(&mut net, "transfer"), Err(client::Error::Pending));
    net.now += 24 * 60 * 60;
    assert_eq!(
        commit(&mut net, "transfer"),
        Ok(Outcome::Committed(transferred))
    );
    assert_eq!(commit(&mut net, "first-add"), Ok(Outcome::Committed(added)));
    assert_eq!(
        commit(&mut net, "provision"),
        Err(client::Error::Refused),
        "no longer the authority"
    );
}

// TEST-S4-02. A stored successor answers an exact retry only for the device
// that was authority over its parent, within the current epoch: a replay by
// another member, of an older epoch's successor or of a rotation is refused.
#[test]
fn roster_replays_by_others_or_from_older_epochs_are_refused() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, named(&["first-add"]), false);
    let b = net.device(collection, B, 4);
    let replay = |net: &mut Net, client: &Client<Key>, name| {
        client.mutate(
            net,
            Operation::RosterCommit,
            &client::roster_commit(&fixture(name)),
        )
    };
    assert_eq!(
        replay(&mut net, &b, "first-add"),
        Err(client::Error::Refused),
        "not the authority over the parent"
    );

    // B is a member of the parent here, and the authority after it.
    let collection = net.preload(&genesis, named(&["first-add", "transfer"]), false);
    let b = net.device(collection, B, 4);
    assert_eq!(
        replay(&mut net, &b, "transfer"),
        Err(client::Error::Refused),
        "a member, not the authority, of the parent"
    );

    let chain = ["first-add", "transfer", "provision", "replace", "remove"];
    let collection = net.preload(&genesis, named(&chain), false);
    assert_ne!(
        state(&genesis, &chain[..4]).epoch,
        state(&genesis, &chain).epoch
    );
    let b = net.device(collection, B, 4);
    for name in ["provision", "remove"] {
        assert_eq!(
            replay(&mut net, &b, name),
            Err(client::Error::Refused),
            "{name} is from before this epoch"
        );
    }
}

// TEST-S4-02. Two writers race from one base: revision and digest CAS commits
// one and reports a conflict to the other, which rebases. Lost replies
// reconcile through the exact retry and mutation status without a second write.
#[test]
fn simultaneous_writers_converge_and_lost_replies_reconcile() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, named(&["first-add"]), false);
    let (a, b) = (net.device(collection, A, 2), net.device(collection, B, 4));
    let writer = state(&genesis, &["first-add"]);
    let book = [5; 16];
    let write = |net: &mut Net, client: &Client<Key>, base: Option<(u32, Hash)>, locator| {
        let revision = base.map_or(1, |(revision, _)| revision + 1);
        let sealed = envelope(
            writer,
            book,
            revision,
            base.map(|(_, digest)| digest),
            locator,
        );
        let request = client::record_cas(base.map(|(revision, _)| revision), &sealed).unwrap();
        (
            client.mutate(net, Operation::RecordCas, &request),
            sha256(&sealed),
            request,
        )
    };
    let (first, d1, _) = write(&mut net, &a, None, 0);
    assert_eq!(first, Ok(Outcome::Committed(d1)));
    let (won, d2, _) = write(&mut net, &a, Some((1, d1)), 0);
    let (lost, _, stale) = write(&mut net, &b, Some((1, d1)), 1);
    assert_eq!(
        (won, lost),
        (Ok(Outcome::Committed(d2)), Ok(Outcome::Conflict))
    );
    // A conflict leaves no receipt to crowd out commits; a retry re-evaluates.
    assert_eq!(
        b.status(&mut net, Operation::RecordCas, &stale),
        Ok(Outcome::Pending)
    );
    let live = b
        .call(&mut net, Operation::RecordRead, &client::record_read(&book))
        .unwrap();
    assert_eq!(sha256(&live), d2);
    let (rebased, d3, _) = write(&mut net, &b, Some((2, d2)), 1);
    assert_eq!(rebased, Ok(Outcome::Committed(d3)));

    net.lose_replies = 4;
    let (pending, d4, request) = write(&mut net, &a, Some((3, d3)), 0);
    assert_eq!(pending, Err(client::Error::Pending));
    assert_eq!(
        a.status(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(d4))
    );
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(d4))
    );
    assert_eq!(
        b.status(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Pending),
        "receipts belong to their grant"
    );
    // After receipts expire, the exact live envelope still answers its retry.
    net.now += 24 * 60 * 60;
    assert_eq!(
        a.status(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Pending)
    );
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(d4))
    );
    let rebased = client::record_cas(Some(99), &envelope(writer, book, 4, Some(d3), 0)).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &rebased),
        Ok(Outcome::Conflict),
        "the live envelope under another base"
    );
    let live = a
        .call(&mut net, Operation::RecordRead, &client::record_read(&book))
        .unwrap();
    assert_eq!(sha256(&live), d4);
}

// TEST-S4-02. After an add, a write that cites the earlier same-epoch head
// still commits. A forked head, a device the cited roster does not list, a
// wrong base digest or revision, and a nonauthority roster commit fail.
#[test]
fn cas_accepts_a_same_epoch_ancestor_and_refuses_unauthorized_writers() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, named(&["first-add", "epoch-y-add"]), false);
    let (b, x) = (net.device(collection, B, 4), net.device(collection, X, 14));
    let v1 = state(&genesis, &["first-add"]);
    let v2 = state(&genesis, &["first-add", "epoch-y-add"]);
    let fork = state(&genesis, &["first-alternative"]);
    let cas = |net: &mut Net, client: &Client<Key>, writer, book, base: Option<(u32, Hash)>| {
        let revision = base.map_or(1, |(revision, _)| revision + 1);
        let sealed = envelope(writer, book, revision, base.map(|(_, digest)| digest), 0);
        let request = client::record_cas(base.map(|(revision, _)| revision), &sealed).unwrap();
        client
            .mutate(net, Operation::RecordCas, &request)
            .map(|outcome| (outcome, sha256(&sealed)))
    };
    let (outcome, d1) = cas(&mut net, &b, v1, [5; 16], None).unwrap();
    assert_eq!(outcome, Outcome::Committed(d1), "ancestor after add");
    assert_eq!(
        cas(&mut net, &x, v1, [6; 16], None),
        Err(client::Error::Refused)
    );
    assert!(matches!(
        cas(&mut net, &x, v2, [6; 16], None),
        Ok((Outcome::Committed(_), _))
    ));
    assert_eq!(
        cas(&mut net, &b, fork, [7; 16], None),
        Err(client::Error::Refused)
    );
    for base in [(1, [0xee; 32]), (2, d1)] {
        assert!(matches!(
            cas(&mut net, &b, v2, [5; 16], Some(base)),
            Ok((Outcome::Conflict, _))
        ));
    }
    assert_eq!(
        b.mutate(
            &mut net,
            Operation::RosterCommit,
            &client::roster_commit(&fixture("epoch-y-join"))
        ),
        Err(client::Error::Refused),
        "nonauthority"
    );
}

// TEST-S4-02. A grant whose device a rotation removed, a writer or header from
// an older epoch, any write into a fenced collection and a new book in a full
// collection are refused, and an older epoch's receipt no longer answers.
#[test]
fn cas_refuses_removed_grants_older_epochs_and_fenced_collections() {
    let genesis = fixture("genesis");
    let chain = ["first-add", "transfer", "provision", "replace", "remove"];
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, named(&chain), false);
    // A's grant predates the removal.
    let removed = [77; 16];
    let grant = Grant {
        collection,
        service_key: Key::new(2).public(),
        scope: Scope::Device(A),
    };
    net.store(|tx| tx.save_grant(removed, grant));
    let a = Client::new(ORIGIN, &ca(), removed, collection, Key::new(2)).unwrap();
    assert_eq!(
        a.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&[5; 16])
        ),
        Err(client::Error::Refused)
    );
    let b = net.device(collection, B, 4);
    let old = state(&genesis, &chain[..4]);
    let head = state(&genesis, &chain);
    let relabeled = Checkpoint {
        epoch: head.epoch,
        ..old
    };
    let stale_header = Checkpoint {
        epoch: old.epoch,
        ..head
    };
    for writer in [old, relabeled, stale_header] {
        let sealed = envelope(writer, [5; 16], 1, None, 0);
        assert_eq!(
            b.mutate(
                &mut net,
                Operation::RecordCas,
                &client::record_cas(None, &sealed).unwrap()
            ),
            Err(client::Error::Refused)
        );
    }
    let sealed = envelope(head, [5; 16], 1, None, 0);
    let request = client::record_cas(None, &sealed).unwrap();
    let fence = |net: &mut Net, fenced: bool| {
        net.store(|tx| {
            let mut stored = tx.collection(&collection)?.unwrap();
            stored.fenced = fenced;
            tx.save_collection(collection, stored)
        })
    };
    fence(&mut net, true);
    assert_eq!(
        b.mutate(&mut net, Operation::RecordCas, &request),
        Err(client::Error::Refused)
    );
    fence(&mut net, false);
    let committed = Ok(Outcome::Committed(sha256(&sealed)));
    assert_eq!(
        b.mutate(&mut net, Operation::RecordCas, &request),
        committed
    );
    // Status is a read: a fence must not block reconciliation.
    fence(&mut net, true);
    assert_eq!(
        b.status(&mut net, Operation::RecordCas, &request),
        committed
    );

    // A receipt from before a rotation does not answer in the new epoch.
    net.preload(&genesis, named(&chain[..4]), false);
    let sealed = envelope(old, [6; 16], 1, None, 0);
    let request = client::record_cas(None, &sealed).unwrap();
    assert_eq!(
        b.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(sha256(&sealed)))
    );
    net.preload(&genesis, named(&chain), false);
    assert_eq!(
        b.status(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Pending)
    );

    // A full collection refuses a new book rather than report a conflict.
    net.store(|tx| {
        for index in 0..200 - tx.record_count(&collection)? {
            let record = Record {
                revision: 1,
                digest: [0; 32],
                envelope: vec![0xf6],
            };
            let mut book = [0xf0; 16];
            book[0] = index as u8;
            tx.save_record(collection, book, record)?;
        }
        Ok(())
    });
    let sealed = envelope(head, [0xee; 16], 1, None, 0);
    assert_eq!(
        b.mutate(
            &mut net,
            Operation::RecordCas,
            &client::record_cas(None, &sealed).unwrap()
        ),
        Err(client::Error::Refused)
    );
}
