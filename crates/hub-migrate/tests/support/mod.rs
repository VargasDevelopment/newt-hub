//! A Hub database on a private PostgreSQL 17 cluster, seeded through the Hub
//! core with a Suite 1 and a Suite 2 collection, and every other table given
//! rows directly. Every key is a public test value.
#![allow(dead_code)]

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

use newt_hub_protocol::{
    crypto::{NetworkEntropy, sha256, xwing},
    hub::{
        Hash, Hub, Id, Operation,
        client::{self, Binding, Failure, Outcome, Position, Signer, Transport},
    },
    roster::{Checkpoint, P256, VerifiedRoster, encode_device, encode_genesis, signed_successor},
    verify::p256_point,
    wire::{Codec, MAX_WRAP_V2, Suite, V1Bounds},
};
pub use newt_hub_server::pg::INSTANCE_KEY;
use newt_hub_server::pg::{Limits, PgStorage};
use p256::ecdsa::SigningKey;

// The server's PostgreSQL test cluster.
#[path = "../../../hub-server/tests/support/pg.rs"]
pub mod pg;
#[allow(dead_code, unused_imports)]
#[path = "../../../hub-server/examples/dev-seed/seed.rs"]
pub mod seed;

use seed::{CONTENT_KEY, Counter, ID_KEY, Reader, reader_client};

pub const ORIGIN: &str = "https://hub.example.com";
pub const BOOK: Id = [0x5b; 16];
// The seeding calls' clock, before every expiry below.
const NOW: u64 = 1;
// The first independent wire vector of a Locator.
const LOCATOR: &str = "88170101006d636861707465722e7868746d6c03186465636166c3a9";

pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "newt-hub-migrate-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What the seed wrote, for the serving checks after a move.
pub struct Seeded {
    /// Suite 1: reader 0 is the authority, reader 1 wrote [`BOOK`].
    pub suite1: seed::Seeded,
    pub envelope: Vec<u8>,
    /// Suite 2: the head that added `joiner` under an X-Wing wrap.
    pub suite2: Checkpoint,
    pub joiner: Reader,
}

/// Seed the empty database `name`.
pub fn populate(cluster: &pg::Cluster, name: &str) -> Seeded {
    let storage = PgStorage::open(&cluster.url(name), ORIGIN, Limits::default()).unwrap();
    let mut hub = Hub::new(ORIGIN, storage, Counter(0)).unwrap();
    let suite1 = seed::seed(&mut hub, ORIGIN, 2).unwrap();
    let envelope = client::seal_position(
        &mut NetworkEntropy::from_ready_source(Counter(1 << 48)),
        &CONTENT_KEY,
        &Position {
            book: BOOK,
            revision: 1,
            predecessor: None,
            binding: Binding::Writer(suite1.head),
            locator: &hex(LOCATOR),
        },
    )
    .unwrap();
    let written = reader_client(ORIGIN, suite1.head.collection, &suite1.readers[1])
        .unwrap()
        .mutate(
            &mut Direct(&mut hub),
            Operation::RecordCas,
            &client::record_cas(None, &envelope).unwrap(),
        );
    assert_eq!(written, Ok(Outcome::Committed(sha256(&envelope))));
    let (suite2, joiner) = suite2(&mut hub);
    drop(hub);
    fill(&mut cluster.admin(name), &suite1.head.collection);
    Seeded {
        suite1,
        envelope,
        suite2,
        joiner,
    }
}

/// A Suite 2 collection whose authority added one joiner.
fn suite2(hub: &mut Hub<PgStorage, Counter>) -> (Checkpoint, Reader) {
    let codec = Codec::new(&V1Bounds, p256_point);
    let mut authority = device(0x21);
    let mut joiner = device(0x22);
    let mut out = vec![0; 4096];
    let genesis = encode_genesis(
        &codec,
        Suite::V2,
        Suite::V2,
        &descriptor(&codec, &authority, 1),
        &mut out,
    )
    .unwrap()
    .to_vec();
    let collection = hub.install_collection(&genesis).unwrap();
    authority.grant = hub.issue_grant(collection, authority.device).unwrap();
    let roster = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).unwrap();
    let (mut body, mut wrap, mut scratch) =
        (vec![0; 20_480], vec![0; MAX_WRAP_V2], vec![0; 20_480]);
    let add = roster
        .add_device_with_parent(
            &genesis,
            &descriptor(&codec, &joiner, 2),
            &mut NetworkEntropy::from_ready_source(Counter(1 << 40)),
            (&ID_KEY, &CONTENT_KEY),
            &mut scratch,
            (&mut body, &mut wrap),
        )
        .unwrap();
    let mut out = vec![0; 20_480];
    let signature = Secret(authority.signing).sign_prehash(&sha256(add.body));
    let signed = signed_successor(add.body, &signature, &mut out).unwrap();
    let head = roster.advance(signed).unwrap().checkpoint();
    let committed = reader_client(ORIGIN, collection, &authority)
        .unwrap()
        .mutate(
            &mut Direct(hub),
            Operation::RosterCommit,
            &client::roster_commit(signed, &[add.wrap]).unwrap(),
        );
    assert_eq!(committed, Ok(Outcome::Committed(head.head)));
    joiner.grant = hub.issue_grant(collection, joiner.device).unwrap();
    (head, joiner)
}

/// A device whose wrap secret is its X-Wing seed.
fn device(tag: u8) -> Reader {
    Reader {
        device: [tag; 16],
        signing: sha256(&[b'S', tag]),
        service: sha256(&[b'V', tag]),
        wrap: sha256(&[b'Q', tag]),
        grant: [0; 16],
    }
}

fn descriptor(codec: &Codec<'_>, device: &Reader, role: u8) -> Vec<u8> {
    let wrap = xwing::public_key(&device.wrap, &mut vec![0; 20_480]).unwrap();
    let mut out = vec![0; 2048];
    encode_device(
        codec,
        &device.device,
        role,
        &public(&device.signing),
        &public(&device.service),
        &wrap,
        &mut out,
    )
    .unwrap()
    .to_vec()
}

fn public(secret: &[u8; 32]) -> [u8; 65] {
    let key = SigningKey::from_slice(secret).unwrap();
    key.verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

struct Secret([u8; 32]);

impl Signer for Secret {
    fn sign_prehash(&self, digest: &Hash) -> [u8; 64] {
        use p256::ecdsa::{Signature, signature::hazmat::PrehashSigner};
        let signature: Signature = SigningKey::from_slice(&self.0)
            .unwrap()
            .sign_prehash(digest)
            .unwrap();
        signature.normalize_s().to_bytes().into()
    }
}

/// Serves calls in process.
pub struct Direct<'a, S>(pub &'a mut Hub<S, Counter>);

impl<S: newt_hub_protocol::hub::storage::Storage> Transport for Direct<'_, S> {
    fn post(&mut self, operation: Operation, body: &[u8]) -> Result<Vec<u8>, Failure> {
        self.0
            .handle(operation, body, NOW)
            .map_err(|_| Failure::Refused)
    }

    fn pause(&mut self, _seconds: u64) {}
}

/// A row in each table the seeding calls leave empty, except the cutover
/// tables a move refuses. Expiries are past at any `--now` from 100.
fn fill(admin: &mut postgres::Client, collection: &Hash) {
    let c = format!("'\\x{}'::bytea", hex_text(collection));
    let b = |byte: u8, len: usize| format!("decode(repeat('{byte:02x}', {len}), 'hex')");
    admin
        .batch_execute(&format!(
            r"INSERT INTO relays VALUES ({c}, {}, 5);
              INSERT INTO relay_messages VALUES ({c}, 0, '\x01'), ({c}, 1, '\x0203');
              INSERT INTO receipts VALUES ({}, 9, {}, {c}, 0, 1, NULL, 6);
              INSERT INTO setup_invite VALUES (0, {}, NULL, 7);
              INSERT INTO pending_join VALUES (0, {c}, {}, 8, '\xa0');
              INSERT INTO setup_managed VALUES ({c});
              INSERT INTO setup_joins VALUES ({c}, '\xa1'), ({c}, '\xa2');
              INSERT INTO retired_devices VALUES ({c}, {});
              INSERT INTO manifest_rows VALUES ({c}, 3, 0, {}, 1, {}, {});
              INSERT INTO pairing_rendezvous VALUES ({c}, {}, 123456, 2, {}, '\xa3');
              INSERT INTO grants VALUES ({}, {c}, {}, {}, 4);
              INSERT INTO challenges VALUES ({}, {}, 3);",
            b(0x31, 16),
            b(0x32, 16),
            b(0x33, 32),
            b(0x34, 32),
            b(0x35, 16),
            b(0x36, 16),
            b(0x37, 16),
            b(0x38, 32),
            b(0x39, 32),
            b(0x3a, 16),
            b(0x3b, 16),
            b(0x3c, 16),
            b(0x3d, 65),
            b(0x3a, 16),
            b(0x3c, 16),
            b(0x3e, 32),
        ))
        .unwrap();
}

pub fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

pub fn hex_text(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
