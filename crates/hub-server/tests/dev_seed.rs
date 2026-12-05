//! The development seed: one or two synthetic readers of one collection, each
//! able to make its own proof-bound calls.

#[allow(dead_code)]
#[path = "../examples/dev-seed/seed.rs"]
mod seed;

use std::collections::BTreeSet;

use newt_hub_protocol::{
    crypto::{open_wrap, sha256},
    hub::{
        Hub, Id, Operation,
        client::{self, Failure, Transport},
        storage::MemoryStorage,
    },
    roster::{P256, VerifiedRoster},
    verify::p256_point,
    wire::{Codec, Form, V1Bounds},
};
use seed::{CONTENT_KEY, Counter, ID_KEY, Reader, Seeded, reader_client, seed};

const ORIGIN: &str = "https://hub.example.com:8443";

struct Net {
    hub: Hub<MemoryStorage, Counter>,
    /// This grant takes a challenge right after each one served.
    between: Option<Id>,
}

impl Net {
    fn challenge(&mut self, grant: &Id) {
        let ask = [&[0x81, 0x50][..], grant].concat();
        self.hub.handle(Operation::Challenge, &ask, 10).unwrap();
    }
}

impl Transport for Net {
    fn post(&mut self, operation: Operation, body: &[u8]) -> Result<Vec<u8>, Failure> {
        let reply = self.hub.handle(operation, body, 10);
        if operation == Operation::Challenge
            && let Some(grant) = self.between
        {
            self.challenge(&grant);
        }
        reply.map_err(|_| Failure::Refused)
    }

    fn pause(&mut self, _seconds: u64) {}
}

fn seeded(readers: u8) -> (Net, Seeded) {
    let mut hub = Hub::new(ORIGIN, MemoryStorage::default(), Counter(0)).unwrap();
    let seeded = seed(&mut hub, ORIGIN, readers).unwrap();
    (Net { hub, between: None }, seeded)
}

/// What reader `at` reads with its own grant and key: the collection's chain.
fn read_chain(net: &mut Net, seeded: &Seeded, at: usize) -> client::Result<Vec<u8>> {
    reader_client(ORIGIN, seeded.head.collection, &seeded.readers[at])
        .unwrap()
        .call(net, Operation::RosterRead, &client::roster_read(None))
}

/// The head of a chain the reader verified itself from the collection ID.
fn verified(seeded: &Seeded, reply: &[u8]) -> VerifiedRoster {
    let chain = client::chain(reply).unwrap();
    let start =
        VerifiedRoster::genesis(P256::HOST, &seeded.head.collection, chain.genesis.unwrap());
    chain
        .successors
        .iter()
        .fold(start.unwrap(), |roster, signed| {
            roster.advance(signed).unwrap()
        })
}

/// The collection keys in a wrap, opened with the recipient's own secret.
fn open(secret: &[u8; 32], wrap: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let codec = Codec::new(&V1Bounds, p256_point);
    let view = codec.decode(Form::Wrap, wrap).unwrap();
    let header = view.field(0).unwrap().encoded();
    // Wrap info is the header under its own tag, the second byte.
    let mut info = header.to_vec();
    info[1] = Form::WrapInfo as u8;
    let encapsulation = view.field(1).unwrap().bytes().unwrap();
    let sealed = view.field(2).unwrap().bytes().unwrap();
    let (body, tag) = sealed.split_at(sealed.len() - 16);
    let mut payload = body.to_vec();
    open_wrap(
        secret,
        encapsulation.try_into().unwrap(),
        &info,
        header,
        tag.try_into().unwrap(),
        &mut payload,
    )
    .unwrap();
    let keys = codec.decode(Form::WrapPayload, &payload).unwrap();
    let key = |at| keys.field(at).unwrap().bytes().unwrap().to_vec();
    (key(0), key(1))
}

#[test]
fn one_reader_is_the_authority_of_its_own_collection() {
    let (mut net, seeded) = seeded(1);
    assert_eq!(seeded.readers.len(), 1);
    let reply = read_chain(&mut net, &seeded, 0).unwrap();
    assert_eq!(verified(&seeded, &reply).checkpoint(), seeded.head);
    assert_eq!((seeded.head.version, seeded.head.epoch), (0, 0));
    assert_eq!(seeded.head.head, seeded.head.collection);
}

#[test]
fn two_readers_share_one_roster_and_one_content_key() {
    let (mut net, seeded) = seeded(2);
    for at in 0..2 {
        let reply = read_chain(&mut net, &seeded, at).unwrap();
        assert_eq!(verified(&seeded, &reply).checkpoint(), seeded.head);
    }
    assert_eq!((seeded.head.version, seeded.head.epoch), (1, 0));

    let joiner = &seeded.readers[1];
    let reply = reader_client(ORIGIN, seeded.head.collection, joiner)
        .unwrap()
        .call(
            &mut net,
            Operation::WrapRead,
            &client::wrap_read(&seeded.head.head, &joiner.device),
        )
        .unwrap();
    let wrap = client::wrap(&reply).unwrap().unwrap();
    assert_eq!(
        open(&joiner.wrap, wrap),
        (ID_KEY.into(), CONTENT_KEY.into())
    );
}

#[test]
fn the_seed_hands_over_the_chain_the_hub_serves() {
    for readers in [1, 2] {
        let (mut net, seeded) = seeded(readers);
        let reply = read_chain(&mut net, &seeded, 0).unwrap();
        let chain = client::chain(&reply).unwrap();
        assert_eq!(chain.genesis, Some(&seeded.genesis[..]));
        assert_eq!(chain.successors, seeded.successors);
        assert_eq!(seeded.successors.len(), usize::from(readers) - 1);
        // Verified from the collection ID alone, without the Hub.
        let start =
            VerifiedRoster::genesis(P256::HOST, &seeded.head.collection, &seeded.genesis).unwrap();
        let head = seeded
            .successors
            .iter()
            .fold(start, |roster, signed| roster.advance(signed).unwrap());
        assert_eq!(head.checkpoint(), seeded.head);
    }
}

#[test]
fn each_reader_has_its_own_identity_keys_and_grant() {
    let (mut net, seeded) = seeded(2);
    let secrets: BTreeSet<_> = seeded
        .readers
        .iter()
        .flat_map(|reader| [reader.signing, reader.service, reader.wrap])
        .chain([ID_KEY, CONTENT_KEY])
        .collect();
    assert_eq!(secrets.len(), 8);
    let [first, second] = &seeded.readers[..] else {
        panic!("two readers")
    };
    assert_ne!(first.device, second.device);
    assert_ne!(first.grant, second.grant);
    // A reader's key proves nothing on the other's grant.
    let swapped = Reader {
        grant: first.grant,
        ..*second
    };
    let refused = reader_client(ORIGIN, seeded.head.collection, &swapped)
        .unwrap()
        .call(&mut net, Operation::RosterRead, &client::roster_read(None));
    assert_eq!(refused.err(), Some(client::Error::Refused));
}

#[test]
fn one_readers_challenge_leaves_the_others_live() {
    let (mut net, seeded) = seeded(2);
    net.between = Some(seeded.readers[1].grant);
    assert!(read_chain(&mut net, &seeded, 0).is_ok());
    // The same grant twice does replace it, so the interleaving is real.
    net.between = Some(seeded.readers[0].grant);
    assert_eq!(
        read_chain(&mut net, &seeded, 0),
        Err(client::Error::Refused)
    );
}

#[test]
fn a_seed_repeats_and_two_readers_extend_the_one_reader_seed() {
    let [
        (mut one_net, one),
        (mut two_net, two),
        (mut again_net, again),
    ] = [1, 2, 2].map(seeded);
    assert_eq!(two.head, again.head);
    let chains = [(&mut two_net, &two), (&mut again_net, &again)]
        .map(|(net, seeded)| sha256(&read_chain(net, seeded, 1).unwrap()));
    assert_eq!(chains[0], chains[1]);
    assert_eq!(two.readers[1].grant, again.readers[1].grant);

    assert_eq!(one.head.collection, two.head.collection);
    assert_eq!(one.readers[0].grant, two.readers[0].grant);
    assert!(read_chain(&mut one_net, &one, 0).is_ok());
}
