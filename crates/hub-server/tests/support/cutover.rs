//! Authenticated cutovers over any transport: a three-device roster, the
//! removal attempt, and staging of every replacement.

use newt_hub_protocol::{
    Encoder,
    client::{Body, Service, cutover, merkle as wire},
    crypto::{NetworkEntropy, TryCryptoRng, TryRng, sha256},
    hub::{
        MAX_BODY,
        client::{self, Binding, Client, Outcome, Position, Signer, Transport},
    },
    merkle::{Frontier, Root, Row},
    roster::{Checkpoint, MAX_ROTATION_WRAP, P256, VerifiedRoster, signed_successor},
};
use p256::ecdsa::SigningKey;

use super::{Key, fixture};

pub const ORIGIN: &str = "https://hub.example.com";
/// The device that `three_devices` adds.
pub const C: [u8; 16] = [3; 16];

/// The genesis, the two successors that add the second and third devices,
/// and the verified roster they lead to.
pub fn three_devices() -> (Vec<u8>, Vec<Vec<u8>>, VerifiedRoster) {
    let genesis = fixture("genesis");
    let first = fixture("first-add");
    let collection = sha256(&genesis);
    let two = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
        .unwrap()
        .advance(&first)
        .unwrap();
    let mut buf = [0; 2400];
    let mut wrap = [0; MAX_ROTATION_WRAP];
    let add = two
        .add_device(
            &third_device(),
            &mut entropy(),
            &[1; 32],
            &[2; 32],
            &mut buf,
            &mut wrap,
        )
        .unwrap();
    let second = sign(add.body);
    let parent = two.advance(&second).unwrap();
    (genesis, vec![first, second], parent)
}

pub fn book(index: u32) -> [u8; 16] {
    let mut id = [0; 16];
    id[12..].copy_from_slice(&(2 * index + 2).to_be_bytes());
    id
}

pub fn sign(body: &[u8]) -> Vec<u8> {
    let mut signed = [0; 2500];
    signed_successor(body, &Key::new(1).sign_prehash(&sha256(body)), &mut signed)
        .unwrap()
        .into()
}

pub fn third_device() -> Vec<u8> {
    let mut bytes = [0; 187];
    let mut out = Encoder::new(&mut bytes);
    out.array(5).unwrap();
    out.bytes(&C).unwrap();
    out.uint(2).unwrap();
    for scalar in [31, 32] {
        let mut secret = [0; 32];
        secret[31] = scalar;
        let key = SigningKey::from_slice(&secret).unwrap();
        out.bytes(key.verifying_key().to_sec1_point(false).as_bytes())
            .unwrap();
    }
    out.bytes(&[42; 32]).unwrap();
    out.finish().into()
}

pub struct Entropy;

impl TryRng for Entropy {
    type Error = getrandom::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        getrandom::u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        getrandom::u64()
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(bytes)
    }
}

impl TryCryptoRng for Entropy {}

pub fn entropy() -> NetworkEntropy<Entropy> {
    NetworkEntropy::from_ready_source(Entropy)
}

pub struct Attempt {
    pub at: Checkpoint,
    pub core: [u8; 32],
    pub intent: Vec<u8>,
    pub target: [u8; 16],
}

impl Attempt {
    pub fn new(parent: &VerifiedRoster, target: [u8; 16]) -> Self {
        let core = sha256(parent.remove_core(&target, &mut [0; 2048]).unwrap());
        let at = parent.checkpoint();
        let intent = cutover::intent(&at, &core, &mut [0; 108]).unwrap().to_vec();
        Self {
            at,
            core,
            intent,
            target,
        }
    }

    pub fn begin(
        &self,
        main: &Client<Key>,
        net: &mut impl Transport,
        grant: &[u8; 16],
    ) -> (wire::Fence, Root) {
        let signature = Key::new(1).sign_prehash(&sha256(&self.intent));
        let mut buf = [0; 512];
        let request = wire::begin(&self.intent, &signature, &mut buf).unwrap();
        let reply = main
            .call(net, request.operation(), request.request())
            .unwrap();
        let service = Service {
            origin: ORIGIN,
            grant,
            collection: &self.at.collection,
        };
        wire::began(&service, &sha256(request.request()), &self.intent, &reply).unwrap()
    }

    pub fn replacement(&self, source: cutover::Source) -> Vec<u8> {
        let target = Checkpoint {
            version: self.at.version + 1,
            epoch: self.at.epoch + 1,
            ..self.at
        };
        client::seal_position(
            &mut entropy(),
            &[target.epoch as u8 + 2; 32],
            &Position {
                book: source.book,
                revision: source.revision + 1,
                predecessor: Some(source.digest),
                binding: Binding::Migration {
                    parent: self.at,
                    target,
                    core: self.core,
                },
                locator: &super::vector("Locator"),
            },
        )
        .unwrap()
    }

    pub fn package(&self, parent: &VerifiedRoster, root: Root) -> (Vec<u8>, Vec<Vec<u8>>) {
        let mut root_buf = [0; 43];
        let mut out = Encoder::new(&mut root_buf);
        root.encode(&mut out).unwrap();
        self.package_manifest(parent, out.finish())
    }

    pub fn package_manifest(
        &self,
        parent: &VerifiedRoster,
        manifest: &[u8],
    ) -> (Vec<u8>, Vec<Vec<u8>>) {
        let mut body = [0; 2400];
        let mut wraps = [[0; MAX_ROTATION_WRAP]; 3];
        let removal = parent
            .remove_device(
                &self.target,
                manifest,
                &mut entropy(),
                &[1; 32],
                &[self.at.epoch as u8 + 3; 32],
                &mut body,
                &mut wraps,
            )
            .unwrap();
        (
            sign(removal.body),
            removal.issued().map(<[u8]>::to_vec).collect(),
        )
    }
}

pub fn send(main: &Client<Key>, net: &mut impl Transport, request: Body<'_>) -> Vec<u8> {
    main.call(net, request.operation(), request.request())
        .unwrap()
}

pub fn stage_all(
    main: &Client<Key>,
    net: &mut impl Transport,
    attempt: &Attempt,
    fence: wire::Fence,
    inventory: Root,
    previous: Option<(Checkpoint, Root)>,
) -> Root {
    if let Some((at, root)) = previous {
        let mut seen = 0;
        for start in (0..root.count).step_by(wire::PAGE) {
            let count = usize::min(wire::PAGE, (root.count - start) as usize);
            let reply = send(
                main,
                net,
                wire::page(&at.head, start, count, &mut [0; 256]).unwrap(),
            );
            for row in wire::paged(root, start, count, &reply).unwrap() {
                assert_eq!(row.unwrap().book(), &book(seen));
                seen += 1;
            }
        }
        assert_eq!(seen, root.count);
    }

    let mut manifest = Frontier::new();
    for start in (0..inventory.count).step_by(wire::BATCH) {
        let count = usize::min(wire::BATCH, (inventory.count - start) as usize);
        let reply = send(
            main,
            net,
            wire::read_batch(fence, start, count, &mut [0; 256]).unwrap(),
        );
        assert!(reply.len() <= wire::MAX_BATCH_REPLY);
        let mut replacements = Vec::with_capacity(count);
        for row in wire::read(inventory, start, count, &reply).unwrap() {
            let row = row.unwrap();
            let source = row.source().unwrap();
            if let Some((_, root)) = previous {
                let witness = row.migration.unwrap();
                assert!(witness.verify(root));
                assert_eq!(witness.row.book(), &source.book);
            }
            let replacement = attempt.replacement(source);
            let mut bytes = [0; wire::MAX_MANIFEST_ROW];
            let mut out = Encoder::new(&mut bytes);
            cutover::replacement(&mut out, &source, &sha256(&replacement)).unwrap();
            manifest.push(Row::manifest(out.finish()).unwrap()).unwrap();
            replacements.push(replacement);
        }
        let mut buf = [0; MAX_BODY];
        let batch =
            wire::stage_batch(fence, replacements.iter().map(Vec::as_slice), &mut buf).unwrap();
        assert!(batch.request().len() + Body::OVERHEAD <= MAX_BODY);
        let digests: Vec<u8> = replacements
            .iter()
            .flat_map(|bytes| sha256(bytes))
            .collect();
        assert_eq!(
            main.mutate(net, batch.operation(), batch.request()),
            Ok(Outcome::Committed(sha256(&digests))),
        );
    }
    manifest.root()
}
