//! Full authenticated cutovers through the production loopback HTTPS routes.
mod support;

use std::{net::Ipv4Addr, path::Path};

use newt_hub_protocol::{
    Encoder,
    client::{
        Body, Read, Service, cutover, merkle as wire,
        pairing::{Opened, redeem_code},
    },
    crypto::{NetworkEntropy, TryCryptoRng, TryRng, sha256},
    hub::{
        MAX_BODY, MAX_RECORDS, Operation,
        client::{self, Binding, Client, Error, Outcome, Position, Signer},
        storage::{Record, Storage, Transaction},
    },
    merkle::{Frontier, Root, Row},
    roster::{
        Checkpoint, MAX_ROTATION_WRAP, P256, SignedSuccessor, VerifiedRoster, signed_successor,
    },
};
use newt_hub_server::{Config, Deadlines, Instance, sqlite::SqliteStorage};
use p256::ecdsa::SigningKey;
use support::{Https, Key, Scratch, Unsent, ca_trust, certificates, fixture, provision, seal};

const HOST: &str = "hub.example.com";
const ORIGIN: &str = "https://hub.example.com";
const A: [u8; 16] = [1; 16];
const B: [u8; 16] = [2; 16];
const C: [u8; 16] = [3; 16];

fn book(index: u32) -> [u8; 16] {
    let mut id = [0; 16];
    id[12..].copy_from_slice(&(2 * index + 2).to_be_bytes());
    id
}

fn sign(body: &[u8]) -> Vec<u8> {
    let mut signed = [0; 2500];
    signed_successor(body, &Key::new(1).sign_prehash(&sha256(body)), &mut signed)
        .unwrap()
        .into()
}

fn third_device() -> Vec<u8> {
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

struct Local {
    config: Config,
    instance: Instance,
    parent: VerifiedRoster,
    grants: [[u8; 16]; 3],
}

impl Local {
    fn start(dir: &Path, records: u32, cap: u32) -> Self {
        certificates(dir, &[HOST]);
        let config = Config {
            origin: ORIGIN.into(),
            bind: (Ipv4Addr::LOCALHOST, 0).into(),
            certificate: dir.join(format!("{HOST}.pem")),
            private_key: dir.join(format!("{HOST}.key")),
            database: dir.join("hub.sqlite"),
            deadlines: Deadlines::default(),
            control_directory: None,
            trusted_proxy: None,
            enrollment_capacity: None,
            log_device_key: None,
            max_records: cap.try_into().unwrap(),
        };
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
        let mut storage = SqliteStorage::open(&config.database, ORIGIN).unwrap();
        storage
            .transaction(|tx| {
                tx.save_collection(
                    collection,
                    newt_hub_protocol::hub::storage::Collection {
                        genesis,
                        successors: vec![first, second],
                        fenced: false,
                    },
                )?;
                for index in 0..records {
                    let id = book(index);
                    let envelope = seal(parent.checkpoint(), id, index as u8);
                    tx.save_record(
                        collection,
                        id,
                        Record {
                            revision: 1,
                            digest: sha256(&envelope),
                            envelope,
                        },
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let grants = provision(&config.database, ORIGIN, |hub| {
            [A, B, C].map(|device| hub.issue_grant(collection, device).unwrap())
        });
        let instance = Instance::start(&config).unwrap();
        Self {
            config,
            instance,
            parent,
            grants,
        }
    }

    fn transport(&self) -> Https {
        let mut transport = Https::new(
            self.instance.address(),
            HOST,
            &self.config.database.with_file_name("ca.pem"),
        );
        transport.keep = true;
        transport
    }

    fn device(&self, index: usize) -> Client<Key> {
        Client::new(
            ORIGIN,
            &ca_trust(HOST),
            self.grants[index],
            self.parent.checkpoint().collection,
            Key::new([2, 4, 32][index]),
        )
        .unwrap()
    }

    fn store(&self) -> SqliteStorage {
        SqliteStorage::open(&self.config.database, ORIGIN).unwrap()
    }
}

struct Entropy;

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

fn entropy() -> NetworkEntropy<Entropy> {
    NetworkEntropy::from_ready_source(Entropy)
}

struct Attempt {
    at: Checkpoint,
    core: [u8; 32],
    intent: Vec<u8>,
    target: [u8; 16],
}

impl Attempt {
    fn new(parent: &VerifiedRoster, target: [u8; 16]) -> Self {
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

    fn begin(&self, main: &Client<Key>, net: &mut Https, grant: &[u8; 16]) -> (wire::Fence, Root) {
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

    fn replacement(&self, source: cutover::Source) -> Vec<u8> {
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
                locator: &support::vector("Locator"),
            },
        )
        .unwrap()
    }

    fn package(&self, parent: &VerifiedRoster, root: Root) -> (Vec<u8>, Vec<Vec<u8>>) {
        let mut root_buf = [0; 43];
        let mut out = Encoder::new(&mut root_buf);
        root.encode(&mut out).unwrap();
        self.package_manifest(parent, out.finish())
    }

    fn package_manifest(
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

fn send(main: &Client<Key>, net: &mut Https, request: Body<'_>) -> Vec<u8> {
    main.call(net, request.operation(), request.request())
        .unwrap()
}

fn stage_all(
    main: &Client<Key>,
    net: &mut Https,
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

#[test]
fn full_4096_book_cutovers_fit_the_budget_and_retire_on_begin() {
    let dir = Scratch::new();
    let mut local = Local::start(&dir.0, MAX_RECORDS - 1, MAX_RECORDS);
    let mut net = local.transport();
    let main = local.device(0);
    let at = local.parent.checkpoint();
    let upload = |index| client::record_cas(None, &seal(at, book(index), 4)).unwrap();
    assert!(
        main.mutate(&mut net, Operation::RecordCas, &upload(MAX_RECORDS - 1))
            .is_ok()
    );
    assert_eq!(
        main.mutate(&mut net, Operation::RecordCas, &upload(MAX_RECORDS)),
        Err(Error::Refused)
    );
    let mut parent = local.parent.clone();
    let mut previous = None;
    for (device, index, expected) in [(B, 1, 514), (C, 2, 546)] {
        let mut net = local.transport();
        let before = net.sent.len();
        let target = local.device(index);
        let read = client::record_read(&book(0));
        let mut unsent = Unsent(&mut net, None);
        assert_eq!(
            target.call(&mut unsent, Operation::RecordRead, &read),
            Err(Error::Refused)
        );
        let target_request = unsent.1.unwrap();
        let attempt = Attempt::new(&parent, device);
        let (fence, inventory) = attempt.begin(&main, &mut net, &local.grants[0]);
        assert_eq!(inventory.count, MAX_RECORDS);
        assert_eq!(
            net.send("record/read", &["application/cbor"], target_request)
                .unwrap()
                .0,
            403
        );
        assert_eq!(
            target.call(&mut net, Operation::RecordRead, &read),
            Err(Error::Refused)
        );

        let manifest = stage_all(&main, &mut net, &attempt, fence, inventory, previous);
        let (signed, wraps) = attempt.package(&parent, manifest);
        let commit = client::cutover_commit(&fence.intent, &signed, &wraps).unwrap();
        let next = parent.advance(&signed).unwrap();
        assert_eq!(
            main.mutate(&mut net, Operation::CutoverCommit, &commit),
            Ok(Outcome::Committed(next.checkpoint().head))
        );
        assert_eq!(net.sent.len() - before, expected);
        assert!(net.pauses.is_empty());
        assert_eq!(net.opened, 1);
        // Retry the exact commit after a lost reply, then check persisted proofs.
        assert_eq!(
            main.mutate(&mut net, Operation::CutoverCommit, &commit),
            Ok(Outcome::Committed(next.checkpoint().head))
        );
        for (id, present) in [
            (book(0), true),
            (book(0).map(|_| 0), false),
            ([255; 16], false),
            (
                {
                    let mut between = book(12);
                    between[15] += 1;
                    between
                },
                false,
            ),
        ] {
            let proof = send(
                &main,
                &mut net,
                wire::proof(&next.checkpoint().head, &id, &mut [0; 256]).unwrap(),
            );
            assert_eq!(
                wire::proved(manifest, &id, &proof).unwrap().is_some(),
                present
            );
            if present {
                let at = next.checkpoint();
                let live = main
                    .call(&mut net, Operation::RecordRead, &client::record_read(&id))
                    .unwrap();
                let Read::Record(record) =
                    Read::decode(P256::HOST, &live, &at.collection, &id).unwrap()
                else {
                    panic!("missing migrated record");
                };
                let successor = SignedSuccessor::decode(P256::HOST, &signed).unwrap();
                let adopted = |version| {
                    [attempt.at, at]
                        .into_iter()
                        .find(|state| state.version == version)
                        .map(|state| state.head)
                };
                assert!(
                    record
                        .verify_merkle_migration(&at, &successor, |_| None, &proof)
                        .is_err()
                );
                let verified = record
                    .verify_merkle_migration(&at, &successor, adopted, &proof)
                    .unwrap();
                let place = record.admit_migration(&verified).unwrap();
                assert_eq!(
                    place
                        .open(&[at.epoch as u8 + 2; 32], &mut [0; 512])
                        .unwrap(),
                    support::vector("Locator"),
                );
            }
        }
        previous = Some((next.checkpoint(), manifest));
        parent = next;
        drop(net);
        if device == B {
            // Reopen the database before proving and carrying its first rotation.
            local.instance = Instance::start(&local.config).unwrap();
        }
    }
}

#[test]
fn invalid_batch_and_root_leave_live_places_intact_and_abort_releases_staging() {
    let dir = Scratch::new();
    let local = Local::start(&dir.0, 2, 2);
    let main = local.device(0);
    let target = local.device(1);
    let mut net = local.transport();
    let attempt = Attempt::new(&local.parent, B);
    let collection = attempt.at.collection;
    let opened = main
        .call(&mut net, Operation::PairingOpen, &[0x80])
        .unwrap();
    let code = Opened::decode(&opened).unwrap().code;
    let (fence, root) = attempt.begin(&main, &mut net, &local.grants[0]);
    assert_eq!(
        main.call(&mut net, Operation::PairingOpen, &[0x80]),
        Err(Error::Refused),
    );
    let mut redeem = [0; 512];
    let redeem = redeem_code(code, &third_device(), &mut redeem).unwrap();
    assert_eq!(
        net.send(
            Operation::PairingRedeem.suffix(),
            &["application/cbor"],
            redeem.to_vec()
        )
        .unwrap()
        .0,
        403,
    );
    assert_eq!(
        target.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&book(0))
        ),
        Err(Error::Refused),
    );
    assert_eq!(
        attempt.begin(&main, &mut net, &local.grants[0]),
        (fence, root)
    );
    let reply = send(
        &main,
        &mut net,
        wire::read_batch(fence, 0, 2, &mut [0; 256]).unwrap(),
    );
    let sources = wire::read(root, 0, 2, &reply)
        .unwrap()
        .map(|row| row.unwrap().source().unwrap())
        .collect::<Vec<_>>();
    let valid = attempt.replacement(sources[0]);
    let mut bad_source = sources[1];
    bad_source.digest[0] ^= 1;
    let invalid = attempt.replacement(bad_source);
    let mut buf = [0; 4096];
    let bad = wire::stage_batch(
        fence,
        [valid.as_slice(), invalid.as_slice()].into_iter(),
        &mut buf,
    )
    .unwrap();
    assert_eq!(
        main.mutate(&mut net, bad.operation(), bad.request()),
        Err(Error::Refused)
    );
    local
        .store()
        .transaction(|tx| {
            assert!(tx.staged_record(&collection, &sources[0].book)?.is_none());
            Ok(())
        })
        .unwrap();
    let retry = wire::stage_batch(fence, [valid.as_slice()].into_iter(), &mut buf).unwrap();
    let outcome = Ok(Outcome::Committed(sha256(&sha256(&valid))));
    assert_eq!(
        main.mutate(&mut net, retry.operation(), retry.request()),
        outcome
    );
    // Reconnect before replaying the exact bytes after an interrupted reply.
    drop(net);
    let mut net = local.transport();
    assert_eq!(
        main.mutate(&mut net, retry.operation(), retry.request()),
        outcome
    );
    assert_eq!(
        main.status(&mut net, retry.operation(), retry.request()),
        outcome
    );
    let manifest = stage_all(&main, &mut net, &attempt, fence, root, None);
    let mut altered = manifest;
    altered.hash[0] ^= 1;
    let (signed, wraps) = attempt.package(&local.parent, altered);
    assert_eq!(
        main.mutate(
            &mut net,
            Operation::CutoverCommit,
            &client::cutover_commit(&fence.intent, &signed, &wraps).unwrap(),
        ),
        Err(Error::Refused),
    );
    assert_eq!(
        main.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&book(0))
        )
        .map(|bytes| sha256(&bytes)),
        Ok(sources[0].digest)
    );
    let digest = cutover::abort_digest(&fence.intent, &fence.fence).unwrap();
    let abort = cutover::abort(
        &fence.intent,
        &fence.fence,
        &Key::new(1).sign_prehash(&digest),
        &mut [0; 512],
    )
    .unwrap()
    .request()
    .to_vec();
    assert_eq!(
        main.mutate(&mut net, Operation::CutoverAbort, &abort),
        Ok(Outcome::Committed(fence.fence))
    );
    assert_eq!(
        target.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&book(0))
        ),
        Err(Error::Refused)
    );
    local
        .store()
        .transaction(|tx| {
            assert!(tx.cutover(&collection)?.is_none());
            assert!(!tx.collection(&collection)?.unwrap().fenced);
            assert!(tx.staged_record(&collection, &book(0))?.is_none());
            Ok(())
        })
        .unwrap();
    let extra = client::record_cas(None, &seal(attempt.at, book(2), 4)).unwrap();
    assert_eq!(
        main.mutate(&mut net, Operation::RecordCas, &extra),
        Err(Error::Refused)
    );
    let (next_fence, again) = attempt.begin(&main, &mut net, &local.grants[0]);
    assert_eq!(again, root);
    assert_ne!(fence, next_fence);
    assert_eq!(
        main.mutate(&mut net, retry.operation(), retry.request()),
        Err(Error::Refused)
    );
}

#[test]
fn a_second_rotation_requires_the_prior_replacement_even_if_inventory_and_root_agree() {
    for merkle in [true, false] {
        second_rotation_rejects_lost_replacement(merkle);
    }
}

fn second_rotation_rejects_lost_replacement(merkle: bool) {
    let dir = Scratch::new();
    let local = Local::start(&dir.0, 2, 2);
    let main = local.device(0);
    let mut net = local.transport();
    let first = Attempt::new(&local.parent, B);
    let (fence, frozen) = first.begin(&main, &mut net, &local.grants[0]);
    let root = stage_all(&main, &mut net, &first, fence, frozen, None);
    let (signed, wraps) = first.package(&local.parent, root);
    let request = client::cutover_commit(&fence.intent, &signed, &wraps).unwrap();
    assert!(
        main.mutate(&mut net, Operation::CutoverCommit, &request)
            .is_ok()
    );
    let parent = local.parent.advance(&signed).unwrap();

    // A synthetic storage fault loses a migrated record before the next fence.
    // The new inventory and its staged manifest still agree on every row.
    let db = rusqlite::Connection::open(&local.config.database).unwrap();
    assert_eq!(
        db.execute("DELETE FROM records WHERE book = ?1", [book(0)])
            .unwrap(),
        1
    );
    let next = Attempt::new(&parent, C);
    let request = if merkle {
        let (fence, frozen) = next.begin(&main, &mut net, &local.grants[0]);
        assert_eq!(frozen.count, 1);
        let root = stage_all(&main, &mut net, &next, fence, frozen, None);
        let (signed, wraps) = next.package(&parent, root);
        client::cutover_commit(&fence.intent, &signed, &wraps).unwrap()
    } else {
        let signature = Key::new(1).sign_prehash(&sha256(&next.intent));
        let mut request = [0; 512];
        let begin = cutover::begin(&next.intent, &signature, &mut request).unwrap();
        let digest = sha256(begin.request());
        let reply = send(&main, &mut net, begin);
        let service = Service {
            origin: ORIGIN,
            grant: &local.grants[0],
            collection: &next.at.collection,
        };
        let inventory = cutover::began(&service, &digest, &next.intent, &reply).unwrap();
        let sources: Vec<_> = inventory
            .sources()
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let [source] = sources.as_slice() else {
            panic!("expected one surviving record")
        };
        let replacement = next.replacement(*source);
        let intent = sha256(&next.intent);
        let mut request = [0; 2048];
        let stage = cutover::stage(&intent, &replacement, &mut request).unwrap();
        assert!(
            main.mutate(&mut net, stage.operation(), stage.request())
                .is_ok()
        );
        let mut buf = [0; 128];
        let mut out = Encoder::new(&mut buf);
        out.array(2).unwrap();
        out.uint(newt_hub_protocol::wire::Form::RotationManifest as u64)
            .unwrap();
        out.array(1).unwrap();
        cutover::replacement(&mut out, source, &sha256(&replacement)).unwrap();
        let (signed, wraps) = next.package_manifest(&parent, out.finish());
        client::cutover_commit(&intent, &signed, &wraps).unwrap()
    };
    assert_eq!(
        main.mutate(&mut net, Operation::CutoverCommit, &request),
        Err(Error::Refused)
    );
}

#[test]
fn merkle_begin_rejects_exhausted_revision_before_retirement() {
    let dir = Scratch::new();
    let local = Local::start(&dir.0, 1, 2);
    let mut net = local.transport();
    let main = local.device(0);
    let opened = main
        .call(&mut net, Operation::PairingOpen, &[0x80])
        .unwrap();
    let code = Opened::decode(&opened).unwrap().code;
    let db = rusqlite::Connection::open(&local.config.database).unwrap();
    db.execute("UPDATE records SET revision = ?1", [u32::MAX])
        .unwrap();

    let attempt = Attempt::new(&local.parent, B);
    let signature = Key::new(1).sign_prehash(&sha256(&attempt.intent));
    let mut request = [0; 512];
    let begin = wire::begin(&attempt.intent, &signature, &mut request).unwrap();
    assert_eq!(
        main.call(&mut net, begin.operation(), begin.request()),
        Err(Error::Refused)
    );
    local
        .store()
        .transaction(|tx| {
            let scope = &attempt.at.collection;
            assert!(!tx.collection(scope)?.unwrap().fenced);
            assert!(!tx.retired(scope, &B)?);
            assert!(tx.rendezvous_by_code(code)?.is_some());
            Ok(())
        })
        .unwrap();
}
