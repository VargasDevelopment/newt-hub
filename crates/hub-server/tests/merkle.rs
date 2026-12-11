//! Full authenticated cutovers through the production loopback HTTPS routes.
mod support;

use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::Duration,
};

use newt_hub_protocol::{
    Encoder,
    client::{
        Read, Service, cutover, merkle as wire,
        pairing::{Opened, redeem_code},
    },
    crypto::sha256,
    hub::{
        MAX_RECORDS, Operation,
        client::{self, Client, Error, Outcome, Signer},
        storage::{Record, Storage, Transaction},
    },
    roster::{P256, SignedSuccessor, VerifiedRoster},
};
use newt_hub_server::{
    Config, Deadlines, Instance,
    pg::{Limits, PgStorage},
};
use support::{
    Https, Key, Scratch, Unsent, ca_trust, certificates,
    cutover::{Attempt, C, ORIGIN, book, send, stage_all, third_device, three_devices},
    pg::Database,
    provision, seal,
};

const HOST: &str = "hub.example.com";
const A: [u8; 16] = [1; 16];
const B: [u8; 16] = [2; 16];

struct Local {
    config: Config,
    ca: PathBuf,
    // None only while restarting.
    instance: Option<Instance>,
    parent: VerifiedRoster,
    grants: [[u8; 16]; 3],
    // Last, so the instance stops before its database does.
    database: Database,
}

impl Local {
    fn start(dir: &Path, records: u32, cap: u32) -> Self {
        certificates(dir, &[HOST]);
        let database = Database::new();
        let config = Config {
            origin: ORIGIN.into(),
            bind: (Ipv4Addr::LOCALHOST, 0).into(),
            certificate: dir.join(format!("{HOST}.pem")),
            private_key: dir.join(format!("{HOST}.key")),
            database: database.url(),
            instance_wait: Duration::from_secs(5),
            deadlines: Deadlines::default(),
            control_directory: None,
            trusted_proxy: None,
            enrollment_capacity: None,
            log_device_key: None,
            max_records: cap.try_into().unwrap(),
        };
        let (genesis, successors, parent) = three_devices();
        let collection = parent.checkpoint().collection;
        let mut storage = PgStorage::open(&config.database, ORIGIN, Limits::default()).unwrap();
        storage
            .transaction(|tx| {
                tx.save_collection(
                    collection,
                    newt_hub_protocol::hub::storage::Collection {
                        genesis,
                        successors,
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
        let instance = Some(Instance::start(&config).unwrap());
        Self {
            config,
            ca: dir.join("ca.pem"),
            instance,
            parent,
            grants,
            database,
        }
    }

    fn transport(&self) -> Https {
        let mut transport = Https::new(self.instance.as_ref().unwrap().address(), HOST, &self.ca);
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

    fn store(&self) -> PgStorage {
        PgStorage::open(&self.config.database, ORIGIN, Limits::default()).unwrap()
    }

    /// Stop the instance, so it releases the database, and start another.
    fn restart(&mut self) {
        drop(self.instance.take());
        self.instance = Some(Instance::start(&self.config).unwrap());
    }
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
            local.restart();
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
    assert_eq!(
        local
            .database
            .admin()
            .execute("DELETE FROM records WHERE book = $1", &[&&book(0)[..]])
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
    local
        .database
        .admin()
        .execute("UPDATE records SET revision = $1", &[&i64::from(u32::MAX)])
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
