#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

#[path = "support/passage.rs"]
mod passage;
#[allow(dead_code)]
mod support;

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use passage::{Anywhere, Book, Fault, Layout, Spot, Store};
use support::hub::*;

use newt_hub_protocol::{
    crypto::{open_record, sha256},
    hub::{
        Hash, Id, Operation,
        client::{self, Binding, Client, Error, Failure, Outcome, Position, Transport},
        storage::{Record, Storage, Transaction},
        sync::{
            Boot, Journal, Locator, MAX_ATTEMPTS, Passage, Progress, Reader, Reason, Resolved,
            Session, identity,
        },
    },
    record::{Settle, Verdict},
    roster::{Checkpoint, P256, VerifiedRoster, durable::DurableRoster},
    wire::{Form, View},
};

const C: Id = [7; 16];
const BOOKS: [Id; 6] = [
    [0x41; 16], [0x42; 16], [0x43; 16], [0x44; 16], [0x45; 16], [0x46; 16],
];
// A synthetic loss reason code for signed drops.
const LOST: u64 = 1;

fn locator(index: usize) -> Vec<u8> {
    vector("Locator", index)
}

/// A device descriptor with an arbitrary canonical wrap key.
fn member(id: Id, signing: u8, wrap: u8) -> Vec<u8> {
    cbor(|out| {
        out.array(5)?;
        out.bytes(&id)?;
        out.uint(2)?;
        out.bytes(&Key::new(signing).public())?;
        out.bytes(&Key::new(signing + 1).public())?;
        out.bytes(&[wrap; 32])
    })
}

/// The collection's authority and its Hub. Test-only rotations are loaded
/// straight into Hub storage, as a cutover will publish them, with every
/// live record migrated under the new content key or dropped. A dropped
/// book reads as its drop proof.
struct World {
    net: Net,
    genesis: Vec<u8>,
    chain: Vec<Vec<u8>>,
    devices: Vec<Vec<u8>>,
    commitments: Vec<(Id, u64, Hash)>,
    /// The content key of each epoch.
    keys: Vec<[u8; 32]>,
    /// A's and B's grants, which every republished Hub keeps.
    grants: [Id; 2],
    a: Client<Key>,
    b: Client<Key>,
}

impl World {
    /// A and B after the first add, in epoch zero.
    fn new() -> Self {
        let genesis = fixture("genesis");
        let add = fixture("first-add");
        let signed = codec().decode(Form::SignedSuccessor, &add).unwrap();
        let body = nested(&signed, 0, Form::SignedBody);
        let devices = nested(&body, 0, Form::Core).field(7).unwrap();
        let devices = devices
            .items()
            .unwrap()
            .map(|device| device.unwrap().encoded().to_vec())
            .collect();
        let commitments = body
            .field(1)
            .unwrap()
            .items()
            .unwrap()
            .map(|row| {
                let row = codec()
                    .decode(Form::Commitment, row.unwrap().encoded())
                    .unwrap();
                let field = |index| row.field(index).unwrap();
                (
                    field(0).bytes().unwrap().try_into().unwrap(),
                    field(1).uint().unwrap(),
                    field(2).bytes().unwrap().try_into().unwrap(),
                )
            })
            .collect();
        let mut net = Net::new(ORIGIN);
        let collection = net.preload(&genesis, vec![add.clone()], false);
        let grants = [A, B].map(|device| net.hub.issue_grant(collection, device).unwrap());
        let client = |grant, scalar| {
            Client::new(ORIGIN, &ca(), grant, collection, Key::new(scalar)).unwrap()
        };
        Self {
            net,
            genesis,
            chain: vec![add],
            devices,
            commitments,
            keys: vec![[2; 32]],
            grants,
            a: client(grants[0], 2),
            b: client(grants[1], 4),
        }
    }

    fn collection(&self) -> Hash {
        sha256(&self.genesis)
    }

    fn head(&self) -> VerifiedRoster {
        self.chain.iter().fold(
            VerifiedRoster::genesis(P256::HOST, &self.collection(), &self.genesis).unwrap(),
            |state, signed| state.advance(signed).unwrap(),
        )
    }

    fn epoch(&self) -> u64 {
        self.head().checkpoint().epoch
    }

    /// B's durable roster at the first add.
    fn reader(&self) -> (Scratch, DurableRoster) {
        let dir = Scratch::new();
        let roster =
            DurableRoster::install(&dir.0, &self.collection(), &self.genesis, &[&self.chain[0]])
                .unwrap();
        (dir, roster)
    }

    fn reboot(&self, dir: &Scratch, roster: DurableRoster) -> DurableRoster {
        drop(roster);
        DurableRoster::open(&dir.0, &self.collection()).unwrap()
    }

    /// B's sync session with the content key of `epoch`.
    fn b<'a>(&'a mut self, roster: &'a mut DurableRoster, epoch: u64) -> Session<'a, Key, Net> {
        Session {
            client: &self.b,
            transport: &mut self.net,
            roster,
            epoch,
            content_key: &self.keys[epoch as usize],
        }
    }

    /// Sign `core` as the authority with `manifest` and store it on the Hub.
    fn commit(&mut self, core: Vec<u8>, manifest: Option<&[u8]>) -> Checkpoint {
        let signed = sign(&core, &self.commitments, manifest, &Key::new(1));
        let state = self.head().advance(&signed).unwrap();
        self.chain.push(signed);
        self.net.preload(&self.genesis, self.chain.clone(), false);
        state.checkpoint()
    }

    /// Add device `id` in the current epoch.
    fn add(&mut self, id: Id, signing: u8) {
        let at = self.head().checkpoint();
        self.devices.push(member(id, signing, signing));
        self.devices.sort();
        self.commitments.push((id, at.version + 1, [0x33; 32]));
        self.commitments.sort();
        let devices: Vec<&[u8]> = self.devices.iter().map(Vec::as_slice).collect();
        self.commit(core(&at, 1, &devices, None), None);
    }

    /// Remove device `id`: a rotation whose signed manifest carries every
    /// live record in `books` into the new epoch, except `drops`.
    fn remove(&mut self, id: Id, books: &[Id], drops: &[Id]) {
        let parent = self.head().checkpoint();
        self.devices.retain(|device| device[2..18] != id);
        let devices: Vec<&[u8]> = self.devices.iter().map(Vec::as_slice).collect();
        let core = core(&parent, 2, &devices, None);
        let target = Checkpoint {
            version: parent.version + 1,
            epoch: parent.epoch + 1,
            ..parent
        };
        let key = [0x40 + target.epoch as u8; 32];
        let mut books = books.to_vec();
        books.sort();
        let mut rows = Vec::new();
        let mut migrated = Vec::new();
        let mut lost = Vec::new();
        let mut carried = Vec::new();
        for book in books {
            let Some(source) = self.record(&book) else {
                continue;
            };
            // A standing drop is no frozen source; it stays the live base.
            if source.envelope.first() == Some(&0x82) {
                carried.push((book, source));
                continue;
            }
            let replacement = (!drops.contains(&book)).then(|| {
                client::seal_position(
                    &mut fresh(u64::from(book[0]) << 8 | target.version),
                    &key,
                    &Position {
                        book,
                        revision: source.revision + 1,
                        predecessor: Some(source.digest),
                        binding: Binding::Migration {
                            parent,
                            target,
                            core: sha256(&core),
                        },
                        locator: &self.open(&source.envelope, parent.epoch),
                    },
                )
                .unwrap()
            });
            rows.push(cbor(|out| {
                out.array(3)?;
                out.array(3)?;
                out.bytes(&book)?;
                out.uint(source.revision.into())?;
                out.bytes(&source.digest)?;
                match &replacement {
                    Some(envelope) => {
                        out.bytes(&sha256(envelope))?;
                        out.null()
                    }
                    None => {
                        out.null()?;
                        out.uint(LOST)
                    }
                }
            }));
            match replacement {
                Some(envelope) => migrated.push((book, envelope)),
                None => lost.push((book, source)),
            }
        }
        let manifest = cbor(|out| {
            out.array(2)?;
            out.uint(24)?;
            out.array(rows.len())?;
            rows.iter().try_for_each(|row| out.raw(row))
        });
        self.commitments = self
            .devices
            .iter()
            .map(|device| {
                (
                    device[2..18].try_into().unwrap(),
                    target.version,
                    [0x34; 32],
                )
            })
            .collect();
        self.commit(core, Some(&manifest));
        self.keys.push(key);
        let rotation = self.chain.last().unwrap();
        let mut records: Vec<_> = migrated
            .into_iter()
            .map(|(book, envelope)| (book, Self::stored(envelope)))
            .collect();
        for (book, source) in lost {
            let drop = cbor(|out| {
                out.array(5)?;
                out.uint(25)?;
                out.bytes(&book)?;
                out.uint(source.revision.into())?;
                out.bytes(&source.digest)?;
                out.uint(LOST)
            });
            let record = Record {
                revision: source.revision + 1,
                digest: sha256(&drop),
                envelope: drop_proof(rotation, &book),
            };
            records.push((book, record));
        }
        records.extend(carried);
        self.republish(records);
    }

    /// A fresh Hub holding the current chain, A's and B's grants and
    /// exactly `records`: the cutover's new live set, or a Hub that
    /// withholds a record. Its request log and faults start empty; changes
    /// waiting for a request still land.
    fn republish(&mut self, records: Vec<(Id, Record)>) {
        let collection = self.collection();
        let grants = self
            .grants
            .map(|id| (id, self.net.store(|tx| tx.grant(&id)).unwrap()));
        let hooks = std::mem::take(&mut self.net.hooks);
        self.net = Net::new(ORIGIN);
        self.net.hooks = hooks;
        self.net.preload(&self.genesis, self.chain.clone(), false);
        self.net.store(|tx| {
            for (id, grant) in grants {
                tx.save_grant(id, grant)?;
            }
            records
                .into_iter()
                .try_for_each(|(book, record)| tx.save_record(collection, book, record))
        });
    }

    fn withhold(&mut self, book: &Id, books: &[Id]) {
        let records = books
            .iter()
            .filter(|other| *other != book)
            .filter_map(|other| Some((*other, self.record(other)?)))
            .collect();
        self.republish(records);
    }

    /// The Hub's live record, counting every change still to land.
    fn record(&self, book: &Id) -> Option<Record> {
        let collection = self.collection();
        match self.net.hooks.back() {
            Some((_, last)) => last
                .clone()
                .transaction(|tx| tx.record(&collection, book))
                .unwrap(),
            None => self.net.store(|tx| tx.record(&collection, book)),
        }
    }

    /// Make `change` on the Hub land right after the next `after` request
    /// is served, on top of every change already waiting. Until then the
    /// Hub serves what it holds now. An empty change is a rollback to now.
    fn later(&mut self, after: Operation, change: impl FnOnce(&mut Self)) {
        let hooks = std::mem::take(&mut self.net.hooks);
        let now = match hooks.back() {
            Some((_, last)) => std::mem::replace(&mut *self.net.store.0.borrow_mut(), last.clone()),
            None => self.net.store.0.borrow().clone(),
        };
        change(self);
        let next = std::mem::replace(&mut *self.net.store.0.borrow_mut(), now);
        self.net.hooks = hooks;
        self.net.hooks.push_back((after, next));
    }

    /// Land every change still waiting, as if its request had come.
    fn land(&mut self) {
        if let Some((_, last)) = self.net.hooks.drain(..).next_back() {
            *self.net.store.0.borrow_mut() = last;
        }
    }

    fn stored(envelope: Vec<u8>) -> Record {
        let header = codec().decode(Form::Envelope, &envelope).unwrap();
        let header = nested(&header, 0, Form::RecordHeader);
        Record {
            revision: header.field(4).unwrap().uint().unwrap() as u32,
            digest: sha256(&envelope),
            envelope,
        }
    }

    /// Store `envelope` as the live record directly, as a misbehaving Hub
    /// would.
    fn plant(&mut self, book: Id, envelope: Vec<u8>) {
        let collection = self.collection();
        self.net
            .store(|tx| tx.save_record(collection, book, Self::stored(envelope)));
    }

    /// The locator sealed in `envelope` under the key of `epoch`.
    fn open(&self, envelope: &[u8], epoch: u64) -> Vec<u8> {
        let view = codec().decode(Form::Envelope, envelope).unwrap();
        let field = |index| view.field(index).unwrap();
        let mut bucket = field(2).bytes().unwrap().to_vec();
        open_record(
            &self.keys[epoch as usize],
            field(1).bytes().unwrap().try_into().unwrap(),
            field(0).encoded(),
            field(3).bytes().unwrap().try_into().unwrap(),
            &mut bucket,
        )
        .unwrap();
        codec().unpad_locator(&bucket).unwrap().to_vec()
    }

    /// A's envelope for `book` at the head, over the live record.
    fn seal(&self, book: Id, locator: &[u8], seed: u64) -> Vec<u8> {
        let live = self.record(&book);
        self.seal_at(
            book,
            live.as_ref().map(|record| (record.revision, record.digest)),
            locator,
            seed,
        )
    }

    fn seal_at(&self, book: Id, base: Option<(u32, Hash)>, locator: &[u8], seed: u64) -> Vec<u8> {
        client::seal_position(
            &mut fresh(seed),
            &self.keys[self.epoch() as usize],
            &Position {
                book,
                revision: base.map_or(1, |(revision, _)| revision + 1),
                predecessor: base.map(|(_, digest)| digest),
                binding: Binding::Writer(self.head().checkpoint()),
                locator,
            },
        )
        .unwrap()
    }

    /// A writes the next revision of `book` through the Hub.
    fn write(&mut self, book: Id, locator: &[u8], seed: u64) -> Hash {
        let envelope = self.seal(book, locator, seed);
        let base = self.record(&book).map(|record| record.revision);
        let request = client::record_cas(base, &envelope).unwrap();
        assert_eq!(
            self.a.mutate(&mut self.net, Operation::RecordCas, &request),
            Ok(Outcome::Committed(sha256(&envelope)))
        );
        sha256(&envelope)
    }

    /// Make the next `count` requests of `operation` fail before the Hub,
    /// or lose their replies after it.
    fn fault(&mut self, operation: Operation, fail_before: usize, lose_replies: usize) {
        self.net.faulty = Some(operation);
        self.net.fail_before = fail_before;
        self.net.lose_replies = lose_replies;
    }

    /// The envelopes of every record/cas request sent so far.
    fn sent(&self) -> Vec<Vec<u8>> {
        let requests = self.net.requests.iter();
        requests
            .filter_map(|request| cas_envelope(request))
            .collect()
    }
}

/// The envelope a record/cas request body carries.
fn cas_envelope(request: &[u8]) -> Option<Vec<u8>> {
    let envelope = request.strip_prefix(&[0x82])?.get(1..)?;
    codec().decode(Form::Envelope, envelope).ok()?;
    Some(envelope.to_vec())
}

/// A record/read drop proof: [signed rotation, book ID].
fn drop_proof(rotation: &[u8], book: &Id) -> Vec<u8> {
    cbor(|out| {
        out.array(2)?;
        out.raw(rotation)?;
        out.bytes(book)
    })
}

/// A nested canonical object, decoded as its own form.
fn nested<'a>(view: &View<'a>, index: usize, form: Form) -> View<'a> {
    codec()
        .decode(form, view.field(index).unwrap().encoded())
        .unwrap()
}

fn journal_path(dir: &Scratch, book: &Id) -> PathBuf {
    let hex: String = book.iter().map(|byte| format!("{byte:02x}")).collect();
    dir.0.join(format!("book-{hex}"))
}

/// The saved upload's envelope.
fn saved(journal: &Journal) -> Vec<u8> {
    journal.intent().unwrap().envelope.clone()
}

// TEST-S6-01. Each live record is judged against the verified observation:
// a repeat, a successor, the same revision with another digest, a
// regression, a gap and absence. Only a new record or a successor moves the
// observation, and it is durable before the verdict returns: a cut before
// the save judges the record new again. A gap waits for review. The header
// is authenticated.
#[test]
fn observations_follow_verified_records_and_survive_a_cut() {
    let book = BOOKS[0];
    let mut world = World::new();
    let (dir, mut roster) = world.reader();
    let observe = |world: &mut World, roster: &mut DurableRoster| world.b(roster, 0).observe(&book);
    let observed = |world: &mut World, roster: &mut DurableRoster| {
        let journal = world.b(roster, 0).journal(&book).unwrap();
        journal.observed().map(|seen| (seen.revision, seen.digest))
    };
    assert_eq!(observe(&mut world, &mut roster), Ok(Verdict::Nothing));

    let first = world.write(book, &locator(0), 1);
    assert_eq!(observe(&mut world, &mut roster), Ok(Verdict::New));
    // A cut before the journal replacement leaves no observation.
    fs::remove_file(journal_path(&dir, &book)).unwrap();
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(observe(&mut world, &mut roster), Ok(Verdict::New));
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(observe(&mut world, &mut roster), Ok(Verdict::Repeat));

    let second = world.write(book, &locator(1), 2);
    let tampered = world.seal_at(book, Some((1, first)), &locator(0), 3);
    let live = world.record(&book).unwrap();
    assert_eq!(observe(&mut world, &mut roster), Ok(Verdict::Successor));
    assert_eq!(observed(&mut world, &mut roster), Some((2, second)));

    world.plant(book, tampered);
    assert_eq!(observe(&mut world, &mut roster), Ok(Verdict::Conflict));
    world.plant(book, world.seal_at(book, None, &locator(0), 4));
    assert_eq!(observe(&mut world, &mut roster), Ok(Verdict::Regression));
    world.plant(
        book,
        world.seal_at(book, Some((3, [9; 32])), &locator(0), 5),
    );
    for _ in 0..2 {
        assert_eq!(observe(&mut world, &mut roster), Ok(Verdict::Gap));
    }
    world.withhold(&book, &BOOKS);
    assert_eq!(observe(&mut world, &mut roster), Ok(Verdict::Absent));
    assert_eq!(observed(&mut world, &mut roster), Some((2, second)));

    // The revision is in the authenticated header: another revision's
    // header on these ciphertext bytes does not open.
    let mut forged = live.envelope.clone();
    let other = world.seal_at(book, Some((2, first)), &locator(1), 2);
    let header = |bytes: &[u8]| {
        let view = codec().decode(Form::Envelope, bytes).unwrap();
        view.field(0).unwrap().encoded().to_vec()
    };
    let (mine, theirs) = (header(&forged), header(&other));
    assert_eq!(mine.len(), theirs.len());
    let at = forged
        .windows(mine.len())
        .position(|window| window == mine)
        .unwrap();
    forged[at..at + mine.len()].copy_from_slice(&theirs);
    world.plant(book, forged);
    assert_eq!(observe(&mut world, &mut roster), Err(Error::Crypto));
}

// TEST-S6-01. A damaged journal is refused, never read as an empty one that
// would judge the next record new or drop a saved upload.
#[test]
fn a_damaged_journal_is_refused() {
    let book = BOOKS[0];
    let mut world = World::new();
    let (dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    let path = journal_path(&dir, &book);
    let mut bytes = fs::read(&path).unwrap();
    bytes[5] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert_eq!(world.b(&mut roster, 0).observe(&book), Err(Error::Store));
}

// TEST-S6-02. A saved upload settles from the record read back. A lost
// reply after the commit confirms without another send; a send lost before
// the Hub retries the exact saved bytes, which still apply after an add.
#[test]
fn a_saved_upload_settles_after_lost_replies_and_an_add() {
    let [replied, unsent, ..] = BOOKS;
    let mut world = World::new();
    let (dir, mut roster) = world.reader();

    world.fault(Operation::RecordCas, 0, 4);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &replied, &locator(0));
    assert_eq!(upload, Err(Error::Pending));
    world.fault(Operation::RecordCas, 4, 0);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(2), &unsent, &locator(1));
    assert_eq!(upload, Err(Error::Pending));
    let journals = [replied, unsent].map(|book| world.b(&mut roster, 0).journal(&book).unwrap());
    world.add(C, 7);

    let mut roster = world.reboot(&dir, roster);
    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 0).reconcile(&mut fresh(3), &replied),
        Ok(Some(Settle::Confirmed))
    );
    assert_eq!(world.sent().len(), sent);
    assert_eq!(
        world.b(&mut roster, 0).reconcile(&mut fresh(4), &unsent),
        Ok(Some(Settle::Confirmed))
    );
    assert_eq!(world.sent()[sent..], [saved(&journals[1])]);
    for (book, journal) in [replied, unsent].iter().zip(&journals) {
        let digest = sha256(&saved(journal));
        assert_eq!(world.record(book).unwrap().digest, digest);
        let settled = world.b(&mut roster, 0).journal(book).unwrap();
        assert_eq!(settled.intent(), None);
        assert_eq!(settled.observed().map(|seen| seen.digest), Some(digest));
    }
}

// TEST-S6-02. An upload the Hub accepted before an add and two consecutive
// rotations confirms from the signed sources after a reboot, even under a
// later edit by A. The upload itself is observed, and A's edit is then
// judged as an ordinary successor of its migrated copy.
#[test]
fn an_accepted_upload_confirms_from_signed_migrations() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    world.fault(Operation::RecordCas, 0, 4);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &book, &locator(0));
    assert_eq!(upload, Err(Error::Pending));
    let accepted = world.record(&book).unwrap().digest;

    world.add(X, 9);
    world.remove(C, &BOOKS, &[]);
    world.remove(X, &BOOKS, &[]);
    assert_eq!(world.record(&book).unwrap().revision, 3);
    world.write(book, &locator(1), 2);

    // The rotations are adopted durably. The signed sources need no key,
    // so they confirm the upload even for a session that holds only the
    // retired one and can read nothing live.
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(
        world.b(&mut roster, 0).reconcile(&mut fresh(3), &book),
        Ok(Some(Settle::Confirmed))
    );
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(roster.verified().unwrap().checkpoint().epoch, 2);
    let journal = world.b(&mut roster, 2).journal(&book).unwrap();
    assert_eq!(journal.intent(), None);
    let seen = journal.observed().unwrap();
    assert_eq!((seen.revision, seen.digest), (1, accepted));
    assert_eq!(world.b(&mut roster, 0).observe(&book), Err(Error::Rekey));
    assert_eq!(
        world.b(&mut roster, 2).observe(&book),
        Ok(Verdict::Successor)
    );
}

// TEST-S6-02. After a rotation migrates the saved upload's base, B reboots
// holding only the new key and reseals the saved locator at the next
// revision over the migrated copy, without a prompt. The reseal replaces the
// journal before it is sent: a cut after the replacement retries exactly
// those bytes; a cut before it reseals afresh.
#[test]
fn a_migrated_base_reseals_the_saved_locator_after_the_key_is_retired() {
    let [after, before, ..] = BOOKS;
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    for (seed, book) in [after, before].into_iter().enumerate() {
        world.write(book, &locator(0), seed as u64);
        assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
        answer_anywhere(&mut roster, book, false);
        world.fault(Operation::RecordCas, 4, 0);
        let upload = world
            .b(&mut roster, 0)
            .upload(&mut fresh(10), &book, &locator(1));
        assert_eq!(upload, Err(Error::Pending));
    }
    world.remove(C, &BOOKS, &[]);
    let mut roster = world.reboot(&dir, roster);

    for book in [after, before] {
        let old = fs::read(journal_path(&dir, &book)).unwrap();
        let base = world.record(&book).unwrap();
        world.fault(Operation::RecordCas, 4, 0);
        let settle = world.b(&mut roster, 1).reconcile(&mut fresh(20), &book);
        assert_eq!(settle, Err(Error::Pending));
        let resealed = saved(&world.b(&mut roster, 1).journal(&book).unwrap());
        let record = World::stored(resealed.clone());
        assert_eq!(record.revision, 3);
        if book == before {
            fs::write(journal_path(&dir, &book), old).unwrap();
        }
        let mut rebooted = world.reboot(&dir, roster);
        assert_eq!(
            world.b(&mut rebooted, 1).reconcile(&mut fresh(30), &book),
            Ok(Some(Settle::Confirmed))
        );
        roster = rebooted;
        let live = world.record(&book).unwrap();
        assert_eq!(live.digest == record.digest, book == after);
        assert_eq!(world.sent().last(), Some(&live.envelope));
        assert_eq!(world.open(&live.envelope, 1), locator(1));
        let header = codec().decode(Form::Envelope, &live.envelope).unwrap();
        let header = nested(&header, 0, Form::RecordHeader);
        assert_eq!(header.field(6).unwrap().bytes().unwrap(), base.digest);
    }
}

// SPEC-REPLAY-3 rule 4 and SPEC-CUTOVER-2: a signed drop of the saved base
// leaves no position to choose, so B keeps its own with no prompt,
// whichever read comes first. The upload clears, reported as kept by the
// reconcile that clears it and shown as the drop by an observe that does,
// the observation moves to the drop, and local progress uploads again over
// it. Copies of B hold one
// unsent upload over a base that a rotation then drops. One reconciles
// before it observes the drop, one observes first, and one observes first
// and reconciles only after A re-uploads over the drop. All end with the
// same journal: nothing saved, no rival, A's re-upload offered. A fourth
// uploads over the drop itself.
#[test]
fn a_signed_drop_of_the_base_keeps_the_readers_position_whichever_read_comes_first() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut first) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut first, 0).observe(&book), Ok(Verdict::New));
    answer_anywhere(&mut first, book, false);
    world.fault(Operation::RecordCas, 4, 0);
    let upload = world
        .b(&mut first, 0)
        .upload(&mut fresh(1), &book, &locator(1));
    assert_eq!(upload, Err(Error::Pending));
    world.fault(Operation::RecordCas, 0, 0);
    let [
        (_observed, mut observed),
        (_late, mut late),
        (_over, mut over),
    ] = [(); 3].map(|()| copy_reader(&world, &dir));
    world.remove(C, &BOOKS, &[book]);
    let drop = world.record(&book).unwrap();

    let observe = |world: &mut World, roster: &mut DurableRoster| world.b(roster, 1).observe(&book);
    let reconcile = |world: &mut World, roster: &mut DurableRoster| {
        world.b(roster, 1).reconcile(&mut fresh(2), &book)
    };
    assert_eq!(reconcile(&mut world, &mut first), Ok(Some(Settle::Kept)));
    let kept = world.b(&mut first, 1).journal(&book).unwrap();
    assert_eq!((kept.intent(), kept.rival()), (None, None));
    assert_eq!(kept.observed().map(|seen| seen.digest), Some(drop.digest));
    assert_eq!(prompt_anywhere(&mut first, book), None);
    assert_eq!(observe(&mut world, &mut first), Ok(Verdict::Repeat));
    assert_eq!(observe(&mut world, &mut observed), Ok(Verdict::Dropped));
    assert_eq!(reconcile(&mut world, &mut observed), Ok(None));
    assert_eq!(observe(&mut world, &mut late), Ok(Verdict::Dropped));

    assert_eq!(reconcile(&mut world, &mut over), Ok(Some(Settle::Kept)));
    let mine = aside(&mut world, |world| {
        let upload = world
            .b(&mut over, 1)
            .upload(&mut fresh(4), &book, &locator(1));
        assert_eq!(upload, Ok(Some(Settle::Confirmed)));
        world.record(&book).unwrap()
    });
    assert_eq!(mine.revision, drop.revision + 1);

    world.write(book, &locator(0), 3);
    for roster in [&mut late, &mut first, &mut observed] {
        assert_eq!(reconcile(&mut world, roster), Ok(None));
    }
    let journals = [first, observed, late].map(|mut roster| {
        assert_eq!(observe(&mut world, &mut roster), Ok(Verdict::Successor));
        world.b(&mut roster, 1).journal(&book).unwrap()
    });
    assert_eq!((journals[0].intent(), journals[0].rival()), (None, None));
    let reupload = world.record(&book).unwrap();
    let offered = journals[0]
        .offer()
        .map(|offer| offer.candidate.record.digest);
    assert_eq!(offered, Some(reupload.digest));
    assert!(
        journals.iter().all(|journal| *journal == journals[0]),
        "{journals:#?}"
    );
    // The rotation starts a new request log: only the fourth copy's upload,
    // since put back, and A's re-upload were sent.
    assert_eq!(world.sent(), [mine.envelope, reupload.envelope]);
}

/// Answer `book`'s prompt over a text model that places any locator.
fn answer_anywhere(roster: &mut DurableRoster, book: Id, approve: bool) {
    let mut reader = Reader { roster };
    let token = reader.prompt(&book, &mut Anywhere).unwrap().unwrap().token;
    let answered = reader.answer(&book, token, approve, &mut Anywhere, &Store::default());
    assert_eq!(answered, Ok(true));
}

/// The prompt for `book` over a text model that places any locator.
fn prompt_anywhere(roster: &mut DurableRoster, book: Id) -> Option<Shown> {
    let prompt = Reader { roster }.prompt(&book, &mut Anywhere).unwrap();
    prompt.map(|prompt| Shown {
        position: prompt.position,
        approximate: prompt.labels.approximate,
        gap: prompt.labels.gap,
        choice: prompt.labels.choice,
    })
}

// TEST-S6-02 and TEST-S6-04. A competing edit, before or after a rotation,
// goes to reader choice; nothing is sent, and the competing edit is held
// beside the unmoved observation. A signed drop offers nothing to choose,
// whether of the base or of an edit over it that only the Hub's drop proof
// shows: the reader's position stays, the upload clears and the
// observation moves to the drop. A withheld record or an unreachable chain
// leaves the intent unconfirmed.
#[test]
fn competing_records_and_missing_evidence_keep_the_intent() {
    let [same, edited, dropped, withheld, crossed, ..] = BOOKS;
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    for (seed, book) in [same, edited, dropped, withheld, crossed]
        .into_iter()
        .enumerate()
    {
        world.write(book, &locator(0), seed as u64);
        assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
        answer_anywhere(&mut roster, book, false);
        world.fault(Operation::RecordCas, 4, 0);
        let upload = world
            .b(&mut roster, 0)
            .upload(&mut fresh(10), &book, &locator(1));
        assert_eq!(upload, Err(Error::Pending));
    }
    let journals = BOOKS.map(|book| world.b(&mut roster, 0).journal(&book).unwrap());
    world.write(same, &locator(1), 20);
    world.write(edited, &locator(1), 21);
    world.write(crossed, &locator(1), 22);
    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 0).reconcile(&mut fresh(1), &same),
        Ok(Some(Settle::Choice))
    );
    assert_eq!(world.sent().len(), sent);

    world.remove(C, &BOOKS, &[dropped, crossed]);
    world.withhold(&withheld, &BOOKS);
    let reconcile = |world: &mut World, roster: &mut DurableRoster, book| {
        world.b(roster, 1).reconcile(&mut fresh(2), &book)
    };
    assert_eq!(
        reconcile(&mut world, &mut roster, edited),
        Ok(Some(Settle::Choice))
    );
    assert_eq!(
        reconcile(&mut world, &mut roster, dropped),
        Ok(Some(Settle::Kept))
    );
    assert_eq!(
        reconcile(&mut world, &mut roster, withheld),
        Ok(Some(Settle::Unconfirmed))
    );
    assert_eq!(
        reconcile(&mut world, &mut roster, crossed),
        Ok(Some(Settle::Kept))
    );
    // A failed read takes no signed evidence away: A's migrated edit still
    // competes, and only the undecided book reports the failure.
    world.fault(Operation::RosterRead, 4, 0);
    assert_eq!(
        reconcile(&mut world, &mut roster, edited),
        Ok(Some(Settle::Choice))
    );
    world.fault(Operation::RosterRead, 4, 0);
    assert_eq!(
        reconcile(&mut world, &mut roster, withheld),
        Err(Error::Pending)
    );
    assert!(world.sent().is_empty());
    // Past the skipped edit the observation stays where it was.
    let drop = world.record(&dropped).map(|record| record.digest);
    let observed = |book: usize| journals[book].observed().map(|seen| seen.digest);
    for (book, at) in [(dropped, drop), (crossed, observed(4))] {
        let kept = world.b(&mut roster, 1).journal(&book).unwrap();
        assert_eq!(kept.observed().map(|seen| seen.digest), at);
        assert_eq!(kept.intent(), None);
    }
    for (book, journal) in BOOKS.iter().zip(&journals) {
        let now = world.b(&mut roster, 1).journal(book).unwrap();
        if [dropped, crossed].contains(book) {
            continue;
        }
        assert_eq!(
            (now.observed(), now.intent()),
            (journal.observed(), journal.intent())
        );
        assert_eq!(
            now.rival().is_some(),
            [same, edited].contains(book),
            "{book:?}"
        );
    }
}

// TEST-S6-03. A record citing a newer same-epoch head or a newer adopting
// rotation is judged only after B fetches and durably adopts that state. A
// head the Hub cannot prove stays pending, an alternate valid child freezes
// sync, and an old-epoch record is refused after the rotation.
#[test]
fn records_citing_newer_state_are_judged_after_adoption() {
    let book = BOOKS[0];
    let mut world = World::new();
    let (dir, mut roster) = world.reader();
    world.add(C, 7);
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(roster.verified().unwrap().checkpoint().version, 2);

    let old = world.record(&book).unwrap();
    world.remove(C, &BOOKS, &[]);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Err(Error::Rekey));
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(
        world.b(&mut roster, 1).observe(&book),
        Ok(Verdict::Migrated)
    );
    world.plant(book, old.envelope);
    assert_eq!(world.b(&mut roster, 1).observe(&book), Err(Error::Refused));

    // A writer head the Hub's chain does not contain, then one whose
    // successor is signed by a non-member.
    let head = roster.verified().unwrap().checkpoint();
    let unknown = Checkpoint {
        head: [0x77; 32],
        version: head.version + 1,
        ..head
    };
    let ahead = |world: &World, writer| {
        client::seal_position(
            &mut fresh(5),
            &world.keys[1],
            &Position {
                book,
                revision: 3,
                predecessor: Some(world.record(&book).unwrap().digest),
                binding: Binding::Writer(writer),
                locator: &locator(1),
            },
        )
        .unwrap()
    };
    world.plant(book, ahead(&world, unknown));
    assert_eq!(world.b(&mut roster, 1).observe(&book), Err(Error::Pending));
    let devices: Vec<&[u8]> = world.devices.iter().map(Vec::as_slice).collect();
    let forged = sign(
        &core(&head, 1, &devices, None),
        &world.commitments,
        None,
        &Key::new(9),
    );
    let mut chain = world.chain.clone();
    chain.push(forged.clone());
    world.net.preload(&world.genesis, chain, false);
    assert_eq!(world.b(&mut roster, 1).catch_up(), Err(Error::Pending));
    assert_eq!(roster.verified().unwrap().checkpoint(), head);

    // An alternate valid child at B's head version proves a fork.
    let mut fork = World::new();
    fork.add(C, 7);
    fork.add(X, 9);
    world.net.preload(&world.genesis, fork.chain.clone(), false);
    assert_eq!(world.b(&mut roster, 1).catch_up(), Err(Error::Frozen));
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(world.b(&mut roster, 1).observe(&book), Err(Error::Frozen));
}

// TEST-S6-04. First uploads across a removal. One accepted before the fence
// confirms from the signed source. One the Hub never saw reseals at the
// first revision on verified absence: a cut after its journal replacement
// retries those bytes, a cut before it reseals afresh. A competing creation
// migrated by the rotation goes to reader choice; a signed drop of it
// leaves nothing to choose, so the upload clears and the observation moves
// to the drop. An unreachable chain leaves the intent unconfirmed.
#[test]
fn first_uploads_across_a_removal() {
    let [accepted, absent, created, dropped, unreachable, cut] = BOOKS;
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    world.fault(Operation::RecordCas, 0, 4);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &accepted, &locator(0));
    assert_eq!(upload, Err(Error::Pending));
    for book in [absent, created, dropped, unreachable, cut] {
        world.fault(Operation::RecordCas, 4, 0);
        let upload = world
            .b(&mut roster, 0)
            .upload(&mut fresh(2), &book, &locator(1));
        assert_eq!(upload, Err(Error::Pending));
    }
    world.write(created, &locator(0), 3);
    world.write(dropped, &locator(0), 4);
    let accepted_digest = world.record(&accepted).unwrap().digest;
    world.remove(C, &BOOKS, &[dropped]);
    let mut roster = world.reboot(&dir, roster);
    let reconcile = |world: &mut World, roster: &mut DurableRoster, book| {
        world.b(roster, 1).reconcile(&mut fresh(5), &book)
    };

    assert_eq!(
        reconcile(&mut world, &mut roster, accepted),
        Ok(Some(Settle::Confirmed))
    );
    let seen = |world: &mut World, roster: &mut DurableRoster| {
        let journal = world.b(roster, 1).journal(&accepted).unwrap();
        journal.observed().map(|seen| (seen.revision, seen.digest))
    };
    assert_eq!(seen(&mut world, &mut roster), Some((1, accepted_digest)));
    assert_eq!(
        world.b(&mut roster, 1).observe(&accepted),
        Ok(Verdict::Migrated)
    );
    let copy = world.record(&accepted).unwrap();
    assert_eq!(seen(&mut world, &mut roster), Some((2, copy.digest)));

    world.fault(Operation::RecordCas, 4, 0);
    assert_eq!(
        reconcile(&mut world, &mut roster, absent),
        Err(Error::Pending)
    );
    let resealed = saved(&world.b(&mut roster, 1).journal(&absent).unwrap());
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(
        reconcile(&mut world, &mut roster, absent),
        Ok(Some(Settle::Confirmed))
    );
    let live = world.record(&absent).unwrap();
    assert_eq!((live.revision, &live.envelope), (1, &resealed));
    assert_eq!(world.open(&live.envelope, 1), locator(1));

    let old = fs::read(journal_path(&dir, &cut)).unwrap();
    world.fault(Operation::RecordCas, 4, 0);
    assert_eq!(reconcile(&mut world, &mut roster, cut), Err(Error::Pending));
    let resealed = saved(&world.b(&mut roster, 1).journal(&cut).unwrap());
    fs::write(journal_path(&dir, &cut), old).unwrap();
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(6), &cut),
        Ok(Some(Settle::Confirmed))
    );
    let live = world.record(&cut).unwrap();
    assert_eq!(live.revision, 1);
    assert_ne!(live.envelope, resealed);
    assert_eq!(world.sent().last(), Some(&live.envelope));
    assert_eq!(world.open(&live.envelope, 1), locator(1));

    assert_eq!(
        reconcile(&mut world, &mut roster, created),
        Ok(Some(Settle::Choice))
    );
    assert_eq!(
        reconcile(&mut world, &mut roster, dropped),
        Ok(Some(Settle::Kept))
    );
    let kept = world.b(&mut roster, 1).journal(&dropped).unwrap();
    let drop = world.record(&dropped).map(|record| record.digest);
    assert_eq!(kept.observed().map(|seen| seen.digest), drop);
    world.fault(Operation::RosterRead, 4, 0);
    assert_eq!(
        reconcile(&mut world, &mut roster, unreachable),
        Err(Error::Pending)
    );
    let journal = world.b(&mut roster, 1).journal(&unreachable).unwrap();
    assert!(journal.intent().is_some());
}

// SPEC-REPLAY-3 after SPEC-REPLAY-1. An upload whose reply was lost
// migrates to rev 2, and A writes rev 3 over the copy. B's first observe
// confirms the upload and judges rev 3 from it, a successor, so a later
// reconcile has nothing to settle. Another rev 2 that a Hub showed B for
// the same book is a rival: confirmation keeps it with the intent for the
// reader's choice, and never replaces the observation.
#[test]
fn a_confirmation_never_lowers_a_later_observation() {
    let [book, forked, ..] = BOOKS;
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    for book in [book, forked] {
        world.fault(Operation::RecordCas, 0, 4);
        let upload = world
            .b(&mut roster, 0)
            .upload(&mut fresh(1), &book, &locator(0));
        assert_eq!(upload, Err(Error::Pending));
    }
    let mine = world.record(&forked).unwrap();
    let other = world.seal_at(forked, Some((1, [9; 32])), &locator(1), 4);
    world.plant(forked, other.clone());
    assert_eq!(world.b(&mut roster, 0).observe(&forked), Ok(Verdict::New));
    world.plant(forked, mine.envelope);
    world.remove(C, &BOOKS, &[]);
    let edit = world.write(book, &locator(1), 2);
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    assert_eq!(
        world.b(&mut roster, 1).observe(&book),
        Ok(Verdict::Successor)
    );

    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(5), &forked),
        Ok(Some(Settle::Choice))
    );
    let seen = world.b(&mut roster, 1).journal(&forked).unwrap();
    assert!(seen.intent().is_some());
    let rival = seen.rival().unwrap();
    assert_eq!((rival.revision, rival.digest), (2, sha256(&other)));
    let seen = seen.observed().unwrap();
    assert_eq!((seen.revision, seen.digest), (2, sha256(&other)));
    assert_eq!(
        world.b(&mut roster, 1).observe(&forked),
        Ok(Verdict::Conflict)
    );

    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(3), &book),
        Ok(None)
    );
    let journal = world.b(&mut roster, 1).journal(&book).unwrap();
    assert_eq!(journal.intent(), None);
    let seen = journal.observed().unwrap();
    assert_eq!((seen.revision, seen.digest), (3, edit));
    assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Repeat));
}

// SPEC-REPLAY-1 before SPEC-REPLAY-3. B observed A's creation, a rival,
// while its own first upload was unsent; a Hub that then reports absence in
// the same epoch has rolled back: the reply is refused, the rival stays for
// the reader's choice and nothing is written. A book B never observed
// retries the exact bytes on the same Hub.
#[test]
fn a_rolled_back_creation_gets_no_write() {
    let [seen, unseen, ..] = BOOKS;
    let mut world = World::new();
    let (_dir, mut roster) = world.reader();
    for book in [seen, unseen] {
        world.fault(Operation::RecordCas, 4, 0);
        let upload = world
            .b(&mut roster, 0)
            .upload(&mut fresh(1), &book, &locator(0));
        assert_eq!(upload, Err(Error::Pending));
    }
    world.write(seen, &locator(1), 2);
    assert_eq!(world.b(&mut roster, 0).observe(&seen), Ok(Verdict::New));
    let journals = [seen, unseen].map(|book| world.b(&mut roster, 0).journal(&book).unwrap());
    world.withhold(&seen, &BOOKS);

    assert_eq!(
        world.b(&mut roster, 0).reconcile(&mut fresh(3), &seen),
        Ok(Some(Settle::Choice))
    );
    assert!(world.sent().is_empty());
    assert_eq!(world.b(&mut roster, 0).journal(&seen).unwrap(), journals[0]);
    assert_eq!(
        world.b(&mut roster, 0).reconcile(&mut fresh(4), &unseen),
        Ok(Some(Settle::Confirmed))
    );
    assert_eq!(world.sent(), [saved(&journals[1])]);
}

// TEST-S6-01. A signed drop proof is judged as the dropped revision: the
// loss shows once, repeats after that, and A's re-upload over it is a
// successor. A proof for another book or from a successor that drops
// nothing is refused.
#[test]
fn a_signed_drop_shows_the_loss_and_a_reupload_succeeds_it() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    world.remove(C, &BOOKS, &[book]);
    let drop = world.record(&book).unwrap();
    // The proof cites the rotation. B adopts it, and the adopted drop shows
    // before B holds the new key.
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::Dropped));
    let observe = |world: &mut World, roster: &mut DurableRoster| world.b(roster, 1).observe(&book);
    let seen = world.b(&mut roster, 1).journal(&book).unwrap().observed();
    assert_eq!(
        seen.map(|seen| (seen.revision, seen.digest)),
        Some((2, drop.digest))
    );
    assert_eq!(observe(&mut world, &mut roster), Ok(Verdict::Repeat));
    world.write(book, &locator(1), 2);
    let reupload = world.record(&book).unwrap();
    assert_eq!(observe(&mut world, &mut roster), Ok(Verdict::Successor));

    // Another book, a successor that drops nothing, and the rotation's
    // body under a signature that is not the adopted one.
    let rotation = world.chain.last().unwrap().clone();
    let add = world.chain[1].clone();
    let mut resigned = rotation.clone();
    *resigned.last_mut().unwrap() ^= 1;
    let collection = world.collection();
    let plant = |world: &mut World, proof| {
        let record = Record {
            envelope: proof,
            ..drop.clone()
        };
        world
            .net
            .store(|tx| tx.save_record(collection, book, record));
    };
    for proof in [
        drop_proof(&rotation, &BOOKS[1]),
        drop_proof(&add, &book),
        drop_proof(&resigned, &book),
    ] {
        plant(&mut world, proof);
        assert_eq!(observe(&mut world, &mut roster), Err(Error::Refused));
    }

    // After a later rotation migrates the re-upload, neither the old drop
    // nor that rotation stands for the live record.
    world.plant(book, reupload.envelope);
    world.add(X, 9);
    world.remove(X, &BOOKS, &[]);
    assert_eq!(world.b(&mut roster, 1).catch_up(), Ok(()));
    let migration = world.chain.last().unwrap().clone();
    for proof in [drop_proof(&rotation, &book), drop_proof(&migration, &book)] {
        plant(&mut world, proof);
        assert_eq!(world.b(&mut roster, 2).observe(&book), Err(Error::Refused));
    }
}

// SPEC-REPLAY-1. An upload must extend an observation in the current epoch;
// one from before a rotation is refused and leaves the journal untouched
// until the record is observed again.
#[test]
fn an_upload_over_an_older_epoch_observation_is_refused() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    answer_anywhere(&mut roster, book, false);
    world.remove(C, &BOOKS, &[]);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let old = fs::read(journal_path(&dir, &book)).unwrap();
    let upload = world
        .b(&mut roster, 1)
        .upload(&mut fresh(2), &book, &locator(1));
    assert_eq!(upload, Err(Error::Refused));
    assert_eq!(fs::read(journal_path(&dir, &book)).unwrap(), old);
    assert!(world.sent().is_empty());

    assert_eq!(
        world.b(&mut roster, 1).observe(&book),
        Ok(Verdict::Migrated)
    );
    let upload = world
        .b(&mut roster, 1)
        .upload(&mut fresh(3), &book, &locator(1));
    assert_eq!(upload, Ok(Some(Settle::Confirmed)));
}

// A Hub whose full chain stops before B's verified head proves no absence:
// the saved first upload is neither retried nor resealed, and an unseen
// book is not judged, until the Hub serves B's head again.
#[test]
fn a_hub_behind_this_reader_proves_no_absence() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    world.fault(Operation::RecordCas, 4, 0);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &book, &locator(0));
    assert_eq!(upload, Err(Error::Pending));
    let journal = world.b(&mut roster, 0).journal(&book).unwrap();

    world
        .net
        .preload(&world.genesis, world.chain[..1].to_vec(), false);
    assert_eq!(
        world.b(&mut roster, 0).reconcile(&mut fresh(2), &book),
        Ok(Some(Settle::Unconfirmed))
    );
    assert_eq!(world.b(&mut roster, 0).journal(&book).unwrap(), journal);
    assert_eq!(
        world.b(&mut roster, 0).observe(&BOOKS[1]),
        Err(Error::Behind)
    );
    let sent = world.sent().len();
    world
        .net
        .preload(&world.genesis, world.chain.clone(), false);
    assert_eq!(
        world.b(&mut roster, 0).observe(&BOOKS[1]),
        Ok(Verdict::Nothing)
    );
    assert_eq!(
        world.b(&mut roster, 0).reconcile(&mut fresh(3), &book),
        Ok(Some(Settle::Confirmed))
    );
    assert_eq!(world.sent()[sent..], [saved(&journal)]);
}

// SPEC-REPLAY-3: the reseal is sent only from a confirmed journal. A failed
// directory sync after the rename disables the handle, so a retry sends
// nothing; after a reopen syncs the directory, exactly the installed bytes
// are sent.
#[cfg(feature = "test-faults")]
#[test]
fn an_unconfirmed_journal_sends_nothing_until_reopened() {
    use newt_hub_protocol::roster::durable::faults;

    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    answer_anywhere(&mut roster, book, false);
    world.fault(Operation::RecordCas, 4, 0);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(2), &book, &locator(1));
    assert_eq!(upload, Err(Error::Pending));
    let old = saved(&world.b(&mut roster, 0).journal(&book).unwrap());
    world.remove(C, &BOOKS, &[]);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));

    faults::fail_next_directory_sync();
    for seed in [3, 4] {
        assert_eq!(
            world.b(&mut roster, 1).reconcile(&mut fresh(seed), &book),
            Err(Error::Store)
        );
    }
    assert!(world.sent().is_empty());
    let mut roster = world.reboot(&dir, roster);
    let installed = saved(&world.b(&mut roster, 1).journal(&book).unwrap());
    assert_ne!(installed, old);
    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(5), &book),
        Ok(Some(Settle::Confirmed))
    );
    assert_eq!(world.sent(), [installed]);
}

// SPEC-REPLAY-1 and SPEC-CUTOVER-2. Hub absence never outweighs the
// adopted manifests. With no observation, a signed drop stands for the
// record: observe shows it, and the upload is a re-upload over it, never a
// first revision; it confirms once the Hub serves the drop again. A
// withheld replacement is no absence: observe stops and upload asks for an
// observation. A saved first upload under a signed competing creation the
// Hub withholds keeps its intent unconfirmed with nothing sent: the
// creation is not in hand to choose, and once the Hub serves it, it is
// offered as the choice. A book no manifest lists still uploads at the
// first revision.
#[test]
fn absence_is_judged_against_the_adopted_manifests() {
    let [dropped, migrated, unlisted, saved_first, ..] = BOOKS;
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.fault(Operation::RecordCas, 4, 0);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &saved_first, &locator(1));
    assert_eq!(upload, Err(Error::Pending));
    world.write(saved_first, &locator(0), 7);
    world.write(dropped, &locator(0), 1);
    world.write(migrated, &locator(0), 2);
    world.remove(C, &BOOKS, &[dropped]);
    let drop = world.record(&dropped).unwrap();
    let creation = world.record(&saved_first).unwrap();
    let held = world.b(&mut roster, 0).journal(&saved_first).unwrap();
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    world.republish(Vec::new());

    let upload = world
        .b(&mut roster, 1)
        .upload(&mut fresh(3), &dropped, &locator(1));
    assert_eq!(upload, Err(Error::Refused));
    assert_eq!(
        world.b(&mut roster, 1).observe(&dropped),
        Ok(Verdict::Dropped)
    );
    let upload = world
        .b(&mut roster, 1)
        .upload(&mut fresh(3), &dropped, &locator(1));
    assert_eq!(upload, Ok(Some(Settle::Unconfirmed)));
    let sent = world.sent();
    assert_eq!(sent.len(), 1);
    let header = codec().decode(Form::Envelope, &sent[0]).unwrap();
    let header = nested(&header, 0, Form::RecordHeader);
    assert_eq!(header.field(4).unwrap().uint().unwrap(), 3);
    assert_eq!(header.field(6).unwrap().bytes().unwrap(), drop.digest);
    let collection = world.collection();
    world
        .net
        .store(|tx| tx.save_record(collection, dropped, drop.clone()));
    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(4), &dropped),
        Ok(Some(Settle::Confirmed))
    );
    assert_eq!(world.record(&dropped).unwrap().envelope, sent[0]);

    assert_eq!(
        world.b(&mut roster, 1).observe(&migrated),
        Ok(Verdict::Absent)
    );
    let upload = world
        .b(&mut roster, 1)
        .upload(&mut fresh(5), &migrated, &locator(1));
    assert_eq!(upload, Err(Error::Refused));
    assert_eq!(
        world.b(&mut roster, 1).journal(&migrated).unwrap(),
        Journal::default()
    );
    let sent = world.sent().len();
    assert_eq!(
        world
            .b(&mut roster, 1)
            .reconcile(&mut fresh(7), &saved_first),
        Ok(Some(Settle::Unconfirmed))
    );
    assert_eq!(world.sent().len(), sent);
    assert_eq!(world.b(&mut roster, 1).journal(&saved_first).unwrap(), held);
    let upload = world
        .b(&mut roster, 1)
        .upload(&mut fresh(6), &unlisted, &locator(1));
    assert_eq!(upload, Ok(Some(Settle::Confirmed)));
    assert_eq!(world.record(&unlisted).unwrap().revision, 1);

    world
        .net
        .store(|tx| tx.save_record(collection, saved_first, creation));
    assert_eq!(
        world
            .b(&mut roster, 1)
            .reconcile(&mut fresh(8), &saved_first),
        Ok(Some(Settle::Choice))
    );
    assert!(prompt_anywhere(&mut roster, saved_first).is_some_and(|shown| shown.choice));
}

// A chain reply must end at the pinned head: the first add served twice is
// as many successors as B holds, but stops at version 1.
#[test]
fn a_repeated_chain_does_not_reach_the_pin() {
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let reply = |successors: [&[u8]; 2]| {
        cbor(|out| {
            out.array(2)?;
            out.raw(&world.genesis)?;
            out.array(2)?;
            successors.iter().try_for_each(|signed| out.raw(signed))
        })
    };
    let repeated = reply([&world.chain[0], &world.chain[0]]);
    let whole = reply([&world.chain[0], &world.chain[1]]);
    world.net.forged = Some(repeated);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Err(Error::Behind));
    world.net.forged = Some(whole);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
}

// SPEC-CUTOVER-2: a signed drop is kept "as a valid base through the
// retained signed chain until verified re-upload supersedes it". A drop
// signed in epoch 1 that no later manifest lists still stands in epoch 2,
// for a reader that saw it and one that did not, and B re-uploads over it.
#[test]
fn a_drop_stands_across_a_later_rotation() {
    let [seen, unseen, ..] = BOOKS;
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(seen, &locator(0), 1);
    world.write(unseen, &locator(0), 2);
    world.remove(C, &BOOKS, &[seen, unseen]);
    let drop = world.record(&seen).unwrap();
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    assert_eq!(world.b(&mut roster, 1).observe(&seen), Ok(Verdict::Dropped));
    world.add(X, 9);
    world.remove(X, &BOOKS, &[]);
    assert_eq!(world.b(&mut roster, 1).catch_up(), Ok(()));

    assert_eq!(world.b(&mut roster, 2).observe(&seen), Ok(Verdict::Repeat));
    assert_eq!(
        world.b(&mut roster, 2).observe(&unseen),
        Ok(Verdict::Dropped)
    );
    let upload = world
        .b(&mut roster, 2)
        .upload(&mut fresh(3), &seen, &locator(1));
    assert_eq!(upload, Ok(Some(Settle::Confirmed)));
    let live = world.record(&seen).unwrap();
    assert_eq!(live.revision, 3);
    let header = codec().decode(Form::Envelope, &live.envelope).unwrap();
    let header = nested(&header, 0, Form::RecordHeader);
    assert_eq!(header.field(6).unwrap().bytes().unwrap(), drop.digest);
}

// A walk from rev 1 that crosses the signed drop (rev 2) shows the loss,
// even when the live record is already a re-upload (rev 3) over it. The
// drop is observed first; the re-upload is then its successor.
#[test]
fn a_crossed_drop_is_shown_before_its_successor() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    world.remove(C, &BOOKS, &[book]);
    let drop = world.record(&book).unwrap();
    let reupload = world.write(book, &locator(1), 2);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let observed = |world: &mut World, roster: &mut DurableRoster| {
        let journal = world.b(roster, 1).journal(&book).unwrap();
        journal.observed().map(|seen| (seen.revision, seen.digest))
    };

    assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Dropped));
    assert_eq!(observed(&mut world, &mut roster), Some((2, drop.digest)));
    assert_eq!(
        world.b(&mut roster, 1).observe(&book),
        Ok(Verdict::Successor)
    );
    assert_eq!(observed(&mut world, &mut roster), Some((3, reupload)));
}

// SPEC-REPLAY-1. A signed drop of another record at the revision B
// observed reveals a fork even when the Hub withholds it: Conflict, and
// the observation stays.
#[test]
fn a_signed_drop_of_another_record_is_a_conflict() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    let seen = world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    world.plant(book, world.seal_at(book, None, &locator(1), 2));
    world.remove(C, &BOOKS, &[book]);
    world.republish(Vec::new());
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    assert_eq!(
        world.b(&mut roster, 1).observe(&book),
        Ok(Verdict::Conflict)
    );
    let journal = world.b(&mut roster, 1).journal(&book).unwrap();
    let observed = journal.observed().map(|seen| (seen.revision, seen.digest));
    assert_eq!(observed, Some((1, seen)));
}

// SPEC-REPLAY-3 rule 4. B saved a first upload, then observed A's rev 1,
// which a rotation drops at rev 2 while the Hub shows nothing. The drop of
// another record stands as the live record: reader choice, no send.
#[test]
fn a_drop_of_another_record_under_a_first_upload_is_a_choice() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.fault(Operation::RecordCas, 4, 0);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &book, &locator(0));
    assert_eq!(upload, Err(Error::Pending));
    let journal = world.b(&mut roster, 0).journal(&book).unwrap();
    world.write(book, &locator(1), 2);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    world.remove(C, &BOOKS, &[book]);
    world.republish(Vec::new());
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));

    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(3), &book),
        Ok(Some(Settle::Choice))
    );
    assert_eq!(world.sent().len(), sent);
    let settled = world.b(&mut roster, 1).journal(&book).unwrap();
    assert_eq!(settled.intent(), journal.intent());
}

// SPEC-REPLAY-3 rule 1 before withholding. The reply to B's first upload
// is lost, a rotation migrates it, and the Hub withholds the copy: the
// signed edge from the saved digest confirms it, with no send.
#[test]
fn a_migrated_upload_confirms_while_the_hub_withholds_it() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.fault(Operation::RecordCas, 0, 4);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &book, &locator(0));
    assert_eq!(upload, Err(Error::Pending));
    let accepted = world.record(&book).unwrap().digest;
    world.remove(C, &BOOKS, &[]);
    world.withhold(&book, &BOOKS);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));

    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(2), &book),
        Ok(Some(Settle::Confirmed))
    );
    assert_eq!(world.sent().len(), sent);
    let journal = world.b(&mut roster, 1).journal(&book).unwrap();
    assert_eq!(journal.intent(), None);
    let seen = journal.observed().map(|seen| (seen.revision, seen.digest));
    assert_eq!(seen, Some((1, accepted)));
}

// SPEC-REPLAY-3 rule 1, then SPEC-REPLAY-1. The reply to B's upload is
// lost and a rotation drops it. The signed drop confirms the upload, which
// is observed itself, so the next observe still reports the loss.
#[test]
fn a_dropped_upload_confirms_and_then_shows_the_loss() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.fault(Operation::RecordCas, 0, 4);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &book, &locator(0));
    assert_eq!(upload, Err(Error::Pending));
    let accepted = world.record(&book).unwrap().digest;
    world.remove(C, &BOOKS, &[book]);
    let drop = world.record(&book).unwrap();
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let observed = |world: &mut World, roster: &mut DurableRoster| {
        let journal = world.b(roster, 1).journal(&book).unwrap();
        journal.observed().map(|seen| (seen.revision, seen.digest))
    };

    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(2), &book),
        Ok(Some(Settle::ConfirmedLost))
    );
    let journal = world.b(&mut roster, 1).journal(&book).unwrap();
    assert_eq!(journal.intent(), None);
    assert_eq!(observed(&mut world, &mut roster), Some((1, accepted)));
    assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Dropped));
    assert_eq!(observed(&mut world, &mut roster), Some((2, drop.digest)));
}

// A suffix reply with no successors ends at its own genesis, if it has
// one, so a bare genesis does not reach a later pin. An empty suffix does.
#[test]
fn a_bare_genesis_does_not_reach_the_pin() {
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    assert_eq!(roster.verified().unwrap().checkpoint().version, 2);
    let bare = cbor(|out| {
        out.array(2)?;
        out.raw(&world.genesis)?;
        out.array(0)
    });
    let empty = cbor(|out| {
        out.array(2)?;
        out.null()?;
        out.array(0)
    });
    world.net.forged = Some(bare);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Err(Error::Behind));
    world.net.forged = Some(empty);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
}

// A held rival outlasts its upload's confirmation. B's first upload was
// accepted with its reply lost, then a Hub showed B a competing rev 1,
// which B holds. A rotation migrates B's upload: it is accepted, but the
// rival and the intent stay for the reader's choice, the observation
// stays, and the migrated upload is refused against it, with the journal
// unchanged and nothing written.
#[test]
fn a_confirmation_keeps_a_conflicting_observation() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.fault(Operation::RecordCas, 0, 4);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &book, &locator(0));
    assert_eq!(upload, Err(Error::Pending));
    let accepted = world.record(&book).unwrap();
    let competing = world.seal_at(book, None, &locator(1), 2);
    world.plant(book, competing.clone());
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    world.plant(book, accepted.envelope);
    world.remove(C, &BOOKS, &[]);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let observed = |world: &mut World, roster: &mut DurableRoster| {
        let journal = world.b(roster, 1).journal(&book).unwrap();
        journal.observed().map(|seen| (seen.revision, seen.digest))
    };

    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(3), &book),
        Ok(Some(Settle::Choice))
    );
    let journal = world.b(&mut roster, 1).journal(&book).unwrap();
    assert!(journal.intent().is_some());
    let rival = journal.rival().unwrap();
    assert_eq!((rival.revision, rival.digest), (1, sha256(&competing)));
    assert_eq!(
        observed(&mut world, &mut roster),
        Some((1, sha256(&competing)))
    );
    assert_eq!(
        world.b(&mut roster, 1).observe(&book),
        Ok(Verdict::Conflict)
    );
    assert_eq!(world.b(&mut roster, 1).journal(&book).unwrap(), journal);
    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(4), &book),
        Ok(Some(Settle::Choice))
    );
    assert_eq!(world.sent().len(), sent);
    assert_eq!(
        observed(&mut world, &mut roster),
        Some((1, sha256(&competing)))
    );
}

// A standing drop that B observed still stands when the Hub then shows
// nothing: Repeat, and an upload over it is retried with the exact bytes.
#[test]
fn an_observed_drop_stands_through_a_null_read() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    world.remove(C, &BOOKS, &[book]);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Dropped));
    world.republish(Vec::new());

    assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Repeat));
    world.fault(Operation::RecordCas, 4, 0);
    let upload = world
        .b(&mut roster, 1)
        .upload(&mut fresh(2), &book, &locator(1));
    assert_eq!(upload, Err(Error::Pending));
    let journal = world.b(&mut roster, 1).journal(&book).unwrap();
    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(3), &book),
        Ok(Some(Settle::Unconfirmed))
    );
    assert_eq!(world.sent()[sent..], [saved(&journal)]);
}

// Observe walks a confirmed upload to its signed drop before anything
// after it: B's rev 1 is dropped at rev 2 and A then writes revs 3 and 4.
// The drop is reported and saved, then rev 4 is judged against it.
#[test]
fn a_lost_upload_reports_its_drop_before_later_writes() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.fault(Operation::RecordCas, 0, 4);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &book, &locator(0));
    assert_eq!(upload, Err(Error::Pending));
    world.remove(C, &BOOKS, &[book]);
    let drop = world.record(&book).unwrap();
    world.write(book, &locator(1), 2);
    world.write(book, &locator(0), 3);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let observed = |world: &mut World, roster: &mut DurableRoster| {
        let journal = world.b(roster, 1).journal(&book).unwrap();
        journal.observed().map(|seen| (seen.revision, seen.digest))
    };

    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(4), &book),
        Ok(Some(Settle::ConfirmedLost))
    );
    assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Dropped));
    assert_eq!(observed(&mut world, &mut roster), Some((2, drop.digest)));
    assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Gap));
    assert_eq!(observed(&mut world, &mut roster), Some((2, drop.digest)));
}

// A Hub that falls behind at the catch-up inside the absence check, after
// the first one passed, still leaves the adopted edge to confirm B's
// migrated upload.
#[test]
fn a_hub_behind_at_the_absence_check_leaves_the_edges_to_decide() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.fault(Operation::RecordCas, 0, 4);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &book, &locator(0));
    assert_eq!(upload, Err(Error::Pending));
    world.remove(C, &BOOKS, &[]);
    world.withhold(&book, &BOOKS);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let behind = cbor(|out| {
        out.array(2)?;
        out.raw(&world.genesis)?;
        out.array(1)?;
        out.raw(&world.chain[0])
    });
    world.net.faulty = Some(Operation::RosterRead);
    world.net.forged = Some(behind);
    world.net.forge_after = 1;

    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(2), &book),
        Ok(Some(Settle::Confirmed))
    );
    assert_eq!(world.net.forge_after, 0);
}

// Every judgement walks the signed history edge by edge. B saved an upload
// over rev 1, then observed A's rev 2, a rival it holds. A Hub presents
// rev 1 for rotation and three migrations carry it to rev 4. The first
// entry already conflicts with rev 2, so nothing is written, though the
// endpoints alone would allow a reseal.
#[test]
fn a_conflicting_first_edge_stops_a_reseal() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    let first = world.record(&book).unwrap();
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    answer_anywhere(&mut roster, book, false);
    world.fault(Operation::RecordCas, 4, 0);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(2), &book, &locator(1));
    assert_eq!(upload, Err(Error::Pending));
    world.write(book, &locator(0), 3);
    assert_eq!(
        world.b(&mut roster, 0).observe(&book),
        Ok(Verdict::Successor)
    );
    world.plant(book, first.envelope);
    world.remove(C, &BOOKS, &[]);
    world.add(X, 9);
    world.remove(X, &BOOKS, &[]);
    world.add(C, 7);
    world.remove(C, &BOOKS, &[]);
    assert_eq!(world.record(&book).unwrap().revision, 4);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));

    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 3).reconcile(&mut fresh(4), &book),
        Ok(Some(Settle::Choice))
    );
    assert_eq!(world.sent().len(), sent);
    assert_eq!(
        world.b(&mut roster, 3).observe(&book),
        Ok(Verdict::Conflict)
    );
}

// A drop on the signed path is shown first, whatever the live read. B
// observed rev 1; it is dropped at rev 2, re-uploaded at rev 3 and
// migrated to rev 4, which the Hub withholds.
#[test]
fn a_drop_on_the_path_is_shown_through_a_withheld_read() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    world.remove(C, &BOOKS, &[book]);
    let drop = world.record(&book).unwrap();
    world.write(book, &locator(1), 2);
    world.add(X, 9);
    world.remove(X, &BOOKS, &[]);
    world.withhold(&book, &BOOKS);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));

    assert_eq!(world.b(&mut roster, 2).observe(&book), Ok(Verdict::Dropped));
    let journal = world.b(&mut roster, 2).journal(&book).unwrap();
    let seen = journal.observed().map(|seen| (seen.revision, seen.digest));
    assert_eq!(seen, Some((2, drop.digest)));
    assert_eq!(world.b(&mut roster, 2).observe(&book), Ok(Verdict::Absent));
}

// SPEC-CUTOVER-2: every adopting reader sees a signed loss. With no
// observation, the walk starts at the book's earliest adopted entry, so a
// drop comes before the re-upload over it.
#[test]
fn a_first_read_shows_an_earlier_drop() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    world.remove(C, &BOOKS, &[book]);
    let drop = world.record(&book).unwrap();
    let reupload = world.write(book, &locator(1), 2);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let observed = |world: &mut World, roster: &mut DurableRoster| {
        let journal = world.b(roster, 1).journal(&book).unwrap();
        journal.observed().map(|seen| (seen.revision, seen.digest))
    };

    assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Dropped));
    assert_eq!(observed(&mut world, &mut roster), Some((2, drop.digest)));
    assert_eq!(
        world.b(&mut roster, 1).observe(&book),
        Ok(Verdict::Successor)
    );
    assert_eq!(observed(&mut world, &mut roster), Some((3, reupload)));
}

// B observes its own accepted upload while the intent is still saved,
// which confirms it: B's own record repeats. A rotation then drops it, and
// observe shows the loss.
#[test]
fn an_observed_upload_that_is_dropped_still_shows_the_loss() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.fault(Operation::RecordCas, 0, 4);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &book, &locator(0));
    assert_eq!(upload, Err(Error::Pending));
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::Repeat));
    let journal = world.b(&mut roster, 0).journal(&book).unwrap();
    assert_eq!(journal.intent(), None);
    world.remove(C, &BOOKS, &[book]);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));

    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(2), &book),
        Ok(None)
    );
    assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Dropped));
}

// Found by the model check. A drop reached only across a gap is shown, but
// the observation stays: the skipped records may be another history, as
// when B observed its own rev 1 that a Hub then replaced with A's.
#[test]
fn a_drop_past_a_gap_is_shown_without_moving_the_observation() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    let seen = world.record(&book).unwrap().digest;
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    world.write(book, &locator(1), 2);
    world.remove(C, &BOOKS, &[book]);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let observed = |world: &mut World, roster: &mut DurableRoster| {
        let journal = world.b(roster, 1).journal(&book).unwrap();
        journal.observed().map(|seen| (seen.revision, seen.digest))
    };

    for _ in 0..2 {
        assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Dropped));
        assert_eq!(observed(&mut world, &mut roster), Some((1, seen)));
    }
}

// SPEC-REPLAY-3 rule 1 needs an unbroken edge from the saved digest. B's
// upload over rev 1 never reached the Hub; A wrote revs 2 and 3, and a
// rotation migrates rev 3. That later edge confirms nothing: reader choice.
#[test]
fn a_migration_past_a_gap_does_not_confirm_an_unsent_upload() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    answer_anywhere(&mut roster, book, false);
    world.fault(Operation::RecordCas, 4, 0);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(2), &book, &locator(1));
    assert_eq!(upload, Err(Error::Pending));
    world.write(book, &locator(0), 3);
    world.write(book, &locator(1), 4);
    world.remove(C, &BOOKS, &[]);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));

    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(5), &book),
        Ok(Some(Settle::Choice))
    );
    assert_eq!(world.sent().len(), sent);
}

// A fresh reader judges the live record against the signed path too. A
// rotation migrated rev 1 to rev 2; the Hub lost it and took another rev 1.
// That conflicts with signed history: nothing is observed or written.
#[test]
fn a_first_read_below_signed_history_is_a_stop() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    world.remove(C, &BOOKS, &[]);
    world.withhold(&book, &BOOKS);
    world.write(book, &locator(1), 2);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));

    assert_eq!(
        world.b(&mut roster, 1).observe(&book),
        Ok(Verdict::Conflict)
    );
    assert_eq!(
        world.b(&mut roster, 1).journal(&book),
        Ok(Journal::default())
    );
    let upload = world
        .b(&mut roster, 1)
        .upload(&mut fresh(3), &book, &locator(0));
    assert_eq!(upload, Err(Error::Refused));
}

// A gap masks no conflict. B observed rev 1; A's rev 2 migrated to rev 3,
// which the Hub lost before taking another rev 1. That record conflicts
// with B's observation, past the gap or not.
#[test]
fn a_gap_does_not_mask_a_conflicting_record() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    let seen = world.record(&book).unwrap().digest;
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    world.write(book, &locator(1), 2);
    world.remove(C, &BOOKS, &[]);
    world.withhold(&book, &BOOKS);
    world.write(book, &locator(1), 3);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));

    assert_eq!(
        world.b(&mut roster, 1).observe(&book),
        Ok(Verdict::Conflict)
    );
    let journal = world.b(&mut roster, 1).journal(&book).unwrap();
    let observed = journal.observed().map(|seen| (seen.revision, seen.digest));
    assert_eq!(observed, Some((1, seen)));
}

// SPEC-REPLAY-3 rule 4 from signed evidence alone. B's upload over rev 1
// never arrived; a rotation dropped rev 1, A re-uploaded, and a second
// rotation migrated that. The Hub withholds the copy, but the signed drop
// of B's base already settles it: nothing to choose, so the upload clears
// with no send and the observation moves to the drop.
#[test]
fn a_signed_drop_of_the_base_needs_no_live_record() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    answer_anywhere(&mut roster, book, false);
    world.fault(Operation::RecordCas, 4, 0);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(2), &book, &locator(1));
    assert_eq!(upload, Err(Error::Pending));
    world.remove(C, &BOOKS, &[book]);
    let drop = world.record(&book).unwrap().digest;
    world.add(C, 7);
    world.write(book, &locator(0), 3);
    world.remove(C, &BOOKS, &[]);
    world.withhold(&book, &BOOKS);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));

    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 2).reconcile(&mut fresh(4), &book),
        Ok(Some(Settle::Kept))
    );
    assert_eq!(world.sent().len(), sent);
    let journal = world.b(&mut roster, 2).journal(&book).unwrap();
    assert_eq!(journal.intent(), None);
    assert_eq!(journal.observed().map(|seen| seen.digest), Some(drop));
}

// A Hub behind the pin proves no absence, but takes no evidence away: the
// drop B already adopted shows and is observed.
#[test]
fn an_adopted_drop_shows_through_a_hub_behind_the_pin() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    world.remove(C, &BOOKS, &[book]);
    let drop = world.record(&book).unwrap().digest;
    world.add(C, 7);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    world.withhold(&book, &BOOKS);
    let prefix = world.chain[..world.chain.len() - 1].to_vec();
    world.net.preload(&world.genesis, prefix, false);
    assert_eq!(world.b(&mut roster, 1).catch_up(), Err(Error::Behind));

    assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Dropped));
    let journal = world.b(&mut roster, 1).journal(&book).unwrap();
    let observed = journal.observed().map(|seen| (seen.revision, seen.digest));
    assert_eq!(observed, Some((2, drop)));
    assert_eq!(
        world.b(&mut roster, 1).observe(&BOOKS[1]),
        Err(Error::Behind)
    );
}

// A rotation with no entry for the book is no end of its history. B
// observed a drop that stood through the next rotation; A re-uploaded, a
// third rotation dropped that, and A re-uploaded again. The second loss
// shows, across the gap.
#[test]
fn a_rotation_without_the_book_does_not_end_the_walk() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    world.remove(C, &BOOKS, &[book]);
    world.add(C, 7);
    let drop = world.record(&book).unwrap().digest;
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Dropped));
    world.remove(C, &BOOKS, &[]);
    world.add(C, 7);
    world.write(book, &locator(1), 2);
    world.remove(C, &BOOKS, &[book]);
    world.add(C, 7);
    world.write(book, &locator(0), 3);
    assert_eq!(world.b(&mut roster, 1).catch_up(), Ok(()));

    assert_eq!(world.b(&mut roster, 3).observe(&book), Ok(Verdict::Dropped));
    let journal = world.b(&mut roster, 3).journal(&book).unwrap();
    let observed = journal.observed().map(|seen| (seen.revision, seen.digest));
    assert_eq!(observed, Some((2, drop)));
}

// SPEC-REPLAY-3 rule 1, kept by whichever step proves it. B's upload was
// accepted with its reply lost. B observes it, which confirms it, then
// observes A's edit over it and reboots: reconcile has nothing left to
// settle. Taking the evidence by another path ends the same way: on
// `direct`, B never observes its upload, and A's edit naming it confirms
// it at the first read. Negative control: on `unsent` the upload never
// reached the Hub, so A's edit competes.
#[test]
fn an_observed_upload_confirms_after_a_later_edit() {
    let [book, direct, unsent, ..] = BOOKS;
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    for (book, fault) in [(book, (0, 4)), (direct, (0, 4)), (unsent, (4, 0))] {
        world.fault(Operation::RecordCas, fault.0, fault.1);
        let upload = world
            .b(&mut roster, 0)
            .upload(&mut fresh(1), &book, &locator(0));
        assert_eq!(upload, Err(Error::Pending));
    }
    world.fault(Operation::RecordCas, 0, 0);
    let mine = saved(&world.b(&mut roster, 0).journal(&book).unwrap());
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::Repeat));
    let journal = world.b(&mut roster, 0).journal(&book).unwrap();
    assert_eq!(journal.intent(), None);
    assert_eq!(journal.observed().unwrap().digest, sha256(&mine));
    let edits = [book, direct, unsent].map(|book| world.write(book, &locator(1), 2));
    assert_eq!(
        world.b(&mut roster, 0).observe(&book),
        Ok(Verdict::Successor)
    );
    let mut roster = world.reboot(&dir, roster);
    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 0).reconcile(&mut fresh(3), &book),
        Ok(None)
    );
    assert_eq!(
        world.b(&mut roster, 0).reconcile(&mut fresh(3), &direct),
        Ok(Some(Settle::Confirmed))
    );
    assert_eq!(
        world.b(&mut roster, 0).observe(&direct),
        Ok(Verdict::Successor)
    );
    for (book, edit) in [book, direct].into_iter().zip(edits) {
        let journal = world.b(&mut roster, 0).journal(&book).unwrap();
        assert_eq!(journal.intent(), None);
        assert_eq!(journal.observed().map(|seen| seen.digest), Some(edit));
    }
    assert_eq!(
        world.b(&mut roster, 0).reconcile(&mut fresh(3), &unsent),
        Ok(Some(Settle::Choice))
    );
    assert_eq!(world.sent().len(), sent);
}

// SPEC-REPLAY-3 rule 4 from signed evidence alone. B's first upload never
// reached the Hub, A created another rev 1, and a rotation signed its
// drop. With every roster read failing, the adopted drop still settles it
// with nothing to choose: the reader's position is kept, the upload clears
// with no send and the observation moves to the drop. Without a signed
// entry the same failure leaves the intent unconfirmed.
#[test]
fn a_signed_drop_under_a_first_upload_needs_no_read() {
    let [book, unlisted, ..] = BOOKS;
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    for book in [book, unlisted] {
        world.fault(Operation::RecordCas, 4, 0);
        let upload = world
            .b(&mut roster, 0)
            .upload(&mut fresh(1), &book, &locator(1));
        assert_eq!(upload, Err(Error::Pending));
    }
    world.fault(Operation::RecordCas, 0, 0);
    world.write(book, &locator(0), 2);
    world.remove(C, &BOOKS, &[book]);
    let drop = world.record(&book).map(|record| record.digest);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let sent = world.sent().len();
    let reconcile = |world: &mut World, roster: &mut DurableRoster, book| {
        world.b(roster, 1).reconcile(&mut fresh(3), &book)
    };
    world.fault(Operation::RosterRead, 4, 0);
    assert_eq!(
        reconcile(&mut world, &mut roster, book),
        Ok(Some(Settle::Kept))
    );
    let kept = world.b(&mut roster, 1).journal(&book).unwrap();
    assert_eq!(kept.observed().map(|seen| seen.digest), drop);
    world.fault(Operation::RosterRead, 4, 0);
    assert_eq!(
        reconcile(&mut world, &mut roster, unlisted),
        Err(Error::Pending)
    );
    assert_eq!(world.sent().len(), sent);
    for (book, saved) in [(book, false), (unlisted, true)] {
        let journal = world.b(&mut roster, 1).journal(&book).unwrap();
        assert_eq!(journal.intent().is_some(), saved);
    }
}

// SPEC-REPLAY-3 rule 4: a first upload decides on the book's signed path,
// as an upload over a base decides on the base's walk. B's first upload
// never reached the Hub; A created rev 1, a rotation dropped it and A
// wrote over the drop. Whether B reads A's record, the read fails or B
// holds only the retired key, the drop keeps the reader's position and is
// observed, and the next observe offers A's record.
#[test]
fn a_first_upload_decides_on_the_signed_path() {
    let book = BOOKS[0];
    for (epoch, unread) in [(1, false), (1, true), (0, false)] {
        let mut world = World::new();
        world.add(C, 7);
        let (_dir, mut roster) = world.reader();
        world.fault(Operation::RecordCas, 4, 0);
        let upload = world
            .b(&mut roster, 0)
            .upload(&mut fresh(1), &book, &locator(1));
        assert_eq!(upload, Err(Error::Pending));
        world.fault(Operation::RecordCas, 0, 0);
        world.write(book, &locator(0), 2);
        world.remove(C, &BOOKS, &[book]);
        let drop = world.record(&book).map(|record| record.digest);
        world.write(book, &locator(1), 3);
        assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
        if unread {
            world.fault(Operation::RecordRead, 4, 0);
        }
        let sent = world.sent().len();
        assert_eq!(
            world.b(&mut roster, epoch).reconcile(&mut fresh(4), &book),
            Ok(Some(Settle::Kept)),
            "epoch {epoch}, unread {unread}"
        );
        assert_eq!(world.sent().len(), sent);
        let kept = world.b(&mut roster, 1).journal(&book).unwrap();
        assert_eq!(kept.observed().map(|seen| seen.digest), drop);
        assert!(kept.intent().is_none() && kept.rival().is_none());
        world.fault(Operation::RecordRead, 0, 0);
        assert_eq!(
            world.b(&mut roster, 1).observe(&book),
            Ok(Verdict::Successor)
        );
    }
}

// The same walk decides past a gap: a rotation migrated A's rev 1, A wrote
// over the copy, and a second rotation dropped A's record. The drop keeps
// the reader's position, but a drop past a gap is never observed, so the
// observation stays unset.
#[test]
fn a_first_upload_observes_no_drop_past_a_gap() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.fault(Operation::RecordCas, 4, 0);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(1), &book, &locator(1));
    assert_eq!(upload, Err(Error::Pending));
    world.fault(Operation::RecordCas, 0, 0);
    world.write(book, &locator(0), 2);
    world.add(X, 9);
    world.remove(C, &BOOKS, &[]);
    world.write(book, &locator(1), 3);
    world.remove(X, &BOOKS, &[book]);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 2).reconcile(&mut fresh(4), &book),
        Ok(Some(Settle::Kept))
    );
    assert_eq!(world.sent().len(), sent);
    let kept = world.b(&mut roster, 2).journal(&book).unwrap();
    assert_eq!(kept.observed(), None);
    assert!(kept.intent().is_none() && kept.rival().is_none());
}

// SPEC-REPLAY-1: a fork stops sync before any record read. B pins its
// collection's add; a Hub serving another valid child of the same parent
// freezes B, and B sends no record/read after that. On B's own chain the
// same observe reads the record once.
#[test]
fn a_fork_stops_sync_before_the_record_read() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    let read = client::record_read(&book);
    let reads = |world: &World| {
        let requests = world.net.requests.iter();
        requests.filter(|request| **request == read).count()
    };
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    assert_eq!(reads(&world), 1);
    let mut fork = World::new();
    fork.add(X, 9);
    world.net.preload(&world.genesis, fork.chain.clone(), false);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Err(Error::Frozen));
    assert_eq!(reads(&world), 1);
}

/// A copy of B's durable state, taking the evidence on its own path.
fn copy_reader(world: &World, dir: &Scratch) -> (Scratch, DurableRoster) {
    copy_roster(&dir.0, &world.collection())
}

/// A reader opened on a copy of the durable state in `dir`, as after a
/// reboot.
fn copy_roster(dir: &Path, collection: &Hash) -> (Scratch, DurableRoster) {
    let copy = Scratch::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        fs::copy(&path, copy.0.join(path.file_name().unwrap())).unwrap();
    }
    let roster = DurableRoster::open(&copy.0, collection).unwrap();
    (copy, roster)
}

/// The Hub serves only B's pinned chain until B's catch-up, then the whole
/// chain, as when the roster moves between B's catch-up and record read.
fn advance_after_catch_up(world: &mut World, pinned: usize) {
    world
        .net
        .preload(&world.genesis, world.chain[..pinned].to_vec(), false);
    world.later(Operation::RosterRead, |world| {
        world
            .net
            .preload(&world.genesis, world.chain.clone(), false);
    });
}

// SPEC-REPLAY-1: signed roster material in a record reply enters only by
// durable verification. A Hub that still serves B's pinned chain brings a
// rotation only in its drop proof: B adopts it there and shows the drop,
// the same journal and head as a copy of B that caught up first. A drop
// proof whose rotation is another valid child of the same parent then
// freezes sync durably, and nothing more is read.
#[test]
fn a_fork_in_a_drop_proof_freezes_sync() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    let (_copy, mut caught_up) = copy_reader(&world, &dir);
    let pinned = world.chain.len();
    world.remove(C, &BOOKS, &[book]);
    assert_eq!(world.b(&mut caught_up, 1).catch_up(), Ok(()));
    assert_eq!(
        world.b(&mut caught_up, 1).observe(&book),
        Ok(Verdict::Dropped)
    );
    world
        .net
        .preload(&world.genesis, world.chain[..pinned].to_vec(), false);
    assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Dropped));
    let state = |world: &mut World, roster: &mut DurableRoster| {
        let session = world.b(roster, 1);
        (
            session.journal(&book).unwrap(),
            session.roster.verified().unwrap().checkpoint(),
        )
    };
    assert_eq!(
        state(&mut world, &mut roster),
        state(&mut world, &mut caught_up)
    );

    let mut fork = World::new();
    fork.add(C, 7);
    fork.remove(C, &BOOKS, &[]);
    let rotation = fork.chain.last().unwrap();
    assert_ne!(rotation, world.chain.last().unwrap());
    let proof = Record {
        envelope: drop_proof(rotation, &book),
        ..world.record(&book).unwrap()
    };
    world.republish(vec![(book, proof)]);
    assert_eq!(world.b(&mut roster, 1).observe(&book), Err(Error::Frozen));
    let reads = world.net.requests.len();
    assert_eq!(world.b(&mut roster, 1).catch_up(), Err(Error::Frozen));
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(world.b(&mut roster, 1).observe(&book), Err(Error::Frozen));
    assert_eq!(world.net.requests.len(), reads);
}

// SPEC-REPLAY-1: a record citing state the roster reached after B's
// catch-up is judged once another catch-up adopts that state. Negative
// control: a record citing a head the Hub cannot prove stays pending after
// a bounded number of reads, and the journal does not move.
#[test]
fn a_roster_advance_after_the_catch_up_is_fetched_before_judging() {
    let [book, unproven, ..] = BOOKS;
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    world.later(Operation::RosterRead, |world| {
        world.add(X, 9);
        world.write(book, &locator(1), 2);
    });
    let edit = world.record(&book).unwrap();
    assert_eq!(
        world.b(&mut roster, 0).observe(&book),
        Ok(Verdict::Successor)
    );
    let journal = world.b(&mut roster, 0).journal(&book).unwrap();
    assert_eq!(
        journal.observed().map(|seen| seen.digest),
        Some(edit.digest)
    );

    let mut fork = World::new();
    fork.add(C, 7);
    fork.add([0x77; 16], 9);
    world.plant(unproven, fork.seal_at(unproven, None, &locator(0), 3));
    let read = client::record_read(&unproven);
    let reads = |world: &World| {
        let requests = world.net.requests.iter();
        requests.filter(|request| **request == read).count()
    };
    assert_eq!(
        world.b(&mut roster, 0).observe(&unproven),
        Err(Error::Pending)
    );
    assert_eq!(reads(&world), 3);
    let journal = world.b(&mut roster, 0).journal(&unproven).unwrap();
    assert_eq!(journal, Journal::default());
}

// The same evidence, taken in any order or by any path, settles the same.
// Copies of B hold one saved upload, accepted with its reply lost. A then
// adds a device and edits over the upload. One copy observed the upload
// before the edit; one reconciles first; one reboots between steps; one
// reads through a roster that moves after its catch-up. Each ends with the
// same journal and roster head, and B's own edit repeats.
#[test]
fn the_same_evidence_settles_the_same_by_any_path() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut early) = world.reader();
    world.fault(Operation::RecordCas, 0, 4);
    let upload = world
        .b(&mut early, 0)
        .upload(&mut fresh(1), &book, &locator(0));
    assert_eq!(upload, Err(Error::Pending));
    world.fault(Operation::RecordCas, 0, 0);
    let copies = [(); 3].map(|()| copy_reader(&world, &dir));
    let [(_, mut late), (rebooted_dir, rebooted), (_, mut moved)] = copies;
    assert_eq!(world.b(&mut early, 0).observe(&book), Ok(Verdict::Repeat));
    let pinned = world.chain.len();
    world.add(X, 9);
    world.write(book, &locator(1), 2);

    let observe = |world: &mut World, roster: &mut DurableRoster| world.b(roster, 0).observe(&book);
    let reconcile = |world: &mut World, roster: &mut DurableRoster| {
        world.b(roster, 0).reconcile(&mut fresh(2), &book)
    };
    assert_eq!(observe(&mut world, &mut early), Ok(Verdict::Successor));
    assert_eq!(reconcile(&mut world, &mut early), Ok(None));
    assert_eq!(
        reconcile(&mut world, &mut late),
        Ok(Some(Settle::Confirmed))
    );
    assert_eq!(observe(&mut world, &mut late), Ok(Verdict::Successor));
    let mut rebooted = rebooted;
    assert_eq!(observe(&mut world, &mut rebooted), Ok(Verdict::Successor));
    let mut rebooted = world.reboot(&rebooted_dir, rebooted);
    assert_eq!(reconcile(&mut world, &mut rebooted), Ok(None));
    advance_after_catch_up(&mut world, pinned);
    assert_eq!(observe(&mut world, &mut moved), Ok(Verdict::Successor));
    assert_eq!(reconcile(&mut world, &mut moved), Ok(None));

    let mut states = [early, late, rebooted, moved].map(|mut roster| {
        let verdict = observe(&mut world, &mut roster);
        let session = world.b(&mut roster, 0);
        let journal = session.journal(&book).unwrap();
        (
            verdict,
            journal,
            session.roster.verified().unwrap().checkpoint(),
        )
    });
    assert_eq!(states[0].0, Ok(Verdict::Repeat));
    assert_eq!(states[0].1.intent(), None);
    let first = states[0].clone();
    assert!(
        states.iter_mut().all(|state| *state == first),
        "{states:#?}"
    );
}

// SPEC-REPLAY-3 rule 4: a verified competing edit holds the upload, and
// nothing that later hides it lets B send. B's upload never reached the
// Hub; A edited over the same base, and B's reconcile verified the edit.
// The Hub then rolls back to the base, loses the record, or rolls back and
// rotates the base into a new epoch. B sends nothing, and ends as a copy
// of B that observed the edit first. Negative control: a copy of B from
// before it saw the edit retries or reseals over the same Hub.
#[test]
fn a_verified_rival_holds_the_upload_after_it_disappears() {
    let book = BOOKS[0];
    for hide in ["rollback", "loss", "rollback and rotation"] {
        let mut world = World::new();
        world.add(C, 7);
        let (dir, mut roster) = world.reader();
        world.write(book, &locator(0), 1);
        let base = world.record(&book).unwrap();
        assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
        answer_anywhere(&mut roster, book, false);
        world.fault(Operation::RecordCas, 4, 0);
        let upload = world
            .b(&mut roster, 0)
            .upload(&mut fresh(2), &book, &locator(1));
        assert_eq!(upload, Err(Error::Pending));
        world.fault(Operation::RecordCas, 0, 0);
        let (_unseen, mut unseen) = copy_reader(&world, &dir);
        world.write(book, &locator(1), 3);
        let (_observer, mut observer) = copy_reader(&world, &dir);
        assert_eq!(
            world.b(&mut observer, 0).observe(&book),
            Ok(Verdict::Successor)
        );
        assert_eq!(
            world.b(&mut roster, 0).reconcile(&mut fresh(4), &book),
            Ok(Some(Settle::Choice))
        );
        let held = world.b(&mut roster, 0).journal(&book).unwrap();
        assert!(held.rival().is_some());
        let epoch = match hide {
            "rollback" => {
                world.republish(vec![(book, base.clone())]);
                0
            }
            "loss" => {
                world.republish(Vec::new());
                0
            }
            _ => {
                world.republish(vec![(book, base.clone())]);
                world.remove(C, &BOOKS[..1], &[]);
                1
            }
        };
        let mut settled = Vec::new();
        for reader in [&mut roster, &mut observer] {
            settled.push(world.b(reader, epoch).reconcile(&mut fresh(5), &book));
            let journal = world.b(reader, epoch).journal(&book).unwrap();
            assert_eq!(journal.intent(), held.intent(), "{hide}");
            assert!(journal.rival().is_some(), "{hide}");
        }
        // Only the reader's choice clears the held rival.
        assert_eq!(settled, [Ok(Some(Settle::Choice)); 2], "{hide}");
        assert!(world.sent().is_empty(), "{hide}");
        let control = world.b(&mut unseen, epoch).reconcile(&mut fresh(5), &book);
        let retried = (control, world.sent().len());
        if hide == "loss" {
            // Absence after an observation is a stop with or without a rival.
            assert_eq!(retried, (Ok(Some(Settle::Unconfirmed)), 0));
        } else {
            assert_eq!(retried, (Ok(Some(Settle::Confirmed)), 1), "{hide}");
        }
    }
}

// SPEC-CUTOVER-2 and SPEC-REPLAY-3 rule 3: a signed drop stands as the base
// across later rotations. B observes a drop and uploads over it with every
// send failing; a later rotation carries the drop with no manifest entry.
// B reseals the locator at the drop's next revision in the new epoch, and
// the upload confirms. Negative control: once A re-uploaded over the drop
// and the rotation migrated A's record, the drop no longer stands, and B's
// upload goes to reader choice with nothing sent.
#[test]
fn an_upload_over_a_standing_drop_reseals_after_a_rotation() {
    let book = BOOKS[0];
    for competing in [false, true] {
        let mut world = World::new();
        world.add(C, 7);
        let (_dir, mut roster) = world.reader();
        world.write(book, &locator(0), 1);
        world.remove(C, &BOOKS[..1], &[book]);
        world.add(C, 7);
        let drop = world.record(&book).unwrap();
        assert_eq!(world.b(&mut roster, 1).observe(&book), Ok(Verdict::Dropped));
        world.fault(Operation::RecordCas, 4, 0);
        let upload = world
            .b(&mut roster, 1)
            .upload(&mut fresh(2), &book, &locator(1));
        assert_eq!(upload, Err(Error::Pending));
        let old = saved(&world.b(&mut roster, 1).journal(&book).unwrap());
        if competing {
            world.fault(Operation::RecordCas, 0, 0);
            world.write(book, &locator(0), 3);
        }
        world.remove(C, &BOOKS[..1], &[]);
        let settled = world.b(&mut roster, 2).reconcile(&mut fresh(4), &book);
        let journal = world.b(&mut roster, 2).journal(&book).unwrap();
        if competing {
            assert_eq!(settled, Ok(Some(Settle::Choice)));
            assert_eq!(saved(&journal), old);
            assert!(world.sent().is_empty());
            continue;
        }
        assert_eq!(settled, Ok(Some(Settle::Confirmed)));
        let sent = world.sent();
        assert_eq!(sent.len(), 1);
        let header = codec().decode(Form::Envelope, &sent[0]).unwrap();
        let header = nested(&header, 0, Form::RecordHeader);
        assert_eq!(
            header.field(4).unwrap().uint().unwrap(),
            u64::from(drop.revision + 1)
        );
        assert_eq!(header.field(5).unwrap().uint().unwrap(), 2);
        assert_eq!(header.field(6).unwrap().bytes().unwrap(), drop.digest);
        assert_eq!(world.record(&book).unwrap().envelope, sent[0]);
    }
}

// SPEC-REPLAY-1: another book's or collection's record or drop proof is
// refused at the first read, before any epoch check or catch-up, and never
// re-read as if it cited newer roster state, even under a retired content
// key. Negative controls: the same record or proof for this book and
// collection, citing state the Hub never published, is re-read and stays
// pending, and with a retired key this book's record needs the new key.
#[test]
fn a_record_for_another_book_is_refused_at_the_first_read() {
    let [book, other, ..] = BOOKS;
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    let head = world.head().checkpoint();
    let ahead = Checkpoint {
        epoch: head.epoch + 1,
        ..head
    };
    let seal = |book, binding| {
        let position = Position {
            book,
            revision: 1,
            predecessor: None,
            binding: Binding::Writer(binding),
            locator: &locator(0),
        };
        client::seal_position(&mut fresh(1), &world.keys[0], &position).unwrap()
    };
    // A rotation from a state this reader never held.
    let unheld = |collection| {
        let parent = Checkpoint {
            collection,
            head: [8; 32],
            ..head
        };
        let devices: Vec<&[u8]> = world.devices.iter().map(Vec::as_slice).collect();
        let core = core(&parent, 2, &devices, None);
        sign(&core, &world.commitments, None, &Key::new(1))
    };
    let rotation = unheld(head.collection);
    let cases = [
        (drop_proof(&rotation, &other), Err(Error::Refused), 1),
        (drop_proof(&unheld([9; 32]), &book), Err(Error::Refused), 1),
        (drop_proof(&rotation, &book), Err(Error::Pending), 3),
        (seal(other, ahead), Err(Error::Refused), 1),
        (
            seal(
                book,
                Checkpoint {
                    collection: [9; 32],
                    ..ahead
                },
            ),
            Err(Error::Refused),
            1,
        ),
        (seal(book, ahead), Err(Error::Pending), 3),
    ];
    let read = client::record_read(&book);
    let collection = world.collection();
    for (reply, verdict, reads) in cases {
        let record = Record {
            revision: 1,
            digest: sha256(&reply),
            envelope: reply,
        };
        world
            .net
            .store(|tx| tx.save_record(collection, book, record));
        let before = world.net.requests.len();
        assert_eq!(world.b(&mut roster, 0).observe(&book), verdict);
        let requests = world.net.requests[before..].iter();
        assert_eq!(requests.filter(|request| **request == read).count(), reads);
        let journal = world.b(&mut roster, 0).journal(&book).unwrap();
        assert_eq!(journal, Journal::default());
    }

    // A retired content key does not mask the refusal. Negative control:
    // this book's own record is one the old key cannot use.
    world.remove(C, &BOOKS, &[]);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let head = world.head().checkpoint();
    for (book_of, verdict) in [(other, Err(Error::Refused)), (book, Err(Error::Rekey))] {
        let position = Position {
            book: book_of,
            revision: 1,
            predecessor: None,
            binding: Binding::Writer(head),
            locator: &locator(0),
        };
        let reply = client::seal_position(&mut fresh(2), &world.keys[1], &position).unwrap();
        let record = Record {
            revision: 1,
            digest: sha256(&reply),
            envelope: reply,
        };
        world
            .net
            .store(|tx| tx.save_record(collection, book, record));
        assert_eq!(world.b(&mut roster, 0).observe(&book), verdict);
    }
}

/// A small xorshift generator: deterministic scenarios without a dependency.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// One record of a book's true history: its base, its revision, the
/// epoch it was made in, and whether it is a signed drop.
#[derive(Clone, Copy, Debug)]
struct Rec {
    base: Option<Hash>,
    revision: u64,
    epoch: u64,
    dropped: bool,
}

/// A rotation's manifest entry for the book, as the test made it.
#[derive(Clone, Copy, Debug)]
struct Sig {
    epoch: u64,
    source: Hash,
    out: Hash,
    dropped: bool,
}

/// A book's true history, from the test's own writes, B's sends and the
/// rotations, never from the rules: every record, every envelope by epoch
/// for rollbacks, the signed entries in chain order and every record the
/// Hub held.
struct History {
    book: Id,
    records: HashMap<Hash, Rec>,
    envelopes: Vec<(u64, Vec<u8>)>,
    signed: Vec<Sig>,
    committed: HashSet<Hash>,
}

impl History {
    fn of(book: Id) -> Self {
        Self {
            book,
            records: HashMap::new(),
            envelopes: Vec::new(),
            signed: Vec::new(),
            committed: HashSet::new(),
        }
    }

    /// Record an envelope when it is first seen.
    fn learn(&mut self, envelope: &[u8]) -> Hash {
        let header = codec().decode(Form::Envelope, envelope).unwrap();
        let header = nested(&header, 0, Form::RecordHeader);
        let epoch = header.field(5).unwrap().uint().unwrap();
        let base = header.field(6).unwrap().bytes().ok();
        let revision = header.field(4).unwrap().uint().unwrap();
        let digest = sha256(envelope);
        self.records.entry(digest).or_insert_with(|| {
            self.envelopes.push((epoch, envelope.to_vec()));
            Rec {
                base: base.map(|digest| digest.try_into().unwrap()),
                revision,
                epoch,
                dropped: false,
            }
        });
        digest
    }

    /// The record and every base under it.
    fn ancestry(&self, digest: Hash) -> Vec<Hash> {
        let mut path = vec![digest];
        while let Some(base) = self
            .records
            .get(path.last().unwrap())
            .and_then(|rec| rec.base)
        {
            path.push(base);
        }
        path
    }

    /// The upload's line: its ancestry and where each ancestor's clean
    /// signed edges lead.
    fn line(&self, upload: Hash) -> HashSet<Hash> {
        let mut line: HashSet<Hash> = self.ancestry(upload).into_iter().collect();
        while let Some(sig) = self
            .signed
            .iter()
            .find(|sig| !sig.dropped && line.contains(&sig.source) && !line.contains(&sig.out))
        {
            line.insert(sig.out);
        }
        line
    }

    /// Whether `record` competes with `upload` in the true history: off
    /// its line and not descended from it.
    fn competes(&self, record: Hash, upload: Hash) -> bool {
        !self.line(upload).contains(&record) && !self.ancestry(record).contains(&upload)
    }

    /// The records strictly between `to` and its ancestor `from`; None if
    /// `from` is no ancestor of `to`.
    fn between(&self, to: Hash, from: Option<Hash>) -> Option<Vec<Hash>> {
        let mut path = Vec::new();
        let mut at = self.records.get(&to)?.base;
        while at != from {
            let digest = at?;
            path.push(digest);
            at = self.records.get(&digest)?.base;
        }
        Some(path)
    }

    /// Whether signed edges alone lead to `to` from `from`, from one of B's
    /// own uploads, which B observes by itself, or with no observation from
    /// the book's earliest signed entry. Past a gap the skipped records may
    /// be another history (SPEC-REPLAY-1).
    fn unbroken(&self, to: Hash, from: Option<Hash>, own: &HashSet<Hash>) -> bool {
        let mut at = to;
        while let Some(sig) = self.signed.iter().find(|sig| sig.out == at) {
            at = sig.source;
            if Some(at) == from || own.contains(&at) {
                return true;
            }
        }
        from.is_none() && self.signed.first().is_some_and(|sig| sig.source == at)
    }

    /// An automatic send's base is the observation while no rotation B
    /// adopted by `epoch` listed it, its migrated copy, or none while
    /// nothing was observed or signed.
    fn authorizes(&self, base: Option<Hash>, seen: Option<Hash>, epoch: u64) -> bool {
        let mut signed = self.signed.iter().filter(|sig| sig.epoch <= epoch);
        let Some(mut base) = base else {
            return seen.is_none() && signed.next().is_none();
        };
        if Some(base) == seen {
            return !signed.any(|sig| sig.source == base);
        }
        while let Some(sig) = signed.clone().find(|sig| sig.out == base && !sig.dropped) {
            if Some(sig.source) == seen {
                return true;
            }
            base = sig.source;
        }
        false
    }

    /// Take in the Hub's live record, as it stands once every waiting
    /// change lands.
    fn hold(&mut self, world: &World) {
        if let Some(record) = world.record(&self.book) {
            self.committed.insert(record.digest);
            if record.envelope[0] != 0x82 {
                self.learn(&record.envelope);
            }
        }
    }

    /// Whether B, its observation at `observed` and its roster at `epoch`,
    /// refuses a reply by SPEC-REPLAY-1: `record`, or with none an
    /// absence. B walks the book's signed entries made after the
    /// observation, or with none from the earliest entry, following each
    /// edge, going on past a gap and stopping at a drop. A conflicting entry
    /// on the path refuses any reply. Otherwise a record is refused at or
    /// below where the path ends, or at its start, with another digest, or
    /// at the next revision over another base; an absence is refused unless
    /// the path ends at a drop.
    fn refuses(&self, observed: Option<Hash>, epoch: u64, record: Option<Hash>) -> bool {
        let entries = self.signed.iter().filter(|sig| sig.epoch <= epoch);
        let after = |seen: &Hash| self.records.get(seen).map(|rec| rec.epoch);
        let start = match observed {
            Some(seen) => after(&seen).map(|made| (seen, made)),
            None => entries.clone().next().map(|first| (first.source, 0)),
        };
        let Some((start, made)) = start else {
            return false;
        };
        let revision = |digest: &Hash| self.records.get(digest).map(|rec| rec.revision);
        let Some(origin) = revision(&start) else {
            return false;
        };
        // An observed drop stands until a later entry replaces it.
        let (mut at, mut end, mut dropped) = (origin, start, self.records[&start].dropped);
        for sig in entries.filter(|sig| sig.epoch > made) {
            let Some(source) = revision(&sig.source) else {
                return false;
            };
            if sig.source != end && source <= at {
                return true;
            }
            (at, end, dropped) = (source + 1, sig.out, sig.dropped);
            if dropped {
                break;
            }
        }
        let Some(record) = record else {
            return !dropped;
        };
        let Some(rec) = self.records.get(&record) else {
            return false;
        };
        record != end
            && (rec.revision <= at
                || rec.revision == origin
                || (rec.revision == at + 1 && rec.base != Some(end)))
    }

    /// Whether B, its roster at `epoch`, verified `upload` accepted: it
    /// verified the upload, or opened a record whose base it is. A signed
    /// entry names only its own digest, not that record's base.
    fn proves(&self, verified: &Verified, epoch: u64, upload: Hash) -> bool {
        verified.at(self, epoch).contains(&upload)
            || verified.read.iter().any(|record| {
                let rec = self.records.get(record);
                rec.is_some_and(|rec| rec.base == Some(upload))
            })
    }
}

fn hold(histories: &mut [History], world: &World) {
    for history in histories {
        history.hold(world);
    }
}

/// A rotation that migrates both books, apart from those in `drops`, then
/// adds C back, with each manifest entry in the true history. A standing
/// drop is carried with no entry.
fn rotate(world: &mut World, histories: &mut [History], drops: &[Id]) {
    let sources: Vec<_> = histories
        .iter()
        .map(|history| world.record(&history.book))
        .collect();
    world.remove(C, &BOOKS[..2], drops);
    let epoch = world.epoch();
    world.add(C, 7);
    for (history, source) in histories.iter_mut().zip(sources) {
        let target = world.record(&history.book);
        let (Some(source), Some(target)) = (source, target) else {
            continue;
        };
        if source.envelope[0] == 0x82 {
            continue;
        }
        let dropped = target.envelope[0] == 0x82;
        if dropped {
            let rec = Rec {
                base: Some(source.digest),
                revision: history.records[&source.digest].revision + 1,
                epoch,
                dropped,
            };
            history.records.insert(target.digest, rec);
        } else {
            history.learn(&target.envelope);
        }
        history.signed.push(Sig {
            epoch,
            source: source.digest,
            out: target.digest,
            dropped,
        });
    }
}

/// What B's transport carried, judged when it happened.
enum Seen {
    /// A live record B could open, as its roster and key then stood, or
    /// None for the Hub's absence, with B's observation before the action
    /// and its roster epoch then.
    Read(Option<Vec<u8>>, Option<Hash>, u64),
    /// A send, with B's roster epoch then.
    Send(Vec<u8>, u64),
}

/// B's transport, watched from outside the rules: each record reply is
/// opened against a copy of B's roster as it stands, under B's key.
struct Watched<'a> {
    net: &'a mut Net,
    dir: &'a Path,
    collection: Hash,
    book: Id,
    key: [u8; 32],
    observed: Option<Hash>,
    seen: Vec<Seen>,
}

impl Transport for Watched<'_> {
    fn post(&mut self, operation: Operation, body: &[u8]) -> Result<Vec<u8>, Failure> {
        if operation == Operation::RecordCas {
            // Grant (17 B), challenge (34 B) and signature (66 B) wrap it.
            let envelope = cas_envelope(&body[1 + 17 + 34..body.len() - 66]).unwrap();
            let (_copy, roster) = copy_roster(self.dir, &self.collection);
            self.seen.push(Seen::Send(envelope, epoch_of(&roster)));
        }
        let reply = self.net.post(operation, body)?;
        if operation == Operation::RecordRead {
            let (_copy, roster) = copy_roster(self.dir, &self.collection);
            let shown = if reply == [0xf6] {
                Some(None)
            } else {
                let opened = client::open_position(&roster, &self.key, &self.book, &reply);
                opened.is_ok().then(|| Some(reply.clone()))
            };
            if let Some(shown) = shown {
                let read = Seen::Read(shown, self.observed, epoch_of(&roster));
                self.seen.push(read);
            }
        }
        Ok(reply)
    }

    fn pause(&mut self, seconds: u64) {
        self.net.pause(seconds);
    }
}

/// A B action.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Act {
    Observe,
    Upload,
    Reconcile,
}

/// What a B action returned.
#[derive(Clone, Debug, PartialEq)]
enum Done {
    Verdict(Result<Verdict, Error>),
    Settled(Result<Option<Settle>, Error>),
}

/// Run `act` on `book` as the reader in `dir`, with the content key of
/// `epoch` and entropy from `seed`, over the watched transport.
fn run(
    world: &mut World,
    (roster, dir): (&mut DurableRoster, &Path),
    book: Id,
    epoch: u64,
    act: Act,
    seed: u64,
) -> (Done, Vec<Seen>) {
    let entropy = &mut fresh(seed);
    let key = world.keys[epoch as usize];
    let observed = journal(world, roster, &book).observed();
    let mut transport = Watched {
        net: &mut world.net,
        dir,
        collection: sha256(&world.genesis),
        book,
        key,
        observed: observed.map(|seen| seen.digest),
        seen: Vec::new(),
    };
    let mut session = Session {
        client: &world.b,
        transport: &mut transport,
        roster,
        epoch,
        content_key: &key,
    };
    let done = match act {
        Act::Observe => Done::Verdict(session.observe(&book)),
        Act::Upload => Done::Settled(session.upload(entropy, &book, &locator(1))),
        Act::Reconcile => Done::Settled(session.reconcile(entropy, &book)),
    };
    (done, transport.seen)
}

fn journal(world: &mut World, roster: &mut DurableRoster, book: &Id) -> Journal {
    world.b(roster, 0).journal(book).unwrap()
}

fn epoch_of(roster: &DurableRoster) -> u64 {
    roster.verified().unwrap().checkpoint().epoch
}

/// Run `steps` against the Hub as it stands, then put the Hub back.
fn aside<R>(world: &mut World, steps: impl FnOnce(&mut World) -> R) -> R {
    let store = world.net.store.0.borrow().clone();
    let out = steps(world);
    *world.net.store.0.borrow_mut() = store;
    out
}

/// Run `steps` on a copy of B against the Hub as it stands, then put the
/// Hub back: the same evidence, taken by another path after a reboot.
fn fork<R>(
    world: &mut World,
    dir: &Scratch,
    steps: impl FnOnce(&mut World, (&mut DurableRoster, &Path)) -> R,
) -> R {
    let (copy, mut roster) = copy_roster(&dir.0, &world.collection());
    aside(world, |world| steps(world, (&mut roster, &copy.0)))
}

/// Each distinct send in order, with B's roster epoch then.
fn sends(seen: &[Seen]) -> Vec<(Vec<u8>, u64)> {
    let sends = seen.iter().filter_map(|seen| match seen {
        Seen::Send(envelope, epoch) => Some((envelope.clone(), *epoch)),
        Seen::Read(..) => None,
    });
    let mut sends: Vec<_> = sends.collect();
    sends.dedup_by(|one, other| one.0 == other.0);
    sends
}

/// What B has verified of a book since its saved upload was sealed: each
/// record it opened from a live reply, and every signed entry it adopted
/// past the epoch it sealed in.
#[derive(Clone, Default)]
struct Verified {
    sealed: u64,
    read: HashSet<Hash>,
}

impl Verified {
    /// Everything verified once B's roster reached `epoch`.
    fn at(&self, history: &History, epoch: u64) -> HashSet<Hash> {
        let signed = history.signed.iter();
        let signed = signed.filter(|sig| (self.sealed + 1..=epoch).contains(&sig.epoch));
        let signed = signed.flat_map(|sig| [sig.source, sig.out]);
        self.read.iter().copied().chain(signed).collect()
    }

    /// Whether B, its roster at `epoch`, verified a record it cannot place
    /// on `upload`'s line: off the line, and not opened as the upload's
    /// successor. A signed entry names no base, so a descendant B saw only
    /// signed stays unplaced.
    fn unplaced(&self, history: &History, epoch: u64, upload: Hash) -> bool {
        let line = history.line(upload);
        let successor = |record: &Hash| {
            let rec = history.records.get(record);
            self.read.contains(record) && rec.is_some_and(|rec| rec.base == Some(upload))
        };
        let verified = self.at(history, epoch);
        verified
            .iter()
            .any(|record| !line.contains(record) && !successor(record))
    }

    /// Take in what B saw, in order; a reply B refused proves nothing.
    /// Never send over a record verified since sealing that is not in the
    /// send's own history: that is the reader's choice, and nothing B sees
    /// later takes it back.
    fn take(&mut self, history: &mut History, seen: &[Seen]) -> Result<(), String> {
        for seen in seen {
            match seen {
                Seen::Read(Some(envelope), observed, epoch) => {
                    let record = history.learn(envelope);
                    if !history.refuses(*observed, *epoch, Some(record)) {
                        self.read.insert(record);
                    }
                }
                Seen::Read(None, ..) => {}
                Seen::Send(envelope, epoch) => {
                    let send = history.learn(envelope);
                    let ancestry = history.ancestry(send);
                    if self
                        .at(history, *epoch)
                        .iter()
                        .any(|r| !ancestry.contains(r))
                    {
                        return Err("a send over a verified competing record".into());
                    }
                }
            }
        }
        Ok(())
    }
}

/// Settle a copy of B against the Hub as it stands, faults cleared, with
/// the head's key. An honest Hub never deadlocks an upload: it ends
/// confirmed, or as the reader's choice over a record the Hub held that
/// competes with the upload, or one B verified and cannot place.
fn drain(
    world: &mut World,
    dir: &Scratch,
    history: &mut History,
    verified: &Verified,
) -> Result<Option<bool>, String> {
    let (book, epoch) = (history.book, world.epoch());
    let mut verified = verified.clone();
    fork(world, dir, |world, (roster, path)| {
        let mut done = None;
        for pass in 0..3 {
            let (result, seen) = run(
                world,
                (&mut *roster, path),
                book,
                epoch,
                Act::Reconcile,
                pass,
            );
            verified.take(history, &seen)?;
            done = Some(result);
            if journal(world, roster, &book).intent().is_none() {
                return Ok(None);
            }
        }
        let journal = journal(world, roster, &book);
        let upload = history.learn(&journal.intent().unwrap().envelope);
        let mut committed = history.committed.iter();
        if !committed.any(|r| history.competes(*r, upload))
            && !verified.unplaced(history, epoch_of(roster), upload)
        {
            return Err("an honest Hub left an upload unsettled".into());
        }
        if done != Some(Done::Settled(Ok(Some(Settle::Choice)))) {
            return Err(format!("an honest Hub kept an upload as {done:?}"));
        }
        // Property 5: the choice has its prompt, and one answer plus one
        // boot leave nothing stuck.
        let approve = upload[0].is_multiple_of(2);
        let mut reader = Reader {
            roster: &mut *roster,
        };
        let prompt = reader.prompt(&book, &mut Anywhere);
        let Ok(Some(prompt)) = prompt
            .as_ref()
            .map(|prompt| prompt.filter(|prompt| prompt.labels.choice))
        else {
            return Err(format!("a choice without its prompt: {prompt:?}"));
        };
        let mut progress = Store::default();
        let answered = reader.answer(&book, prompt.token, approve, &mut Anywhere, &progress);
        let booted = reader.boot(&book, &mut Anywhere, &mut progress);
        let applied = if approve { Boot::Applied } else { Boot::Idle };
        if (answered, booted) != (Ok(true), Ok(applied)) {
            return Err(format!("the answer and boot: {answered:?} {booted:?}"));
        }
        let settled = Reader {
            roster: &mut *roster,
        }
        .journal(&book)
        .map_err(|error| format!("{error:?}"))?;
        if settled.intent().is_some() || settled.rival().is_some() || settled.staged().is_some() {
            return Err(format!("an answer and a boot left it stuck: {settled:?}"));
        }
        let (done, _) = run(world, (&mut *roster, path), book, epoch, Act::Upload, 9);
        if done == Done::Settled(Err(Error::Pending)) {
            return Err("uploads stayed blocked after the answer".into());
        }
        Ok(Some(approve))
    })
}

/// Property 5 (I1) on a copy of B: a boot, an answer to any prompt and
/// another boot leave no offer, stage or rival, and with no upload saved,
/// uploads run again.
fn exit(world: &mut World, dir: &Scratch, book: Id, progress: &Store) -> Result<(), String> {
    let epoch = world.epoch();
    fork(world, dir, |world, (roster, path)| {
        let mut progress = progress.clone();
        let mut reader = Reader {
            roster: &mut *roster,
        };
        let booted = reader.boot(&book, &mut Anywhere, &mut progress);
        let prompt = reader.prompt(&book, &mut Anywhere);
        let prompt = prompt.map_err(|error| format!("prompt after {booted:?}: {error:?}"))?;
        if let Some(prompt) = prompt {
            let approve = prompt.position.offset.is_multiple_of(2);
            let answered = reader.answer(&book, prompt.token, approve, &mut Anywhere, &progress);
            if answered != Ok(true) {
                return Err(format!("the answer: {answered:?}"));
            }
        }
        let booted = reader.boot(&book, &mut Anywhere, &mut progress);
        if !matches!(booted, Ok(Boot::Idle | Boot::Applied | Boot::Kept)) {
            return Err(format!("the boot: {booted:?}"));
        }
        let settled = journal(world, roster, &book);
        if settled.offer().is_some() || settled.staged().is_some() || settled.rival().is_some() {
            return Err(format!("still waiting: {settled:?}"));
        }
        if settled.intent().is_none() {
            let (done, _) = run(world, (&mut *roster, path), book, epoch, Act::Upload, 9);
            if done == Done::Settled(Err(Error::Pending)) {
                return Err("uploads stayed blocked".into());
            }
        }
        Ok(())
    })
}

/// A copy of B that takes another order over a few clean steps of one
/// book (property 3), with what it verified.
struct Shadow {
    dir: Scratch,
    roster: DurableRoster,
    book: usize,
    verified: Verified,
    steps: u64,
    compared: u64,
}

type Reached = HashMap<&'static str, usize>;

// The model check refuses what B's walk refuses (SPEC-REPLAY-1), so a
// refused reply never counts as verified and cannot hide a bug. One case
// per walk rule: a fresh reader starts from the earliest entry, a gap is
// walked past, a conflicting entry refuses any reply, and an absence after
// an observation is refused unless the path ends at a drop. Each was
// accepted before the model walked as B does. Negative controls: the next
// record over where each path ends, and an absence at a drop, are not
// refused.
#[test]
fn the_model_refuses_what_the_walk_refuses() {
    // Records as (digest, revision, epoch, base); entries as (epoch,
    // source, out, dropped).
    let model = |records: &[(u8, u64, u64, Option<u8>)], signed: &[(u64, u8, u8, bool)]| {
        let mut history = History::of(BOOKS[0]);
        for &(digest, revision, epoch, base) in records {
            let base = base.map(|base| [base; 32]);
            let dropped = signed.iter().any(|sig| sig.2 == digest && sig.3);
            let rec = Rec {
                base,
                revision,
                epoch,
                dropped,
            };
            history.records.insert([digest; 32], rec);
        }
        for &(epoch, source, out, dropped) in signed {
            let (source, out) = ([source; 32], [out; 32]);
            history.signed.push(Sig {
                epoch,
                source,
                out,
                dropped,
            });
        }
        history
    };
    let refuses = |history: &History, observed: Option<u8>, record: Option<u8>| {
        history.refuses(observed.map(|seen| [seen; 32]), 1, record.map(|r| [r; 32]))
    };
    // A fresh reader: A's first revision migrated, then another first
    // revision.
    let fresh = model(
        &[
            (1, 1, 0, None),
            (2, 2, 1, Some(1)),
            (3, 3, 1, Some(2)),
            (9, 1, 1, None),
        ],
        &[(1, 1, 2, false)],
    );
    assert!(refuses(&fresh, None, Some(9)));
    assert!(!refuses(&fresh, None, Some(3)));
    // A gap: B observed revision 1, A wrote 2 and 3, and 3 migrated to 4.
    let gap = model(
        &[
            (1, 1, 0, None),
            (2, 2, 0, Some(1)),
            (3, 3, 0, Some(2)),
            (4, 4, 1, Some(3)),
            (5, 5, 1, Some(4)),
            (8, 3, 1, Some(2)),
        ],
        &[(1, 3, 4, false)],
    );
    assert!(refuses(&gap, Some(1), Some(8)));
    assert!(!refuses(&gap, Some(1), Some(5)));
    // A conflict: B observed revision 2, the rotation migrated another.
    let conflict = model(
        &[
            (1, 1, 0, None),
            (2, 2, 0, Some(1)),
            (7, 2, 0, Some(1)),
            (6, 3, 1, Some(7)),
            (5, 4, 1, Some(6)),
        ],
        &[(1, 7, 6, false)],
    );
    assert!(refuses(&conflict, Some(2), Some(5)));
    assert!(!refuses(&conflict, Some(7), Some(5)));
    // An absence: after an observation it is refused, unless a signed drop
    // ends the path.
    let observed = model(&[(1, 1, 0, None)], &[]);
    assert!(refuses(&observed, Some(1), None));
    assert!(!refuses(&observed, None, None));
    let dropped = model(&[(1, 1, 0, None), (2, 2, 1, Some(1))], &[(1, 1, 2, true)]);
    assert!(!refuses(&dropped, Some(1), None));
    // Observing the drop itself keeps it standing for a later absence.
    assert!(!refuses(&dropped, Some(2), None));
}

/// Every case the generator must reach.
const CASES: [&str; 37] = [
    "reseal",
    "reseal over a standing drop",
    "Hub behind",
    "withheld read",
    "record read fails",
    "two first revisions",
    "observe confirms",
    "choice from signed evidence",
    "roster advance before the read",
    "second advance during re-reads",
    "rotation before the read",
    "rotation after the read",
    "edit before the send",
    "rollback after the send",
    "send fault in reconcile",
    "stale key",
    "reboot",
    "held rival outlives its record",
    "confirmed by a later record",
    "same sends after observe first",
    "same verdict after reconcile first",
    "same over several steps",
    "drain confirms",
    "drain keeps for a competing record",
    "Hub rollback",
    "a refused reply leaves the journal as it was",
    "a refused reply in reconcile",
    "other order over an unobserved drop of the base",
    "kept mine over a signed drop",
    "kept mine past a skipped edit",
    "a record held back behind a rival",
    "choice approved and applied",
    "choice declined",
    "an upload waits for the reader",
    "an offer waits beside a stage",
    "the reader boot applies",
    "a refused reply keeps the upload",
];

// A model check of SPEC-REPLAY-1 and 3 as safety properties over the true
// history and what B verified, never over the rules. Seeded scenarios mix,
// over two books, A's writes, B's observations, uploads and reconciles
// with failed or lost sends and record reads, up to three rotations that
// migrate or drop books, roster advances, rotations and A's edits landing
// between B's requests, withheld reads, a Hub behind B's pin or failing
// roster reads, a Hub that loses the record or rolls back (even right
// after B's send), stale content keys, B rebooting or forgetting a book,
// two first revisions before B reads, and the reader answering prompts
// and booting. After each step:
// 1. B never sends over a record verified since sealing outside the
//    send's own history, and gives `Choice` only over a verified record it
//    cannot place on the upload's line. A held rival lies off that line,
//    and it and its upload never change, as only the reader's answer
//    clears them.
// 2. No saved upload survives a step after B verified its acceptance,
//    unless a rival holds it; an intent clears only once the Hub committed
//    it, and a confirmation clears it; the observation only moves to a
//    descendant without skipping a drop, answered or not, and to a drop
//    only along an unbroken signed path; every send is over the
//    observation or its migrated copy; an honest Hub draws no stop, a
//    stop saves nothing from the reply it refuses, whichever action read
//    it (its upload stays unless B verified its acceptance), and a cleared
//    intent rests on acceptance B verified.
// 3. Over a few clean steps, a copy of B that observes before each
//    reconcile sends and keeps the same, rival included; one that
//    reconciles before each observation and sends nothing keeps the same,
//    and observes the same while its observation matched.
// 4. While the Hub has been honest, a copy of B with the head's key
//    settles every upload within three passes, or gives `Choice` over a
//    competing record the Hub held or one it cannot place.
// 5. (I1) Every state has an exit: one boot, an answer to any prompt and
//    another boot leave no offer, rival or stage, and with no upload saved,
//    uploads run again. A `Choice` always has its prompt. An intent that
//    clears without acceptance or an answer rests on a signed drop B
//    adopted since sealing, over a record B cannot place, with no rival.
// 6. (I2) No verified newer record is lost: the observation never moves
//    past a record B opened live with a position of its own unless the
//    reader answered it or a later record on its line, or it still waits.
//    What B sealed itself, migrated copies and drops carry none.
// Each listed case must come up. The rival checks of 1 and 3 hold only
// while the Hub has been honest here; `strict` keeps them on after it
// misbehaves.
#[test]
fn generated_scenarios_keep_the_replay_rules() {
    let mut reached = Reached::new();
    for run in seeds(false) {
        for (case, count) in run.unwrap_or_else(|why| panic!("{why}")) {
            *reached.entry(case).or_default() += count;
        }
    }
    assert_reached(&reached);
}

fn assert_reached(reached: &Reached) {
    let missing: Vec<_> = CASES
        .iter()
        .filter(|case| !reached.contains_key(*case))
        .collect();
    assert!(
        missing.is_empty(),
        "never reached: {missing:?}\n{reached:#?}"
    );
}

// The same scenarios with the rival checks kept on after the Hub rolls
// back, loses a record or withholds a read.
#[test]
fn generated_scenarios_keep_rivals_across_a_misbehaving_hub() {
    let mut by_property = HashMap::<String, Vec<String>>::new();
    let mut reached = Reached::new();
    for run in seeds(true) {
        match run {
            Ok(run) => {
                for (case, count) in run {
                    *reached.entry(case).or_default() += count;
                }
            }
            Err(why) => {
                let first = why.lines().next().unwrap_or_default();
                let (seed, property) = first.split_once(": ").unwrap_or(("", first));
                let seeds = by_property.entry(property.to_string()).or_default();
                seeds.push(seed.to_string());
            }
        }
    }
    assert!(
        by_property.is_empty(),
        "broken, by property: {by_property:#?}"
    );
    assert_reached(&reached);
}

/// Every seed's reached cases, or why it broke, over a few workers so
/// the run leaves cores to other work on the machine.
fn seeds(strict: bool) -> Vec<Result<Reached, String>> {
    const SEEDS: u64 = 192;
    const WORKERS: usize = 4;
    let next = AtomicU64::new(1);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|_| {
                scope.spawn(|| {
                    let mut runs = Vec::new();
                    loop {
                        let seed = next.fetch_add(1, Ordering::Relaxed);
                        if seed > SEEDS {
                            return runs;
                        }
                        let run = std::panic::catch_unwind(|| scenario(seed, strict));
                        runs.push(run.map_err(|panic| match panic.downcast::<String>() {
                            Ok(why) => *why,
                            Err(_) => "a non-text panic".into(),
                        }));
                    }
                })
            })
            .collect();
        let workers = workers.into_iter();
        workers.flat_map(|worker| worker.join().unwrap()).collect()
    })
}

fn broken(seed: u64, log: &[String], why: &str) -> ! {
    panic!("seed {seed}: {why}\nsteps: {log:#?}")
}

/// Runs one seed; returns how often it reached each case.
fn scenario(seed: u64, strict: bool) -> Reached {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    let mut histories = [BOOKS[0], BOOKS[1]].map(History::of);
    let mut verifieds: [Verified; 2] = Default::default();
    let mut shadow: Option<Shadow> = None;
    let mut log = Vec::new();
    let mut rotations = 0;
    let mut advances = 0;
    let mut honest = true;
    // Property 6, per book: what the reader answered, and what B opened
    // live and sealed.
    let mut answered: [HashSet<Hash>; 2] = Default::default();
    let mut opened: [HashSet<Hash>; 2] = Default::default();
    // The reader's durable progress, per book.
    let mut progress: [Store; 2] = Default::default();
    let mut own: [HashSet<Hash>; 2] = Default::default();
    let mut reached = Reached::new();
    let mut reach = |case: &'static str, now: bool| {
        if now {
            debug_assert!(CASES.contains(&case), "{case}");
            *reached.entry(case).or_default() += 1;
        }
    };
    // Scripted openings on the first book: a first record B observes, one
    // it does not, two first revisions, an upload that fails until a
    // rotation migrates its base, an accepted upload with its reply lost
    // that A then edits over (before or after B observes it), a held rival
    // whose record a Hub rolls back or loses, an upload over a standing
    // drop that a later rotation carries, an unsent upload whose base a
    // rotation drops before B observes it, and one whose base A edits
    // before a rotation drops the book. The reader answers each offer
    // before B uploads. Past the random picks: 16 B observes, 17 B uploads
    // and every send fails, 18 a rotation keeps the books, 19 B reconciles,
    // 21 B uploads and every reply is lost, 23 a rotation drops the first
    // book, 24 the reader declines the offer and 25 approves it, and 26 the
    // reader boots.
    let opening: &[u64] = match rng.below(13) {
        0 => &[0, 16],
        1 => &[0],
        2 => &[0, 15, 0],
        3 => &[0, 16, 24, 17, 18, 19],
        4 => &[0, 16, 24, 21, 0, 19],
        5 => &[0, 16, 24, 21, 16, 0, 16, 19],
        6 => &[0, 16, 24, 17, 0, 19, 14, 19],
        7 => &[0, 16, 24, 17, 0, 19, 15, 19],
        8 => &[0, 16, 24, 23, 16, 17, 18, 19],
        9 => &[0, 16, 24, 17, 0, 23, 19],
        // A first upload under A's rev 1, then a drop and A's next record,
        // or a migration, A's next record and a drop past the gap.
        10 => &[17, 0, 23, 0, 19, 24],
        11 => &[17, 0, 18, 0, 23, 19],
        _ => &[0, 16, 24, 17, 23, 19],
    };
    let mut adopted = 0;
    for index in 0..20 {
        let scripted = opening.get(index).copied();
        let b = if scripted.is_some() {
            0
        } else {
            rng.below(2) as usize
        };
        let book = BOOKS[b];
        // While a shadow follows this book, its steps stay clean so both
        // copies see the same evidence (property 3).
        let quiet = shadow.as_ref().is_some_and(|shadow| shadow.book == b);
        // Sometimes B steps without catching up first, on its own key.
        let stale = scripted.is_none() && !quiet && rng.below(6) == 0;
        if adopted != world.chain.len() && !stale {
            if let Err(error) = world.b(&mut roster, 0).catch_up() {
                broken(seed, &log, &format!("catch-up: {error:?}"));
            }
            adopted = world.chain.len();
        }
        let before = journal(&mut world, &mut roster, &book);
        let seen = before.observed().map(|seen| seen.digest);
        let pick = scripted.unwrap_or_else(|| match rng.below(19) {
            0..=2 => 0,
            3..=8 => 2,
            9 => 20,
            10..=12 => 11,
            13 => 14,
            14 => 15,
            15 => 22,
            16 | 17 => 24 + rng.below(2),
            _ => 26,
        });
        let mut seen_now = Vec::new();
        let mut done_now = None;
        let mut act_now = None;
        let mut answered_now = None;
        let step = match pick {
            0..=1 => {
                world.write(book, &locator(rng.below(2) as usize), rng.below(1 << 32));
                format!("A writes book {b}")
            }
            pick @ (2..=10 | 16 | 17 | 19 | 21) => {
                // Observe, upload, or settle a saved upload most of the time.
                let act = match (pick, before.intent(), rng.below(20)) {
                    (16, ..) | (2..=10, None, 0..=10) | (2..=10, Some(_), 10..=16) => Act::Observe,
                    (19, ..) | (2..=10, Some(_), 0..=9) => Act::Reconcile,
                    _ => Act::Upload,
                };
                let restore: Vec<_> = BOOKS[..2]
                    .iter()
                    .filter_map(|book| Some((*book, world.record(book)?)))
                    .collect();
                let held = scripted.is_none()
                    && !quiet
                    && rng.below(4) == 0
                    && world.record(&book).is_some();
                let failed = match scripted
                    .or(quiet.then_some(0))
                    .map_or(rng.below(12), |_| 12)
                {
                    0 | 1 => Some(Error::Behind),
                    2 => Some(Error::Pending),
                    _ => None,
                };
                // Upload faults its own sends, so its roster reads succeed,
                // and reads no record.
                let failed = failed.filter(|error| *error == Error::Behind || act != Act::Upload);
                let unread = scripted.is_none()
                    && !quiet
                    && !held
                    && failed.is_none()
                    && act != Act::Upload
                    && rng.below(6) == 0;
                if held {
                    world.withhold(&book, &BOOKS[..2]);
                    honest = false;
                }
                // Changes landing between B's requests. At most two land
                // after roster reads, so the bounded re-reads can end.
                let calm = !held && !unread && failed.is_none() && scripted.is_none();
                let hooked = calm && !quiet;
                let mut hooks = Vec::new();
                let mut catch_ups = 0;
                // B holds only the key it started with when a rotation lands
                // after its catch-up.
                let mut key_epoch = None;
                if hooked && advances < 3 && rng.below(4) == 0 {
                    for _ in 0..1 + rng.below(2) {
                        let (id, signing) = ([0x70 + advances; 16], 0x20 + 2 * advances);
                        let (at, writer) = (rng.below(2) as usize, rng.below(1 << 32));
                        world.later(Operation::RosterRead, |world| {
                            world.add(id, signing);
                            world.write(book, &locator(at), writer);
                        });
                        hold(&mut histories, &world);
                        advances += 1;
                        catch_ups += 1;
                    }
                    reach("roster advance before the read", true);
                    reach("second advance during re-reads", catch_ups == 2);
                    hooks.push(format!("{catch_ups} roster advances"));
                }
                if hooked && catch_ups < 2 && rotations < 3 && rng.below(5) == 0 {
                    let drops: Vec<Id> = BOOKS[..2]
                        .iter()
                        .filter(|_| rng.below(2) == 0)
                        .copied()
                        .collect();
                    let after = match rng.below(3) {
                        0 => Operation::RosterRead,
                        1 => Operation::RecordRead,
                        _ => Operation::RecordCas,
                    };
                    if after != Operation::RosterRead {
                        key_epoch = Some(world.epoch());
                    }
                    world.later(after, |world| rotate(world, &mut histories, &drops));
                    rotations += 1;
                    reach("rotation before the read", after == Operation::RosterRead);
                    reach("rotation after the read", after != Operation::RosterRead);
                    hooks.push(format!("a rotation after {after:?} (drops: {drops:?})"));
                }
                if hooked && act != Act::Observe && rng.below(6) == 0 {
                    let (at, writer) = (rng.below(2) as usize, rng.below(1 << 32));
                    world.later(Operation::RecordRead, |world| {
                        world.write(book, &locator(at), writer);
                    });
                    hold(&mut histories, &world);
                    reach("edit before the send", true);
                    hooks.push("A's edit after B's read".into());
                }
                if hooked && act != Act::Observe && rng.below(8) == 0 {
                    world.later(Operation::RecordCas, |_| {});
                    honest = false;
                    reach("rollback after the send", true);
                    hooks.push("a rollback after B's send".into());
                }
                let mut faults = (0, 0);
                if unread {
                    let read = [(4, 0), (0, 4), (1, 0)][rng.below(3) as usize];
                    world.fault(Operation::RecordRead, read.0, read.1);
                } else if failed.is_none() && !quiet && (act == Act::Upload || rng.below(4) == 0) {
                    faults = match pick {
                        17 => (4, 0),
                        21 => (0, 4),
                        19 => (0, 0),
                        _ => [(0, 0), (4, 0), (0, 4)][rng.below(3) as usize],
                    };
                    world.fault(Operation::RecordCas, faults.0, faults.1);
                }
                match failed {
                    Some(Error::Behind) => {
                        let prefix = world.chain[..world.chain.len() - 1].to_vec();
                        world.net.preload(&world.genesis, prefix, false);
                    }
                    Some(_) => world.fault(Operation::RosterRead, 4, 0),
                    None => {}
                }
                let epoch = if stale {
                    epoch_of(&roster)
                } else {
                    key_epoch.unwrap_or_else(|| world.epoch())
                };
                reach("stale key", stale && epoch < world.epoch());
                reach("Hub behind", failed == Some(Error::Behind));
                reach("withheld read", held);
                reach("record read fails", unread);
                let roots = histories[b]
                    .records
                    .values()
                    .filter(|rec| rec.base.is_none());
                reach("two first revisions", seen.is_none() && roots.count() > 1);
                reach(
                    "send fault in reconcile",
                    act == Act::Reconcile && faults != (0, 0),
                );
                let rival = before.rival().map(|rival| rival.digest);
                let live = world.record(&book).map(|record| record.digest);
                reach(
                    "held rival outlives its record",
                    rival.is_some() && rival != live,
                );
                // A scripted step is clean too when nothing faults it.
                let clean = !held
                    && !unread
                    && failed.is_none()
                    && !stale
                    && faults == (0, 0)
                    && hooks.is_empty();
                let entropy = rng.below(1 << 32);
                // Property 3: the shadow takes this book's clean observations
                // and reconciles in the other order; anything else ends it.
                if shadow.as_ref().is_some_and(|shadow| shadow.book == b)
                    && !(clean && act != Act::Upload)
                {
                    shadow = None;
                }
                if shadow.is_none()
                    && (honest || strict)
                    && clean
                    && act != Act::Upload
                    && before.intent().is_some()
                    && rng.below(3) == 0
                {
                    let (dir, roster) = copy_roster(&dir.0, &world.collection());
                    shadow = Some(Shadow {
                        dir,
                        roster,
                        book: b,
                        verified: verifieds[b].clone(),
                        steps: 1 + rng.below(3),
                        compared: 0,
                    });
                }
                let alternative = shadow
                    .as_mut()
                    .filter(|shadow| shadow.book == b)
                    .map(|shadow| {
                        aside(&mut world, |world| {
                            let roster = &mut shadow.roster;
                            if let Err(error) = world.b(roster, 0).catch_up() {
                                broken(seed, &log, &format!("other path catch-up: {error:?}"));
                            }
                            let before = journal(world, roster, &book);
                            let order = match act {
                                Act::Reconcile => [(Act::Observe, 0), (Act::Reconcile, entropy)],
                                _ => [(Act::Reconcile, entropy), (Act::Observe, 0)],
                            };
                            let mut alt = Vec::new();
                            let mut done = None;
                            for (act, seed) in order {
                                let path = (&mut *roster, shadow.dir.0.as_path());
                                let (result, seen) = run(world, path, book, epoch, act, seed);
                                alt.extend(seen);
                                done = Some(result);
                            }
                            (before, alt, done.unwrap(), journal(world, roster, &book))
                        })
                    });
                let unobserved = histories[b]
                    .signed
                    .iter()
                    .any(|sig| sig.dropped && Some(sig.source) == seen);
                reach(
                    "other order over an unobserved drop of the base",
                    alternative.is_some() && before.intent().is_some() && unobserved,
                );
                if act == Act::Upload && before.intent().is_none() {
                    verifieds[b] = Verified {
                        sealed: epoch_of(&roster),
                        read: HashSet::new(),
                    };
                }
                let (done, seen) =
                    run(&mut world, (&mut roster, &dir.0), book, epoch, act, entropy);
                seen_now = seen;
                let after = journal(&mut world, &mut roster, &book);
                if let Some((alt_before, alt, alt_done, alt_journal)) = alternative {
                    let other = shadow.as_mut().unwrap();
                    if let Err(why) = other.verified.take(&mut histories[b], &alt) {
                        broken(seed, &log, &format!("other path: {why}"));
                    }
                    let main = (sends(&seen_now), after.intent(), after.rival());
                    let alt_kept = (sends(&alt), alt_journal.intent(), alt_journal.rival());
                    let same_view = alt_before.observed() == before.observed();
                    match act {
                        Act::Reconcile if main != alt_kept => broken(
                            seed,
                            &log,
                            &format!(
                                "observing first changed what B sent or kept\n{main:?}\n{alt_kept:?}"
                            ),
                        ),
                        Act::Reconcile => reach("same sends after observe first", true),
                        _ if !alt_kept.0.is_empty() => other.steps = 0,
                        _ if (main.1, main.2) != (alt_kept.1, alt_kept.2)
                            || (same_view
                                && (&done, after.observed())
                                    != (&alt_done, alt_journal.observed())) =>
                        {
                            let main = (&done, &after);
                            let alt = (&alt_done, &alt_journal);
                            let why = "reconciling first changed the observation";
                            broken(seed, &log, &format!("{why}\n{main:?}\n{alt:?}"))
                        }
                        _ => reach("same verdict after reconcile first", true),
                    }
                    other.compared += 1;
                    reach("same over several steps", other.compared > 1);
                    other.steps = other.steps.saturating_sub(1);
                    if other.steps == 0 {
                        shadow = None;
                    }
                }
                reach(
                    "choice from signed evidence",
                    failed.is_some() && done == Done::Settled(Ok(Some(Settle::Choice))),
                );
                reach(
                    "observe confirms",
                    act == Act::Observe && before.intent().is_some() && after.intent().is_none(),
                );
                world.land();
                // Before a withheld read is restored over it.
                for history in &mut histories {
                    let live = world.record(&history.book);
                    history.committed.extend(live.map(|record| record.digest));
                }
                if held {
                    world.republish(restore);
                } else if failed == Some(Error::Behind) {
                    world
                        .net
                        .preload(&world.genesis, world.chain.clone(), false);
                }
                world.net.faulty = None;
                (world.net.fail_before, world.net.lose_replies) = (0, 0);
                let reads = match failed {
                    Some(Error::Behind) => " (Hub behind)",
                    Some(_) => " (roster reads fail)",
                    None if unread => " (record reads fail)",
                    None => "",
                };
                let held = if held { " (read withheld)" } else { "" };
                let stale = if stale { " (stale)" } else { "" };
                let step = format!(
                    "B {act:?}s book {b}: {done:?}{held}{reads}{stale} {hooks:?} {faults:?}"
                );
                done_now = Some(done);
                act_now = Some(act);
                step
            }
            pick @ (11..=13 | 18 | 23) if rotations < 3 => {
                rotations += 1;
                let drops: Vec<Id> = match pick {
                    18 => Vec::new(),
                    23 => vec![book],
                    _ => BOOKS[..2]
                        .iter()
                        .filter(|_| rng.below(2) == 0)
                        .copied()
                        .collect(),
                };
                rotate(&mut world, &mut histories, &drops);
                format!("rotation, drops: {drops:?}")
            }
            14 => {
                let epoch = world.epoch();
                let current: Vec<_> = histories[b]
                    .envelopes
                    .iter()
                    .filter(|(at, _)| *at == epoch)
                    .map(|(_, envelope)| envelope.clone())
                    .collect();
                if current.is_empty() {
                    continue;
                }
                let older = current[rng.below(current.len() as u64) as usize].clone();
                world.plant(book, older);
                honest = false;
                reach("Hub rollback", true);
                format!("Hub rolls back book {b}")
            }
            15 => {
                world.withhold(&book, &BOOKS[..2]);
                honest = false;
                format!("Hub loses book {b}")
            }
            pick @ (24 | 25) => {
                if shadow.as_ref().is_some_and(|shadow| shadow.book == b) {
                    shadow = None;
                }
                let approve = pick == 25;
                let mut reader = Reader {
                    roster: &mut roster,
                };
                let prompt = reader.prompt(&book, &mut Anywhere);
                let prompt = prompt
                    .unwrap_or_else(|error| broken(seed, &log, &format!("prompt: {error:?}")));
                let Some(prompt) = prompt else {
                    continue;
                };
                let token = prompt.token;
                let taken = reader.answer(&book, token, approve, &mut Anywhere, &progress[b]);
                if taken != Ok(true) {
                    broken(seed, &log, &format!("the answer: {taken:?}"));
                }
                answered_now = before.offer().map(|offer| offer.candidate.record.digest);
                answered[b].extend(answered_now);
                let choice = if prompt.labels.choice {
                    "choice"
                } else {
                    "offer"
                };
                let answer = if approve { "approves" } else { "declines" };
                format!("the reader {answer} the {choice} on book {b}")
            }
            26 => {
                if shadow.as_ref().is_some_and(|shadow| shadow.book == b) {
                    shadow = None;
                }
                let booted = Reader {
                    roster: &mut roster,
                }
                .boot(&book, &mut Anywhere, &mut progress[b]);
                let booted =
                    booted.unwrap_or_else(|error| broken(seed, &log, &format!("boot: {error:?}")));
                if booted == Boot::Idle {
                    continue;
                }
                reach("the reader boot applies", booted == Boot::Applied);
                format!("the reader boots book {b}: {booted:?}")
            }
            // A fresh reader on B's adopted chain: no observation, no intent.
            20 => {
                let _ = fs::remove_file(journal_path(&dir, &book));
                // What it opened and sealed goes with it.
                (opened[b], own[b], verifieds[b].read) = Default::default();
                if shadow.as_ref().is_some_and(|shadow| shadow.book == b) {
                    shadow = None;
                }
                format!("B forgets book {b}")
            }
            22 => {
                roster = world.reboot(&dir, roster);
                reach("reboot", true);
                "B reboots".to_string()
            }
            _ => continue,
        };
        log.push(step);
        hold(&mut histories, &world);
        // The rival checks hold only while the Hub has been honest, unless
        // strict.
        let precise = honest || strict;
        if !precise {
            shadow = None;
        }
        let history = &mut histories[b];
        let verified = &mut verifieds[b];
        let check = |why: Result<(), String>, log: &[String]| {
            if let Err(why) = why {
                broken(seed, log, &why);
            }
        };
        // Property 1, sends: in the order B saw and sent.
        check(verified.take(history, &seen_now), &log);
        let sent = sends(&seen_now);
        let after = journal(&mut world, &mut roster, &book);
        opened[b].extend(verified.read.iter().copied());
        let sealed = [before.intent(), after.intent()].into_iter().flatten();
        let sealed = sealed.map(|intent| &intent.envelope);
        own[b].extend(
            sent.iter()
                .map(|(envelope, _)| envelope)
                .chain(sealed)
                .map(|envelope| sha256(envelope)),
        );
        let waiting = [after.offer().map(|offer| &offer.candidate)]
            .into_iter()
            .chain([after.staged().map(|stage| &stage.candidate)]);
        let waiting: Vec<_> = waiting
            .flatten()
            .map(|candidate| candidate.record.digest)
            .collect();
        for (envelope, epoch) in &sent {
            let digest = history.learn(envelope);
            let base = history.records[&digest].base;
            if !history.authorizes(base, seen, *epoch) {
                broken(
                    seed,
                    &log,
                    "a send over a base the observation does not reach",
                );
            }
            let resealed = before
                .intent()
                .is_some_and(|intent| intent.envelope != *envelope);
            reach("reseal", resealed);
            let dropped = base.is_some_and(|base| history.records[&base].dropped);
            reach("reseal over a standing drop", resealed && dropped);
        }
        // Property 5 (I1): whatever the state, one boot, one answer and
        // another boot leave nothing waiting.
        if let Err(why) = exit(&mut world, &dir, book, &progress[b]) {
            broken(seed, &log, &format!("no exit: {why}"));
        }
        if pick == 20 {
            continue;
        }
        let chose = answered_now.is_some();
        reach(
            "an upload waits for the reader",
            act_now == Some(Act::Upload)
                && done_now == Some(Done::Settled(Err(Error::Pending)))
                && (before.offer().is_some() || before.staged().is_some()),
        );
        reach(
            "an offer waits beside a stage",
            after.offer().is_some() && after.staged().is_some(),
        );
        // Property 1, the held rival: it and its upload clear only by the
        // reader's choice, whatever the Hub serves or confirms.
        if before.rival().is_some()
            && !chose
            && (before.rival(), before.intent()) != (after.rival(), after.intent())
        {
            broken(seed, &log, "a held rival or its upload changed");
        }
        // Property 1, `Choice`; property 2, proven acceptance, once B acts
        // on it.
        let acted = done_now.is_some();
        if let Some(intent) = after.intent().filter(|_| acted) {
            let upload = history.learn(&intent.envelope);
            if after.rival().is_none() && history.proves(verified, epoch_of(&roster), upload) {
                broken(
                    seed,
                    &log,
                    "an upload stayed after B verified its acceptance",
                );
            }
            let rival = after.rival().map(|rival| rival.digest);
            if precise && rival.is_some_and(|rival| history.line(upload).contains(&rival)) {
                broken(seed, &log, "a held rival on the upload's own line");
            }
            let choice = done_now == Some(Done::Settled(Ok(Some(Settle::Choice))));
            if precise && choice && !verified.unplaced(history, epoch_of(&roster), upload) {
                broken(seed, &log, "a choice with no verified competing record");
            }
        }
        // The upload B last sealed, sent this step or saved before it.
        let last = sent
            .last()
            .map(|(envelope, _)| envelope)
            .or(before.intent().map(|intent| &intent.envelope));
        // SPEC-REPLAY-1: a stop refuses the reply, whichever action read
        // it. The journal keeps only what signed evidence proves about B's
        // own upload, its confirmation and its observation on the upload's
        // own line, a reseal that does not build on the refused record
        // (after a refused absence, one over a base), and an upload's first
        // seal, saved before its first read.
        let refused = seen_now
            .iter()
            .rev()
            .find_map(|seen| match seen {
                Seen::Read(reply, observed, epoch) => {
                    let record = reply.as_ref().map(|envelope| history.learn(envelope));
                    Some(history.refuses(*observed, *epoch, record).then_some(record))
                }
                Seen::Send(..) => None,
            })
            .flatten();
        let stopped = matches!(
            done_now,
            Some(Done::Verdict(Ok(Verdict::Conflict
                | Verdict::Regression
                | Verdict::Absent)))
        );
        if stopped || refused.is_some() {
            let own = before
                .intent()
                .map(|intent| history.learn(&intent.envelope))
                .map(|upload| history.line(upload))
                .unwrap_or_default();
            let observed = after.observed().map(|seen| seen.digest);
            let epoch = epoch_of(&roster);
            // Only B's own confirmation clears its upload over a refusal.
            let cleared = after.intent().is_none()
                && last.is_some_and(|envelope| {
                    let upload = history.learn(envelope);
                    !history.proves(verified, epoch, upload)
                });
            if after.rival() != before.rival()
                || cleared
                || (observed != seen && !observed.is_some_and(|seen| own.contains(&seen)))
                || after.intent().is_some_and(|intent| {
                    let first = act_now == Some(Act::Upload)
                        && before.intent().is_none()
                        && sent
                            .first()
                            .is_none_or(|(envelope, _)| *envelope == intent.envelope);
                    Some(intent) != before.intent()
                        && !first
                        && (stopped || {
                            let upload = history.learn(&intent.envelope);
                            refused == Some(history.records[&upload].base)
                        })
                })
            {
                broken(seed, &log, "a refused reply changed the journal");
            }
            reach(
                "a refused reply leaves the journal as it was",
                after == before,
            );
            reach(
                "a refused reply in reconcile",
                act_now == Some(Act::Reconcile),
            );
            reach(
                "a refused reply keeps the upload",
                before.intent().is_some() && after.intent() == before.intent(),
            );
        }
        // A cleared intent rests on what B verified, never on a refused
        // reply: its acceptance, the reader's choice, or (property 5) a
        // signed drop B adopted since sealing that leaves nothing to
        // offer, over a record B cannot place and with no rival held.
        let mut kept = false;
        if after.intent().is_none()
            && !chose
            && let Some(envelope) = last
        {
            let upload = history.learn(envelope);
            let epoch = epoch_of(&roster);
            if !history.proves(verified, epoch, upload) {
                let dropped = history
                    .signed
                    .iter()
                    .any(|sig| sig.dropped && verified.sealed < sig.epoch && sig.epoch <= epoch);
                kept = before.rival().is_none()
                    && after.rival().is_none()
                    && dropped
                    && verified.unplaced(history, epoch, upload);
                if !kept {
                    broken(seed, &log, "an intent cleared without verified acceptance");
                }
            }
        }
        reach("kept mine over a signed drop", kept);
        reach(
            "kept mine past a skipped edit",
            kept && after.observed() == before.observed(),
        );
        if let Some(intent) = before.intent().filter(|_| after.intent().is_none()) {
            let upload = history.learn(&intent.envelope);
            let epoch = epoch_of(&roster);
            let later = !verified.at(history, epoch).contains(&upload)
                && history.proves(verified, epoch, upload);
            reach("confirmed by a later record", later);
        }
        // Property 2, what B reports and keeps. From the Hub's own store:
        // an intent clears only once the Hub committed its last sealed bytes.
        if after.intent().is_none()
            && !kept
            && !chose
            && let Some(envelope) = last
            && !history.committed.contains(&sha256(envelope))
        {
            broken(seed, &log, "an intent cleared that the Hub never committed");
        }
        if matches!(
            done_now,
            Some(Done::Settled(Ok(Some(
                Settle::Confirmed | Settle::ConfirmedLost | Settle::Kept
            ))))
        ) && after.intent().is_some()
        {
            broken(seed, &log, "a confirmed upload stayed saved");
        }
        if honest
            && matches!(
                done_now,
                Some(Done::Verdict(Ok(Verdict::Conflict
                    | Verdict::Regression
                    | Verdict::Absent)))
            )
        {
            broken(seed, &log, "an honest Hub drew a stop");
        }
        let now = after.observed().map(|seen| seen.digest);
        // An answer raises the observation to the answered record, which
        // may compete with it. A move along the observation's history never
        // skips a signed drop, answered or not, and reaches a drop only
        // along an unbroken signed path.
        if now != seen {
            if chose && now != answered_now {
                broken(seed, &log, "an answer moved the observation elsewhere");
            }
            match now.and_then(|now| Some((now, history.between(now, seen)?))) {
                None if chose => {}
                None => broken(seed, &log, "the observation moved off its history"),
                Some((_, path)) if path.iter().any(|digest| history.records[digest].dropped) => {
                    broken(seed, &log, "the observation skipped a signed drop")
                }
                Some((now, _))
                    if history.records[&now].dropped && !history.unbroken(now, seen, &own[b]) =>
                {
                    broken(seed, &log, "the observation reached a drop past a gap")
                }
                Some(_) => {}
            }
        }
        // Property 6: a position the observation moves past was answered,
        // or still waits, itself or through a later record on its line.
        if let Some(now) = now.filter(|now| Some(*now) != seen) {
            let mut passed = vec![now];
            passed.extend(history.between(now, seen).unwrap_or_default());
            let migrated = |record: &Hash| history.signed.iter().any(|sig| sig.out == *record);
            let offered = |record: &Hash| answered[b].contains(record) || waiting.contains(record);
            let lost = passed.iter().enumerate().any(|(at, record)| {
                opened[b].contains(record)
                    && !own[b].contains(record)
                    && !passed[..=at].iter().any(offered)
                    && !history.records[record].dropped
                    && !migrated(record)
            });
            if lost {
                broken(
                    seed,
                    &log,
                    "the observation moved past a record never offered",
                );
            }
        }
        reach(
            "a record held back behind a rival",
            act_now == Some(Act::Observe)
                && before.rival().is_some()
                && matches!(
                    done_now,
                    Some(Done::Verdict(Ok(Verdict::New | Verdict::Successor)))
                )
                && after.observed() == before.observed(),
        );
        // Property 4: no deadlock while the Hub is honest.
        if honest && after.intent().is_some() && (index == 19 || rng.below(4) == 0) {
            match drain(&mut world, &dir, history, verified) {
                Ok(answered) => {
                    reach("drain confirms", answered.is_none());
                    reach("drain keeps for a competing record", answered.is_some());
                    reach("choice approved and applied", answered == Some(true));
                    reach("choice declined", answered == Some(false));
                }
                Err(why) => broken(seed, &log, &format!("drain: {why}")),
            }
        }
    }
    reached
}

// TEST-S8-01. A locator names the passage, not the page: captured from a
// page on one layout it restores that passage on another, deep in a book
// of many spine items, with quotes in mixed scripts kept within 82 bytes.
// Negative control: the page number from the first layout shows another
// passage on the second.
#[test]
fn a_locator_restores_the_same_passage_across_layouts() {
    let mut book = Book::generated(300, "text", 1);
    let (small, large) = (Layout(150), Layout(400));
    for spine in [0, 7, 150, 287, 299] {
        for page in 0..book.chapters[spine].1.len().div_ceil(large.0) {
            let shown = large.start(spine, page);
            let locator = book.capture(shown);
            let restored = book.resolve(&Locator::decode(&locator).unwrap());
            assert_eq!(restored, Resolved::Exact(shown));
            assert!(book.quote(shown).len() <= 82);
            assert_eq!(page > 0, !small.shows(small.start(spine, page), shown));
        }
    }
}

// TEST-S8-01 and SPEC-RECORD-1. Restore checks book, spine, text model,
// length and anchor. A drifted chapter recovers its passage by a unique
// quote, a quote the chapter repeats gives only a labelled approximation,
// and another edition or an invalid locator is refused.
#[test]
fn restore_checks_the_locator_then_recovers_or_labels_drift() {
    let book = Book::generated(40, "text", 2);
    let resolve =
        |book: &Book, bytes: &[u8]| book.clone().resolve(&Locator::decode(bytes).unwrap());
    let spot = Spot {
        spine: 30,
        offset: 7,
    };
    let refrain = book.refrain(30, 0);
    let (locator, repeated) = (book.capture(spot), book.capture(refrain));
    assert_eq!(resolve(&book, &locator), Resolved::Exact(spot));
    assert_eq!(resolve(&book, &repeated), Resolved::Exact(refrain));

    let mut drifted = book.clone();
    drifted.drift(30, 0, "a few new words ");
    let moved = |spot: Spot| Spot {
        offset: spot.offset + 16,
        ..spot
    };
    assert_eq!(
        resolve(&drifted, &locator),
        Resolved::Recovered(moved(spot))
    );
    assert!(matches!(
        resolve(&drifted, &repeated),
        Resolved::Approximate(near) if near != moved(refrain)
    ));

    assert_eq!(
        resolve(&Book::generated(40, "part", 2), &locator),
        Resolved::Refused
    );
    let fields = Locator::decode(&locator).unwrap();
    for invalid in [
        Locator {
            offset: fields.length + 1,
            ..fields
        },
        Locator {
            text_model: 2,
            ..fields
        },
        Locator {
            spine: 40,
            ..fields
        },
    ] {
        assert_eq!(book.clone().resolve(&invalid), Resolved::Refused);
    }
}

/// A's record of `book` at `spot` in `text`, observed by B as `verdict`.
fn offer(
    world: &mut World,
    roster: &mut DurableRoster,
    (book, text, spot): (Id, &Book, Spot),
    verdict: Verdict,
    seed: u64,
) -> Hash {
    let digest = world.write(book, &text.capture(spot), seed);
    assert_eq!(world.b(roster, 0).observe(&book), Ok(verdict));
    digest
}

/// What a prompt shows, apart from its token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Shown {
    position: Spot,
    approximate: bool,
    gap: bool,
    choice: bool,
}

fn prompt(roster: &mut DurableRoster, book: Id, text: &Book) -> Option<Shown> {
    let prompt = Reader { roster }.prompt(&book, &mut text.clone()).unwrap();
    prompt.map(|prompt| Shown {
        position: prompt.position,
        approximate: prompt.labels.approximate,
        gap: prompt.labels.gap,
        choice: prompt.labels.choice,
    })
}

/// Answer the prompt the reader sees.
fn answer(roster: &mut DurableRoster, book: Id, approve: bool, text: &Book, progress: &Store) {
    let mut reader = Reader { roster };
    let mut text = text.clone();
    let token = reader.prompt(&book, &mut text).unwrap().unwrap().token;
    let answered = reader.answer(&book, token, approve, &mut text, progress);
    assert_eq!(answered, Ok(true));
}

fn boot(roster: &mut DurableRoster, book: Id, text: &Book, progress: &mut Store) -> Boot {
    Reader { roster }
        .boot(&book, &mut text.clone(), progress)
        .unwrap()
}

fn plain(position: Spot) -> Option<Shown> {
    Some(Shown {
        position,
        approximate: false,
        gap: false,
        choice: false,
    })
}

// TEST-S8-01 and SPEC-REPLAY-2. The offer is journaled with its
// observation before the prompt and the approval before the reboot, so
// both survive a cut, and nothing moves before approval. The reader boot
// applies once: after a cut between the durable commit and the stage
// clearing, the matching apply identity retires the stage with no second
// apply, and the record is never offered again.
#[test]
fn an_accepted_position_applies_once_across_cuts() {
    let book = BOOKS[0];
    let text = Book::generated(300, "text", 3);
    let remote = Spot {
        spine: 287,
        offset: 120,
    };
    let mut world = World::new();
    let (dir, mut roster) = world.reader();
    let mut progress = Store::at(Spot {
        spine: 2,
        offset: 40,
    });
    let local = progress.record;
    let digest = offer(
        &mut world,
        &mut roster,
        (book, &text, remote),
        Verdict::New,
        1,
    );
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(prompt(&mut roster, book, &text), plain(remote));
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Idle);
    assert_eq!(progress.record, local);

    answer(&mut roster, book, true, &text, &progress);
    let staged = fs::read(journal_path(&dir, &book)).unwrap();
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(prompt(&mut roster, book, &text), None);
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Applied);
    let apply = identity(&book, &digest, &text.capture(remote));
    assert_eq!(progress.record, Some((2, remote, Some(apply))));
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Idle);

    // The stage as it stood before that boot, as a cut leaves it.
    fs::write(journal_path(&dir, &book), &staged).unwrap();
    let mut roster = world.reboot(&dir, roster);
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Applied);
    assert_eq!(progress.writes, 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::Repeat));
    assert_eq!(prompt(&mut roster, book, &text), None);
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Idle);
}

// TEST-S8-01 and SPEC-REPLAY-2. Local reading after the approval, or a
// passage that became an approximation, asks the same prompt again, now
// labelled where it approximates. Only the answer to it applies.
#[test]
fn changed_progress_or_a_drifted_passage_asks_again() {
    let book = BOOKS[1];
    let text = Book::generated(120, "text", 4);
    let mut world = World::new();
    let (_dir, mut roster) = world.reader();
    let turned = Spot {
        spine: 5,
        offset: 9,
    };
    let mut progress = Store::at(Spot {
        spine: 4,
        offset: 0,
    });
    let remote = Spot {
        spine: 90,
        offset: 33,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, remote),
        Verdict::New,
        1,
    );
    answer(&mut roster, book, true, &text, &progress);
    progress.read(turned);
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Ask);
    assert_eq!(progress.spot(), Some(turned));
    assert_eq!(prompt(&mut roster, book, &text), plain(remote));
    answer(&mut roster, book, true, &text, &progress);
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Applied);
    assert_eq!(progress.spot(), Some(remote));

    let refrain = text.refrain(100, 0);
    offer(
        &mut world,
        &mut roster,
        (book, &text, refrain),
        Verdict::Successor,
        2,
    );
    answer(&mut roster, book, true, &text, &progress);
    let mut drifted = text.clone();
    drifted.drift(100, 0, "more words ");
    assert_eq!(boot(&mut roster, book, &drifted, &mut progress), Boot::Ask);
    let Some(Shown {
        position,
        approximate: true,
        ..
    }) = prompt(&mut roster, book, &drifted)
    else {
        panic!("the prompt labels the approximation");
    };
    assert_eq!(progress.spot(), Some(remote));
    answer(&mut roster, book, true, &drifted, &progress);
    assert_eq!(
        boot(&mut roster, book, &drifted, &mut progress),
        Boot::Applied
    );
    assert_eq!(progress.spot(), Some(position));
}

// TEST-S8-01 and SPEC-RECORD-1. A passage this book refuses, offered or
// accepted, keeps local progress with no prompt and no error, and the
// record is not offered again.
#[test]
fn a_refused_passage_keeps_local_progress_without_a_word() {
    let book = BOOKS[2];
    let text = Book::generated(60, "text", 5);
    let other = Book::generated(60, "part", 5);
    let mut world = World::new();
    let (_dir, mut roster) = world.reader();
    let mut progress = Store::at(Spot {
        spine: 1,
        offset: 2,
    });
    let local = progress.record;
    let remote = Spot {
        spine: 40,
        offset: 5,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &other, remote),
        Verdict::New,
        1,
    );
    assert_eq!(prompt(&mut roster, book, &text), None);
    assert_eq!(
        world.b(&mut roster, 0).journal(&book).unwrap().offer(),
        None
    );
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::Repeat));
    assert_eq!(prompt(&mut roster, book, &text), None);

    offer(
        &mut world,
        &mut roster,
        (book, &text, remote),
        Verdict::Successor,
        2,
    );
    answer(&mut roster, book, true, &text, &progress);
    assert_eq!(boot(&mut roster, book, &other, &mut progress), Boot::Kept);
    assert_eq!(prompt(&mut roster, book, &text), None);
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Idle);
    assert_eq!(progress.record, local);
}

// TEST-S8-01 and SPEC-REPLAY-2. A failed commit leaves progress as it
// was and an uncertain one is never reported as applied; the next boot
// retries, or retires the stage once the write is seen by its apply
// identity at the passage's position; when the text has moved the passage
// since, the reader is asked again. Tries are bounded and the reason is
// given, so a commit that never confirms stops writing.
#[test]
fn unconfirmed_commits_are_bounded_and_never_applied() {
    let book = BOOKS[3];
    let text = Book::generated(30, "text", 6);
    let mut world = World::new();
    let (_dir, mut roster) = world.reader();
    let mut progress = Store::at(Spot {
        spine: 0,
        offset: 0,
    });
    let local = progress.record;
    let remote = Spot {
        spine: 20,
        offset: 11,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, remote),
        Verdict::New,
        1,
    );
    answer(&mut roster, book, true, &text, &progress);
    progress.faults = [Fault::Fail, Fault::Lost, Fault::Landed].into();
    for reason in [Reason::Failed, Reason::Uncertain] {
        let booted = boot(&mut roster, book, &text, &mut progress);
        assert_eq!(booted, Boot::Unconfirmed(reason));
        assert_eq!(progress.record, local);
    }
    let booted = boot(&mut roster, book, &text, &mut progress);
    assert_eq!(booted, Boot::Unconfirmed(Reason::Uncertain));
    assert_eq!(progress.spot(), Some(remote));
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Applied);
    assert_eq!(progress.writes, 1);

    let next = Spot {
        spine: 21,
        offset: 0,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, next),
        Verdict::Successor,
        2,
    );
    answer(&mut roster, book, true, &text, &progress);
    progress.faults = vec![Fault::Fail; MAX_ATTEMPTS.into()].into();
    for _ in 0..MAX_ATTEMPTS {
        let booted = boot(&mut roster, book, &text, &mut progress);
        assert_eq!(booted, Boot::Unconfirmed(Reason::Failed));
    }
    let booted = boot(&mut roster, book, &text, &mut progress);
    assert_eq!(booted, Boot::Unconfirmed(Reason::Exhausted));
    assert_eq!(progress.spot(), Some(remote));
    assert_eq!(prompt(&mut roster, book, &text), plain(next));
    answer(&mut roster, book, true, &text, &progress);
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Applied);
    assert_eq!(progress.spot(), Some(next));

    let landed = Spot {
        spine: 22,
        offset: 5,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, landed),
        Verdict::Successor,
        3,
    );
    answer(&mut roster, book, true, &text, &progress);
    progress.faults = [Fault::Landed].into();
    let booted = boot(&mut roster, book, &text, &mut progress);
    assert_eq!(booted, Boot::Unconfirmed(Reason::Uncertain));
    assert_eq!(progress.spot(), Some(landed));
    let mut moved = text.clone();
    moved.drift(22, 0, "new words ");
    let shifted = Spot {
        offset: landed.offset + "new words ".len(),
        ..landed
    };
    assert_eq!(boot(&mut roster, book, &moved, &mut progress), Boot::Ask);
    assert_eq!(prompt(&mut roster, book, &moved), plain(shifted));
    answer(&mut roster, book, true, &moved, &progress);
    assert_eq!(
        boot(&mut roster, book, &moved, &mut progress),
        Boot::Applied
    );
    assert_eq!(progress.spot(), Some(shifted));
}

// TEST-S8-01. The attempt is counted durably before the commit, so a
// commit that resets the device is bounded too; text that cannot be read
// now waits, counted the same, and is never a refusal. Negative control:
// once readable, the same stage applies.
#[test]
fn a_reset_or_unreadable_text_counts_against_the_bound() {
    let book = BOOKS[4];
    let mut text = Book::generated(30, "text", 10);
    let mut world = World::new();
    let (dir, mut roster) = world.reader();
    let mut progress = Store::at(Spot {
        spine: 0,
        offset: 0,
    });
    let local = progress.record;
    let remote = Spot {
        spine: 12,
        offset: 6,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, remote),
        Verdict::New,
        1,
    );
    text.unavailable = 1;
    assert_eq!(
        Reader {
            roster: &mut roster
        }
        .prompt(&book, &mut text),
        Ok(None)
    );
    assert!(
        world
            .b(&mut roster, 0)
            .journal(&book)
            .unwrap()
            .offer()
            .is_some()
    );
    answer(&mut roster, book, true, &text, &progress);

    progress.faults = [Fault::Reset].into();
    let cut = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        boot(&mut roster, book, &text, &mut progress)
    }));
    assert!(cut.is_err());
    let mut roster = world.reboot(&dir, roster);
    let attempts = |roster: &mut DurableRoster| {
        let journal = Reader { roster }.journal(&book).unwrap();
        journal.staged().map(|stage| stage.accepted.attempts)
    };
    assert_eq!(attempts(&mut roster), Some(1));

    text.unavailable = 1;
    let booted = Reader {
        roster: &mut roster,
    }
    .boot(&book, &mut text, &mut progress);
    assert_eq!(booted, Ok(Boot::Unconfirmed(Reason::Unavailable)));
    assert_eq!((attempts(&mut roster), progress.record), (Some(2), local));
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Applied);
    assert_eq!(progress.spot(), Some(remote));
}

// SPEC-REPLAY-2. An answer is bound to the prompt it answers: once a newer
// record replaces the offer, or the same one is labelled differently (past
// a gap, or approximate), the old answer changes nothing and the current
// prompt asks. Negative control: the current prompt's answer is taken.
#[test]
fn a_stale_answer_changes_nothing() {
    let book = BOOKS[5];
    let text = Book::generated(120, "text", 11);
    let mut world = World::new();
    let (dir, mut roster) = world.reader();
    let progress = Store::at(Spot {
        spine: 0,
        offset: 0,
    });
    let token = |roster: &mut DurableRoster, text: &Book| {
        let prompt = Reader { roster }.prompt(&book, &mut text.clone());
        prompt.unwrap().unwrap().token
    };
    let stale = |roster: &mut DurableRoster, token, text: &Book| {
        let before = Reader {
            roster: &mut *roster,
        }
        .journal(&book)
        .unwrap();
        let answered = Reader {
            roster: &mut *roster,
        }
        .answer(&book, token, true, &mut text.clone(), &progress);
        assert_eq!(answered, Ok(false));
        assert_eq!(Reader { roster }.journal(&book).unwrap(), before);
    };
    let first = Spot {
        spine: 40,
        offset: 2,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, first),
        Verdict::New,
        1,
    );
    let old = token(&mut roster, &text);
    let refrain = text.refrain(90, 0);
    offer(
        &mut world,
        &mut roster,
        (book, &text, refrain),
        Verdict::Successor,
        2,
    );
    stale(&mut roster, old, &text);
    assert_eq!(prompt(&mut roster, book, &text), plain(refrain));

    // The waiting offer relabelled past a gap, as a path change that puts
    // one before it would: its gap flag sits before the rival and empty
    // stage flags.
    let unlabelled = token(&mut roster, &text);
    let path = journal_path(&dir, &book);
    let mut bytes = fs::read(&path).unwrap();
    let body = bytes.len() - 32;
    assert_eq!(bytes[body - 3..body], [0, 0, 0]);
    bytes[body - 3] = 1;
    let digest = sha256(&bytes[..body]);
    bytes[body..].copy_from_slice(&digest);
    fs::write(&path, bytes).unwrap();
    let gap = Shown {
        gap: true,
        ..plain(refrain).unwrap()
    };
    assert_eq!(prompt(&mut roster, book, &text), Some(gap));
    stale(&mut roster, unlabelled, &text);

    let exact = token(&mut roster, &text);
    let mut drifted = text.clone();
    drifted.drift(90, 0, "new words ");
    stale(&mut roster, exact, &drifted);
    let current = token(&mut roster, &drifted);
    let answered = Reader {
        roster: &mut roster,
    }
    .answer(&book, current, true, &mut drifted, &progress);
    assert_eq!(answered, Ok(true));
    let journal = world.b(&mut roster, 0).journal(&book).unwrap();
    assert!(
        journal
            .staged()
            .is_some_and(|stage| stage.accepted.approximate)
    );
}

// SPEC-REPLAY-2. No upload overwrites a position the reader has not
// settled: while an offer waits for the answer, or accepted work for the
// reader boot, uploads wait with nothing saved or sent. Accepted work and a
// newer offer have their own slots: a newer record arriving meanwhile is
// kept as the offer and asked once the stage settles. Negative control:
// after the boot and the answer, the upload goes.
#[test]
fn a_waiting_stage_holds_uploads_and_keeps_a_newer_record() {
    let book = BOOKS[2];
    let text = Book::generated(40, "text", 12);
    let mut world = World::new();
    let (_dir, mut roster) = world.reader();
    let mut progress = Store::at(Spot {
        spine: 0,
        offset: 0,
    });
    let (first, second) = (
        Spot {
            spine: 10,
            offset: 4,
        },
        Spot {
            spine: 30,
            offset: 2,
        },
    );
    offer(
        &mut world,
        &mut roster,
        (book, &text, first),
        Verdict::New,
        1,
    );
    let mine = text.capture(Spot {
        spine: 1,
        offset: 0,
    });
    let waiting = world.b(&mut roster, 0).journal(&book).unwrap();
    let upload = world.b(&mut roster, 0).upload(&mut fresh(2), &book, &mine);
    assert_eq!(upload, Err(Error::Pending));
    assert_eq!(world.b(&mut roster, 0).journal(&book), Ok(waiting));
    answer(&mut roster, book, true, &text, &progress);
    let upload = world.b(&mut roster, 0).upload(&mut fresh(2), &book, &mine);
    assert_eq!(upload, Err(Error::Pending));
    assert_eq!(
        world.b(&mut roster, 0).journal(&book).unwrap().intent(),
        None
    );
    offer(
        &mut world,
        &mut roster,
        (book, &text, second),
        Verdict::Successor,
        3,
    );
    assert_eq!(prompt(&mut roster, book, &text), None);
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Applied);
    assert_eq!(progress.spot(), Some(first));
    assert_eq!(prompt(&mut roster, book, &text), plain(second));
    answer(&mut roster, book, false, &text, &progress);
    let upload = world.b(&mut roster, 0).upload(&mut fresh(4), &book, &mine);
    assert_eq!(upload, Ok(Some(Settle::Confirmed)));
}

// TEST-S8-01 and SPEC-SCOPE-1. A backward move waits for the same
// approval as any other, a gap is text on the same prompt, and declining
// observes the record so it is not offered again.
#[test]
fn a_backward_move_or_a_gap_waits_for_the_reader() {
    let book = BOOKS[4];
    let text = Book::generated(250, "text", 7);
    let mut world = World::new();
    let (_dir, mut roster) = world.reader();
    let mut progress = Store::at(Spot {
        spine: 200,
        offset: 50,
    });
    let local = progress.record;
    let behind = Spot {
        spine: 3,
        offset: 1,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, behind),
        Verdict::New,
        1,
    );
    assert_eq!(prompt(&mut roster, book, &text), plain(behind));
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Idle);
    answer(&mut roster, book, false, &text, &progress);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::Repeat));
    assert_eq!(prompt(&mut roster, book, &text), None);

    let past = Spot {
        spine: 210,
        offset: 0,
    };
    world.plant(
        book,
        world.seal_at(book, Some((2, [9; 32])), &text.capture(past), 2),
    );
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::Gap));
    let gap = Shown {
        gap: true,
        ..plain(past).unwrap()
    };
    assert_eq!(prompt(&mut roster, book, &text), Some(gap));
    answer(&mut roster, book, false, &text, &progress);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::Repeat));
    assert_eq!(prompt(&mut roster, book, &text), None);
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Idle);
    assert_eq!(progress.record, local);
}

// TEST-S8-01 and SPEC-REPLAY-3 rule 4. Two offline edits reach one
// prompt. Approving moves to the other device's position; declining keeps
// this reader's. Either answer observes the rival and clears it with the
// saved upload in one save, so a later upload of this reader's position
// builds on the rival. An approval that must ask again asks as a plain
// offer, its upload cleared, and the choice prompt's answer is stale there.
#[test]
fn two_offline_edits_reach_one_choice() {
    let [theirs, mine, asked] = [BOOKS[0], BOOKS[1], BOOKS[2]];
    let text = Book::generated(80, "text", 8);
    let start = Spot {
        spine: 10,
        offset: 0,
    };
    let (here, there) = (
        Spot {
            spine: 11,
            offset: 3,
        },
        Spot {
            spine: 60,
            offset: 8,
        },
    );
    let mut world = World::new();
    let (dir, mut roster) = world.reader();
    let mut progress = Store::at(here);
    let mut rivals = Vec::new();
    for (seed, book) in [theirs, mine, asked].into_iter().enumerate() {
        let seed = 10 * seed as u64;
        offer(
            &mut world,
            &mut roster,
            (book, &text, start),
            Verdict::New,
            seed + 1,
        );
        answer(&mut roster, book, false, &text, &progress);
        world.fault(Operation::RecordCas, 4, 0);
        let upload =
            world
                .b(&mut roster, 0)
                .upload(&mut fresh(seed + 2), &book, &text.capture(here));
        assert_eq!(upload, Err(Error::Pending));
        rivals.push(world.write(book, &text.capture(there), seed + 3));
        let reconciled = world
            .b(&mut roster, 0)
            .reconcile(&mut fresh(seed + 4), &book);
        assert_eq!(reconciled, Ok(Some(Settle::Choice)));
        let choice = Shown {
            choice: true,
            ..plain(there).unwrap()
        };
        assert_eq!(prompt(&mut roster, book, &text), Some(choice));
    }

    for (book, approve) in [(theirs, true), (mine, false)] {
        answer(&mut roster, book, approve, &text, &progress);
    }
    let mut own = Store::at(here);
    let token = Reader {
        roster: &mut roster,
    }
    .prompt(&asked, &mut text.clone())
    .unwrap()
    .unwrap()
    .token;
    let answered = Reader {
        roster: &mut roster,
    }
    .answer(&asked, token, true, &mut text.clone(), &own);
    assert_eq!(answered, Ok(true));
    let mut roster = world.reboot(&dir, roster);
    for (book, rival) in [theirs, mine, asked].into_iter().zip(&rivals) {
        let journal = world.b(&mut roster, 0).journal(&book).unwrap();
        let observed = journal.observed().map(|seen| seen.digest);
        assert_eq!(observed, Some(*rival));
        assert_eq!((journal.intent(), journal.rival()), (None, None));
    }
    assert_eq!(
        boot(&mut roster, theirs, &text, &mut progress),
        Boot::Applied
    );
    assert_eq!(progress.spot(), Some(there));
    assert_eq!(boot(&mut roster, mine, &text, &mut progress), Boot::Idle);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(30), &mine, &text.capture(here));
    assert_eq!(upload, Ok(Some(Settle::Confirmed)));
    assert_eq!(world.record(&mine).map(|record| record.revision), Some(3));

    own.read(start);
    assert_eq!(boot(&mut roster, asked, &text, &mut own), Boot::Ask);
    assert_eq!(prompt(&mut roster, asked, &text), plain(there));
    let answered = Reader {
        roster: &mut roster,
    }
    .answer(&asked, token, true, &mut text.clone(), &own);
    assert_eq!(answered, Ok(false));
    answer(&mut roster, asked, true, &text, &own);
    assert_eq!(boot(&mut roster, asked, &text, &mut own), Boot::Applied);
    assert_eq!(own.spot(), Some(there));
}

// SPEC-REPLAY-2 and SPEC-REPLAY-3 rule 4. A rival past a gap carries the
// gap label from its verdict on the one choice prompt. A rival this book's
// text model refuses is declined without a word, at the prompt or in an
// approval: the rival and its upload clear, the observation moves to the
// rival, nothing is staged, and uploads go again. Negative control: the
// same rival on this edition is a labelled choice.
#[test]
fn a_rival_past_a_gap_is_labelled_and_a_refused_one_settles_quietly() {
    let [labelled, prompted, approved, ..] = BOOKS;
    let text = Book::generated(80, "text", 13);
    let other = Book::generated(80, "part", 13);
    let (start, here, there) = (
        Spot {
            spine: 10,
            offset: 0,
        },
        Spot {
            spine: 11,
            offset: 3,
        },
        Spot {
            spine: 60,
            offset: 8,
        },
    );
    let mut world = World::new();
    let (_dir, mut roster) = world.reader();
    let progress = Store::at(here);
    let mut rivals = Vec::new();
    for (seed, book) in [labelled, prompted, approved].into_iter().enumerate() {
        let seed = 10 * seed as u64;
        offer(
            &mut world,
            &mut roster,
            (book, &text, start),
            Verdict::New,
            seed + 1,
        );
        answer(&mut roster, book, false, &text, &progress);
        world.fault(Operation::RecordCas, 4, 0);
        let upload =
            world
                .b(&mut roster, 0)
                .upload(&mut fresh(seed + 2), &book, &text.capture(here));
        assert_eq!(upload, Err(Error::Pending));
        let past = world.seal_at(book, Some((2, [9; 32])), &text.capture(there), seed + 3);
        rivals.push(sha256(&past));
        world.plant(book, past);
        let reconciled = world
            .b(&mut roster, 0)
            .reconcile(&mut fresh(seed + 4), &book);
        assert_eq!(reconciled, Ok(Some(Settle::Choice)));
    }
    let choice = Shown {
        gap: true,
        choice: true,
        ..plain(there).unwrap()
    };
    assert_eq!(prompt(&mut roster, labelled, &text), Some(choice));

    assert_eq!(prompt(&mut roster, prompted, &other), None);
    let token = Reader {
        roster: &mut roster,
    }
    .prompt(&approved, &mut text.clone())
    .unwrap()
    .unwrap()
    .token;
    let answered = Reader {
        roster: &mut roster,
    }
    .answer(&approved, token, true, &mut other.clone(), &progress);
    assert_eq!(answered, Ok(false));
    for (book, rival) in [prompted, approved].into_iter().zip(&rivals[1..]) {
        let journal = world.b(&mut roster, 0).journal(&book).unwrap();
        assert_eq!(journal.observed().map(|seen| seen.digest), Some(*rival));
        assert_eq!((journal.intent(), journal.rival()), (None, None));
        assert_eq!((journal.offer(), journal.staged()), (None, None));
        assert_eq!(prompt(&mut roster, book, &text), None);
    }
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(40), &prompted, &text.capture(here));
    assert_eq!(upload, Ok(Some(Settle::Confirmed)));
}

// TEST-S8-01. A frozen roster never blocks reading: prompt, answer and
// boot each fail with nothing saved and local progress untouched, while
// an offer waits beside a stage. Negative control: a copy taken before the
// freeze applies the stage.
#[test]
fn a_frozen_roster_changes_nothing_in_the_reader() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    let text = Book::generated(40, "text", 4);
    let local = Spot {
        spine: 4,
        offset: 0,
    };
    let mut progress = Store::at(local);
    let first = Spot {
        spine: 10,
        offset: 3,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, first),
        Verdict::New,
        1,
    );
    let mut reader = Reader {
        roster: &mut roster,
    };
    let token = reader
        .prompt(&book, &mut text.clone())
        .unwrap()
        .unwrap()
        .token;
    let answered = reader.answer(&book, token, true, &mut text.clone(), &progress);
    assert_eq!(answered, Ok(true));
    let second = Spot {
        spine: 20,
        offset: 5,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, second),
        Verdict::Successor,
        2,
    );
    let (_copy, mut control) = copy_reader(&world, &dir);
    let saved = fs::read(journal_path(&dir, &book)).unwrap();

    let mut fork = World::new();
    fork.add(X, 9);
    world.net.preload(&world.genesis, fork.chain.clone(), false);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Err(Error::Frozen));
    let mut reader = Reader {
        roster: &mut roster,
    };
    let prompt = reader.prompt(&book, &mut text.clone());
    assert!(matches!(prompt, Err(Error::Frozen)));
    let answered = reader.answer(&book, token, true, &mut text.clone(), &progress);
    assert_eq!(answered, Err(Error::Frozen));
    let booted = reader.boot(&book, &mut text.clone(), &mut progress);
    assert_eq!(booted, Err(Error::Frozen));
    assert_eq!((progress.spot(), progress.writes), (Some(local), 0));
    assert_eq!(fs::read(journal_path(&dir, &book)).unwrap(), saved);

    let booted = boot(&mut control, book, &text, &mut progress);
    assert_eq!((booted, progress.spot()), (Boot::Applied, Some(first)));
}

// TEST-S8-01. A reader save whose directory sync fails is unconfirmed, not
// unsaved: a reopen finds it landed, and nothing applies twice. The silent
// decline of a refused passage and the answer land whole; a failed attempt
// save tries no commit, so the boot after the reopen applies once; a
// failed retire save after the commit leaves the position applied once.
#[cfg(feature = "test-faults")]
#[test]
fn a_failed_reader_save_never_applies_twice() {
    use newt_hub_protocol::roster::durable::faults;

    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    let text = Book::generated(40, "text", 4);
    let mut progress = Store::at(Spot {
        spine: 4,
        offset: 0,
    });
    let first = Spot {
        spine: 10,
        offset: 3,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, first),
        Verdict::New,
        1,
    );
    faults::fail_next_directory_sync();
    let other = &mut Book::generated(40, "part", 4);
    let declined = Reader {
        roster: &mut roster,
    }
    .prompt(&book, other);
    assert!(matches!(declined, Err(Error::Store)));
    roster = world.reboot(&dir, roster);
    assert_eq!(prompt(&mut roster, book, &text), None);

    let second = Spot {
        spine: 20,
        offset: 5,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, second),
        Verdict::Successor,
        2,
    );
    let mut reader = Reader {
        roster: &mut roster,
    };
    let token = reader
        .prompt(&book, &mut text.clone())
        .unwrap()
        .unwrap()
        .token;
    faults::fail_next_directory_sync();
    let answered = reader.answer(&book, token, true, &mut text.clone(), &progress);
    assert_eq!(answered, Err(Error::Store));
    roster = world.reboot(&dir, roster);

    faults::fail_next_directory_sync();
    let booted = Reader {
        roster: &mut roster,
    }
    .boot(&book, &mut text.clone(), &mut progress);
    assert_eq!((booted, progress.writes), (Err(Error::Store), 0));
    roster = world.reboot(&dir, roster);
    let booted = boot(&mut roster, book, &text, &mut progress);
    assert_eq!(booted, Boot::Applied);
    assert_eq!((progress.spot(), progress.writes), (Some(second), 1));

    let third = Spot {
        spine: 30,
        offset: 7,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, third),
        Verdict::Successor,
        3,
    );
    answer(&mut roster, book, true, &text, &progress);
    progress.on_commit = Some(faults::fail_next_directory_sync);
    let booted = Reader {
        roster: &mut roster,
    }
    .boot(&book, &mut text.clone(), &mut progress);
    assert_eq!(booted, Err(Error::Store));
    assert_eq!((progress.spot(), progress.writes), (Some(third), 2));
    roster = world.reboot(&dir, roster);
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Idle);
    assert_eq!(progress.writes, 2);
}

// TEST-S8-01. Local progress that moves away and back has changed: the
// reader read elsewhere after approving, so the boot asks again instead of
// jumping. Negative control: untouched progress applies.
#[test]
fn progress_that_moves_away_and_back_asks_again() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    let text = Book::generated(40, "text", 4);
    let local = Spot {
        spine: 4,
        offset: 0,
    };
    let mut progress = Store::at(local);
    let remote = Spot {
        spine: 30,
        offset: 7,
    };
    offer(
        &mut world,
        &mut roster,
        (book, &text, remote),
        Verdict::New,
        1,
    );
    answer(&mut roster, book, true, &text, &progress);
    let (_copy, mut control) = copy_reader(&world, &dir);
    let mut untouched = progress.clone();
    progress.read(Spot {
        spine: 5,
        offset: 0,
    });
    progress.read(local);
    assert_ne!(progress.identity(), untouched.identity());
    assert_eq!(boot(&mut roster, book, &text, &mut progress), Boot::Ask);
    assert_eq!(progress.spot(), Some(local));
    let booted = boot(&mut control, book, &text, &mut untouched);
    assert_eq!((booted, untouched.spot()), (Boot::Applied, Some(remote)));
}
