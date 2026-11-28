#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

#[allow(dead_code)]
mod support;

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::PathBuf,
};

use support::hub::*;

use newt_hub_protocol::{
    crypto::{open_record, sha256},
    hub::{
        Hash, Id, Operation,
        client::{self, Binding, Client, Error, Outcome, Position},
        storage::{Record, Storage, Transaction},
        sync::{Intent, Journal, Session},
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
        let a = net.device(collection, A, 2);
        let b = net.device(collection, B, 4);
        Self {
            net,
            genesis,
            chain: vec![add],
            devices,
            commitments,
            keys: vec![[2; 32]],
            a,
            b,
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

    /// A fresh Hub holding the current chain and exactly `records`: the
    /// cutover's new live set, or a Hub that withholds a record.
    fn republish(&mut self, records: Vec<(Id, Record)>) {
        let mut net = Net::new(ORIGIN);
        let collection = net.preload(&self.genesis, self.chain.clone(), false);
        for (book, record) in records {
            net.store(|tx| tx.save_record(collection, book, record));
        }
        self.a = net.device(collection, A, 2);
        self.b = net.device(collection, B, 4);
        self.net = net;
    }

    fn withhold(&mut self, book: &Id, books: &[Id]) {
        let records = books
            .iter()
            .filter(|other| *other != book)
            .filter_map(|other| Some((*other, self.record(other)?)))
            .collect();
        self.republish(records);
    }

    /// The Hub's live record, counting a staged change.
    fn record(&self, book: &Id) -> Option<Record> {
        let collection = self.collection();
        match &self.net.staged {
            Some(staged) => staged
                .clone()
                .transaction(|tx| tx.record(&collection, book))
                .unwrap(),
            None => self.net.store(|tx| tx.record(&collection, book)),
        }
    }

    /// Make `change` on the Hub land right after B's next roster read: B's
    /// catch-up sees the Hub before it, and every later request after it.
    fn after_next_catch_up(&mut self, change: impl FnOnce(&mut Self)) {
        let before = self.net.store.0.borrow().clone();
        change(self);
        let after = std::mem::replace(&mut *self.net.store.0.borrow_mut(), before);
        self.net.staged = Some(after);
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
        self.net
            .requests
            .iter()
            .filter_map(|request| {
                let envelope = request.strip_prefix(&[0x82])?.get(1..)?;
                codec().decode(Form::Envelope, envelope).ok()?;
                Some(envelope.to_vec())
            })
            .collect()
    }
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

// TEST-S6-02 and TEST-S6-04. A competing edit, before or after a rotation,
// and a signed drop of the base go to reader choice; nothing is sent. A
// withheld record or an unreachable chain leaves the intent unconfirmed.
#[test]
fn competing_records_and_missing_evidence_keep_the_intent() {
    let [same, edited, dropped, withheld, ..] = BOOKS;
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    for (seed, book) in [same, edited, dropped, withheld].into_iter().enumerate() {
        world.write(book, &locator(0), seed as u64);
        assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
        world.fault(Operation::RecordCas, 4, 0);
        let upload = world
            .b(&mut roster, 0)
            .upload(&mut fresh(10), &book, &locator(1));
        assert_eq!(upload, Err(Error::Pending));
    }
    let journals = BOOKS.map(|book| world.b(&mut roster, 0).journal(&book).unwrap());
    world.write(same, &locator(1), 20);
    world.write(edited, &locator(1), 21);
    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 0).reconcile(&mut fresh(1), &same),
        Ok(Some(Settle::Choice))
    );
    assert_eq!(world.sent().len(), sent);

    world.remove(C, &BOOKS, &[dropped]);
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
        Ok(Some(Settle::Choice))
    );
    assert_eq!(
        reconcile(&mut world, &mut roster, withheld),
        Ok(Some(Settle::Unconfirmed))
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
    for (book, journal) in BOOKS.iter().zip(&journals) {
        assert_eq!(&world.b(&mut roster, 1).journal(book).unwrap(), journal);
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
// migrated by the rotation or a signed drop goes to reader choice. An
// unreachable chain leaves the intent unconfirmed.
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
        Ok(Some(Settle::Choice))
    );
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
// reconcile has nothing to settle. Confirmation never replaces another
// rev 2 that a Hub showed B for the same book.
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
        Ok(Some(Settle::Confirmed))
    );
    let seen = world.b(&mut roster, 1).journal(&forked).unwrap();
    assert_eq!(seen.intent(), None);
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

// SPEC-REPLAY-1 before SPEC-REPLAY-3. B observed A's creation while its own
// first upload was unsent; a Hub that then reports absence in the same epoch
// has rolled back, and gets no write. A book B never observed retries the
// exact bytes on the same Hub.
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
        Ok(Some(Settle::Unconfirmed))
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
// withheld replacement is no absence: observe stops, upload asks for an
// observation, and a saved first upload under a signed competing creation
// goes to reader choice with nothing sent. A book no manifest lists still
// uploads at the first revision.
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
    let journal = world.b(&mut roster, 0).journal(&saved_first).unwrap();
    world.write(saved_first, &locator(0), 7);
    world.write(dropped, &locator(0), 1);
    world.write(migrated, &locator(0), 2);
    world.remove(C, &BOOKS, &[dropped]);
    let drop = world.record(&dropped).unwrap();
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
        Ok(Some(Settle::Choice))
    );
    assert_eq!(world.sent().len(), sent);
    assert_eq!(
        world.b(&mut roster, 1).journal(&saved_first).unwrap(),
        journal
    );
    let upload = world
        .b(&mut roster, 1)
        .upload(&mut fresh(6), &unlisted, &locator(1));
    assert_eq!(upload, Ok(Some(Settle::Confirmed)));
    assert_eq!(world.record(&unlisted).unwrap().revision, 1);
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

// Confirmation only clears the intent. B's first upload was accepted with
// its reply lost, then a Hub showed B a competing rev 1. A rotation
// migrates B's upload, which confirms, but the conflicting observation
// stays, so the conflict is still reported and nothing is written.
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

    assert_eq!(
        world.b(&mut roster, 1).reconcile(&mut fresh(3), &book),
        Ok(Some(Settle::Confirmed))
    );
    let journal = world.b(&mut roster, 1).journal(&book).unwrap();
    assert_eq!(journal.intent(), None);
    assert_eq!(
        observed(&mut world, &mut roster),
        Some((1, sha256(&competing)))
    );
    assert_eq!(
        world.b(&mut roster, 1).observe(&book),
        Ok(Verdict::Conflict)
    );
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
// over rev 1, then observed A's rev 2. A Hub presents rev 1 for rotation and
// three migrations carry it to rev 4. The first entry already conflicts
// with rev 2, so nothing is written, though the endpoints alone would
// allow a reseal.
#[test]
fn a_conflicting_first_edge_stops_a_reseal() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    let first = world.record(&book).unwrap();
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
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
        Ok(Some(Settle::Unconfirmed))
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
// of B's base already makes it the reader's choice.
#[test]
fn a_signed_drop_of_the_base_needs_no_live_record() {
    let book = BOOKS[0];
    let mut world = World::new();
    world.add(C, 7);
    let (_dir, mut roster) = world.reader();
    world.write(book, &locator(0), 1);
    assert_eq!(world.b(&mut roster, 0).observe(&book), Ok(Verdict::New));
    world.fault(Operation::RecordCas, 4, 0);
    let upload = world
        .b(&mut roster, 0)
        .upload(&mut fresh(2), &book, &locator(1));
    assert_eq!(upload, Err(Error::Pending));
    world.remove(C, &BOOKS, &[book]);
    world.add(C, 7);
    world.write(book, &locator(0), 3);
    world.remove(C, &BOOKS, &[]);
    world.withhold(&book, &BOOKS);
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));

    let sent = world.sent().len();
    assert_eq!(
        world.b(&mut roster, 2).reconcile(&mut fresh(4), &book),
        Ok(Some(Settle::Choice))
    );
    assert_eq!(world.sent().len(), sent);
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
// drop. With every roster read failing, the adopted drop still makes it
// the reader's choice, as when the Hub serves it. Without a signed entry
// the same failure leaves the intent unconfirmed.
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
    assert_eq!(world.b(&mut roster, 0).catch_up(), Ok(()));
    let sent = world.sent().len();
    let reconcile = |world: &mut World, roster: &mut DurableRoster, book| {
        world.b(roster, 1).reconcile(&mut fresh(3), &book)
    };
    world.fault(Operation::RosterRead, 4, 0);
    assert_eq!(
        reconcile(&mut world, &mut roster, book),
        Ok(Some(Settle::Choice))
    );
    world.fault(Operation::RosterRead, 4, 0);
    assert_eq!(
        reconcile(&mut world, &mut roster, unlisted),
        Err(Error::Pending)
    );
    world.fault(Operation::RosterRead, 0, 0);
    assert_eq!(
        reconcile(&mut world, &mut roster, book),
        Ok(Some(Settle::Choice))
    );
    assert_eq!(world.sent().len(), sent);
    for book in [book, unlisted] {
        let journal = world.b(&mut roster, 1).journal(&book).unwrap();
        assert!(journal.intent().is_some());
    }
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
    let copy = Scratch::new();
    for entry in fs::read_dir(&dir.0).unwrap() {
        let path = entry.unwrap().path();
        fs::copy(&path, copy.0.join(path.file_name().unwrap())).unwrap();
    }
    let roster = DurableRoster::open(&copy.0, &world.collection()).unwrap();
    (copy, roster)
}

/// The Hub serves only B's pinned chain until B's catch-up, then the whole
/// chain, as when the roster moves between B's catch-up and record read.
fn advance_after_catch_up(world: &mut World, pinned: usize) {
    world
        .net
        .preload(&world.genesis, world.chain[..pinned].to_vec(), false);
    world.after_next_catch_up(|world| {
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
    world.after_next_catch_up(|world| {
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

/// One record of the book's true history: revision, base, the roster
/// state it is bound to (its writer, or the rotation that adopted it), and
/// whether it is a signed drop.
#[derive(Clone, Copy, Debug)]
struct Rec {
    revision: u32,
    base: Option<Hash>,
    binding: Checkpoint,
    dropped: bool,
}

/// A rotation's manifest entry for the book, as the test made it.
#[derive(Clone, Copy, Debug)]
struct Sig {
    epoch: u64,
    revision: u32,
    source: Hash,
    out: Hash,
    dropped: bool,
}

/// Where the signed entries lead from a record.
#[derive(Clone, Copy, Debug)]
struct Trail {
    origin: u32,
    revision: u32,
    digest: Hash,
    epoch: u64,
    edges: usize,
    gap: bool,
    stop: Option<Verdict>,
}

/// What B's read of the Hub shows, before any judgement.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Shown {
    Record(Hash),
    Absent,
    Withheld,
    /// Roster reads fail, or end before B's pin.
    Failed(Error),
}

/// An observation: revision, digest and binding.
type Obs = (u32, Hash, Checkpoint);

/// The book's true history: every record, envelopes for rollbacks, the
/// signed entries in chain order, every record the Hub committed, and every
/// record a read showed B. B adopts every rotation before its record read,
/// so the reference judges against all of them.
#[derive(Default)]
struct History {
    records: HashMap<Hash, Rec>,
    envelopes: Vec<(u64, Vec<u8>)>,
    signed: Vec<Sig>,
    committed: HashSet<Hash>,
    verified: HashSet<Hash>,
}

impl History {
    /// Record a stored or sent envelope when it is first seen, written by
    /// `binding`.
    fn learn(&mut self, envelope: &[u8], binding: Checkpoint) -> (Hash, Rec) {
        let header = codec().decode(Form::Envelope, envelope).unwrap();
        let header = nested(&header, 0, Form::RecordHeader);
        let rec = Rec {
            revision: header.field(4).unwrap().uint().unwrap() as u32,
            base: header
                .field(6)
                .unwrap()
                .bytes()
                .ok()
                .map(|digest| digest.try_into().unwrap()),
            binding,
            dropped: false,
        };
        let digest = sha256(envelope);
        let rec = *self.records.entry(digest).or_insert_with(|| {
            self.envelopes.push((binding.epoch, envelope.to_vec()));
            rec
        });
        (digest, rec)
    }

    /// Remember what a read showed B.
    fn shown(&mut self, view: Shown) {
        if let Shown::Record(digest) = view {
            self.verified.insert(digest);
        }
    }

    /// Whether any read showed B the upload itself, and whether any showed
    /// a live record naming it as predecessor.
    fn accepted(&self, digest: Hash) -> (bool, bool) {
        let successor = self.verified.iter().any(|record| {
            let rec = self.records.get(record);
            rec.is_some_and(|rec| !rec.dropped && rec.base == Some(digest))
        });
        (self.verified.contains(&digest), successor)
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

    /// From the true history, not the rules: an automatic send's base is
    /// the observation while no rotation listed it, its migrated copy, or
    /// none while nothing was observed or signed.
    fn authorizes(&self, base: Option<Hash>, seen: Option<Hash>) -> bool {
        let Some(mut base) = base else {
            return seen.is_none() && self.signed.is_empty();
        };
        if Some(base) == seen {
            return !self.signed.iter().any(|sig| sig.source == base);
        }
        while let Some(sig) = self
            .signed
            .iter()
            .find(|sig| sig.out == base && !sig.dropped)
        {
            if Some(sig.source) == seen {
                return true;
            }
            base = sig.source;
        }
        false
    }

    /// The signed entries after epoch `after`, followed one by one from
    /// (`revision`, `digest`).
    fn trail(&self, (revision, digest): (u32, Hash), after: u64) -> Trail {
        let mut trail = Trail {
            origin: revision,
            revision,
            digest,
            epoch: after,
            edges: 0,
            gap: false,
            stop: None,
        };
        for sig in self.signed.iter().filter(|sig| sig.epoch > after) {
            if (sig.revision, sig.source) != (trail.revision, trail.digest) {
                if sig.revision <= trail.revision {
                    trail.stop = Some(Verdict::Conflict);
                    break;
                }
                trail.gap = true;
            }
            trail.edges += usize::from(!trail.gap);
            (trail.revision, trail.digest, trail.epoch) = (sig.revision + 1, sig.out, sig.epoch);
            if sig.dropped {
                trail.stop = Some(Verdict::Dropped);
                break;
            }
        }
        trail
    }

    /// What B's read shows: nothing if catching up failed, else the Hub's
    /// record, or what the signed entries make of its absence.
    fn view(&self, hub: Option<Hash>, seen: Option<Obs>, failed: Option<Error>) -> Shown {
        match (hub, failed, self.signed.last()) {
            (_, Some(error), _) => Shown::Failed(error),
            (Some(digest), ..) => Shown::Record(digest),
            (None, None, None) => Shown::Absent,
            (None, None, Some(sig)) if seen.is_some_and(|seen| seen.0 > sig.revision + 1) => {
                Shown::Absent
            }
            (None, None, Some(sig)) if sig.dropped => Shown::Record(sig.out),
            (None, None, Some(_)) => Shown::Withheld,
        }
    }

    /// SPEC-REPLAY-1 the plain way, up to epoch `until`: the first stop on
    /// the signed path from the observation, or from the first entry for a
    /// first read; then the record against that path. Returns the verdict
    /// and the observation it moves to.
    fn judge(
        &self,
        seen: Option<Obs>,
        view: Shown,
        until: u64,
    ) -> (Result<Verdict, Error>, Option<Obs>) {
        use Verdict::*;
        let signed = History {
            signed: self
                .signed
                .iter()
                .filter(|sig| sig.epoch <= until)
                .copied()
                .collect(),
            ..History::default()
        };
        let start = match seen {
            Some((revision, digest, binding)) => Some(((revision, digest), binding.epoch)),
            None => signed
                .signed
                .first()
                .map(|sig| ((sig.revision, sig.source), sig.epoch - 1)),
        };
        let trail = start.map(|(from, after)| signed.trail(from, after));
        if let Some(trail) = trail
            && let Some(stop) = trail.stop
        {
            let next = (stop == Dropped && !trail.gap).then(|| {
                let drop = self.records[&trail.digest];
                (trail.revision, trail.digest, drop.binding)
            });
            return (Ok(stop), next);
        }
        let live = match view {
            Shown::Failed(error) => return (Err(error), None),
            Shown::Withheld => return (Ok(Absent), None),
            Shown::Absent => None,
            Shown::Record(digest) => Some((digest, self.records[&digest])),
        };
        let verdict = match (trail, live) {
            (None, None) => Nothing,
            (None, Some(_)) => New,
            (Some(_), None) => Absent,
            (Some(trail), Some((digest, rec))) => {
                let verdict = if digest == trail.digest {
                    if trail.gap {
                        Gap
                    } else if trail.edges == 0 {
                        Repeat
                    } else {
                        Migrated
                    }
                } else if rec.revision == trail.revision || rec.revision == trail.origin {
                    Conflict
                } else if rec.revision < trail.revision {
                    Regression
                } else if rec.revision > trail.revision + 1 {
                    Gap
                } else if rec.base == Some(trail.digest) {
                    if trail.gap { Gap } else { Successor }
                } else {
                    Conflict
                };
                match verdict {
                    Repeat | Successor | Migrated | Gap if seen.is_none() => New,
                    verdict => verdict,
                }
            }
        };
        let verdict = match (verdict, live) {
            (New | Successor | Migrated, Some((_, rec))) if rec.dropped => Dropped,
            (verdict, _) => verdict,
        };
        let observes = matches!(verdict, New | Successor | Migrated | Dropped);
        let next = live
            .filter(|_| observes)
            .map(|(digest, rec)| (rec.revision, digest, rec.binding));
        (Ok(verdict), next)
    }

    /// SPEC-REPLAY-3 rules 1 to 4 read straight from the spec, for the
    /// saved upload `up` with B's head in `epoch`, over what B holds: this
    /// read, every earlier one, its observation and the signed entries
    /// since `up` was written. Rule 1 asks only whether the evidence exists,
    /// never when or how it came.
    fn settle(
        &self,
        (digest, up): (Hash, Rec),
        seen: Option<Obs>,
        view: Shown,
        epoch: u64,
    ) -> Settle {
        use Settle::*;
        let since: Vec<&Sig> = self
            .signed
            .iter()
            .filter(|sig| sig.epoch > up.binding.epoch)
            .collect();
        // The records those entries lead to from `from`, and whether the
        // last one is a drop.
        let follow = |from: Hash| {
            let mut reached = vec![from];
            let mut dropped = false;
            while !dropped
                && let Some(sig) = since.iter().find(|sig| Some(&sig.source) == reached.last())
            {
                reached.push(sig.out);
                dropped = sig.dropped;
            }
            (reached, dropped)
        };
        // Rule 1: B saw the exact envelope, live or observed, or a live
        // record over it, or an entry carried it on.
        let (ours, lost) = follow(digest);
        if ours.len() > 1 && lost {
            return ConfirmedLost;
        }
        let (exact, successor) = self.accepted(digest);
        if ours.len() > 1 || exact || successor || seen.is_some_and(|seen| seen.1 == digest) {
            return Confirmed;
        }
        // SPEC-REPLAY-1 stops automatic action.
        let contradicted = seen.is_some_and(|(revision, digest, binding)| match view {
            Shown::Withheld | Shown::Failed(_) => {
                self.trail((revision, digest), binding.epoch).stop == Some(Verdict::Conflict)
            }
            view => matches!(
                self.judge(seen, view, epoch).0,
                Ok(Verdict::Conflict | Verdict::Regression | Verdict::Absent)
            ),
        });
        if contradicted {
            return Unconfirmed;
        }
        // Rule 4: B holds a record that is neither the upload nor the base
        // or where the entries carried it, or the base was dropped.
        let (from_base, base_dropped) = up.base.map(follow).unwrap_or_default();
        let live = match view {
            Shown::Record(record) => Some(record),
            _ => None,
        };
        let mut held = since
            .iter()
            .map(|sig| sig.source)
            .chain(seen.map(|seen| seen.1))
            .chain(live);
        if base_dropped || held.any(|record| !from_base.contains(&record)) {
            return Choice;
        }
        // Rules 2 and 3: the base still stands, or after a rotation only
        // migrated; for a first revision, verified absence.
        let rotated = epoch > up.binding.epoch;
        match (up.base, view) {
            (None, Shown::Absent) if rotated => Reseal {
                revision: 1,
                predecessor: None,
            },
            (None, Shown::Absent) => RetryExact,
            (Some(base), Shown::Record(live)) if !rotated && live == base => RetryExact,
            (Some(_), Shown::Record(live))
                if rotated && from_base.len() > 1 && from_base.last() == Some(&live) =>
            {
                Reseal {
                    revision: self.records[&live].revision + 1,
                    predecessor: Some(live),
                }
            }
            _ => Unconfirmed,
        }
    }

    /// The observation after a confirmation: the upload judged as a record
    /// at its own writer state.
    fn confirmed(&self, seen: Option<Obs>, (digest, up): (Hash, Rec)) -> Option<Obs> {
        self.judge(seen, Shown::Record(digest), up.binding.epoch)
            .1
            .or(seen)
    }
}

/// A saved upload as the history learned it when it was sealed.
fn upload_of(history: &History, intent: &Intent) -> (Hash, Rec) {
    let digest = sha256(&intent.envelope);
    (digest, history.records[&digest])
}

fn broken(seed: u64, log: &[String], why: &str) -> ! {
    panic!("seed {seed}: {why}\nsteps: {log:#?}")
}

/// One B step that settles an upload, as the reference sees it.
struct Step<'a> {
    seed: u64,
    log: &'a [String],
    seen: Option<Obs>,
    view: Shown,
    /// B's verified head.
    head: Checkpoint,
    failed: Option<Error>,
    faulted: bool,
    sends: &'a [Vec<u8>],
}

/// What a step's journal should hold: the observation and the intent.
type Expected = (Option<Obs>, Option<Intent>);

/// The reference for reconcile: the first settle on the Hub B read and,
/// after one send of the exact or resealed bytes, a second on the Hub that
/// send left. A failed send keeps the intent.
fn settled(
    history: &mut History,
    world: &World,
    up: (Hash, Rec),
    intent: Intent,
    step: &Step<'_>,
    reached: &mut Reached,
) -> (Result<Option<Settle>, Error>, Expected) {
    // A failed read is reported unless the signed evidence decides.
    let epoch = step.head.epoch;
    history.shown(step.view);
    let first = history.settle(up, step.seen, step.view, epoch);
    reached.predecessor += usize::from(history.accepted(up.0) == (false, true));
    reached.signed_choice +=
        usize::from(first == Settle::Choice && matches!(step.view, Shown::Failed(_)));
    if let (Settle::Unconfirmed, Some(error)) = (first, step.failed)
        && error != Error::Behind
    {
        return (Err(error), (step.seen, Some(intent)));
    }
    let resend = match first {
        Settle::Confirmed | Settle::ConfirmedLost => {
            return (Ok(Some(first)), (history.confirmed(step.seen, up), None));
        }
        Settle::RetryExact => intent.envelope.clone(),
        Settle::Reseal { .. } => {
            reached.reseal += 1;
            step.sends.last().cloned().unwrap_or_default()
        }
        _ => return (Ok(Some(first)), (step.seen, Some(intent))),
    };
    if resend.is_empty() || step.sends.iter().any(|sent| *sent != resend) {
        broken(
            step.seed,
            step.log,
            &format!("{first:?} sent {} other requests", step.sends.len()),
        );
    }
    let up = history.learn(&resend, step.head);
    if let Settle::Reseal {
        revision,
        predecessor,
    } = first
        && (up.1.revision, up.1.base, up.1.binding) != (revision, predecessor, step.head)
    {
        broken(step.seed, step.log, "a reseal over another base");
    }
    let intent = Intent {
        envelope: resend,
        ..intent
    };
    if step.faulted {
        return (Err(Error::Pending), (step.seen, Some(intent)));
    }
    let hub = world.record(&BOOKS[0]);
    if let Some(record) = &hub
        && record.envelope[0] != 0x82
    {
        history.learn(&record.envelope, step.head);
    }
    let read = history.view(hub.map(|record| record.digest), step.seen, None);
    history.shown(read);
    match history.settle(up, step.seen, read, epoch) {
        second @ (Settle::Confirmed | Settle::ConfirmedLost) => {
            (Ok(Some(second)), (history.confirmed(step.seen, up), None))
        }
        Settle::RetryExact | Settle::Reseal { .. } => {
            (Ok(Some(Settle::Unconfirmed)), (step.seen, Some(intent)))
        }
        second => (Ok(Some(second)), (step.seen, Some(intent))),
    }
}

/// How often the rare cases came up: a reseal, a B step against a Hub
/// behind its pin, a withheld replacement, a reader with no observation
/// facing two first revisions, an observation that confirms a saved upload,
/// reader choice from durable evidence alone, a roster advance between
/// B's catch-up and record read, and a confirmation shown only by a record
/// over the upload.
#[derive(Clone, Copy, Debug, Default)]
struct Reached {
    reseal: usize,
    behind: usize,
    withheld: usize,
    two_roots: usize,
    observe_confirms: usize,
    signed_choice: usize,
    advanced: usize,
    predecessor: usize,
}

// A model check of SPEC-REPLAY-1 and 3. Seeded scenarios mix A's writes,
// B's observations, uploads and reconciles with failed or lost requests,
// up to three rotations that migrate or drop the book, roster advances and
// A's edits landing between B's catch-up and record read, withheld reads,
// a Hub behind B's pin or failing roster reads, a Hub that loses the record
// or rolls back, B forgetting the book, and two first revisions before B
// reads. After each step: (1) every verdict, settle result and observation
// equals a plain reference that judges the test's own history, never the
// roster or the manifests; (2) from the true history, every send is over
// the observation or its migrated copy, and the observation only moves to
// a descendant without skipping a drop. Each rare case must come up.
#[test]
fn generated_scenarios_keep_the_replay_rules() {
    const SEEDS: u64 = 192;
    let reached = std::thread::scope(|scope| {
        let runs: Vec<_> = (1..=SEEDS)
            .map(|seed| scope.spawn(move || scenario(seed)))
            .collect();
        runs.into_iter()
            .map(|run| run.join().unwrap())
            .fold(Reached::default(), |sum, run| Reached {
                reseal: sum.reseal + run.reseal,
                behind: sum.behind + run.behind,
                withheld: sum.withheld + run.withheld,
                two_roots: sum.two_roots + run.two_roots,
                observe_confirms: sum.observe_confirms + run.observe_confirms,
                signed_choice: sum.signed_choice + run.signed_choice,
                advanced: sum.advanced + run.advanced,
                predecessor: sum.predecessor + run.predecessor,
            })
    });
    let Reached {
        reseal,
        behind,
        withheld,
        two_roots,
        observe_confirms,
        signed_choice,
        advanced,
        predecessor,
    } = reached;
    assert!(
        [
            reseal,
            behind,
            withheld,
            two_roots,
            observe_confirms,
            signed_choice,
            advanced,
            predecessor
        ]
        .iter()
        .all(|&count| count > 0),
        "{reached:?}"
    );
}

/// Runs one seed; returns which rare cases it reached.
fn scenario(seed: u64) -> Reached {
    let book = BOOKS[0];
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let mut world = World::new();
    world.add(C, 7);
    let (dir, mut roster) = world.reader();
    let mut history = History::default();
    let mut log = Vec::new();
    let mut rotations = 0;
    let mut reached = Reached::default();
    // Scripted openings: a first record B observes, one it does not, two
    // first revisions, an upload that fails until a rotation migrates its
    // base, or an accepted upload with its reply lost that A then edits
    // over, before or after B observes it. Past the random picks: 16 B
    // observes, 17 B uploads and every send fails, 18 a rotation keeps the
    // book, 19 B reconciles, 21 B uploads and every reply is lost.
    let opening: &[u64] = match rng.below(6) {
        0 => &[0, 16],
        1 => &[0],
        2 => &[0, 15, 0],
        3 => &[0, 16, 17, 18, 19],
        4 => &[0, 16, 21, 0, 19],
        _ => &[0, 16, 21, 16, 0, 16, 19],
    };
    let mut adopted = 0;
    let mut advances = 0;
    for index in 0..16 {
        // B adopts each new successor before it steps.
        if adopted != world.chain.len() {
            if let Err(error) = world.b(&mut roster, 0).catch_up() {
                broken(seed, &log, &format!("catch-up: {error:?}"));
            }
            adopted = world.chain.len();
        }
        let mut head = world.head().checkpoint();
        let epoch = head.epoch;
        let journal = |world: &mut World, roster: &mut DurableRoster| {
            world.b(roster, epoch).journal(&book).unwrap()
        };
        let before = journal(&mut world, &mut roster);
        let seen = before
            .observed()
            .map(|seen| (seen.revision, seen.digest, seen.binding));
        let entropy = &mut fresh(rng.below(1 << 32));
        let scripted = opening.get(index).copied();
        let pick = scripted.unwrap_or_else(|| match rng.below(16) {
            0..=2 => 0,
            3..=8 => 2,
            9 => 20,
            10..=12 => 11,
            13 => 14,
            _ => 15,
        });
        let restore = world.record(&book);
        let held = scripted.is_none() && rng.below(4) == 0 && restore.is_some();
        let failed = match scripted.map_or(rng.below(12), |_| 12) {
            0 | 1 => Some(Error::Behind),
            2 => Some(Error::Pending),
            _ => None,
        };
        let mut sends = Vec::new();
        let step = match pick {
            0..=1 => {
                world.write(book, &locator(rng.below(2) as usize), rng.below(1 << 32));
                "A writes".to_string()
            }
            pick @ (2..=10 | 16 | 17 | 19 | 21) => {
                // Observe, upload, or settle a saved upload most of the time.
                let choice = match (pick, before.intent(), rng.below(20)) {
                    (16, ..) | (2..=10, None, 0..=10) | (2..=10, Some(_), 10..=16) => 0,
                    (19, ..) | (2..=10, Some(_), 0..=9) => 2,
                    _ => 1,
                };
                // Upload faults its own sends, so its roster reads succeed.
                let failed = failed.filter(|error| *error == Error::Behind || choice != 1);
                if held {
                    world.withhold(&book, &BOOKS[..1]);
                }
                // A new device joins and A edits after B's catch-up, so B's
                // read cites a head B has not adopted yet.
                let reads = choice == 0 || (choice == 2 && before.intent().is_some());
                if reads && !held && failed.is_none() && advances < 3 && rng.below(4) == 0 {
                    let (id, signing) = ([0x70 + advances; 16], 0x20 + 2 * advances);
                    let (at, writer) = (rng.below(2) as usize, rng.below(1 << 32));
                    world.after_next_catch_up(|world| {
                        world.add(id, signing);
                        world.write(book, &locator(at), writer);
                    });
                    head = world.head().checkpoint();
                    let record = world.record(&book).unwrap();
                    history.learn(&record.envelope, head);
                    advances += 1;
                    reached.advanced += 1;
                }
                match failed {
                    Some(Error::Behind) => {
                        let prefix = world.chain[..world.chain.len() - 1].to_vec();
                        world.net.preload(&world.genesis, prefix, false);
                    }
                    Some(_) => world.fault(Operation::RosterRead, 4, 0),
                    None => {}
                }
                let view = history.view(
                    world.record(&book).map(|record| record.digest),
                    seen,
                    failed,
                );
                let roots = history
                    .records
                    .values()
                    .filter(|rec| rec.base.is_none())
                    .count();
                reached.behind += usize::from(failed == Some(Error::Behind));
                reached.withheld += usize::from(view == Shown::Withheld);
                reached.two_roots += usize::from(seen.is_none() && roots > 1);
                let sent = world.sent().len();
                let (step, expected) = match choice {
                    0 => {
                        let verdict = world.b(&mut roster, epoch).observe(&book);
                        // A saved upload this read proves accepted is
                        // observed first, and the read judged from it.
                        history.shown(view);
                        let confirmed = before.intent().and_then(|intent| {
                            let up = upload_of(&history, intent);
                            let settle = history.settle(up, seen, view, epoch);
                            matches!(settle, Settle::Confirmed | Settle::ConfirmedLost)
                                .then(|| history.confirmed(seen, up))
                        });
                        reached.observe_confirms += usize::from(confirmed.is_some());
                        let from = confirmed.unwrap_or(seen);
                        let (expected, next) = history.judge(from, view, epoch);
                        if verdict != expected {
                            broken(
                                seed,
                                &log,
                                &format!("observe: {verdict:?}, reference {expected:?}"),
                            );
                        }
                        let intent = before.intent().filter(|_| confirmed.is_none());
                        (
                            format!("B observes: {verdict:?}"),
                            (next.or(from), intent.cloned()),
                        )
                    }
                    1 => {
                        let (fail, lost) = match pick {
                            17 => (4, 0),
                            21 => (0, 4),
                            _ => [(0, 0), (4, 0), (0, 4)][rng.below(3) as usize],
                        };
                        world.fault(Operation::RecordCas, fail, lost);
                        let upload =
                            world
                                .b(&mut roster, epoch)
                                .upload(entropy, &book, &locator(1));
                        world.fault(Operation::RecordCas, 0, 0);
                        sends = world.sent().split_off(sent);
                        let standing = history.signed.last().filter(|sig| sig.dropped);
                        let based = match seen {
                            _ if before.intent().is_some() => Err(Error::Pending),
                            Some((_, _, at)) if at.epoch == epoch => Ok(()),
                            Some((revision, digest, _))
                                if standing.is_some_and(|sig| {
                                    (sig.revision + 1, sig.out) == (revision, digest)
                                }) =>
                            {
                                Ok(())
                            }
                            None if history.signed.is_empty() => Ok(()),
                            _ => Err(Error::Refused),
                        };
                        let after = journal(&mut world, &mut roster);
                        let sealed = sends
                            .first()
                            .or(after.intent().map(|intent| &intent.envelope));
                        let expected = match (based, sealed) {
                            // Without a read, only signed entries confirm.
                            (Err(error), _) => match before.intent() {
                                Some(intent)
                                    if matches!(
                                        history.settle(
                                            upload_of(&history, intent),
                                            seen,
                                            Shown::Failed(error),
                                            epoch
                                        ),
                                        Settle::Confirmed | Settle::ConfirmedLost
                                    ) =>
                                {
                                    let up = upload_of(&history, intent);
                                    (Err(error), (history.confirmed(seen, up), None))
                                }
                                intent => (Err(error), (seen, intent.cloned())),
                            },
                            (Ok(()), Some(envelope)) => {
                                let up = history.learn(envelope, head);
                                let intent = Intent {
                                    envelope: envelope.clone(),
                                    locator: locator(1),
                                };
                                let step = Step {
                                    seed,
                                    log: &log,
                                    seen,
                                    view,
                                    head,
                                    failed,
                                    faulted: fail + lost > 0,
                                    sends: &sends,
                                };
                                settled(&mut history, &world, up, intent, &step, &mut reached)
                            }
                            (Ok(()), None) => {
                                broken(seed, &log, &format!("upload sealed nothing: {upload:?}"))
                            }
                        };
                        if upload != expected.0 {
                            broken(
                                seed,
                                &log,
                                &format!("upload: {upload:?}, reference {:?}", expected.0),
                            );
                        }
                        (
                            format!("B uploads ({fail} failed, {lost} lost): {upload:?}"),
                            expected.1,
                        )
                    }
                    _ => {
                        let settled_now = world.b(&mut roster, epoch).reconcile(entropy, &book);
                        sends = world.sent().split_off(sent);
                        let expected = match before.intent() {
                            None => (Ok(None), (seen, None)),
                            Some(intent) => {
                                let up = upload_of(&history, intent);
                                let step = Step {
                                    seed,
                                    log: &log,
                                    seen,
                                    view,
                                    head,
                                    failed,
                                    faulted: false,
                                    sends: &sends,
                                };
                                settled(
                                    &mut history,
                                    &world,
                                    up,
                                    intent.clone(),
                                    &step,
                                    &mut reached,
                                )
                            }
                        };
                        if settled_now != expected.0 {
                            broken(
                                seed,
                                &log,
                                &format!("reconcile: {settled_now:?}, reference {:?}", expected.0),
                            );
                        }
                        (format!("B reconciles: {settled_now:?}"), expected.1)
                    }
                };
                // Before a withheld read is restored over it.
                history
                    .committed
                    .extend(world.record(&book).map(|record| record.digest));
                let after = journal(&mut world, &mut roster);
                let now = after
                    .observed()
                    .map(|seen| (seen.revision, seen.digest, seen.binding));
                if (now, after.intent().cloned()) != expected {
                    broken(
                        seed,
                        &log,
                        &format!("{step}: journal {now:?}, reference {:?}", expected.0),
                    );
                }
                assert!(world.net.staged.is_none(), "seed {seed}: B never caught up");
                if held {
                    world.republish(restore.into_iter().map(|record| (book, record)).collect());
                } else if failed == Some(Error::Behind) {
                    world
                        .net
                        .preload(&world.genesis, world.chain.clone(), false);
                } else {
                    world.fault(Operation::RosterRead, 0, 0);
                }
                let roster = match failed {
                    Some(Error::Behind) => " (Hub behind)",
                    Some(_) => " (roster reads fail)",
                    None => "",
                };
                format!(
                    "{step}{}{roster}",
                    if held { " (read withheld)" } else { "" }
                )
            }
            pick @ (11..=13 | 18) if rotations < 3 => {
                rotations += 1;
                let dropped = pick != 18 && rng.below(2) == 0;
                let source = world.record(&book);
                world.remove(C, &BOOKS[..1], if dropped { &BOOKS[..1] } else { &[] });
                // The rotation adopts the migrated copy or signs the drop.
                let adopting = world.head().checkpoint();
                world.add(C, 7);
                let target = world.record(&book);
                if let (Some(source), Some(target)) = (source, target)
                    && source.envelope[0] != 0x82
                {
                    let dropped = target.envelope[0] == 0x82;
                    if dropped {
                        let rec = Rec {
                            revision: target.revision,
                            base: Some(source.digest),
                            binding: adopting,
                            dropped,
                        };
                        history.records.insert(target.digest, rec);
                    } else {
                        history.learn(&target.envelope, adopting);
                    }
                    history.signed.push(Sig {
                        epoch: adopting.epoch,
                        revision: source.revision,
                        source: source.digest,
                        out: target.digest,
                        dropped,
                    });
                }
                format!("rotation, dropped: {dropped}")
            }
            14 => {
                let current: Vec<_> = history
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
                "Hub rolls back".to_string()
            }
            15 => {
                world.withhold(&book, &BOOKS[..1]);
                "Hub loses the record".to_string()
            }
            // A fresh reader on B's adopted chain: no observation, no intent.
            20 => {
                let _ = fs::remove_file(journal_path(&dir, &book));
                "B forgets the book".to_string()
            }
            _ => continue,
        };
        log.push(step);
        if let Some(record) = world.record(&book) {
            history.committed.insert(record.digest);
            if record.envelope[0] != 0x82 {
                history.learn(&record.envelope, world.head().checkpoint());
            }
        }
        // From the Hub's own store, not the rules: an intent clears only
        // once the Hub committed its last sealed bytes.
        let cleared = sends
            .last()
            .or(before.intent().map(|intent| &intent.envelope));
        if pick != 20
            && journal(&mut world, &mut roster).intent().is_none()
            && let Some(envelope) = cleared
            && !history.committed.contains(&sha256(envelope))
        {
            broken(seed, &log, "an intent cleared that the Hub never committed");
        }
        let seen = seen.map(|(_, digest, _)| digest);
        for envelope in &sends {
            let base = history.learn(envelope, head).1.base;
            if !history.authorizes(base, seen) {
                broken(
                    seed,
                    &log,
                    "a send over a base the observation does not reach",
                );
            }
        }
        let now = journal(&mut world, &mut roster)
            .observed()
            .map(|seen| seen.digest);
        if now != seen && pick != 20 {
            match now.and_then(|now| history.between(now, seen)) {
                None => broken(seed, &log, "the observation moved off its history"),
                Some(path) if path.iter().any(|digest| history.records[digest].dropped) => {
                    broken(seed, &log, "the observation skipped a signed drop")
                }
                Some(_) => {}
            }
        }
    }
    reached
}
