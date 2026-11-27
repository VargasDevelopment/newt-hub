//! SPEC-REPLAY-1 to 3 on the host. Each book's durable journal holds the
//! last verified observation and at most one saved upload. Records are
//! judged and uploads settled only from verified records and the signed
//! chain this reader has adopted; a Hub reply or receipt alone decides
//! nothing.

use std::vec::Vec;

use super::{
    Hash, Id, Operation,
    client::{
        self, Binding, Client, DropProof, Edge, Entry, Error, Outcome, Position, Result, Signer,
        Transport,
    },
    codec, fixed,
};
use crate::{
    crypto::{NetworkEntropy, TryCryptoRng, sha256},
    record::{
        Current, Evidence, Journaled, Live, Observed, Settle, Upload, Verdict, Walk, decide, found,
        judge, seen,
    },
    roster::{
        Checkpoint,
        durable::{DurableRoster, Observation, StoreError},
    },
    wire::{Form, Name},
};

const MAGIC: &[u8] = b"NHB1";
const MAX_JOURNAL: usize = 4096;

/// One book's durable sync state. The observation only moves forward,
/// through `observe`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Journal {
    observed: Option<Observed>,
    intent: Option<Intent>,
}

/// A saved upload. The plaintext locator lets it be resealed after the old
/// content key is retired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    pub envelope: Vec<u8>,
    pub locator: Vec<u8>,
}

/// What a record/read proves for a book once checked against the signed
/// chain.
enum Read {
    Record(Live, Checkpoint),
    /// Absence that the adopted manifests do not contradict.
    Absent,
    /// Absence where the adopted manifests prove a live replacement.
    Withheld,
}

/// One sync pass holding the content key of `epoch`.
pub struct Session<'a, S, T> {
    pub client: &'a Client<S>,
    pub transport: &'a mut T,
    pub roster: &'a mut DurableRoster,
    pub epoch: u64,
    pub content_key: &'a [u8; 32],
}

impl<S: Signer, T: Transport> Session<'_, S, T> {
    pub fn journal(&self, book: &Id) -> Result<Journal> {
        let collection = self.head()?.collection;
        match self.roster.journal(book, MAX_JOURNAL).map_err(store)? {
            Some(bytes) => Journal::decode(&bytes, collection),
            None => Ok(Journal::default()),
        }
    }

    /// Fetch and adopt every verified successor after the durable head. A
    /// Hub that no longer serves this head sends its full chain instead, in
    /// which a valid alternate child proves a fork and freezes sync. A
    /// reply that does not end at the durable head, such as a shorter or
    /// repeated chain, is a Hub behind this reader. The tip is the reply's
    /// own: its last successor, else its genesis, else the suffix start.
    pub fn catch_up(&mut self) -> Result<()> {
        let head = self.head()?;
        let (reply, suffix) = match self.read_roster(Some(&head.head)) {
            Err(Error::Refused) => (self.read_roster(None)?, false),
            reply => (reply?, true),
        };
        let chain = client::chain(&reply)?;
        let tip = match (chain.successors.last(), chain.genesis) {
            (Some(last), _) => client::successor_head(last)?,
            (None, Some(genesis)) => sha256(genesis),
            (None, None) if suffix => head.head,
            (None, None) => return Err(Error::Behind),
        };
        for successor in chain.successors {
            match self.roster.observe(successor).map_err(store)? {
                Observation::Adopted | Observation::Known => {}
                Observation::Frozen => return Err(Error::Frozen),
                Observation::Pending => return Err(Error::Pending),
            }
        }
        if tip != self.head()?.head {
            return Err(Error::Behind);
        }
        Ok(())
    }

    /// Read, verify and judge `book`'s live record against this reader's
    /// observation, after walking the signed history between them. A new
    /// observation is saved before the verdict returns. A stop or a gap
    /// keeps the old one.
    pub fn observe(&mut self, book: &Id) -> Result<Verdict> {
        let mut journal = self.journal(book)?;
        let read = self.live(book, journal.observed)?;
        let (verdict, next) = self.judged(book, &journal, read)?;
        if let Some(next) = next
            && journal.observe(next)
        {
            self.save(book, &journal)?;
        }
        Ok(verdict)
    }

    /// Seal `locator` as the next revision over the observed record and
    /// journal it before the first send, then settle it. A saved upload must
    /// settle first. An observation from an older epoch must be renewed,
    /// unless it is the drop that still stands. With no observation, the
    /// book must have no signed history: a drop or replacement is observed
    /// first.
    pub fn upload(
        &mut self,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        book: &Id,
        locator: &[u8],
    ) -> Result<Option<Settle>> {
        let mut journal = self.journal(book)?;
        if journal.intent.is_some() {
            return Err(Error::Pending);
        }
        let head = self.current()?;
        let latest = self.latest_entry(book)?;
        let standing = latest
            .as_ref()
            .map(|(entry, _)| signed_drop(entry))
            .transpose()?
            .flatten();
        let base = match (journal.observed, standing) {
            (Some(seen), _) if seen.binding.epoch == head.epoch => {
                Some((seen.revision, seen.digest))
            }
            (Some(seen), Some(drop))
                if (seen.revision, seen.digest) == (drop.revision, drop.digest) =>
            {
                Some((drop.revision, drop.digest))
            }
            (None, None) if latest.is_none() => None,
            _ => return Err(Error::Refused),
        };
        let (revision, predecessor) = match base {
            Some((revision, digest)) => {
                (revision.checked_add(1).ok_or(Error::Refused)?, Some(digest))
            }
            None => (1, None),
        };
        let envelope = client::seal_position(
            entropy,
            self.content_key,
            &Position {
                book: *book,
                revision,
                predecessor,
                binding: Binding::Writer(head),
                locator,
            },
        )?;
        journal.intent = Some(Intent {
            envelope,
            locator: locator.into(),
        });
        self.save(book, &journal)?;
        self.reconcile(entropy, book)
    }

    /// Settle `book`'s saved upload by SPEC-REPLAY-3: confirm it, send its
    /// exact bytes again, or reseal its locator over a verified migrated
    /// base, journaling the new bytes before they are sent. Reader choice
    /// and missing evidence keep the intent. A confirmed upload that a
    /// signed drop removed is reported by the next `observe`. None when
    /// nothing is saved.
    pub fn reconcile(
        &mut self,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        book: &Id,
    ) -> Result<Option<Settle>> {
        let mut sent = false;
        loop {
            let settled = self.settle(book)?;
            let Some(Settle::RetryExact | Settle::Reseal { .. }) = settled else {
                return Ok(settled);
            };
            // One send per pass. The record read back settles it.
            if sent {
                return Ok(Some(Settle::Unconfirmed));
            }
            if let Some(Settle::Reseal {
                revision,
                predecessor,
            }) = settled
            {
                self.reseal(entropy, book, revision, predecessor)?;
            }
            self.send(book)?;
            sent = true;
        }
    }

    /// Gather the evidence and look the upload up in `record::decide`.
    fn settle(&mut self, book: &Id) -> Result<Option<Settle>> {
        let mut journal = self.journal(book)?;
        let Some(intent) = &journal.intent else {
            return Ok(None);
        };
        let saved = Saved::parse(&intent.envelope)?;
        // Missing edges and absence mean something only on the complete
        // chain. A Hub behind this reader, at either catch-up, leaves the
        // adopted edges to decide.
        let read = self
            .catch_up()
            .and_then(|()| self.live(book, journal.observed));
        let head = self.current()?;
        let current = match read {
            Err(Error::Behind) => Current::Behind,
            read => match read? {
                Read::Record(live, _) => Current::Record(live),
                Read::Absent => Current::Absent,
                Read::Withheld => Current::Withheld,
            },
        };
        let until = head.version;
        let observed = match journal.observed {
            Some(seen) => Some(self.walk_from(book, seen, until)?.0),
            None => None,
        };
        let upload = &saved.upload;
        let (walk, _) = self.walk(book, upload.revision, upload.digest, &saved.writer, until)?;
        let base = match upload.base {
            Some(digest) => {
                let revision = upload.revision.checked_sub(1).ok_or(Error::Invalid)?;
                Some(self.walk(book, revision, digest, &saved.writer, until)?.0)
            }
            None => None,
        };
        let evidence = Evidence {
            epoch: head.epoch,
            current,
            saved: &walk,
            base: base.as_ref(),
            observed: observed.as_ref(),
        };
        let Some(settled) = decide(
            Journaled::of(upload),
            seen(&evidence),
            found(upload, &evidence),
        ) else {
            return Ok(None);
        };
        if !matches!(settled, Settle::Confirmed | Settle::ConfirmedLost) {
            return Ok(Some(settled));
        }
        // Confirmation itself only clears the intent. In the same journal
        // replacement, the upload is judged like any record at its writer
        // state, so a conflict keeps the old observation, and observe later
        // walks on to its migrations or drop.
        let writer = self.roster.find(&saved.writer).map_err(store)?;
        let writer = writer.ok_or(Error::Refused)?.checkpoint();
        let ours = Live {
            revision: upload.revision,
            digest: upload.digest,
            predecessor: upload.base,
            dropped: false,
        };
        if let (_, Some(next)) = self.judged(book, &journal, Read::Record(ours, writer))? {
            journal.observe(next);
        }
        journal.intent = None;
        self.save(book, &journal)?;
        Ok(Some(settled))
    }

    fn reseal(
        &mut self,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        book: &Id,
        revision: u32,
        predecessor: Option<Hash>,
    ) -> Result<()> {
        let mut journal = self.journal(book)?;
        let head = self.current()?;
        let intent = journal.intent.as_mut().ok_or(Error::Store)?;
        intent.envelope = client::seal_position(
            entropy,
            self.content_key,
            &Position {
                book: *book,
                revision,
                predecessor,
                binding: Binding::Writer(head),
                locator: &intent.locator,
            },
        )?;
        self.save(book, &journal)
    }

    /// Send the saved envelope over its base revision. Its outcome settles
    /// from the record read back, never from the receipt.
    fn send(&mut self, book: &Id) -> Result<()> {
        let intent = self.journal(book)?.intent.ok_or(Error::Store)?;
        let revision = Saved::parse(&intent.envelope)?.upload.revision;
        let base = revision.checked_sub(1).filter(|&base| base != 0);
        let request = client::record_cas(base, &intent.envelope)?;
        match self
            .client
            .mutate(self.transport, Operation::RecordCas, &request)?
        {
            Outcome::Committed(_) | Outcome::Conflict => Ok(()),
            Outcome::Pending => Err(Error::Pending),
        }
    }

    /// The live record for `book`, verified in the current epoch, or what
    /// the signed chain makes of its absence. A record that cites unadopted
    /// state opens again after catching up, and stays pending if the chain
    /// still does not reach that state.
    fn live(&mut self, book: &Id, seen: Option<Observed>) -> Result<Read> {
        self.current()?;
        let reply = self.client.call(
            self.transport,
            Operation::RecordRead,
            &client::record_read(book),
        )?;
        match reply.first() {
            Some(0xf6) if reply.len() == 1 => return self.absence(book, seen),
            Some(0x82) => return self.dropped(book, &reply),
            _ => {}
        }
        let opened = match client::open_position(self.roster, self.content_key, book, &reply) {
            Err(Error::Ahead) => {
                self.catch_up()?;
                self.current()?;
                client::open_position(self.roster, self.content_key, book, &reply).map_err(
                    |error| match error {
                        Error::Ahead => Error::Pending,
                        error => error,
                    },
                )?
            }
            opened => opened?,
        };
        let live = Live {
            revision: opened.revision,
            digest: opened.digest,
            predecessor: opened.predecessor,
            dropped: false,
        };
        Ok(Read::Record(live, opened.binding.state()))
    }

    /// The one rule for Hub absence (SPEC-REPLAY-1, SPEC-CUTOVER-2): it is
    /// evidence only once catch-up has verified that the Hub's chain ends
    /// at the pinned head, and the durable observation `seen` covers the
    /// last adopted manifest entry for `book`. Otherwise
    /// that entry decides: a drop stands as the live record, and a
    /// replacement is being withheld.
    fn absence(&mut self, book: &Id, seen: Option<Observed>) -> Result<Read> {
        self.catch_up()?;
        self.current()?;
        let Some((entry, at)) = self.latest_entry(book)? else {
            return Ok(Read::Absent);
        };
        if covers(seen, &entry)? {
            return Ok(Read::Absent);
        }
        Ok(match signed_drop(&entry)? {
            Some(drop) => Read::Record(drop, at),
            None => Read::Withheld,
        })
    }

    /// A drop proof standing for `book`'s live record. Its rotation must be
    /// the exact adopted successor and hold the book's last signed entry, a
    /// drop: SPEC-CUTOVER-2 keeps a drop as the base until a re-upload or a
    /// later manifest entry supersedes it. Like a record, one citing
    /// unadopted state waits for catch-up.
    fn dropped(&mut self, book: &Id, reply: &[u8]) -> Result<Read> {
        let proof = client::drop_proof(reply)?;
        if proof.book != *book {
            return Err(Error::Refused);
        }
        let state = match self.adopted(&proof)? {
            Some(state) => state,
            None => {
                self.catch_up()?;
                self.current()?;
                self.adopted(&proof)?.ok_or(Error::Pending)?
            }
        };
        match self.latest_entry(book)? {
            Some((entry, at)) if at == state => Ok(Read::Record(
                signed_drop(&entry)?.ok_or(Error::Refused)?,
                at,
            )),
            _ => Err(Error::Refused),
        }
    }

    /// The last manifest entry for `book` in the adopted chain, and the
    /// state whose rotation signed it.
    fn latest_entry(&self, book: &Id) -> Result<Option<(Entry, Checkpoint)>> {
        for version in (1..=self.head()?.version).rev() {
            let signed = self.roster.successor(version).map_err(store)?;
            let signed = signed.ok_or(Error::Store)?;
            if let Some(entry) = client::manifest_entry(signed, book)? {
                let state = self
                    .roster
                    .find(&client::successor_head(signed)?)
                    .map_err(store)?
                    .ok_or(Error::Store)?;
                return Ok(Some((entry, state.checkpoint())));
            }
        }
        Ok(None)
    }

    /// The state a drop proof's rotation adopts, if this reader holds it.
    fn adopted(&self, proof: &DropProof<'_>) -> Result<Option<Checkpoint>> {
        let Some(state) = self.roster.find(&proof.head).map_err(store)? else {
            return Ok(None);
        };
        let state = state.checkpoint();
        if self.roster.successor(state.version).map_err(store)? != Some(proof.successor) {
            return Err(Error::Refused);
        }
        Ok(Some(state))
    }

    /// The one judgement that moves an observation (SPEC-REPLAY-1): `read`
    /// against the book's signed history, walked edge by edge from the
    /// durable observation, or with none from the earliest adopted manifest
    /// entry, up to the record's state. The first conflicting entry or drop
    /// on that path is reported, and a drop observed, before the record.
    /// Returns the verdict and, if it observes, the next observation.
    fn judged(
        &self,
        book: &Id,
        journal: &Journal,
        read: Read,
    ) -> Result<(Verdict, Option<Observed>)> {
        let until = match &read {
            Read::Record(_, at) => at.version,
            Read::Absent | Read::Withheld => self.head()?.version,
        };
        let walked = match journal.observed {
            Some(seen) => Some(self.walk_from(book, seen, until)?),
            None => match self.earliest_entry(book)? {
                Some((entry, from)) => {
                    Some(self.walk(book, entry.revision, entry.digest, &from, until)?)
                }
                None => None,
            },
        };
        // A drop is observed only along an unbroken path. After a gap it is
        // still shown, but the observation stays: the skipped records may be
        // another history.
        if let Some((walk, at)) = walked
            && (walk.dropped || walk.conflict)
        {
            let next = (walk.dropped && !walk.gap).then_some(Observed {
                revision: walk.revision,
                digest: walk.digest,
                binding: at,
            });
            return Ok((judge(Some(&walk), None), next));
        }
        let record = match read {
            Read::Record(live, binding) => Some((live, binding)),
            Read::Absent => None,
            Read::Withheld => return Ok((Verdict::Absent, None)),
        };
        // Only an observation's walk carries continuity.
        let walked = walked.filter(|_| journal.observed.is_some());
        let verdict = judge(
            walked.as_ref().map(|(walk, _)| walk),
            record.as_ref().map(|(live, _)| live),
        );
        let next = record.map(|(live, binding)| Observed {
            revision: live.revision,
            digest: live.digest,
            binding,
        });
        Ok((verdict, next.filter(|_| verdict.observes())))
    }

    /// The first manifest entry for `book` in the adopted chain, and the
    /// head of the state its rotation advances from.
    fn earliest_entry(&self, book: &Id) -> Result<Option<(Entry, Hash)>> {
        let mut from = self.head()?.collection;
        for version in 1..=self.head()?.version {
            let signed = self.roster.successor(version).map_err(store)?;
            let signed = signed.ok_or(Error::Store)?;
            if let Some(entry) = client::manifest_entry(signed, book)? {
                return Ok(Some((entry, from)));
            }
            from = client::successor_head(signed)?;
        }
        Ok(None)
    }

    fn walk_from(&self, book: &Id, seen: Observed, until: u64) -> Result<(Walk, Checkpoint)> {
        self.walk(book, seen.revision, seen.digest, &seen.binding.head, until)
    }

    /// Walk `book`'s signed history from (`revision`, `digest`) at state
    /// `from` through each later rotation up to version `until`, edge by
    /// edge. An entry for the position follows its edge. An entry past it
    /// is a gap, and the walk goes on from that entry. An entry at or below
    /// it with another digest is a conflict. The walk ends at the first
    /// conflict or drop. Also returns the state that adopted the last edge.
    fn walk(
        &self,
        book: &Id,
        revision: u32,
        digest: Hash,
        from: &Hash,
        until: u64,
    ) -> Result<(Walk, Checkpoint)> {
        let mut state = self
            .roster
            .find(from)
            .map_err(store)?
            .ok_or(Error::Refused)?;
        let mut walk = Walk::from(revision, digest);
        let mut at = state.checkpoint();
        while !walk.dropped && !walk.conflict {
            let version = state.checkpoint().version + 1;
            if version > until {
                break;
            }
            let Some(signed) = self.roster.successor(version).map_err(store)? else {
                break;
            };
            let epoch = state.checkpoint().epoch;
            state = state.advance(signed).map_err(|_| Error::Store)?;
            if state.checkpoint().epoch == epoch {
                continue;
            }
            let Some(entry) = client::manifest_entry(signed, book)? else {
                continue;
            };
            at = state.checkpoint();
            if (entry.revision, entry.digest) != (walk.revision, walk.digest) {
                if entry.revision <= walk.revision {
                    walk.conflict = true;
                    break;
                }
                walk.gap = true;
            }
            let (digest, dropped) = match entry.edge {
                Edge::Replaced(digest) => (digest, false),
                Edge::Dropped(digest) => (digest, true),
            };
            walk = Walk {
                revision: entry.revision.checked_add(1).ok_or(Error::Invalid)?,
                digest,
                edges: walk.edges + usize::from(!walk.gap),
                dropped,
                ..walk
            };
        }
        Ok((walk, at))
    }

    fn read_roster(&mut self, after: Option<&Hash>) -> Result<Vec<u8>> {
        self.client.call(
            self.transport,
            Operation::RosterRead,
            &client::roster_read(after),
        )
    }

    fn head(&self) -> Result<Checkpoint> {
        Ok(self.roster.verified().map_err(store)?.checkpoint())
    }

    /// The verified head, which must be in this session's epoch.
    fn current(&self) -> Result<Checkpoint> {
        let head = self.head()?;
        if head.epoch != self.epoch {
            return Err(Error::Rekey);
        }
        Ok(head)
    }

    fn save(&mut self, book: &Id, journal: &Journal) -> Result<()> {
        self.roster
            .save_journal(book, &journal.encode()?)
            .map_err(store)
    }
}

/// Whether the observation is past `entry`: beyond the revision its
/// migration or drop produces, source + 1. At that revision the entry still
/// stands.
fn covers(seen: Option<Observed>, entry: &Entry) -> Result<bool> {
    let produced = entry.revision.checked_add(1).ok_or(Error::Invalid)?;
    Ok(seen.is_some_and(|seen| seen.revision > produced))
}

/// The live drop a manifest entry signs, or None for a replacement.
fn signed_drop(entry: &Entry) -> Result<Option<Live>> {
    let Edge::Dropped(digest) = entry.edge else {
        return Ok(None);
    };
    Ok(Some(Live {
        revision: entry.revision.checked_add(1).ok_or(Error::Invalid)?,
        digest,
        predecessor: Some(entry.digest),
        dropped: true,
    }))
}

fn store(error: StoreError) -> Error {
    match error {
        StoreError::Frozen => Error::Frozen,
        _ => Error::Store,
    }
}

/// What a saved envelope says about itself: its upload fields and the
/// writer state it cites.
struct Saved {
    upload: Upload,
    writer: Hash,
}

impl Saved {
    fn parse(envelope: &[u8]) -> Result<Self> {
        let header = codec()
            .decode(Form::Envelope, envelope)?
            .field(0)?
            .view(Form::RecordHeader);
        let binding = header.named(Name::Binding)?;
        if Some(binding.tag()?) != Form::OrdinaryBinding.tag() {
            return Err(Error::Invalid);
        }
        let binding = binding.view(Form::OrdinaryBinding);
        let predecessor = header.named(Name::Predecessor)?;
        Ok(Self {
            upload: Upload {
                revision: u32::try_from(header.field(4)?.uint()?).map_err(|_| Error::Invalid)?,
                digest: sha256(envelope),
                base: if predecessor.is_null() {
                    None
                } else {
                    Some(fixed(predecessor)?)
                },
                epoch: header.field(5)?.uint()?,
            },
            writer: fixed(binding.field(1)?)?,
        })
    }
}

impl Journal {
    /// The last verified record: the comparison point for the next one.
    pub fn observed(&self) -> Option<Observed> {
        self.observed
    }

    pub fn intent(&self) -> Option<&Intent> {
        self.intent.as_ref()
    }

    /// The only write of the observation. Revisions rise along a record's
    /// history, migrations and drops included, so a lower revision or a
    /// different digest at the same one would lower the high-water mark.
    /// Returns whether it moved.
    fn observe(&mut self, next: Observed) -> bool {
        let raises = self.observed.is_none_or(|seen| {
            next.revision > seen.revision
                || (next.revision == seen.revision && next.digest == seen.digest)
        });
        if raises {
            self.observed = Some(next);
        }
        raises
    }

    /// MAGIC; an observation flag and the observation (revision, digest,
    /// roster_version, key_epoch, head); an intent flag and the intent
    /// (envelope and locator, each after a two-byte length); then a SHA-256
    /// of everything before it.
    fn encode(&self) -> Result<Vec<u8>> {
        let mut out = MAGIC.to_vec();
        match &self.observed {
            Some(seen) => {
                out.push(1);
                out.extend_from_slice(&seen.revision.to_be_bytes());
                out.extend_from_slice(&seen.digest);
                out.extend_from_slice(&seen.binding.version.to_be_bytes());
                out.extend_from_slice(&seen.binding.epoch.to_be_bytes());
                out.extend_from_slice(&seen.binding.head);
            }
            None => out.push(0),
        }
        match &self.intent {
            Some(intent) => {
                out.push(1);
                for part in [&intent.envelope, &intent.locator] {
                    let length = u16::try_from(part.len()).map_err(|_| Error::Invalid)?;
                    out.extend_from_slice(&length.to_be_bytes());
                    out.extend_from_slice(part);
                }
            }
            None => out.push(0),
        }
        let digest = sha256(&out);
        out.extend_from_slice(&digest);
        Ok(out)
    }

    fn decode(bytes: &[u8], collection: Hash) -> Result<Self> {
        let split = bytes.len().checked_sub(32).ok_or(Error::Store)?;
        let (body, digest) = bytes.split_at(split);
        if sha256(body) != digest {
            return Err(Error::Store);
        }
        let mut rest = body.strip_prefix(MAGIC).ok_or(Error::Store)?;
        let observed = match take(&mut rest)? {
            [0] => None,
            [1] => Some(Observed {
                revision: u32::from_be_bytes(*take(&mut rest)?),
                digest: *take(&mut rest)?,
                binding: Checkpoint {
                    version: u64::from_be_bytes(*take(&mut rest)?),
                    epoch: u64::from_be_bytes(*take(&mut rest)?),
                    head: *take(&mut rest)?,
                    collection,
                },
            }),
            _ => return Err(Error::Store),
        };
        let intent = match take(&mut rest)? {
            [0] => None,
            [1] => {
                let envelope = part(&mut rest)?;
                let locator = part(&mut rest)?;
                codec()
                    .decode(Form::Envelope, envelope)
                    .and_then(|_| codec().validate(Form::Locator, locator))
                    .map_err(|_| Error::Store)?;
                Some(Intent {
                    envelope: envelope.into(),
                    locator: locator.into(),
                })
            }
            _ => return Err(Error::Store),
        };
        if !rest.is_empty() {
            return Err(Error::Store);
        }
        Ok(Self { observed, intent })
    }
}

fn take<'a, const N: usize>(rest: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    let (head, tail) = rest.split_first_chunk().ok_or(Error::Store)?;
    *rest = tail;
    Ok(head)
}

fn part<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8]> {
    let length = u16::from_be_bytes(*take(rest)?);
    let (part, tail) = rest.split_at_checked(length.into()).ok_or(Error::Store)?;
    *rest = tail;
    Ok(part)
}
