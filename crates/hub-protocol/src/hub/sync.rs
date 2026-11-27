//! SPEC-REPLAY-1 to 3 on the host. Each book's durable journal holds the
//! last verified observation and at most one saved upload. Records are
//! judged and uploads settled only from verified records and the signed
//! chain this reader has adopted; a Hub reply or receipt alone decides
//! nothing.

use std::vec::Vec;

use super::{
    Hash, Id, Operation,
    client::{
        self, Binding, Client, DropProof, Edge, Error, Outcome, Position, Result, Signer, Transport,
    },
    codec, fixed,
};
use crate::{
    crypto::{NetworkEntropy, TryCryptoRng, sha256},
    record::{Evidence, Live, Observed, Settle, Upload, Verdict, Walk, judge, settle},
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
    /// which a valid alternate child proves a fork and freezes sync.
    /// A full chain that neither reaches this head nor proves a fork is
    /// a Hub behind this reader.
    pub fn catch_up(&mut self) -> Result<()> {
        let head = self.head()?;
        let (reply, full) = match self.read_roster(Some(&head.head)) {
            Err(Error::Refused) => (self.read_roster(None)?, true),
            reply => (reply?, false),
        };
        let successors = client::chain(&reply)?.successors;
        let served = successors.len() as u64;
        for successor in successors {
            match self.roster.observe(successor).map_err(store)? {
                Observation::Adopted | Observation::Known => {}
                Observation::Frozen => return Err(Error::Frozen),
                Observation::Pending => return Err(Error::Pending),
            }
        }
        if full && served < head.version {
            return Err(Error::Behind);
        }
        Ok(())
    }

    /// Read, verify and judge `book`'s live record against this reader's
    /// observation, carried along signed migration edges. A new observation
    /// is saved before the verdict returns. A stop or a gap keeps the old one.
    pub fn observe(&mut self, book: &Id) -> Result<Verdict> {
        let mut journal = self.journal(book)?;
        let live = self.live(book)?;
        let walked = self.walk_observed(book, &journal)?;
        let verdict = judge(walked.as_ref(), live.as_ref().map(|(live, _)| live));
        // Every observing verdict has a live record or drop.
        if let (true, Some((live, binding))) = (verdict.observes(), live)
            && journal.observe(Observed {
                revision: live.revision,
                digest: live.digest,
                binding,
            })
        {
            self.save(book, &journal)?;
        }
        Ok(verdict)
    }

    /// Seal `locator` as the next revision over the observed record and
    /// journal it before the first send, then settle it. A saved upload must
    /// settle first, and an observation from an older epoch must be renewed.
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
        let (revision, predecessor) = match journal.observed {
            None => (1, None),
            Some(seen) if seen.binding.epoch == head.epoch => (
                seen.revision.checked_add(1).ok_or(Error::Refused)?,
                Some(seen.digest),
            ),
            Some(_) => return Err(Error::Refused),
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
    /// and missing evidence keep the intent. None when nothing is saved.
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

    fn settle(&mut self, book: &Id) -> Result<Option<Settle>> {
        let mut journal = self.journal(book)?;
        let Some(intent) = &journal.intent else {
            return Ok(None);
        };
        let saved = Saved::parse(&intent.envelope)?;
        // Absence and missing edges mean something only on the complete chain.
        self.catch_up()?;
        let head = self.current()?;
        let live = self.live(book)?;
        let observed = self.walk_observed(book, &journal)?;
        let upload = &saved.upload;
        let (walk, at) = self.walk(book, upload.revision, upload.digest, &saved.writer)?;
        let base = match upload.base {
            Some(digest) => {
                let revision = upload.revision.checked_sub(1).ok_or(Error::Invalid)?;
                Some(self.walk(book, revision, digest, &saved.writer)?.0)
            }
            None => None,
        };
        let settled = settle(
            upload,
            &Evidence {
                epoch: head.epoch,
                live: live.as_ref().map(|(live, _)| live),
                saved: &walk,
                base: base.as_ref(),
                listed: self.listed(book, saved.version)?,
                observed: observed.as_ref(),
            },
        );
        if settled == Settle::Confirmed {
            // The confirmed record, or its migrated copy, raises the
            // high-water mark in the same replacement that clears the
            // intent. A later observation stays.
            journal.observe(Observed {
                revision: walk.revision,
                digest: walk.digest,
                binding: at,
            });
            journal.intent = None;
            self.save(book, &journal)?;
        }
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

    /// The live record for `book`, verified in the current epoch. A record
    /// that cites unadopted state opens again after catching up, and stays
    /// pending if the chain still does not reach that state.
    fn live(&mut self, book: &Id) -> Result<Option<(Live, Checkpoint)>> {
        self.current()?;
        let reply = self.client.call(
            self.transport,
            Operation::RecordRead,
            &client::record_read(book),
        )?;
        match reply.first() {
            Some(0xf6) if reply.len() == 1 => return Ok(None),
            Some(0x82) => return self.dropped(book, &reply).map(Some),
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
        Ok(Some((live, opened.binding.state())))
    }

    /// A drop proof standing for `book`'s live record. Its rotation must be
    /// the exact adopted successor, adopt the current epoch, and drop this
    /// book. Like a record, one citing unadopted state waits for catch-up.
    fn dropped(&mut self, book: &Id, reply: &[u8]) -> Result<(Live, Checkpoint)> {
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
        let entry = client::manifest_entry(proof.successor, book)?.ok_or(Error::Refused)?;
        let Edge::Dropped(digest) = entry.edge else {
            return Err(Error::Refused);
        };
        if state.epoch != self.current()?.epoch {
            return Err(Error::Refused);
        }
        let live = Live {
            revision: entry.revision.checked_add(1).ok_or(Error::Invalid)?,
            digest,
            predecessor: Some(entry.digest),
            dropped: true,
        };
        Ok((live, state))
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

    /// The durable observation carried along signed migration edges.
    fn walk_observed(&self, book: &Id, journal: &Journal) -> Result<Option<Walk>> {
        journal
            .observed
            .map(|seen| {
                Ok(self
                    .walk(book, seen.revision, seen.digest, &seen.binding.head)?
                    .0)
            })
            .transpose()
    }

    /// Follow `book`'s signed migration edges from (`revision`, `digest`) at
    /// state `from` through each later rotation, stopping at any edit, drop
    /// or gap. Also returns the state that adopted the last edge.
    fn walk(
        &self,
        book: &Id,
        revision: u32,
        digest: Hash,
        from: &Hash,
    ) -> Result<(Walk, Checkpoint)> {
        let mut state = self
            .roster
            .find(from)
            .map_err(store)?
            .ok_or(Error::Refused)?;
        let mut walk = Walk::from(revision, digest);
        let mut at = state.checkpoint();
        while !walk.dropped {
            let version = state.checkpoint().version + 1;
            let Some(signed) = self.roster.successor(version).map_err(store)? else {
                break;
            };
            let epoch = state.checkpoint().epoch;
            state = state.advance(signed).map_err(|_| Error::Store)?;
            if state.checkpoint().epoch == epoch {
                continue;
            }
            let Some(entry) = client::manifest_entry(signed, book)? else {
                break;
            };
            let Some(next) = walk.revision.checked_add(1) else {
                break;
            };
            if (entry.revision, entry.digest) != (walk.revision, walk.digest) {
                break;
            }
            let (digest, dropped) = match entry.edge {
                Edge::Replaced(digest) => (digest, false),
                Edge::Dropped(digest) => (digest, true),
            };
            walk = Walk {
                revision: next,
                digest,
                edges: walk.edges + 1,
                dropped,
            };
            at = state.checkpoint();
        }
        Ok((walk, at))
    }

    /// Whether any rotation after `version` lists `book` in its manifest.
    fn listed(&self, book: &Id, version: u64) -> Result<bool> {
        for version in version + 1..=self.head()?.version {
            let signed = self.roster.successor(version).map_err(store)?;
            if client::manifest_entry(signed.ok_or(Error::Store)?, book)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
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
    version: u64,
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
            version: binding.field(0)?.uint()?,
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
