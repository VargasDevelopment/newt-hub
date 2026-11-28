//! The one place a sync verdict comes from (SPEC-REPLAY-1 to 3), and the
//! journal it guards. `Evidence::gather` is the only constructor of the
//! evidence: in one pass it takes the journal, walks the signed chain this
//! reader has adopted and checks an optional live reply against that
//! chain. `judge` is a pure function of the result. The journal's fields
//! are private here, so its observation rises and its saved upload clears
//! only by an `Advance` that `judge` returns. No verdict and no journal
//! move can come from a partial view: a reply only adds evidence.

use std::vec::Vec;

use super::store;
use crate::{
    crypto::sha256,
    hub::{
        Hash, Id,
        client::{self, DropProof, Edge, Entry, Error, Result},
        codec, fixed,
    },
    record::{Observed, Settle, Verdict},
    roster::{Checkpoint, durable::DurableRoster},
    wire::{Form, Name},
};

/// One live read as it arrived: the roster catch-up, then record/read.
pub(super) struct Reply {
    pub roster: Result<()>,
    pub record: Result<Vec<u8>>,
}

/// Everything a verdict may depend on. Only `gather` makes one, and only
/// `judge` reads it.
pub(super) struct Evidence {
    /// The verified head's key_epoch.
    epoch: u64,
    observed: Option<Observed>,
    /// The signed path from the observation, or with none from the
    /// earliest adopted entry, to the head.
    path: Option<(Walk, Checkpoint)>,
    /// The book's last adopted manifest entry and the state that signed it.
    latest: Option<(Entry, Checkpoint)>,
    shown: Shown,
    saved: Option<Saved>,
}

/// What a live reply proves once checked against the adopted chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shown {
    /// A verified live record, or the standing signed drop, at its state.
    Record(Live, Checkpoint),
    /// Absence that the adopted manifests do not contradict.
    Absent,
    /// Absence where the adopted manifests prove a live replacement.
    Withheld,
    /// No evidence: nothing read, a failed or unverifiable reply, or a Hub
    /// whose chain does not end at the pinned head.
    Failed(Error),
}

/// A saved upload and the signed history around it.
struct Saved {
    upload: Upload,
    /// Walked from the upload itself.
    walk: Walk,
    /// Walked from its base; None for a first revision.
    base: Option<Walk>,
    /// A confirmed upload is judged like any record at its writer state,
    /// after the path up to that state.
    writer: Checkpoint,
    path: Option<(Walk, Checkpoint)>,
}

/// What `judge` decides, for each action that acts on it.
pub(super) struct Judgement {
    /// SPEC-REPLAY-1 for the live record.
    pub verdict: Result<Verdict>,
    /// Moves the observation to the record `verdict` accepts.
    pub observe: Option<Advance>,
    /// A new upload's revision and predecessor.
    pub next: Result<(u32, Option<Hash>)>,
    /// SPEC-REPLAY-3 for the saved upload, with the advance that clears it
    /// on confirmation. None when nothing is saved.
    pub settle: Option<(Result<Settle>, Option<Advance>)>,
}

/// Permission from `judge` to move a journal: the only way its
/// observation rises or its saved upload clears.
pub(super) struct Advance {
    observed: Option<Observed>,
    clears: bool,
}

/// One book's durable sync state. The observation only moves forward, and
/// the saved upload only clears, by an advance that `judge` returns.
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

const MAGIC: &[u8] = b"NHB1";

impl Journal {
    /// The last verified record: the comparison point for the next one.
    pub fn observed(&self) -> Option<Observed> {
        self.observed
    }

    pub fn intent(&self) -> Option<&Intent> {
        self.intent.as_ref()
    }

    /// Save an upload before its first send, or its resealed bytes.
    pub(super) fn stage(&mut self, intent: Intent) {
        self.intent = Some(intent);
    }

    /// Revisions rise along a record's history, migrations and drops
    /// included, so a lower revision or another digest at the same one
    /// would lower the high-water mark and is ignored. Returns whether the
    /// journal changed.
    pub(super) fn advance(&mut self, advance: Advance) -> bool {
        let raised = advance.observed.filter(|next| {
            self.observed.is_none_or(|seen| {
                next.revision > seen.revision
                    || (next.revision == seen.revision && next.digest == seen.digest)
            })
        });
        if raised.is_some() {
            self.observed = raised;
        }
        let cleared = advance.clears && self.intent.take().is_some();
        raised.is_some() || cleared
    }

    /// MAGIC; an observation flag and the observation (revision, digest,
    /// roster_version, key_epoch, head); an intent flag and the intent
    /// (envelope and locator, each after a two-byte length); then a SHA-256
    /// of everything before it.
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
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

    pub(super) fn decode(bytes: &[u8], collection: Hash) -> Result<Self> {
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

impl Evidence {
    /// Gather the journal's evidence for `book` from the adopted chain,
    /// plus what `reply` proves under the content key of `epoch`. A reply
    /// whose roster catch-up failed, or that this key cannot open because
    /// the head moved to another epoch, shows nothing, so the durable
    /// evidence alone decides.
    pub(super) fn gather(
        roster: &DurableRoster,
        (epoch, content_key): (u64, &[u8; 32]),
        book: &Id,
        journal: &Journal,
        reply: Option<Reply>,
    ) -> Result<Self> {
        let head = roster.verified().map_err(store)?.checkpoint();
        let chain = Chain { roster, book, head };
        let latest = chain.latest_entry()?;
        let shown = match reply {
            Some(_) if head.epoch != epoch => Shown::Failed(Error::Rekey),
            Some(reply) => chain
                .shown(content_key, journal.observed, latest, reply)
                .unwrap_or_else(Shown::Failed),
            None => Shown::Failed(Error::Pending),
        };
        let saved = match &journal.intent {
            Some(intent) => Some(chain.saved(&intent.envelope, journal.observed)?),
            None => None,
        };
        Ok(Self {
            epoch: head.epoch,
            observed: journal.observed,
            path: chain.path(journal.observed, head.version)?,
            latest,
            shown,
            saved,
        })
    }
}

/// Every verdict, from the evidence alone.
pub(super) fn judge(evidence: &Evidence) -> Judgement {
    let fresh = evidence.observed.is_none();
    let (verdict, observed) = verdict(evidence.path.as_ref(), fresh, evidence.shown);
    Judgement {
        verdict,
        observe: observed.map(|observed| Advance {
            observed: Some(observed),
            clears: false,
        }),
        next: next_upload(evidence),
        settle: evidence.saved.as_ref().map(|saved| settle(evidence, saved)),
    }
}

/// SPEC-REPLAY-1. The first conflict or drop on the signed path decides
/// before any reply, and a drop is observed only along an unbroken path:
/// past a gap the skipped records may be another history. Then the live
/// record is judged against the whole path. A first observation needs no
/// continuity, only no stop. Returns the verdict and the observation it
/// moves to.
fn verdict(
    path: Option<&(Walk, Checkpoint)>,
    fresh: bool,
    shown: Shown,
) -> (Result<Verdict>, Option<Observed>) {
    if let Some((walk, at)) = path
        && (walk.dropped || walk.conflict)
    {
        let observed = (walk.dropped && !walk.gap).then_some(Observed {
            revision: walk.revision,
            digest: walk.digest,
            binding: *at,
        });
        return (Ok(compare(Some(walk), None)), observed);
    }
    let record = match shown {
        Shown::Record(live, at) => Some((live, at)),
        // A withheld replacement has a signed path, so its absence is a
        // stop like any absence after one.
        Shown::Absent | Shown::Withheld => None,
        Shown::Failed(error) => return (Err(error), None),
    };
    let walk = path.map(|(walk, _)| walk);
    let verdict = match compare(walk, record.as_ref().map(|(live, _)| live)) {
        Verdict::Repeat | Verdict::Successor | Verdict::Migrated | Verdict::Gap if fresh => {
            Verdict::New
        }
        verdict => verdict,
    };
    let observed = record
        .filter(|_| verdict.observes())
        .map(|(live, binding)| Observed {
            revision: live.revision,
            digest: live.digest,
            binding,
        });
    (Ok(verdict), observed)
}

/// SPEC-REPLAY-3 before a first send, from durable evidence alone: a new
/// upload goes over an observation in the head's epoch, or over the drop
/// that still stands. With no observation, the book must have no signed
/// history: a drop or replacement is observed first. A saved upload
/// settles first.
fn next_upload(evidence: &Evidence) -> Result<(u32, Option<Hash>)> {
    if evidence.saved.is_some() {
        return Err(Error::Pending);
    }
    let standing = match &evidence.latest {
        Some((entry, _)) => signed_drop(entry)?,
        None => None,
    };
    let base = match (evidence.observed, standing) {
        (Some(seen), _) if seen.binding.epoch == evidence.epoch => (seen.revision, seen.digest),
        (Some(seen), Some(drop))
            if (seen.revision, seen.digest) == (drop.revision, drop.digest) =>
        {
            (drop.revision, drop.digest)
        }
        (None, None) if evidence.latest.is_none() => return Ok((1, None)),
        _ => return Err(Error::Refused),
    };
    let revision = base.0.checked_add(1).ok_or(Error::Refused)?;
    Ok((revision, Some(base.1)))
}

/// SPEC-REPLAY-3: look the upload up in the settle table. A failed read
/// takes no signed evidence away: it is reported only when the evidence
/// cannot decide, and a Hub behind the reader is only missing evidence.
/// Confirmation clears the intent and judges the upload like any record at
/// its writer state, so a conflict keeps the old observation, and a later
/// observe walks on to its migrations or drop.
fn settle(evidence: &Evidence, saved: &Saved) -> (Result<Settle>, Option<Advance>) {
    let current = match evidence.shown {
        Shown::Record(live, _) => Current::Record(live),
        Shown::Absent => Current::Absent,
        Shown::Withheld => Current::Withheld,
        Shown::Failed(_) => Current::Behind,
    };
    let facts = Settling {
        epoch: evidence.epoch,
        current,
        saved: &saved.walk,
        base: saved.base.as_ref(),
        observed: evidence
            .path
            .as_ref()
            .filter(|_| evidence.observed.is_some())
            .map(|(walk, _)| walk),
    };
    let upload = &saved.upload;
    let settled = decide(Journaled::of(upload), seen(&facts), found(upload, &facts));
    match (settled, evidence.shown) {
        (Settle::Unconfirmed, Shown::Failed(error)) if error != Error::Behind => (Err(error), None),
        (Settle::Confirmed | Settle::ConfirmedLost, _) => {
            let ours = Live {
                revision: upload.revision,
                digest: upload.digest,
                predecessor: upload.base,
                dropped: false,
            };
            let fresh = evidence.observed.is_none();
            let (_, observed) = verdict(
                saved.path.as_ref(),
                fresh,
                Shown::Record(ours, saved.writer),
            );
            let advance = Advance {
                observed,
                clears: true,
            };
            (Ok(settled), Some(advance))
        }
        _ => (Ok(settled), None),
    }
}

/// What a saved envelope says about itself: its upload fields and the head
/// of the writer state it cites.
pub(super) fn header(envelope: &[u8]) -> Result<(Upload, Hash)> {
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
    let upload = Upload {
        revision: u32::try_from(header.field(4)?.uint()?).map_err(|_| Error::Invalid)?,
        digest: sha256(envelope),
        base: if predecessor.is_null() {
            None
        } else {
            Some(fixed(predecessor)?)
        },
        epoch: header.field(5)?.uint()?,
    };
    Ok((upload, fixed(binding.field(1)?)?))
}

/// The adopted chain, read for one book.
struct Chain<'a> {
    roster: &'a DurableRoster,
    book: &'a Id,
    head: Checkpoint,
}

impl Chain<'_> {
    fn saved(&self, envelope: &[u8], observed: Option<Observed>) -> Result<Saved> {
        let (upload, writer) = header(envelope)?;
        let until = self.head.version;
        let (walk, _) = self.walk(upload.revision, upload.digest, &writer, until)?;
        let base = match upload.base {
            Some(digest) => {
                let revision = upload.revision.checked_sub(1).ok_or(Error::Invalid)?;
                Some(self.walk(revision, digest, &writer, until)?.0)
            }
            None => None,
        };
        let writer = self.roster.find(&writer).map_err(store)?;
        let writer = writer.ok_or(Error::Refused)?.checkpoint();
        Ok(Saved {
            upload,
            walk,
            base,
            path: self.path(observed, writer.version)?,
            writer,
        })
    }

    /// The signed path up to version `until`: walked from the observation,
    /// or with none from the earliest manifest entry.
    fn path(&self, observed: Option<Observed>, until: u64) -> Result<Option<(Walk, Checkpoint)>> {
        let (revision, digest, from) = match observed {
            Some(seen) => (seen.revision, seen.digest, seen.binding.head),
            None => match self.earliest_entry(until)? {
                Some((entry, from)) => (entry.revision, entry.digest, from),
                None => return Ok(None),
            },
        };
        self.walk(revision, digest, &from, until).map(Some)
    }

    /// The live record a reply shows, checked against this chain. A record
    /// that cites unadopted state stays pending: catch-up already ran.
    fn shown(
        &self,
        content_key: &[u8; 32],
        observed: Option<Observed>,
        latest: Option<(Entry, Checkpoint)>,
        reply: Reply,
    ) -> Result<Shown> {
        reply.roster?;
        let record = reply.record?;
        match record.first() {
            Some(0xf6) if record.len() == 1 => return self.absence(observed, latest),
            Some(0x82) => return self.dropped(&record, latest),
            _ => {}
        }
        let opened = client::open_position(self.roster, content_key, self.book, &record).map_err(
            |error| match error {
                Error::Ahead => Error::Pending,
                error => error,
            },
        )?;
        let live = Live {
            revision: opened.revision,
            digest: opened.digest,
            predecessor: opened.predecessor,
            dropped: false,
        };
        Ok(Shown::Record(live, opened.binding.state()))
    }

    /// The one rule for Hub absence (SPEC-REPLAY-1, SPEC-CUTOVER-2): it is
    /// evidence only once catch-up has verified that the Hub's chain ends at
    /// the pinned head, and the observation is past the book's last adopted
    /// manifest entry. Otherwise that entry decides: a drop stands as the
    /// live record, and a replacement is being withheld.
    fn absence(
        &self,
        observed: Option<Observed>,
        latest: Option<(Entry, Checkpoint)>,
    ) -> Result<Shown> {
        let Some((entry, at)) = latest else {
            return Ok(Shown::Absent);
        };
        if covers(observed, &entry)? {
            return Ok(Shown::Absent);
        }
        Ok(match signed_drop(&entry)? {
            Some(drop) => Shown::Record(drop, at),
            None => Shown::Withheld,
        })
    }

    /// A drop proof standing for the live record. Its rotation must be the
    /// exact adopted successor and hold the book's last signed entry, a
    /// drop: SPEC-CUTOVER-2 keeps a drop as the base until a re-upload or a
    /// later manifest entry supersedes it.
    fn dropped(&self, reply: &[u8], latest: Option<(Entry, Checkpoint)>) -> Result<Shown> {
        let proof = client::drop_proof(reply)?;
        if proof.book != *self.book {
            return Err(Error::Refused);
        }
        let state = self.adopted(&proof)?.ok_or(Error::Pending)?;
        match latest {
            Some((entry, at)) if at == state => Ok(Shown::Record(
                signed_drop(&entry)?.ok_or(Error::Refused)?,
                at,
            )),
            _ => Err(Error::Refused),
        }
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

    /// The last manifest entry for the book, and the state whose rotation
    /// signed it.
    fn latest_entry(&self) -> Result<Option<(Entry, Checkpoint)>> {
        for version in (1..=self.head.version).rev() {
            let signed = self.roster.successor(version).map_err(store)?;
            let signed = signed.ok_or(Error::Store)?;
            if let Some(entry) = client::manifest_entry(signed, self.book)? {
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

    /// The first manifest entry for the book up to version `until`, and the
    /// head of the state its rotation advances from.
    fn earliest_entry(&self, until: u64) -> Result<Option<(Entry, Hash)>> {
        let mut from = self.head.collection;
        for version in 1..=until {
            let signed = self.roster.successor(version).map_err(store)?;
            let signed = signed.ok_or(Error::Store)?;
            if let Some(entry) = client::manifest_entry(signed, self.book)? {
                return Ok(Some((entry, from)));
            }
            from = client::successor_head(signed)?;
        }
        Ok(None)
    }

    /// Walk the book's signed history from (`revision`, `digest`) at state
    /// `from` through each later rotation up to version `until`, edge by
    /// edge. An entry for the position follows its edge. An entry past it
    /// is a gap, and the walk goes on from that entry. An entry at or below
    /// it with another digest is a conflict. The walk ends at the first
    /// conflict or drop. Also returns the state that adopted the last edge.
    fn walk(
        &self,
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
            let Some(entry) = client::manifest_entry(signed, self.book)? else {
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

/// Where a book's signed history leads from a record, edge by edge: the
/// revision it starts from, the last revision and digest reached, and how
/// many edges were followed unbroken from the record itself. The walk ends
/// at the first signed drop or conflicting entry. An entry past the
/// position is a gap: the walk goes on from it, but continuity is lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Walk {
    origin: u32,
    revision: u32,
    digest: Hash,
    edges: usize,
    /// The last edge was a signed drop.
    dropped: bool,
    /// An entry skipped revisions this walk never saw.
    gap: bool,
    /// An entry at or below the position named another record.
    conflict: bool,
}

impl Walk {
    fn from(revision: u32, digest: Hash) -> Self {
        Self {
            origin: revision,
            revision,
            digest,
            edges: 0,
            dropped: false,
            gap: false,
            conflict: false,
        }
    }
}

/// A verified live record in the current epoch, or the signed drop that
/// stands for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Live {
    revision: u32,
    digest: Hash,
    predecessor: Option<Hash>,
    dropped: bool,
}

/// Compare `live` with the signed path `walk` from the observation; `None`
/// when nothing was observed. The first conflicting entry or drop on that
/// path decides before the live record. The live record is then judged
/// against the whole path, gap or not: below its end, or at its start or
/// end with another digest, is a stop. After a gap, only what would
/// continue the path is a gap. Compare on revision and digest only; the
/// record is already verified in the current epoch.
fn compare(walk: Option<&Walk>, live: Option<&Live>) -> Verdict {
    match walk {
        Some(walk) if walk.conflict => return Verdict::Conflict,
        Some(walk) if walk.dropped => return Verdict::Dropped,
        _ => {}
    }
    match continuity(walk, live) {
        Verdict::Repeat | Verdict::Successor | Verdict::Migrated
            if walk.is_some_and(|walk| walk.gap) =>
        {
            Verdict::Gap
        }
        Verdict::New | Verdict::Successor | Verdict::Migrated
            if live.is_some_and(|live| live.dropped) =>
        {
            Verdict::Dropped
        }
        verdict => verdict,
    }
}

fn continuity(walk: Option<&Walk>, live: Option<&Live>) -> Verdict {
    let (walk, live) = match (walk, live) {
        (None, None) => return Verdict::Nothing,
        (None, Some(_)) => return Verdict::New,
        (Some(_), None) => return Verdict::Absent,
        (Some(walk), Some(live)) => (walk, live),
    };
    if live.digest == walk.digest {
        return if walk.edges == 0 {
            Verdict::Repeat
        } else {
            Verdict::Migrated
        };
    }
    if live.revision == walk.revision || live.revision == walk.origin {
        Verdict::Conflict
    } else if live.revision < walk.revision {
        Verdict::Regression
    } else if walk.revision.checked_add(1) != Some(live.revision) {
        Verdict::Gap
    } else if live.predecessor == Some(walk.digest) {
        Verdict::Successor
    } else {
        Verdict::Conflict
    }
}

/// A saved upload as SPEC-REPLAY-3 sees it: the exact envelope's revision,
/// digest and key_epoch, and its base digest, None for a first revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Upload {
    pub revision: u32,
    digest: Hash,
    base: Option<Hash>,
    epoch: u64,
}

/// The current record as the settle table sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Current {
    /// A verified live record, or the standing signed drop.
    Record(Live),
    /// Absence the adopted manifests do not contradict.
    Absent,
    /// Absence where the adopted manifests prove a live replacement.
    Withheld,
    /// No live evidence, such as a Hub whose chain does not end at the
    /// pinned head, or a head older than the upload.
    Behind,
}

/// The settle table's inputs for one saved upload.
struct Settling<'a> {
    /// The verified head's key_epoch.
    epoch: u64,
    current: Current,
    /// The signed history walked from the upload itself.
    saved: &'a Walk,
    /// The signed history walked from the base; None for a first revision.
    base: Option<&'a Walk>,
    /// The signed history walked from this reader's durable observation;
    /// None if it has observed nothing.
    observed: Option<&'a Walk>,
}

/// The settle table's rows, part one: what the journal holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Journaled {
    First,
    OverBase,
}

impl Journaled {
    fn of(upload: &Upload) -> Self {
        if upload.base.is_some() {
            Self::OverBase
        } else {
            Self::First
        }
    }
}

/// The settle table's rows, part two: the durable observation against the
/// current record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    Nothing,
    Consistent,
    /// SPEC-REPLAY-1 stops automatic action: conflict, regression or
    /// absence after observation.
    Contradicted,
}

/// The settle table's columns: what the evidence proves about the upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Found {
    /// The exact envelope is live.
    Ours,
    /// Signed edges carry the exact envelope to a replacement.
    Migrated,
    /// Signed edges end in a drop of the exact envelope.
    OursDropped,
    /// The live record is the base, in the upload's epoch.
    Base,
    /// The epoch advanced and the live record is the base carried only by
    /// signed replacement edges.
    MigratedBase {
        revision: u32,
        digest: Hash,
    },
    /// A signed drop of a record other than the upload.
    OtherDropped,
    /// Another live record.
    Competing,
    Withheld,
    /// Verified absence in the upload's epoch.
    Absent,
    /// Verified absence after the epoch advanced.
    AbsentRotated,
    Behind,
}

fn seen(facts: &Settling<'_>) -> Seen {
    let Some(walk) = facts.observed else {
        return Seen::Nothing;
    };
    let live = match &facts.current {
        Current::Record(live) => Some(live),
        Current::Absent => None,
        // Only the signed path can contradict without a record.
        Current::Withheld | Current::Behind if walk.conflict => return Seen::Contradicted,
        Current::Withheld | Current::Behind => return Seen::Consistent,
    };
    match compare(Some(walk), live) {
        Verdict::Conflict | Verdict::Regression | Verdict::Absent => Seen::Contradicted,
        _ => Seen::Consistent,
    }
}

/// SPEC-REPLAY-3 rule 1 comes first: our digest, live or proven by a signed
/// edge, decides before any Hub absence or withholding. Then signed edges
/// from the base that are no clean migration, a drop or another record,
/// decide rule 4 before any live reply.
fn found(upload: &Upload, facts: &Settling<'_>) -> Found {
    if let Current::Record(live) = facts.current
        && live.digest == upload.digest
    {
        return Found::Ours;
    }
    // Only an unbroken edge from our digest names it.
    if facts.saved.dropped && !facts.saved.gap {
        return Found::OursDropped;
    }
    if facts.saved.edges > 0 {
        return Found::Migrated;
    }
    let rotated = match facts.epoch.cmp(&upload.epoch) {
        core::cmp::Ordering::Less => return Found::Behind,
        core::cmp::Ordering::Equal => false,
        core::cmp::Ordering::Greater => true,
    };
    if let Some(base) = facts.base
        && (base.dropped || base.gap || base.conflict)
    {
        return if base.dropped && !base.gap {
            Found::OtherDropped
        } else {
            Found::Competing
        };
    }
    let live = match facts.current {
        Current::Record(live) => live,
        Current::Absent if rotated => return Found::AbsentRotated,
        Current::Absent => return Found::Absent,
        Current::Withheld => return Found::Withheld,
        Current::Behind => return Found::Behind,
    };
    match facts.base {
        Some(_) if !rotated && upload.base == Some(live.digest) => Found::Base,
        // Past the check above, any edge is a clean migration.
        Some(base) if rotated && base.edges > 0 && base.digest == live.digest => {
            Found::MigratedBase {
                revision: base.revision,
                digest: base.digest,
            }
        }
        _ if live.dropped => Found::OtherDropped,
        _ => Found::Competing,
    }
}

/// SPEC-REPLAY-3 rules 1 to 4 as one table: a row per journal state and
/// observation, a column per `Found`. Every cell is spelled out so a new
/// column must be decided in every row.
fn decide(journaled: Journaled, seen: Seen, found: Found) -> Settle {
    use Found::*;
    use Settle::*;
    match (journaled, seen) {
        // A stop authorizes no write and no prompt; only rule 1 settles.
        (_, Seen::Contradicted) => match found {
            Ours | Migrated => Confirmed,
            OursDropped => ConfirmedLost,
            Base
            | MigratedBase { .. }
            | OtherDropped
            | Competing
            | Withheld
            | Absent
            | AbsentRotated
            | Behind => Unconfirmed,
        },
        (Journaled::First, Seen::Nothing) => match found {
            Ours | Migrated => Confirmed,
            OursDropped => ConfirmedLost,
            Absent => RetryExact,
            AbsentRotated => Reseal {
                revision: 1,
                predecessor: None,
            },
            OtherDropped | Competing => Choice,
            // A first revision has no base.
            Base | MigratedBase { .. } | Withheld | Behind => Unconfirmed,
        },
        // The reader saw a record, so a first revision is never sent
        // automatically.
        (Journaled::First, Seen::Consistent) => match found {
            Ours | Migrated => Confirmed,
            OursDropped => ConfirmedLost,
            OtherDropped | Competing => Choice,
            Base | MigratedBase { .. } | Withheld | Absent | AbsentRotated | Behind => Unconfirmed,
        },
        (Journaled::OverBase, Seen::Nothing | Seen::Consistent) => match found {
            Ours | Migrated => Confirmed,
            OursDropped => ConfirmedLost,
            Base => RetryExact,
            MigratedBase { revision, digest } => match revision.checked_add(1) {
                Some(revision) => Reseal {
                    revision,
                    predecessor: Some(digest),
                },
                None => Choice,
            },
            OtherDropped | Competing => Choice,
            Withheld | Absent | AbsentRotated | Behind => Unconfirmed,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: [Hash; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];

    fn live(revision: u32, digest: Hash, predecessor: Option<Hash>) -> Live {
        Live {
            revision,
            digest,
            predecessor,
            dropped: false,
        }
    }

    // TEST-S6-01. Repeat, successor, regression, equal revision with another
    // digest, a next revision over another base, absence and a gap, each
    // against the same observation.
    #[test]
    fn a_record_is_judged_by_revision_and_digest_continuity() {
        let at = Walk::from(3, D[0]);
        let judged = |live: Option<Live>| compare(Some(&at), live.as_ref());
        assert_eq!(judged(Some(live(3, D[0], None))), Verdict::Repeat);
        assert_eq!(judged(Some(live(4, D[1], Some(D[0])))), Verdict::Successor);
        assert_eq!(judged(Some(live(3, D[1], Some(D[2])))), Verdict::Conflict);
        assert_eq!(judged(Some(live(2, D[1], None))), Verdict::Regression);
        assert_eq!(judged(None), Verdict::Absent);
        // A next revision over another base is conflicting ancestry; only a
        // skipped revision is a gap.
        assert_eq!(judged(Some(live(4, D[1], Some(D[2])))), Verdict::Conflict);
        assert_eq!(judged(Some(live(5, D[1], Some(D[0])))), Verdict::Gap);
        assert_eq!(compare(None, Some(&live(5, D[1], None))), Verdict::New);
        assert_eq!(compare(None, None), Verdict::Nothing);
    }

    // Signed migration edges move the comparison point, so the migrated copy
    // needs no new choice and an edit on top of it is a successor.
    #[test]
    fn migration_edges_carry_the_observation_forward() {
        let migrated = Walk {
            revision: 5,
            digest: D[2],
            edges: 2,
            dropped: false,
            gap: false,
            conflict: false,
            origin: 3,
        };
        let judged = |walk: &Walk, live: Option<Live>| compare(Some(walk), live.as_ref());
        assert_eq!(
            judged(&migrated, Some(live(5, D[2], Some(D[1])))),
            Verdict::Migrated
        );
        assert_eq!(
            judged(&migrated, Some(live(6, D[3], Some(D[2])))),
            Verdict::Successor
        );
        assert_eq!(
            judged(&migrated, Some(live(4, D[1], Some(D[0])))),
            Verdict::Regression
        );
        // A walk that crosses a signed drop shows the loss, whether the
        // live record is the drop, nothing, or a re-upload over it. From
        // the observed drop itself, the re-upload is a successor.
        let dropped = Walk {
            dropped: true,
            ..migrated
        };
        let drop = Live {
            dropped: true,
            ..live(5, D[2], Some(D[1]))
        };
        let reupload = live(6, D[3], Some(D[2]));
        assert_eq!(judged(&dropped, Some(drop)), Verdict::Dropped);
        assert_eq!(compare(None, Some(&drop)), Verdict::Dropped);
        assert_eq!(judged(&dropped, None), Verdict::Dropped);
        assert_eq!(judged(&dropped, Some(reupload)), Verdict::Dropped);
        assert_eq!(
            judged(&Walk::from(5, D[2]), Some(reupload)),
            Verdict::Successor
        );
        assert_eq!(
            judged(&dropped, Some(live(4, D[1], Some(D[0])))),
            Verdict::Dropped
        );
        // A conflicting entry on the path stops before anything after it,
        // and a gap gives no continuity even to a matching record.
        let conflict = Walk {
            conflict: true,
            ..migrated
        };
        assert_eq!(
            judged(&conflict, Some(live(6, D[3], Some(D[2])))),
            Verdict::Conflict
        );
        assert_eq!(judged(&conflict, None), Verdict::Conflict);
        let gap = Walk {
            gap: true,
            ..migrated
        };
        assert_eq!(judged(&gap, Some(live(5, D[2], Some(D[1])))), Verdict::Gap);
        assert_eq!(judged(&gap, None), Verdict::Absent);
        // A gap masks nothing else: the observed revision or the end with
        // another digest conflicts, below the end regresses, and a next
        // revision over another base conflicts.
        for (record, verdict) in [
            (live(3, D[3], None), Verdict::Conflict),
            (live(5, D[3], None), Verdict::Conflict),
            (live(4, D[3], None), Verdict::Regression),
            (live(6, D[3], Some(D[0])), Verdict::Conflict),
            (live(6, D[3], Some(D[2])), Verdict::Gap),
            (live(7, D[3], None), Verdict::Gap),
        ] {
            assert_eq!(judged(&gap, Some(record)), verdict, "{record:?}");
        }
        // Without the edges the same records are a gap.
        let unwalked = Walk::from(3, D[0]);
        assert_eq!(
            judged(&unwalked, Some(live(5, D[2], Some(D[1])))),
            Verdict::Gap
        );
    }

    // The settle table, one entry per cell. Columns, in order: Ours,
    // Migrated, OursDropped, Base, MigratedBase, OtherDropped, Competing,
    // Withheld, Absent, AbsentRotated, Behind. C confirm, L confirm then
    // report the loss, R retry exact, S reseal, H reader choice, U
    // unconfirmed.
    #[test]
    fn every_settle_cell_is_decided() {
        const COLUMNS: [Found; 11] = [
            Found::Ours,
            Found::Migrated,
            Found::OursDropped,
            Found::Base,
            Found::MigratedBase {
                revision: 4,
                digest: D[2],
            },
            Found::OtherDropped,
            Found::Competing,
            Found::Withheld,
            Found::Absent,
            Found::AbsentRotated,
            Found::Behind,
        ];
        let table = [
            (Journaled::First, Seen::Nothing, "CCLUUHHURSU"),
            (Journaled::First, Seen::Consistent, "CCLUUHHUUUU"),
            (Journaled::First, Seen::Contradicted, "CCLUUUUUUUU"),
            (Journaled::OverBase, Seen::Nothing, "CCLRSHHUUUU"),
            (Journaled::OverBase, Seen::Consistent, "CCLRSHHUUUU"),
            (Journaled::OverBase, Seen::Contradicted, "CCLUUUUUUUU"),
        ];
        for (journaled, seen, row) in table {
            for (found, code) in COLUMNS.into_iter().zip(row.chars()) {
                let expected = match code {
                    'C' => Settle::Confirmed,
                    'L' => Settle::ConfirmedLost,
                    'R' => Settle::RetryExact,
                    'S' if journaled == Journaled::First => Settle::Reseal {
                        revision: 1,
                        predecessor: None,
                    },
                    'S' => Settle::Reseal {
                        revision: 5,
                        predecessor: Some(D[2]),
                    },
                    'H' => Settle::Choice,
                    _ => Settle::Unconfirmed,
                };
                assert_eq!(
                    decide(journaled, seen, found),
                    expected,
                    "{journaled:?} {seen:?} {found:?}"
                );
            }
        }
        let last = Found::MigratedBase {
            revision: u32::MAX,
            digest: D[2],
        };
        assert_eq!(
            decide(Journaled::OverBase, Seen::Nothing, last),
            Settle::Choice
        );
    }

    fn upload(revision: u32, digest: Hash, base: Option<Hash>) -> Upload {
        Upload {
            revision,
            digest,
            base,
            epoch: 1,
        }
    }

    fn facts<'a>(epoch: u64, current: Current, saved: &'a Walk) -> Settling<'a> {
        Settling {
            epoch,
            current,
            saved,
            base: None,
            observed: None,
        }
    }

    fn drop(revision: u32, digest: Hash, predecessor: Hash) -> Live {
        Live {
            dropped: true,
            ..live(revision, digest, Some(predecessor))
        }
    }

    // TEST-S6-02. Rule 1 first: the exact envelope live, a signed edge from
    // it, or a signed drop of it decides before any absence, withholding or
    // a Hub behind the reader.
    #[test]
    fn our_digest_is_found_before_anything_else() {
        let saved = upload(4, D[1], Some(D[0]));
        let unwalked = Walk::from(4, D[1]);
        let migrated = Walk {
            revision: 5,
            digest: D[3],
            edges: 1,
            dropped: false,
            gap: false,
            conflict: false,
            origin: 4,
        };
        let lost = Walk {
            dropped: true,
            ..migrated
        };
        let check = |current, walk: &Walk| found(&saved, &facts(2, current, walk));
        let mine = live(4, D[1], Some(D[0]));
        assert_eq!(check(Current::Record(mine), &unwalked), Found::Ours);
        for current in [Current::Withheld, Current::Absent, Current::Behind] {
            assert_eq!(check(current, &migrated), Found::Migrated);
            assert_eq!(check(current, &lost), Found::OursDropped);
        }
        let edit = live(6, D[2], Some(D[3]));
        assert_eq!(check(Current::Record(edit), &migrated), Found::Migrated);
        // A drop reached only across a gap is not ours.
        let elsewhere = Walk {
            edges: 0,
            gap: true,
            ..lost
        };
        assert_eq!(check(Current::Absent, &elsewhere), Found::AbsentRotated);
        // Without the edge the same edit competes, and withholding is
        // only withholding.
        assert_eq!(check(Current::Record(edit), &unwalked), Found::Competing);
        assert_eq!(check(Current::Withheld, &unwalked), Found::Withheld);
        // A head older than the upload proves nothing.
        assert_eq!(
            found(&saved, &facts(0, Current::Record(edit), &unwalked)),
            Found::Behind
        );
    }

    // TEST-S6-02. The base in the upload's epoch, or after a rotation the
    // base carried only by replacement edges. Anything else after a
    // rotation, even the unmigrated base, competes or is a drop.
    #[test]
    fn the_base_is_found_by_epoch_and_edges() {
        let saved = upload(4, D[1], Some(D[0]));
        let unwalked = Walk::from(4, D[1]);
        let check = |epoch, base: &Walk, current| {
            found(
                &saved,
                &Settling {
                    base: Some(base),
                    ..facts(epoch, current, &unwalked)
                },
            )
        };
        let at = Walk::from(3, D[0]);
        assert_eq!(
            check(1, &at, Current::Record(live(3, D[0], None))),
            Found::Base
        );
        let migrated = Walk {
            revision: 4,
            digest: D[2],
            edges: 1,
            dropped: false,
            gap: false,
            conflict: false,
            origin: 3,
        };
        let copy = live(4, D[2], Some(D[0]));
        assert_eq!(
            check(2, &migrated, Current::Record(copy)),
            Found::MigratedBase {
                revision: 4,
                digest: D[2],
            }
        );
        let standing = drop(3, D[0], D[3]);
        assert_eq!(
            check(2, &at, Current::Record(standing)),
            Found::OtherDropped
        );
        let dropped = Walk {
            dropped: true,
            ..migrated
        };
        let base_drop = drop(4, D[2], D[0]);
        assert_eq!(
            check(2, &dropped, Current::Record(base_drop)),
            Found::OtherDropped
        );
        // The base itself after a rotation, and an edit over the copy.
        assert_eq!(
            check(2, &at, Current::Record(live(3, D[0], None))),
            Found::Competing
        );
        let edit = live(5, D[3], Some(D[2]));
        assert_eq!(check(2, &migrated, Current::Record(edit)), Found::Competing);
        // The same copy reached across a gap or past a conflict is no
        // migration of the base.
        for broken in [
            Walk {
                gap: true,
                ..migrated
            },
            Walk {
                conflict: true,
                ..migrated
            },
        ] {
            assert_eq!(check(2, &broken, Current::Record(copy)), Found::Competing);
        }
        assert_eq!(check(2, &migrated, Current::Absent), Found::AbsentRotated);
        assert_eq!(check(1, &at, Current::Absent), Found::Absent);
        // Signed edges from the base decide before any live reply.
        let gap = Walk {
            gap: true,
            ..migrated
        };
        for current in [Current::Withheld, Current::Absent, Current::Behind] {
            assert_eq!(check(2, &dropped, current), Found::OtherDropped);
            assert_eq!(check(2, &gap, current), Found::Competing);
        }
    }

    // SPEC-REPLAY-1 before SPEC-REPLAY-3. The durable observation against
    // the current record: a rollback contradicts it, a crossed drop does
    // not.
    #[test]
    fn the_observation_row_follows_the_replay_stops() {
        let unwalked = Walk::from(1, D[1]);
        let check = |observed: Option<&Walk>, current| {
            seen(&Settling {
                observed,
                ..facts(1, current, &unwalked)
            })
        };
        let creation = Walk::from(1, D[2]);
        assert_eq!(check(None, Current::Absent), Seen::Nothing);
        assert_eq!(check(Some(&creation), Current::Absent), Seen::Contradicted);
        assert_eq!(
            check(Some(&creation), Current::Record(live(1, D[3], None))),
            Seen::Contradicted
        );
        assert_eq!(
            check(Some(&creation), Current::Record(live(1, D[2], None))),
            Seen::Consistent
        );
        let crossed = Walk {
            revision: 2,
            digest: D[3],
            edges: 1,
            dropped: true,
            gap: false,
            conflict: false,
            origin: 1,
        };
        assert_eq!(
            check(Some(&crossed), Current::Record(drop(2, D[3], D[2]))),
            Seen::Consistent
        );
        // A conflict on the signed path contradicts without any record.
        let conflict = Walk {
            dropped: false,
            conflict: true,
            ..crossed
        };
        for current in [Current::Withheld, Current::Behind] {
            assert_eq!(check(Some(&crossed), current), Seen::Consistent);
            assert_eq!(check(Some(&conflict), current), Seen::Contradicted);
        }
    }

    fn checkpoint(version: u64, epoch: u64) -> Checkpoint {
        Checkpoint {
            version,
            epoch,
            head: [version as u8; 32],
            collection: [0; 32],
        }
    }

    // Each journal safeguard holds alone. A confirmation judges the upload
    // like any record, so a conflicting observation stays; and the journal
    // never lowers its high-water mark, whatever advance it is handed.
    #[test]
    fn a_journal_moves_only_as_judged_and_only_upward() {
        let at = checkpoint(1, 1);
        let seen = Observed {
            revision: 2,
            digest: D[1],
            binding: at,
        };
        let ours = live(2, D[2], Some(D[0]));
        let path = Some((Walk::from(2, D[1]), at));
        let evidence = Evidence {
            epoch: 1,
            observed: Some(seen),
            path,
            latest: None,
            shown: Shown::Record(ours, at),
            saved: Some(Saved {
                upload: upload(2, D[2], Some(D[0])),
                walk: Walk::from(2, D[2]),
                base: Some(Walk::from(1, D[0])),
                writer: at,
                path,
            }),
        };
        let Some((settled, Some(advance))) = judge(&evidence).settle else {
            panic!("no confirmation");
        };
        assert_eq!(settled, Ok(Settle::Confirmed));
        assert!(advance.clears);
        assert_eq!(advance.observed, None);

        let mut journal = Journal {
            observed: Some(seen),
            intent: None,
        };
        let to = |revision, digest| Advance {
            observed: Some(Observed {
                revision,
                digest,
                binding: at,
            }),
            clears: false,
        };
        for (revision, digest) in [(1, D[0]), (2, D[3])] {
            assert!(!journal.advance(to(revision, digest)));
            assert_eq!(journal.observed, Some(seen));
        }
        assert!(journal.advance(to(3, D[3])));
        assert_eq!(journal.observed.map(|seen| seen.revision), Some(3));
    }
}
