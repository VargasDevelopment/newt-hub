//! The one place a sync verdict comes from (SPEC-REPLAY-1 to 3), and the
//! journal it guards. `Evidence::gather` is the only constructor of the
//! evidence: in one pass it takes the journal, walks the signed chain this
//! reader has adopted and checks an optional live read against that chain.
//! `judge` is a pure function of the result. A saved upload is settled from
//! one set of facts, each drawn from every source at once, so no rule reads
//! a source on its own. The journal's fields are private here: its
//! observation rises, its rival is set once, and its saved upload clears,
//! only as a `Judgement` or the reader's answer proves, and an upload is
//! journaled only when sealed by a `Plan` from `judge`. A judgement's
//! decision opens only by applying its proofs to the journal, so what this
//! reader has proved never depends on which action learned it. A reply the
//! observation refuses proves nothing: only signed and durable evidence
//! still count.

use std::vec::Vec;

use super::{
    live::{Admitted, Reply},
    store,
};
use crate::{
    crypto::{NetworkEntropy, TryCryptoRng, sha256},
    hub::{
        Hash, Id,
        client::{self, Binding, DropProof, Edge, Entry, Error, Position, Result},
        codec, fixed,
    },
    record::{Observed, Settle, Verdict},
    roster::{Checkpoint, durable::DurableRoster},
    wire::{Form, Name},
};

/// Everything a verdict may depend on. Only `gather` makes one, and only
/// `judge` reads it.
#[derive(Clone)]
pub(super) struct Evidence {
    /// The verified head.
    head: Checkpoint,
    /// The session holds the head epoch's content key.
    keyed: bool,
    /// This pass already sent the saved upload once.
    sent: bool,
    observed: Option<Observed>,
    /// The signed path from the observation, or with none from the
    /// earliest adopted entry, to the head.
    path: Option<(Walk, Checkpoint)>,
    /// The book's last adopted manifest entry and the state that signed it.
    latest: Option<(Entry, Checkpoint)>,
    /// The signed drop that entry makes the live record, if it is one.
    standing: Option<Live>,
    /// The held rival.
    rival: Option<Observed>,
    /// A position waits for the reader's answer or accepted work for the
    /// reader boot.
    waiting: bool,
    shown: Shown,
    /// The plaintext locator of the record `shown`, when it opened.
    locator: Option<Vec<u8>>,
    saved: Option<Saved>,
}

/// What a live read proves once checked against the adopted chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shown {
    /// A verified live record, or the standing signed drop, at its state.
    Record(Live, Checkpoint),
    /// Absence that the adopted manifests do not contradict.
    Absent,
    /// Absence where the adopted manifests prove a live replacement.
    Withheld,
    /// No evidence: nothing read, a failed or unverifiable read, or a Hub
    /// whose chain does not end at the pinned head.
    Failed(Error),
}

/// A saved upload and the signed history around it.
#[derive(Clone)]
struct Saved {
    upload: Upload,
    /// Walked from the upload itself at its writer state.
    walk: Walk,
    /// The state that adopted `walk`'s last edge.
    walk_at: Checkpoint,
    /// Walked from its base, and the state that adopted the walk's last
    /// edge; None for a first revision.
    base: Option<(Walk, Checkpoint)>,
    /// The adopted writer state the upload cites. A confirmed upload is
    /// judged like any record at this state, after the path up to it.
    writer: Checkpoint,
    path: Option<(Walk, Checkpoint)>,
}

/// What `judge` decides and what it proves. Only `Journal::apply` opens
/// the decision, after keeping every proof.
pub(super) struct Judgement {
    decision: Decision,
    /// The confirmed upload's observation, then the live record's.
    observed: [Option<Observed>; 2],
    /// A verified record competing with the saved upload, where it stands,
    /// to offer as the choice.
    rival: Option<Candidate>,
    /// The saved upload is confirmed.
    clears: bool,
    /// The live record to offer the reader: new, a successor or past a gap.
    offer: Option<Candidate>,
    /// A signed drop on the deciding walk, reached along an unbroken path:
    /// there is no position to offer.
    drop: Option<Observed>,
}

/// What each action acts on.
pub(super) struct Decision {
    /// SPEC-REPLAY-1 for the live record.
    pub verdict: Result<Verdict>,
    /// A new upload's revision and predecessor.
    pub next: Result<Plan>,
    /// SPEC-REPLAY-3 for the saved upload; None when nothing is saved.
    pub settle: Option<Settlement>,
}

/// SPEC-REPLAY-3's next step for a saved upload.
pub(super) enum Settlement {
    /// Report this.
    Done(Result<Settle>),
    /// Send the saved bytes again.
    Retry,
    /// Journal the saved locator sealed by this plan, then send it.
    Reseal(Plan),
}

/// Permission from `judge` to journal an upload: its revision and
/// predecessor, written by the verified head.
pub(super) struct Plan {
    revision: u32,
    predecessor: Option<Hash>,
    writer: Checkpoint,
}

impl Plan {
    /// Seal `locator` as planned, ready to journal before its first send.
    pub(super) fn seal(
        self,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        content_key: &[u8; 32],
        book: &Id,
        locator: Vec<u8>,
    ) -> Result<Staged> {
        let envelope = client::seal_position(
            entropy,
            content_key,
            &Position {
                book: *book,
                revision: self.revision,
                predecessor: self.predecessor,
                binding: Binding::Writer(self.writer),
                locator: &locator,
            },
        )?;
        Ok(Staged(Intent { envelope, locator }))
    }
}

/// An upload sealed by a `Plan`: the only thing a journal saves.
pub(super) struct Staged(Intent);

/// One book's durable sync state. The observation only moves forward, a
/// held rival is never replaced, and the saved upload only clears, by a
/// judgement applied to it, by the reader's answer, or because a signed
/// drop left nothing to choose. Waiting offers and accepted work have their
/// own slots, so neither ever displaces the other. A saved upload and a
/// position the reader has not settled exclude each other, except a rival,
/// which only ever holds the upload: so no upload overwrites a position the
/// reader has not answered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Journal {
    observed: Option<Observed>,
    intent: Option<Intent>,
    /// The position waiting for the reader's answer (SPEC-REPLAY-2), saved
    /// with its observation before anyone is asked.
    offer: Option<Offer>,
    /// The position the reader accepted, waiting for the reader boot.
    staged: Option<Stage>,
}

/// A verified record and its plaintext locator. The locator stays outside
/// any sealed state, so the reader boot applies it with no Hub key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub record: Observed,
    pub locator: Vec<u8>,
    /// Offered past a gap, so the prompt says so.
    pub gap: bool,
}

/// A position waiting for the reader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub candidate: Candidate,
    /// The first verified record competing with the saved upload. It and
    /// the upload clear together, only by the reader's answer, whatever the
    /// Hub serves or confirms later. A rival is always offered, so a held
    /// rival always has a prompt.
    pub rival: bool,
}

/// An accepted position and what the reader approved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stage {
    pub candidate: Candidate,
    pub accepted: Accepted,
}

/// What the reader approved, saved before the reboot into the reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// Committed with local progress, so a restart can tell the apply
    /// landed.
    pub apply: Hash,
    /// Local progress when the reader approved. Any other needs a new
    /// choice.
    pub progress: Hash,
    /// The reader approved a labelled approximation.
    pub approximate: bool,
    /// Commits tried and not confirmed.
    pub attempts: u8,
}

/// A saved upload. The plaintext locator lets it be resealed after the old
/// content key is retired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    pub envelope: Vec<u8>,
    pub locator: Vec<u8>,
}

const MAGIC: &[u8] = b"NHB2";

impl Journal {
    /// The last verified record: the comparison point for the next one.
    pub fn observed(&self) -> Option<Observed> {
        self.observed
    }

    pub fn intent(&self) -> Option<&Intent> {
        self.intent.as_ref()
    }

    /// The held rival.
    pub fn rival(&self) -> Option<Observed> {
        self.offer
            .as_ref()
            .filter(|offer| offer.rival)
            .map(|offer| offer.candidate.record)
    }

    pub fn offer(&self) -> Option<&Offer> {
        self.offer.as_ref()
    }

    pub fn staged(&self) -> Option<&Stage> {
        self.staged.as_ref()
    }

    /// The reader's answer to the waiting offer (SPEC-REPLAY-2,
    /// SPEC-REPLAY-3 rule 4). Either answer observes the offered record, so
    /// it is never offered again and a later upload builds on it, and a
    /// rival clears with its intent. `accepted` stages the position for the
    /// reader boot. Nothing is answered while a stage waits.
    pub(super) fn answer(&mut self, accepted: Option<Accepted>) {
        if self.staged.is_some() {
            return;
        }
        let Some(offer) = self.offer.take() else {
            return;
        };
        rise(&mut self.observed, offer.candidate.record);
        if offer.rival {
            self.intent = None;
        }
        self.staged = accepted.map(|accepted| Stage {
            candidate: offer.candidate,
            accepted,
        });
    }

    /// Settle accepted work: applied, or refused without a word.
    pub(super) fn retire(&mut self) {
        self.staged = None;
    }

    /// Turn accepted work back into the same prompt: local progress
    /// changed, the passage became approximate or every commit is used. A
    /// waiting offer is newer and asks in its place.
    pub(super) fn reask(&mut self) {
        if let Some(stage) = self.staged.take()
            && self.offer.is_none()
        {
            self.offer = Some(Offer {
                candidate: stage.candidate,
                rival: false,
            });
        }
    }

    /// Count a commit before it is tried, so a commit that resets the
    /// device is bounded too.
    pub(super) fn attempt(&mut self) {
        if let Some(stage) = &mut self.staged {
            stage.accepted.attempts = stage.accepted.attempts.saturating_add(1);
        }
    }

    /// Save an upload before its first send, or its resealed bytes.
    pub(super) fn stage(&mut self, staged: Staged) {
        self.intent = Some(staged.0);
    }

    /// Keep everything `judgement` proves, then open its decision: a
    /// confirmation, a kept position and a rival always, and the live
    /// record's offer and observation only when `observes`, for the caller
    /// that reports it (SPEC-REPLAY-2). The observation rises past a
    /// position only with its offer saved, and a held rival is never
    /// replaced, so it is the same whichever action or order found one. A
    /// plain offer waits for no saved upload. Returns whether the journal
    /// changed.
    pub(super) fn apply(&mut self, judgement: Judgement, observes: bool) -> (bool, Decision) {
        let [own, live] = judgement.observed;
        let mut grew = own.is_some_and(|own| rise(&mut self.observed, own));
        // `judge` clears or keeps nothing while a rival is held. A kept
        // position clears the upload over the signed drop that decided it
        // (SPEC-CUTOVER-2), so local progress uploads again.
        let kept = matches!(
            judgement.decision.settle,
            Some(Settlement::Done(Ok(Settle::Kept)))
        );
        if judgement.clears || kept {
            grew |= self.intent.take().is_some();
        }
        if let Some(drop) = judgement.drop.filter(|_| kept) {
            grew |= rise(&mut self.observed, drop);
        }
        if self.intent.is_some()
            && self.rival().is_none()
            && let Some(candidate) = judgement.rival
        {
            self.offer = Some(Offer {
                candidate,
                rival: true,
            });
            grew = true;
        }
        if observes
            && self.intent.is_none()
            && let Some(candidate) = &judgement.offer
            && self.offer.as_ref().map(|offer| &offer.candidate) != Some(candidate)
        {
            self.offer = Some(Offer {
                candidate: candidate.clone(),
                rival: false,
            });
            grew = true;
        }
        // A position rises only once offered; a migration or drop has
        // none. Behind a held rival another record waits for the answer,
        // then shows again.
        let offered = |live: &Observed| {
            judgement.offer.is_none()
                || self
                    .offer
                    .as_ref()
                    .is_some_and(|offer| offer.candidate.record == *live)
        };
        if let Some(live) = live.filter(|live| observes && offered(live)) {
            grew |= rise(&mut self.observed, live);
        }
        (grew, judgement.decision)
    }

    /// MAGIC; an observation flag and the observation (revision, digest,
    /// roster_version, key_epoch, head); an intent flag and the intent
    /// (envelope and locator, each after a two-byte length); an offer flag
    /// and the offer (its candidate, then a rival byte); a stage flag and
    /// the stage (its candidate, then the apply identity, progress
    /// identity, approximation byte and attempts); then a SHA-256 of
    /// everything before it. A candidate is its record laid out like the
    /// observation, its locator after a two-byte length and a gap byte.
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = MAGIC.to_vec();
        put(&mut out, self.observed);
        match &self.intent {
            Some(intent) => {
                out.push(1);
                for part in [&intent.envelope, &intent.locator] {
                    put_part(&mut out, part)?;
                }
            }
            None => out.push(0),
        }
        match &self.offer {
            Some(offer) => {
                out.push(1);
                put_candidate(&mut out, &offer.candidate)?;
                out.push(offer.rival.into());
            }
            None => out.push(0),
        }
        match &self.staged {
            Some(Stage {
                candidate,
                accepted,
            }) => {
                out.push(1);
                put_candidate(&mut out, candidate)?;
                out.extend_from_slice(&accepted.apply);
                out.extend_from_slice(&accepted.progress);
                out.push(accepted.approximate.into());
                out.push(accepted.attempts);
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
        let observed = get(&mut rest, collection)?;
        let intent = match flag(&mut rest)? {
            false => None,
            true => {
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
        };
        let offer = match flag(&mut rest)? {
            false => None,
            true => Some(Offer {
                candidate: candidate(&mut rest, collection)?,
                rival: flag(&mut rest)?,
            }),
        };
        let staged = match flag(&mut rest)? {
            false => None,
            true => Some(Stage {
                candidate: candidate(&mut rest, collection)?,
                accepted: Accepted {
                    apply: *take(&mut rest)?,
                    progress: *take(&mut rest)?,
                    approximate: flag(&mut rest)?,
                    attempts: take::<1>(&mut rest)?[0],
                },
            }),
        };
        let journal = Self {
            observed,
            intent,
            offer,
            staged,
        };
        // A rival only ever holds a saved upload, and a saved upload waits
        // for no other answer.
        let valid = matches!(
            (&journal.intent, &journal.offer, &journal.staged),
            (Some(_), None | Some(Offer { rival: true, .. }), None)
                | (None, None | Some(Offer { rival: false, .. }), _)
        );
        if !rest.is_empty() || !valid {
            return Err(Error::Store);
        }
        Ok(journal)
    }
}

fn put_part(out: &mut Vec<u8>, part: &[u8]) -> Result<()> {
    let length = u16::try_from(part.len()).map_err(|_| Error::Invalid)?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(part);
    Ok(())
}

fn put_candidate(out: &mut Vec<u8>, candidate: &Candidate) -> Result<()> {
    put(out, Some(candidate.record));
    put_part(out, &candidate.locator)?;
    out.push(candidate.gap.into());
    Ok(())
}

fn candidate(rest: &mut &[u8], collection: Hash) -> Result<Candidate> {
    let record = get(rest, collection)?.ok_or(Error::Store)?;
    let locator = part(rest)?;
    codec()
        .validate(Form::Locator, locator)
        .map_err(|_| Error::Store)?;
    Ok(Candidate {
        record,
        locator: locator.into(),
        gap: flag(rest)?,
    })
}

fn flag(rest: &mut &[u8]) -> Result<bool> {
    match take(rest)? {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(Error::Store),
    }
}

/// Move the observation `slot` to `next` if that raises it. Revisions rise
/// along a record's history, migrations and drops included, so a lower
/// revision or another digest at the same one would lower the high-water
/// mark and is ignored. Returns whether `slot` moved.
fn rise(slot: &mut Option<Observed>, next: Observed) -> bool {
    let rises = slot.is_none_or(|seen| {
        next.revision > seen.revision
            || (next.revision == seen.revision && next.digest == seen.digest)
    });
    let moved = rises && *slot != Some(next);
    if moved {
        *slot = Some(next);
    }
    moved
}

fn put(out: &mut Vec<u8>, seen: Option<Observed>) {
    let Some(seen) = seen else {
        out.push(0);
        return;
    };
    out.push(1);
    out.extend_from_slice(&seen.revision.to_be_bytes());
    out.extend_from_slice(&seen.digest);
    out.extend_from_slice(&seen.binding.version.to_be_bytes());
    out.extend_from_slice(&seen.binding.epoch.to_be_bytes());
    out.extend_from_slice(&seen.binding.head);
}

fn get(rest: &mut &[u8], collection: Hash) -> Result<Option<Observed>> {
    Ok(match take(rest)? {
        [0] => None,
        [1] => Some(Observed {
            revision: u32::from_be_bytes(*take(rest)?),
            digest: *take(rest)?,
            binding: Checkpoint {
                version: u64::from_be_bytes(*take(rest)?),
                epoch: u64::from_be_bytes(*take(rest)?),
                head: *take(rest)?,
                collection,
            },
        }),
        _ => return Err(Error::Store),
    })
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
    /// plus what an admitted `read` proves under the content key of
    /// `epoch`. A failed read, or one this key cannot open because the head
    /// moved to another epoch, shows nothing, so the durable evidence alone
    /// decides. `sent` says this pass already sent the saved upload.
    pub(super) fn gather(
        roster: &DurableRoster,
        epoch: u64,
        book: &Id,
        journal: &Journal,
        read: Option<Result<Admitted>>,
        sent: bool,
    ) -> Result<Self> {
        let head = roster.verified().map_err(store)?.checkpoint();
        let chain = Chain { roster, book, head };
        let latest = chain.latest_entry()?;
        let keyed = head.epoch == epoch;
        let (shown, locator) = match read {
            // Another book's or collection's record is refused before any
            // epoch or key check (SPEC-REPLAY-1).
            Some(Err(Error::Refused)) => (Shown::Failed(Error::Refused), None),
            Some(_) if !keyed => (Shown::Failed(Error::Rekey), None),
            Some(read) => read
                .and_then(|read| chain.shown(journal.observed, latest, read.into_reply()))
                .unwrap_or_else(|error| (Shown::Failed(error), None)),
            None => (Shown::Failed(Error::Pending), None),
        };
        let saved = match &journal.intent {
            Some(intent) => Some(chain.saved(&intent.envelope, journal.observed)?),
            None => None,
        };
        let standing = match &latest {
            Some((entry, _)) => signed_drop(entry)?,
            None => None,
        };
        Ok(Self {
            head,
            keyed,
            sent,
            observed: journal.observed,
            path: chain.path(journal.observed, head.version)?,
            latest,
            standing,
            rival: journal.rival(),
            waiting: journal.offer.is_some() || journal.staged.is_some(),
            shown,
            locator,
            saved,
        })
    }
}

/// Every verdict, from the evidence alone. A stop refuses the reply
/// (SPEC-REPLAY-1): it is reported, and the evidence is weighed again
/// without it. Only what signed and durable evidence prove then stands: a
/// confirmation by rule 1, which applies before absence or withholding, or
/// a held rival's choice by rule 4. A refused reply clears nothing else and
/// moves the observation to no drop. Nothing is sent, and the reply itself
/// is never saved.
pub(super) fn judge(evidence: &Evidence) -> Judgement {
    let judged = weigh(evidence);
    if !matches!(
        judged.decision.verdict,
        Ok(Verdict::Conflict | Verdict::Regression | Verdict::Absent)
    ) {
        return judged;
    }
    let unread = weigh(&Evidence {
        shown: Shown::Withheld,
        ..evidence.clone()
    });
    let settle = unread.decision.settle.map(|settle| {
        Settlement::Done(Ok(match settle {
            Settlement::Done(Ok(
                settled @ (Settle::Confirmed | Settle::ConfirmedLost | Settle::Choice),
            )) => settled,
            _ => Settle::Unconfirmed,
        }))
    });
    Judgement {
        decision: Decision {
            settle,
            ..judged.decision
        },
        observed: [unread.observed[0], None],
        rival: None,
        clears: unread.clears,
        offer: None,
        drop: None,
    }
}

/// An accepted upload is this reader's own record: it is observed at its
/// writer state when the path allows, and the live record is then judged
/// from it. So the live record reads the same whether this reader saw the
/// upload live or only what followed it. An upload that conflicts with the
/// observation is not observed, so the live record is judged from the
/// observation.
fn weigh(evidence: &Evidence) -> Judgement {
    let saved = evidence
        .saved
        .as_ref()
        .map(|saved| (saved, facts(evidence, saved)));
    let own = saved
        .filter(|(_, facts)| facts.ours != Ours::Unproven)
        .and_then(|(saved, _)| own(evidence, saved));
    let (path, fresh) = match &own {
        Some((_, walked)) => (Some(walked), false),
        None => (evidence.path.as_ref(), evidence.observed.is_none()),
    };
    let (verdict, observed) = verdict(path, fresh, evidence.shown);
    let competing = saved.and_then(|(saved, _)| competing(evidence, saved));
    let candidate = |record: Observed, gap| {
        Some(Candidate {
            record,
            locator: evidence.locator.clone()?,
            gap,
        })
    };
    let gap = verdict == Ok(Verdict::Gap);
    let offer = match (verdict, evidence.shown) {
        (Ok(Verdict::New | Verdict::Successor | Verdict::Gap), Shown::Record(live, at)) => {
            let record = Observed {
                revision: live.revision,
                digest: live.digest,
                binding: at,
            };
            candidate(record, gap)
        }
        _ => None,
    };
    // A drop on the deciding walk decides past a gap too, as in
    // `competing`: the skipped edit is gone, so nothing is left to offer.
    // The observation rises to it only along an unbroken path.
    let deciding = saved.and_then(|(saved, _)| deciding(evidence, saved));
    let decided = deciding.is_some_and(|(walk, _)| walk.dropped);
    let drop = deciding
        .filter(|(walk, _)| walk.dropped && !walk.gap)
        .map(|&(walk, at)| Observed {
            revision: walk.revision,
            digest: walk.digest,
            binding: at,
        });
    // A live drop carries no locator, so it is never a rival.
    let rival = competing.and_then(|rival| candidate(rival, gap));
    let settle = saved.map(|(_, facts)| {
        let alternative = if facts.held || rival.is_some() {
            Alternative::Offered
        } else if decided {
            Alternative::Dropped
        } else {
            Alternative::Missing
        };
        settle(evidence, facts, alternative)
    });
    let clears = matches!(
        settle,
        Some(Settlement::Done(Ok(
            Settle::Confirmed | Settle::ConfirmedLost
        )))
    );
    Judgement {
        decision: Decision {
            verdict,
            next: next_upload(evidence),
            settle,
        },
        observed: [own.map(|(seen, _)| seen), observed],
        rival,
        clears,
        offer,
        drop,
    }
}

/// What rule 4 can put before the reader.
#[derive(Clone, Copy)]
enum Alternative {
    /// A held or verified competing record, offered as the choice.
    Offered,
    /// A signed drop decided, and there is no position to move to.
    Dropped,
    /// The competing record is not in hand: a withheld or failed read, or
    /// none at all.
    Missing,
}

/// The one signed walk that decides rule 4 for a saved upload: the base's
/// walk from the writer state, or for a first upload, which has no base,
/// the book's signed history from the observation. A first upload and an
/// upload over a base so decide alike.
fn deciding<'a>(evidence: &'a Evidence, saved: &'a Saved) -> Option<&'a (Walk, Checkpoint)> {
    saved.base.as_ref().or(evidence.path.as_ref())
}

/// SPEC-REPLAY-3 rule 4's one test of a competing live record, the same
/// for every action and order. None competes while a signed drop on the
/// deciding walk decides: it leaves no position to offer, and that
/// settlement rests on the adopted chain alone. A signed conflict on that
/// walk is also on the observation's path, so `judge` refuses the reply
/// and offers nothing. Otherwise a record competes unless it is older than the upload, is the
/// upload or where its clean signed edges lead or a direct successor of
/// either, or is the live base its clean signed edges lead to. Revisions
/// rise along a history, so anything older is the base's past or a
/// regression, never a rival.
fn competing(evidence: &Evidence, saved: &Saved) -> Option<Observed> {
    let Shown::Record(live, binding) = evidence.shown else {
        return None;
    };
    if deciding(evidence, saved).is_some_and(|(walk, _)| walk.dropped) {
        return None;
    }
    let upload = &saved.upload;
    let walk = &saved.walk;
    let led = (!walk.gap && !walk.conflict).then_some((walk.revision, walk.digest));
    let own = [Some((upload.revision, upload.digest)), led];
    let base = saved
        .base
        .and_then(|(walk, at)| live_base(evidence, &walk, at));
    let ours = live.revision < upload.revision
        || own.into_iter().flatten().any(|(revision, digest)| {
            digest == live.digest
                || (live.predecessor == Some(digest)
                    && revision.checked_add(1) == Some(live.revision))
        })
        || base.is_some_and(|(_, digest)| digest == live.digest);
    (!ours).then_some(Observed {
        revision: live.revision,
        digest: live.digest,
        binding,
    })
}

/// A confirmed upload judged like any record at its writer state, after
/// the path up to it, so a conflict keeps the old observation. Returns its
/// observation and the signed walk on from it.
fn own(evidence: &Evidence, saved: &Saved) -> Option<(Observed, (Walk, Checkpoint))> {
    let upload = &saved.upload;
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
    observed.map(|seen| (seen, (saved.walk, saved.walk_at)))
}

/// SPEC-REPLAY-1. The first conflict or drop on the signed path decides
/// before any reply, unless the reply is itself a stop against the drop,
/// and a drop is observed only along an unbroken path: past a gap the
/// skipped records may be another history. Then the live record is judged
/// against the whole path. A first observation needs no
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
        // The live record is still judged against the whole path: one that
        // conflicts with the drop or lies below it is refused.
        if let Shown::Record(live, _) = shown
            && !walk.conflict
            && let stop @ (Verdict::Conflict | Verdict::Regression) =
                continuity(Some(walk), Some(&live))
        {
            return (Ok(stop), None);
        }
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
/// upload goes over the observation only where it is itself the live base,
/// so a migrated copy is observed first. With no observation, the book must
/// have no signed history: a drop or replacement is observed first. A saved
/// upload settles first, a waiting position is answered first and accepted
/// work applies first: an upload now would overwrite a position the reader
/// has not seen, or cite progress the reader boot is about to replace.
fn next_upload(evidence: &Evidence) -> Result<Plan> {
    if evidence.saved.is_some() || evidence.waiting {
        return Err(Error::Pending);
    }
    match (evidence.observed, &evidence.path) {
        (Some(seen), Some((walk, at)))
            if live_base(evidence, walk, *at) == Some((seen.revision, seen.digest)) =>
        {
            let revision = seen.revision.checked_add(1).ok_or(Error::Refused)?;
            plan(evidence, revision, Some(seen.digest))
        }
        (None, _) if evidence.latest.is_none() => plan(evidence, 1, None),
        _ => Err(Error::Refused),
    }
}

/// The one rule for the live base after rotations: the record a write in
/// the head's epoch names as its predecessor, from a signed walk whose last
/// edge was adopted at `at`. Clean edges reach it once they reach the
/// head's epoch, and a signed drop stands as the base across later
/// rotations until something supersedes it (SPEC-CUTOVER-2). A gap,
/// conflict or drop on the walk leaves no base.
fn live_base(evidence: &Evidence, walk: &Walk, at: Checkpoint) -> Option<(u32, Hash)> {
    if walk.dropped || walk.gap || walk.conflict {
        return None;
    }
    let position = (walk.revision, walk.digest);
    let standing = evidence.standing.map(|drop| (drop.revision, drop.digest));
    (at.epoch == evidence.head.epoch || standing == Some(position)).then_some(position)
}

/// An upload is written by the verified head, under that epoch's key.
fn plan(evidence: &Evidence, revision: u32, predecessor: Option<Hash>) -> Result<Plan> {
    if !evidence.keyed {
        return Err(Error::Rekey);
    }
    Ok(Plan {
        revision,
        predecessor,
        writer: evidence.head,
    })
}

/// SPEC-REPLAY-3: decide the facts, then act. One send per pass; the
/// record read back settles it. A failed read takes no signed evidence
/// away: it is reported only when the facts cannot decide, and a Hub
/// behind the reader is only missing evidence. A choice needs a real
/// alternative: a signed drop keeps the reader's position, and a competing
/// record not in hand is missing evidence.
fn settle(evidence: &Evidence, facts: Facts, alternative: Alternative) -> Settlement {
    match decide(facts) {
        settled @ (Settle::Confirmed | Settle::ConfirmedLost) => Settlement::Done(Ok(settled)),
        Settle::RetryExact | Settle::Reseal { .. } if evidence.sent => {
            Settlement::Done(Ok(Settle::Unconfirmed))
        }
        Settle::RetryExact => Settlement::Retry,
        Settle::Reseal {
            revision,
            predecessor,
        } => match plan(evidence, revision, predecessor) {
            Ok(plan) => Settlement::Reseal(plan),
            Err(error) => Settlement::Done(Err(error)),
        },
        Settle::Choice | Settle::Kept => match alternative {
            Alternative::Offered => Settlement::Done(Ok(Settle::Choice)),
            Alternative::Dropped => Settlement::Done(Ok(Settle::Kept)),
            Alternative::Missing => missing(evidence),
        },
        Settle::Unconfirmed => missing(evidence),
    }
}

/// Missing evidence keeps the intent; a failed read says why.
fn missing(evidence: &Evidence) -> Settlement {
    match evidence.shown {
        Shown::Failed(error) if error != Error::Behind => Settlement::Done(Err(error)),
        _ => Settlement::Done(Ok(Settle::Unconfirmed)),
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
        let (walk, walk_at) = self.walk(upload.revision, upload.digest, &writer, until)?;
        let base = match upload.base {
            Some(digest) => {
                let revision = upload.revision.checked_sub(1).ok_or(Error::Invalid)?;
                Some(self.walk(revision, digest, &writer, until)?)
            }
            None => None,
        };
        let writer = self.roster.find(&writer).map_err(store)?;
        let writer = writer.ok_or(Error::Refused)?.checkpoint();
        Ok(Saved {
            upload,
            walk,
            walk_at,
            base,
            path: self.path(observed, writer.version)?,
            writer,
        })
    }

    /// The signed path up to version `until`: walked from the observation,
    /// or with none from the earliest manifest entry.
    fn path(&self, observed: Option<Observed>, until: u64) -> Result<Option<(Walk, Checkpoint)>> {
        if let Some(seen) = observed {
            return self.walk_from(seen, until).map(Some);
        }
        match self.earliest_entry(until)? {
            Some((entry, from)) => self
                .walk(entry.revision, entry.digest, &from, until)
                .map(Some),
            None => Ok(None),
        }
    }

    fn walk_from(&self, seen: Observed, until: u64) -> Result<(Walk, Checkpoint)> {
        self.walk(seen.revision, seen.digest, &seen.binding.head, until)
    }

    /// The live record an admitted read shows, checked against this chain.
    fn shown(
        &self,
        observed: Option<Observed>,
        latest: Option<(Entry, Checkpoint)>,
        reply: Reply,
    ) -> Result<(Shown, Option<Vec<u8>>)> {
        let opened = match reply {
            Reply::Absent => return Ok((self.absence(observed, latest)?, None)),
            Reply::Dropped(proof) => return Ok((self.dropped(&proof, latest)?, None)),
            Reply::Record(opened) => opened?,
        };
        let live = Live {
            revision: opened.revision,
            digest: opened.digest,
            predecessor: opened.predecessor,
            dropped: false,
        };
        Ok((
            Shown::Record(live, opened.binding.state()),
            Some(opened.locator),
        ))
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
        // The read already refused another collection's or book's proof.
        let proof = client::drop_proof(reply)?;
        let state = self.adopted(&proof)?.ok_or(Error::Pending)?;
        match latest {
            Some((entry, at)) if at == state => Ok(Shown::Record(
                signed_drop(&entry)?.ok_or(Error::Refused)?,
                at,
            )),
            _ => Err(Error::Refused),
        }
    }

    /// The state a drop proof's rotation adopts. A read admits the rotation
    /// before anything is judged, so this only looks it up.
    fn adopted(&self, proof: &DropProof<'_>) -> Result<Option<Checkpoint>> {
        let Some(state) = self.roster.find(&proof.head).map_err(store)? else {
            return Ok(None);
        };
        let state = state.checkpoint();
        if self.roster.successor(state.version).map_err(store)? != Some(proof.successor.encoded()) {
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

/// A saved upload as SPEC-REPLAY-3 sees it: the exact envelope's revision
/// and digest, and its base digest, None for a first revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Upload {
    pub revision: u32,
    digest: Hash,
    base: Option<Hash>,
}

/// SPEC-REPLAY-3's facts about one saved upload. Each is drawn once from
/// every source that can prove it: the durable observation, the saved
/// intent, the adopted signed entries and the live read. The rules read
/// only these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Facts {
    /// Rule 1.
    ours: Ours,
    /// Rule 4: a rival is held. It and the upload clear only by the
    /// reader's choice, even once the upload is confirmed.
    held: bool,
    /// Rule 4: a verified record or signed drop that is neither the upload
    /// nor its base's signed history.
    rival: bool,
    /// Rules 2 and 3.
    base: Base,
}

/// What proves the exact envelope was accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ours {
    Unproven,
    /// It is live or durably observed, a verified live record at the next
    /// revision names it as its predecessor, or an unbroken signed edge
    /// leaves it.
    Accepted,
    /// An unbroken signed path from it ends in a drop.
    Lost,
}

/// What the current record proves about the base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Base {
    /// In the upload's epoch the base still stands: the live record is the
    /// base, or for a first revision there is verified absence.
    Standing,
    /// The epoch advanced and the base only migrated or stood as a signed
    /// drop: the live base is the live record at this revision and digest,
    /// or for a first revision (None) there is verified absence.
    Migrated(Option<(u32, Hash)>),
    Unproven,
}

/// Draw the facts. Only an unbroken edge from the saved digest names it.
/// A first revision has no base history, so every signed entry not from
/// the upload competes with it; otherwise the base's walk from the writer
/// state meets every later entry for the book. A record is known when it
/// is the upload, the base or where the base's edges lead, which is also
/// where an observation of the base walks to.
fn facts(evidence: &Evidence, saved: &Saved) -> Facts {
    let upload = &saved.upload;
    let live = match evidence.shown {
        Shown::Record(live, _) => Some(live),
        Shown::Absent | Shown::Withheld | Shown::Failed(_) => None,
    };
    let observed = match (evidence.observed, &evidence.path) {
        (Some(seen), Some((walk, _))) => Some((seen, walk)),
        _ => None,
    };
    let successor = upload.revision.checked_add(1);
    let ours = if saved.walk.dropped && !saved.walk.gap {
        Ours::Lost
    } else if live.is_some_and(|live| {
        live.digest == upload.digest
            || (!live.dropped
                && live.predecessor == Some(upload.digest)
                && Some(live.revision) == successor)
    }) || observed.is_some_and(|(seen, _)| seen.digest == upload.digest)
        || saved.walk.edges > 0
    {
        Ours::Accepted
    } else {
        Ours::Unproven
    };
    let clean = |walk: &Walk| !(walk.dropped || walk.gap || walk.conflict);
    let reached = saved.base.map(|(base, _)| (base.revision, base.digest));
    let rival = match &saved.base {
        Some((base, _)) => !clean(base),
        None => saved.walk.conflict || saved.walk.gap,
    } || competing(evidence, saved).is_some()
        // The durable observation is not a live record but where its own
        // signed path ends; it competes when that is neither the upload nor
        // where the base's walk ends.
        || observed.is_some_and(|(seen, walk)| {
            seen.digest != upload.digest && reached != Some((walk.revision, walk.digest))
        });
    let rotated = evidence.head.epoch > saved.writer.epoch;
    let base = match (&saved.base, evidence.shown) {
        (None, Shown::Absent) if rotated => Base::Migrated(None),
        (None, Shown::Absent) => Base::Standing,
        (Some((base, at)), Shown::Record(live, _)) => match live_base(evidence, base, *at) {
            Some(position) if position.1 == live.digest && rotated => {
                Base::Migrated(Some(position))
            }
            Some(position) if position.1 == live.digest => Base::Standing,
            _ => Base::Unproven,
        },
        _ => Base::Unproven,
    };
    Facts {
        ours,
        held: evidence.rival.is_some(),
        rival,
        base,
    }
}

/// SPEC-REPLAY-3 rules 1 to 4 over the facts, in the spec's order. Every
/// case is spelled out, so a new fact must be decided everywhere.
fn decide(facts: Facts) -> Settle {
    use Settle::*;
    match facts {
        Facts { held: true, .. } => Choice,
        Facts {
            ours: Ours::Lost, ..
        } => ConfirmedLost,
        Facts {
            ours: Ours::Accepted,
            ..
        } => Confirmed,
        Facts {
            ours: Ours::Unproven,
            held: false,
            rival: true,
            ..
        } => Choice,
        Facts {
            ours: Ours::Unproven,
            held: false,
            rival: false,
            base,
        } => match base {
            Base::Standing => RetryExact,
            Base::Migrated(None) => Reseal {
                revision: 1,
                predecessor: None,
            },
            Base::Migrated(Some((revision, digest))) => match revision.checked_add(1) {
                Some(revision) => Reseal {
                    revision,
                    predecessor: Some(digest),
                },
                None => Choice,
            },
            Base::Unproven => Unconfirmed,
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

    // Every case of the rules, one entry each. For each (held, rival) row
    // the columns are the base facts Standing, Migrated over a record,
    // Migrated for a first revision and Unproven. R retry exact, S reseal,
    // H reader choice.
    #[test]
    fn every_settle_case_is_decided() {
        const BASES: [Base; 4] = [
            Base::Standing,
            Base::Migrated(Some((4, D[2]))),
            Base::Migrated(None),
            Base::Unproven,
        ];
        let table = [
            (false, false, "RSSU"),
            (false, true, "HHHH"),
            (true, false, "HHHH"),
            (true, true, "HHHH"),
        ];
        for (held, rival, row) in table {
            for (base, code) in BASES.into_iter().zip(row.chars()) {
                let expected = match (code, base) {
                    ('R', _) => Settle::RetryExact,
                    ('S', Base::Migrated(None)) => Settle::Reseal {
                        revision: 1,
                        predecessor: None,
                    },
                    ('S', _) => Settle::Reseal {
                        revision: 5,
                        predecessor: Some(D[2]),
                    },
                    ('H', _) => Settle::Choice,
                    _ => Settle::Unconfirmed,
                };
                let facts = Facts {
                    ours: Ours::Unproven,
                    held,
                    rival,
                    base,
                };
                assert_eq!(decide(facts), expected, "{facts:?}");
                // Rule 1 decides before everything but a held rival, which
                // only the reader's choice clears.
                for (ours, settled) in [
                    (Ours::Accepted, Settle::Confirmed),
                    (Ours::Lost, Settle::ConfirmedLost),
                ] {
                    let settled = if held { Settle::Choice } else { settled };
                    assert_eq!(decide(Facts { ours, ..facts }), settled);
                }
            }
        }
        let last = Facts {
            ours: Ours::Unproven,
            held: false,
            rival: false,
            base: Base::Migrated(Some((u32::MAX, D[2]))),
        };
        assert_eq!(decide(last), Settle::Choice);
    }

    fn checkpoint(version: u64, epoch: u64) -> Checkpoint {
        Checkpoint {
            version,
            epoch,
            head: [version as u8; 32],
            collection: [0; 32],
        }
    }

    fn upload(revision: u32, digest: Hash, base: Option<Hash>) -> Upload {
        Upload {
            revision,
            digest,
            base,
        }
    }

    /// A saved upload written in epoch 1, with no signed entry since.
    fn saved(revision: u32, digest: Hash, base: Option<Hash>) -> Saved {
        Saved {
            upload: upload(revision, digest, base),
            walk: Walk::from(revision, digest),
            walk_at: checkpoint(1, 1),
            base: base.map(|base| (Walk::from(revision - 1, base), checkpoint(1, 1))),
            writer: checkpoint(1, 1),
            path: None,
        }
    }

    /// The evidence for `saved` with the head in `epoch`, an observation
    /// and the walk from it, and what the live read shows.
    fn evidence(epoch: u64, observed: Option<Walk>, shown: Shown, saved: Saved) -> Evidence {
        Evidence {
            head: checkpoint(2, epoch),
            keyed: true,
            sent: false,
            observed: observed.map(|walk| Observed {
                revision: walk.origin,
                digest: walk.digest,
                binding: checkpoint(1, 1),
            }),
            path: observed.map(|walk| (walk, checkpoint(2, epoch))),
            latest: None,
            standing: None,
            locator: Some(
                super::super::Locator {
                    text_model: 1,
                    spine: 0,
                    href: "a.xhtml",
                    offset: 0,
                    length: 1,
                    quote: "a",
                }
                .encode()
                .unwrap(),
            ),
            rival: None,
            waiting: false,
            shown,
            saved: Some(saved),
        }
    }

    fn drawn(evidence: &Evidence) -> Facts {
        facts(evidence, evidence.saved.as_ref().unwrap())
    }

    fn record(live: Live) -> Shown {
        Shown::Record(live, checkpoint(2, 2))
    }

    fn drop(revision: u32, digest: Hash, predecessor: Hash) -> Live {
        Live {
            dropped: true,
            ..live(revision, digest, Some(predecessor))
        }
    }

    const UNREAD: [Shown; 3] = [
        Shown::Absent,
        Shown::Withheld,
        Shown::Failed(Error::Pending),
    ];

    // TEST-S6-02. Rule 1 from every source: the exact envelope live or
    // named as the predecessor of a live record at the next revision,
    // durably observed, or left by an
    // unbroken signed edge or drop. Any of them decides whatever else the
    // read shows.
    #[test]
    fn rule_one_draws_on_every_source() {
        let ours = Ours::Accepted;
        let edit = record(live(5, D[2], Some(D[3])));
        let check = |observed, shown, saved| drawn(&evidence(1, observed, shown, saved)).ours;
        let at = || saved(4, D[1], Some(D[0]));
        assert_eq!(check(None, record(live(4, D[1], Some(D[0]))), at()), ours);
        assert_eq!(check(None, record(live(5, D[2], Some(D[1]))), at()), ours);
        // Negative control: a predecessor named past the next revision.
        assert_eq!(
            check(None, record(live(6, D[2], Some(D[1]))), at()),
            Ours::Unproven
        );
        // Only a record names a predecessor: a drop of the upload is rule 1
        // only along its signed walk.
        assert_eq!(
            check(None, record(drop(5, D[2], D[1])), at()),
            Ours::Unproven
        );
        let migrated = Walk {
            revision: 5,
            digest: D[3],
            edges: 1,
            ..Walk::from(4, D[1])
        };
        let lost = Walk {
            dropped: true,
            ..migrated
        };
        let past_gap = Walk {
            edges: 0,
            gap: true,
            ..lost
        };
        let walked = |walk| Saved { walk, ..at() };
        // An observation of the exact envelope, then A's unrelated edit.
        let mine = Some(Walk::from(4, D[1]));
        for shown in UNREAD.into_iter().chain([edit]) {
            assert_eq!(check(mine, shown, at()), ours, "{shown:?}");
            assert_eq!(check(None, shown, walked(migrated)), ours, "{shown:?}");
            assert_eq!(check(None, shown, walked(lost)), Ours::Lost, "{shown:?}");
            // Negative controls: no source names the upload.
            assert_eq!(check(None, shown, walked(past_gap)), Ours::Unproven);
            assert_eq!(check(None, shown, at()), Ours::Unproven);
        }
    }

    // TEST-S6-02 and TEST-S6-04. Rule 4 from every source: a live record, a
    // durable observation or a signed entry that is neither the upload nor
    // where its base's edges lead. Each holds through a failed read.
    #[test]
    fn rule_four_draws_on_every_source() {
        let check = |observed, shown, saved| drawn(&evidence(2, observed, shown, saved)).rival;
        let first = || saved(1, D[1], None);
        // A signed entry for another rev 1 or past it, under a first upload.
        for walk in [
            Walk {
                conflict: true,
                ..Walk::from(1, D[1])
            },
            Walk {
                gap: true,
                ..Walk::from(1, D[1])
            },
        ] {
            for shown in UNREAD {
                assert!(check(None, shown, Saved { walk, ..first() }), "{shown:?}");
            }
        }
        // An observation or a live record other than the upload.
        let other = Walk::from(1, D[2]);
        for shown in UNREAD {
            assert!(check(Some(other), shown, first()));
            assert!(!check(None, shown, first()), "{shown:?}");
        }
        assert!(check(None, record(live(1, D[2], None)), first()));
        assert!(check(None, record(drop(2, D[3], D[2])), first()));

        // Over a base, signed edges from it that are no clean migration.
        let over = || saved(4, D[1], Some(D[0]));
        let migrated = Walk {
            revision: 4,
            digest: D[2],
            edges: 1,
            ..Walk::from(3, D[0])
        };
        for broken in [
            Walk {
                dropped: true,
                ..migrated
            },
            Walk {
                gap: true,
                ..migrated
            },
            Walk {
                conflict: true,
                ..migrated
            },
        ] {
            for shown in UNREAD {
                let saved = Saved {
                    base: Some((broken, checkpoint(2, 2))),
                    ..over()
                };
                assert!(check(None, shown, saved), "{broken:?} {shown:?}");
            }
        }
        // The base and where its edges lead are known, live or observed.
        let carried = || Saved {
            base: Some((migrated, checkpoint(2, 2))),
            ..over()
        };
        assert!(!check(None, record(live(4, D[2], Some(D[0]))), carried()));
        let copy = Walk::from(4, D[2]);
        let base = Walk { ..migrated };
        for shown in UNREAD {
            assert!(!check(Some(copy), shown, carried()));
            assert!(!check(Some(base), shown, carried()));
            assert!(!check(Some(Walk::from(3, D[0])), shown, over()));
            // A's edit over the base, observed.
            assert!(check(Some(Walk::from(4, D[3])), shown, over()));
        }
        assert!(check(None, record(live(4, D[3], Some(D[0]))), over()));
        let standing = Saved {
            base: Some((Walk::from(3, D[0]), checkpoint(2, 2))),
            ..over()
        };
        assert!(!check(None, record(live(3, D[0], None)), standing));
    }

    // TEST-S6-02. Rules 2 and 3: the base stands in the upload's epoch, or
    // only migrated after a rotation; for a first revision, verified
    // absence in either.
    #[test]
    fn rules_two_and_three_read_where_the_base_stands() {
        let check = |epoch, shown, saved| drawn(&evidence(epoch, None, shown, saved)).base;
        let over = || saved(4, D[1], Some(D[0]));
        let base = record(live(3, D[0], None));
        assert_eq!(check(1, base, over()), Base::Standing);
        let carried = || Saved {
            base: Some((
                Walk {
                    revision: 4,
                    digest: D[2],
                    edges: 1,
                    ..Walk::from(3, D[0])
                },
                checkpoint(2, 2),
            )),
            ..over()
        };
        let copy = record(live(4, D[2], Some(D[0])));
        assert_eq!(check(2, copy, carried()), Base::Migrated(Some((4, D[2]))));
        // The unmigrated base after a rotation, or another record.
        assert_eq!(check(2, base, over()), Base::Unproven);
        assert_eq!(
            check(2, record(live(5, D[3], Some(D[2]))), carried()),
            Base::Unproven
        );
        // A signed drop stands as the base across a later rotation, and is
        // the same live base an upload goes over. Negative control: the
        // same walk with no standing drop.
        let over_drop = || saved(5, D[1], Some(D[2]));
        let dropped = record(drop(4, D[2], D[0]));
        let standing = |standing| Evidence {
            standing,
            ..evidence(2, None, dropped, over_drop())
        };
        let walk = Walk::from(4, D[2]);
        let held = standing(Some(drop(4, D[2], D[0])));
        assert_eq!(drawn(&held).base, Base::Migrated(Some((4, D[2]))));
        assert_eq!(live_base(&held, &walk, checkpoint(1, 1)), Some((4, D[2])));
        assert_eq!(drawn(&standing(None)).base, Base::Unproven);
        assert_eq!(live_base(&standing(None), &walk, checkpoint(1, 1)), None);
        let first = || saved(1, D[1], None);
        assert_eq!(check(1, Shown::Absent, first()), Base::Standing);
        assert_eq!(check(2, Shown::Absent, first()), Base::Migrated(None));
        for shown in [Shown::Withheld, Shown::Failed(Error::Behind)] {
            assert_eq!(check(2, shown, first()), Base::Unproven);
            assert_eq!(check(2, shown, carried()), Base::Unproven);
        }
    }

    // SPEC-REPLAY-1 before SPEC-REPLAY-3. The durable observation against
    // the current record: a rollback contradicts it, a crossed drop does
    // not, and a conflict on the signed path does without any record. A
    // stop refuses the reply: it proves nothing and sends nothing.
    #[test]
    fn the_observation_stops_by_replay_one() {
        let check = |observed: Option<Walk>, shown| {
            let judgement = judge(&evidence(1, observed, shown, saved(1, D[1], None)));
            let stopped = matches!(
                judgement.decision.verdict,
                Ok(Verdict::Conflict | Verdict::Regression | Verdict::Absent)
            );
            if stopped {
                assert!(matches!(
                    judgement.decision.settle,
                    Some(Settlement::Done(Ok(Settle::Unconfirmed | Settle::Choice)))
                ));
                assert_eq!(judgement.observed, [None; 2]);
                assert_eq!((judgement.rival, judgement.clears), (None, false));
            }
            stopped
        };
        let creation = Walk::from(1, D[2]);
        assert!(!check(None, Shown::Absent));
        assert!(check(Some(creation), Shown::Absent));
        assert!(check(Some(creation), record(live(1, D[3], None))));
        assert!(!check(Some(creation), record(live(1, D[2], None))));
        let crossed = Walk {
            revision: 2,
            digest: D[3],
            edges: 1,
            dropped: true,
            ..Walk::from(1, D[2])
        };
        assert!(!check(Some(crossed), record(drop(2, D[3], D[2]))));
        let conflict = Walk {
            dropped: false,
            conflict: true,
            ..crossed
        };
        for shown in [Shown::Withheld, Shown::Failed(Error::Behind)] {
            assert!(!check(Some(crossed), shown));
            assert!(check(Some(conflict), shown));
        }
    }

    // A send and a seal each need judge: one send per pass, and a plan only
    // under the head epoch's key.
    #[test]
    fn sends_and_seals_come_only_from_judge() {
        let retry = || evidence(1, None, Shown::Absent, saved(1, D[1], None));
        assert!(matches!(settle_of(&retry()), Settlement::Retry));
        let again = Evidence {
            sent: true,
            ..retry()
        };
        assert!(matches!(
            settle_of(&again),
            Settlement::Done(Ok(Settle::Unconfirmed))
        ));
        let reseal = || evidence(2, None, Shown::Absent, saved(1, D[1], None));
        assert!(matches!(settle_of(&reseal()), Settlement::Reseal(_)));
        let rekeyed = Evidence {
            keyed: false,
            ..reseal()
        };
        assert!(matches!(
            settle_of(&rekeyed),
            Settlement::Done(Err(Error::Rekey))
        ));
        let fresh = Evidence {
            saved: None,
            ..rekeyed
        };
        assert!(matches!(judge(&fresh).decision.next, Err(Error::Rekey)));
        assert!(matches!(
            judge(&Evidence {
                keyed: true,
                ..fresh
            })
            .decision
            .next,
            Ok(Plan {
                revision: 1,
                predecessor: None,
                ..
            })
        ));
    }

    fn settle_of(evidence: &Evidence) -> Settlement {
        judge(evidence).decision.settle.unwrap()
    }

    // A judgement keeps every proof, whichever action asked. A confirmed
    // upload clears and is observed, and the live record is judged from it:
    // A's edit over the upload is its successor, not a gap past the base.
    // A reply conflicting with the observation is refused, and the journal
    // never lowers its high-water mark.
    #[test]
    fn a_judgement_keeps_every_proof_and_only_rises() {
        let at = checkpoint(1, 1);
        let base = Observed {
            revision: 1,
            digest: D[0],
            binding: at,
        };
        let evidence = |observed: Observed, shown| Evidence {
            head: at,
            keyed: true,
            sent: false,
            observed: Some(observed),
            path: Some((Walk::from(observed.revision, observed.digest), at)),
            latest: None,
            standing: None,
            locator: None,
            rival: None,
            waiting: false,
            shown,
            saved: Some(Saved {
                path: Some((Walk::from(observed.revision, observed.digest), at)),
                ..saved(2, D[1], Some(D[0]))
            }),
        };
        let edit = live(3, D[2], Some(D[1]));
        let judgement = judge(&evidence(base, Shown::Record(edit, at)));
        assert!(judgement.clears);
        assert_eq!(judgement.decision.verdict, Ok(Verdict::Successor));
        let mut journal = Journal {
            observed: Some(base),
            intent: Some(Intent {
                envelope: Vec::new(),
                locator: Vec::new(),
            }),
            offer: None,
            staged: None,
        };
        let before = journal.clone();
        let (grew, decision) = journal.apply(judgement, true);
        assert!(grew && journal.intent.is_none());
        assert!(matches!(
            decision.settle,
            Some(Settlement::Done(Ok(Settle::Confirmed)))
        ));
        assert_eq!(journal.observed.map(|seen| seen.digest), Some(D[2]));
        // An action that reports no verdict keeps the confirmation but not
        // the edit, which the reader has not been offered.
        let mut quiet = before;
        quiet.apply(judge(&evidence(base, Shown::Record(edit, at))), false);
        assert!(quiet.intent.is_none());
        assert_eq!(quiet.observed.map(|seen| seen.digest), Some(D[1]));
        // Negative control: unconfirmed, the edit is judged from the base.
        let unconfirmed = judge(&evidence(
            base,
            Shown::Record(live(3, D[2], Some(D[3])), at),
        ));
        assert!(!unconfirmed.clears);
        assert_eq!(unconfirmed.decision.verdict, Ok(Verdict::Gap));

        // The upload served over a conflicting observation is refused: the
        // observation stays and nothing is confirmed.
        let rival = Observed {
            revision: 2,
            digest: D[3],
            binding: at,
        };
        let judgement = judge(&evidence(
            rival,
            Shown::Record(live(2, D[1], Some(D[0])), at),
        ));
        assert_eq!(judgement.decision.verdict, Ok(Verdict::Conflict));
        assert!(!judgement.clears);
        assert_eq!(judgement.observed, [None, None]);

        let mut journal = Journal {
            observed: Some(rival),
            intent: None,
            offer: None,
            staged: None,
        };
        let to = |revision, digest| Judgement {
            observed: [
                Some(Observed {
                    revision,
                    digest,
                    binding: at,
                }),
                None,
            ],
            ..judge(&evidence(rival, Shown::Failed(Error::Pending)))
        };
        for (revision, digest) in [(1, D[0]), (2, D[2])] {
            assert!(!journal.apply(to(revision, digest), true).0);
            assert_eq!(journal.observed, Some(rival));
        }
        assert!(journal.apply(to(3, D[3]), true).0);
        assert_eq!(journal.observed.map(|seen| seen.revision), Some(3));
    }

    // A rival is kept by every action, apart from the observation, and it
    // holds the upload until the reader chooses: a rollback, a failed read
    // or the upload's own confirmation never clears it. Negative controls:
    // the same reads with no rival held retry, report the failure or
    // confirm.
    #[test]
    fn a_held_rival_holds_the_upload() {
        let at = checkpoint(1, 1);
        let base = Observed {
            revision: 1,
            digest: D[0],
            binding: at,
        };
        let edit = Observed {
            revision: 2,
            digest: D[3],
            ..base
        };
        let evidence = |rival: Option<Observed>, live: Live| Evidence {
            head: at,
            rival,
            observed: Some(base),
            path: Some((Walk::from(1, D[0]), at)),
            ..evidence(1, None, Shown::Record(live, at), saved(2, D[1], Some(D[0])))
        };
        let mut journal = Journal {
            observed: Some(base),
            intent: Some(Intent {
                envelope: Vec::new(),
                locator: Vec::new(),
            }),
            offer: None,
            staged: None,
        };
        let shown = live(2, D[3], Some(D[0]));
        let (grew, decision) = journal.apply(judge(&evidence(None, shown)), false);
        assert!(grew);
        assert!(matches!(
            decision.settle,
            Some(Settlement::Done(Ok(Settle::Choice)))
        ));
        assert_eq!(
            (journal.observed, journal.rival()),
            (Some(base), Some(edit))
        );

        let unread = |rival| Evidence {
            shown: Shown::Failed(Error::Pending),
            ..evidence(rival, shown)
        };
        assert_eq!(decide(drawn(&unread(journal.rival()))), Settle::Choice);
        assert_eq!(decide(drawn(&unread(None))), Settle::Unconfirmed);

        let rolled_back = live(1, D[0], None);
        assert_eq!(
            decide(drawn(&evidence(journal.rival(), rolled_back))),
            Settle::Choice
        );
        assert!(matches!(
            settle_of(&evidence(None, rolled_back)),
            Settlement::Retry
        ));

        // The upload's confirmation is observed, and the rival and intent
        // stay for the reader's choice.
        let mine = live(2, D[1], Some(D[0]));
        let confirmed = Observed {
            digest: D[1],
            ..edit
        };
        let (grew, decision) = journal.apply(judge(&evidence(journal.rival(), mine)), false);
        assert!(grew);
        assert!(matches!(
            decision.settle,
            Some(Settlement::Done(Ok(Settle::Choice)))
        ));
        assert_eq!(journal.observed, Some(confirmed));
        assert_eq!(
            (journal.intent.is_some(), journal.rival()),
            (true, Some(edit))
        );
        assert!(matches!(
            settle_of(&evidence(None, mine)),
            Settlement::Done(Ok(Settle::Confirmed))
        ));
    }

    // Rule 4 is one test whichever action or order finds a record: the
    // first rival is kept and never replaced, so reconciling before or
    // after observing a second competing record holds the same one.
    // Negative control: a later rival is a different record, so replacing
    // the held one would change the journal.
    #[test]
    fn the_held_rival_is_the_same_by_any_order() {
        let at = checkpoint(1, 1);
        let base = Observed {
            revision: 1,
            digest: D[0],
            binding: at,
        };
        let shown = |live: Live, rival: Option<Observed>| Evidence {
            head: at,
            rival,
            observed: Some(base),
            path: Some((Walk::from(1, D[0]), at)),
            ..evidence(1, None, Shown::Record(live, at), saved(2, D[1], Some(D[0])))
        };
        let first = live(2, D[2], Some(D[0]));
        let later = live(3, D[3], Some(D[2]));
        let held = |order: [bool; 2]| {
            let mut journal = Journal {
                observed: Some(base),
                intent: Some(Intent {
                    envelope: Vec::new(),
                    locator: Vec::new(),
                }),
                offer: None,
                staged: None,
            };
            for (live, observes) in [first, later].into_iter().zip(order) {
                journal.apply(judge(&shown(live, journal.rival())), observes);
            }
            journal.rival()
        };
        let rival = held([false, false]);
        assert_eq!(rival.map(|rival| rival.digest), Some(D[2]));
        for order in [[true, false], [false, true], [true, true]] {
            assert_eq!(held(order), rival);
        }
        assert_eq!(
            judge(&shown(later, None))
                .rival
                .map(|rival| rival.record.digest),
            Some(D[3])
        );
    }

    // An ancestor of the base, replayed while an upload is saved, is the
    // base's past: the observation refuses it, it is never a rival, and the
    // journal stays byte for byte as it was. Negative control: a newer
    // competing edit is held.
    #[test]
    fn an_ancestor_replay_is_refused_and_never_a_rival() {
        let at = checkpoint(1, 1);
        let base = Observed {
            revision: 3,
            digest: D[0],
            binding: at,
        };
        let evidence = |live: Live| Evidence {
            head: at,
            observed: Some(base),
            path: Some((Walk::from(3, D[0]), at)),
            ..evidence(1, None, Shown::Record(live, at), saved(4, D[1], Some(D[0])))
        };
        let journal = || Journal {
            observed: Some(base),
            intent: Some(Intent {
                envelope: [7].to_vec(),
                locator: [8].to_vec(),
            }),
            offer: None,
            staged: None,
        };
        let ancestor = live(2, D[2], None);
        let judgement = judge(&evidence(ancestor));
        assert_eq!(judgement.decision.verdict, Ok(Verdict::Regression));
        assert_eq!(judgement.rival, None);
        let mut kept = journal();
        let before = kept.encode().unwrap();
        let (grew, decision) = kept.apply(judgement, true);
        assert!(!grew && kept.encode().unwrap() == before);
        assert!(matches!(
            decision.settle,
            Some(Settlement::Done(Ok(Settle::Unconfirmed)))
        ));

        // Rule 4 itself refuses it too, apart from the observation, as it
        // does any record older than the upload.
        let rule = |live| {
            let evidence = evidence(live);
            competing(&evidence, evidence.saved.as_ref().unwrap())
        };
        assert_eq!(rule(ancestor), None);
        assert_eq!(rule(live(3, D[2], None)), None);

        let edit = live(4, D[3], Some(D[0]));
        let mut held = journal();
        assert!(held.apply(judge(&evidence(edit)), true).0);
        assert_eq!(held.rival().map(|rival| rival.digest), Some(D[3]));
    }

    // SPEC-REPLAY-1 decides on signed evidence before any reply, so a
    // failed read cannot hide a conflict on the path: `observe` reports it.
    // The same conflict on the base's walk decides rule 4, but with the
    // competing record not in hand there is nothing to choose: `reconcile`
    // keeps the intent unconfirmed, not cleared and not the read's error.
    // Negative control: with a clean path the read's error stands.
    #[test]
    fn a_failed_read_never_hides_a_signed_conflict() {
        let conflict = Walk {
            conflict: true,
            ..Walk::from(1, D[0])
        };
        for (walk, verdict, settled) in [
            (conflict, Ok(Verdict::Conflict), Ok(Settle::Unconfirmed)),
            (
                Walk::from(1, D[0]),
                Err(Error::Pending),
                Err(Error::Pending),
            ),
        ] {
            // Gathered evidence walks the base and the observation alike.
            let saved = Saved {
                base: Some((walk, checkpoint(1, 1))),
                ..saved(2, D[1], Some(D[0]))
            };
            let shown = Shown::Failed(Error::Pending);
            let judgement = judge(&evidence(1, Some(walk), shown, saved));
            assert_eq!(judgement.decision.verdict, verdict);
            let Some(Settlement::Done(result)) = judgement.decision.settle else {
                panic!("{walk:?} did not settle");
            };
            assert_eq!(result, settled);
        }
    }

    // A signed drop of the saved base decides rule 4, and it rests on the
    // adopted chain alone: whatever the read shows, before or after the
    // observation reaches the drop, no live record is held as a rival, and
    // the reader's position is kept over the drop. A reply that conflicts
    // with the drop is still judged and refused, and then keeps nothing and
    // moves to no drop. Negative control: after the same observation, the
    // re-upload over a clean base is held.
    #[test]
    fn a_reply_after_a_signed_drop_is_judged_and_never_held() {
        let dropped = Walk {
            origin: 1,
            revision: 2,
            digest: D[2],
            edges: 1,
            dropped: true,
            ..Walk::from(1, D[0])
        };
        let evidence = |path: Walk, base: Walk, shown| Evidence {
            saved: Some(Saved {
                base: Some((base, checkpoint(1, 1))),
                ..saved(2, D[1], Some(D[0]))
            }),
            ..evidence(1, Some(path), shown, saved(2, D[1], Some(D[0])))
        };
        let reupload = live(3, D[3], Some(D[2]));
        let at_drop = Walk::from(2, D[2]);
        for (path, shown, verdict) in [
            (dropped, record(drop(2, D[2], D[0])), Ok(Verdict::Dropped)),
            (dropped, record(reupload), Ok(Verdict::Dropped)),
            (dropped, Shown::Withheld, Ok(Verdict::Dropped)),
            (dropped, Shown::Failed(Error::Pending), Ok(Verdict::Dropped)),
            (
                dropped,
                record(live(2, D[3], Some(D[0]))),
                Ok(Verdict::Conflict),
            ),
            (
                dropped,
                record(live(3, D[3], Some(D[0]))),
                Ok(Verdict::Conflict),
            ),
            (at_drop, record(drop(2, D[2], D[0])), Ok(Verdict::Repeat)),
            (at_drop, record(reupload), Ok(Verdict::Successor)),
            (at_drop, Shown::Failed(Error::Pending), Err(Error::Pending)),
        ] {
            let judgement = judge(&evidence(path, dropped, shown));
            assert_eq!(judgement.decision.verdict, verdict, "{shown:?}");
            assert_eq!(judgement.rival, None, "{shown:?}");
            let refused = verdict == Ok(Verdict::Conflict);
            let (settled, drop) = match refused {
                true => (Settle::Unconfirmed, None),
                false => (Settle::Kept, Some(D[2])),
            };
            assert!(
                matches!(
                    judgement.decision.settle,
                    Some(Settlement::Done(Ok(s))) if s == settled
                ),
                "{shown:?}"
            );
            assert_eq!(judgement.drop.map(|drop| drop.digest), drop, "{shown:?}");
            // A refused reply moves no observation, not even to the drop.
            if refused {
                assert_eq!(judgement.observed, [None, None], "{shown:?}");
            }
        }
        let held = judge(&evidence(at_drop, Walk::from(1, D[0]), record(reupload))).rival;
        assert_eq!(held.map(|rival| rival.record.digest), Some(D[3]));
    }

    // Rule 4 never holds a record on the upload's own line: a direct
    // successor of the upload competes no more than the upload does.
    // Negative controls: an edit at the same revision over another record,
    // or one that skips a revision, competes.
    #[test]
    fn rule_four_never_holds_the_upload_line() {
        let rule = |live| {
            let evidence = evidence(
                1,
                Some(Walk::from(1, D[0])),
                record(live),
                saved(2, D[1], Some(D[0])),
            );
            competing(&evidence, evidence.saved.as_ref().unwrap()).map(|rival| rival.digest)
        };
        assert_eq!(rule(live(3, D[3], Some(D[1]))), None);
        assert_eq!(rule(live(3, D[3], Some(D[2]))), Some(D[3]));
        assert_eq!(rule(live(4, D[3], Some(D[1]))), Some(D[3]));
    }

    /// Fixed bytes for a sealed test envelope.
    struct Fixed;

    impl crate::crypto::TryRng for Fixed {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
            Ok(7)
        }

        fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
            Ok(7)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
            dst.fill(7);
            Ok(())
        }
    }

    impl TryCryptoRng for Fixed {}

    // SPEC-REPLAY-2. An offer is journaled only by the action that reports
    // its observation, and the observation rises past a position only with
    // it. A saved upload and a plain offer exclude each other: a record that
    // would be offered beside an upload waits, unobserved. A rival is held
    // only beside its upload; either answer observes it and clears the
    // rival with its intent. Accepted work and a newer offer have their own
    // slots, nothing is answered while the stage waits, and asking again
    // gives way to the newer offer. The real state survives encoding, and
    // a stored state the rules never reach is refused. Negative control: a
    // record held back behind a rival does not move the observation.
    #[test]
    fn offers_are_journaled_with_their_observation_and_kept_beside_a_stage() {
        let at = checkpoint(1, 0);
        let locator = super::super::Locator {
            text_model: 1,
            spine: 0,
            href: "a.xhtml",
            offset: 0,
            length: 1,
            quote: "a",
        }
        .encode()
        .unwrap();
        let candidate = |revision, digest| Candidate {
            record: Observed {
                revision,
                digest,
                binding: at,
            },
            locator: locator.clone(),
            gap: false,
        };
        let judged = |offer: Option<Candidate>, rival: Option<Candidate>| Judgement {
            observed: [None, offer.as_ref().map(|offer| offer.record)],
            rival,
            clears: false,
            offer,
            drop: None,
            ..judge(&evidence(
                1,
                None,
                Shown::Failed(Error::Pending),
                saved(2, D[1], Some(D[0])),
            ))
        };
        let plan = || Plan {
            revision: 2,
            predecessor: Some(D[0]),
            writer: at,
        };
        let intent = || {
            plan()
                .seal(
                    &mut NetworkEntropy::from_ready_source(Fixed),
                    &[1; 32],
                    &[2; 16],
                    locator.clone(),
                )
                .unwrap()
        };
        let mut journal = Journal::default();
        journal.apply(judged(Some(candidate(1, D[0])), None), false);
        assert_eq!((journal.offer(), journal.observed), (None, None));
        journal.apply(judged(Some(candidate(1, D[0])), None), true);
        let plain = |candidate| {
            Some(Offer {
                candidate,
                rival: false,
            })
        };
        assert_eq!(journal.offer, plain(candidate(1, D[0])));
        assert_eq!(journal.observed, Some(candidate(1, D[0]).record));
        journal.apply(judged(None, Some(candidate(2, D[2]))), true);
        assert_eq!(journal.offer, plain(candidate(1, D[0])));
        journal.answer(None);
        assert_eq!(journal.offer, None);

        journal.stage(intent());
        journal.apply(judged(Some(candidate(3, D[3])), None), true);
        assert_eq!(journal.offer, None);
        assert_eq!(journal.observed, Some(candidate(1, D[0]).record));
        let rival = candidate(2, D[2]);
        journal.apply(judged(Some(candidate(3, D[3])), Some(rival.clone())), true);
        assert_eq!(journal.rival(), Some(rival.record));
        assert_eq!(journal.observed, Some(candidate(1, D[0]).record));
        journal.apply(judged(None, Some(candidate(4, D[3]))), true);
        assert_eq!(journal.rival(), Some(rival.record));
        let held = journal.clone();

        let accepted = Accepted {
            apply: [5; 32],
            progress: [6; 32],
            approximate: true,
            attempts: 2,
        };
        journal.answer(Some(accepted));
        assert_eq!(
            (journal.observed, journal.intent.is_some(), journal.rival()),
            (Some(rival.record), false, None)
        );
        let stage = Some(Stage {
            candidate: rival,
            accepted,
        });
        assert_eq!((&journal.offer, &journal.staged), (&None, &stage));

        journal.apply(judged(Some(candidate(3, D[3])), None), true);
        assert_eq!(journal.offer, plain(candidate(3, D[3])));
        assert_eq!(journal.observed, Some(candidate(3, D[3]).record));
        assert_eq!(journal.staged, stage);
        let before = journal.clone();
        journal.answer(None);
        assert_eq!(journal, before);
        for valid in [&held, &journal] {
            assert_eq!(
                Journal::decode(&valid.encode().unwrap(), at.collection).as_ref(),
                Ok(valid)
            );
        }
        let unheld = Journal {
            intent: None,
            ..held.clone()
        };
        let beside_offer = Journal {
            intent: held.intent.clone(),
            ..journal.clone()
        };
        let beside_stage = Journal {
            offer: None,
            ..beside_offer.clone()
        };
        let beside_plain = Journal {
            staged: None,
            ..beside_offer.clone()
        };
        for unreachable in [unheld, beside_offer, beside_stage, beside_plain] {
            assert_eq!(
                Journal::decode(&unreachable.encode().unwrap(), at.collection),
                Err(Error::Store),
                "{unreachable:?}"
            );
        }
        let newer = journal.offer.clone();
        journal.reask();
        assert_eq!((journal.offer, journal.staged), (newer, None));
    }
}
