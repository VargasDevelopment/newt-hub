//! SPEC-SCOPE-1, SPEC-RECORD-1 and SPEC-REPLAY-2 on the host: the reader's
//! answer to an offered position and its durable local apply in the
//! ordinary reader boot. Nothing here holds a Hub key or uses the network.
//! The reader engine supplies its text model (`Passage`) and its durable
//! progress (`Progress`); this side keeps the stage and its apply identity.

use std::vec::Vec;

use super::{
    Journal,
    evidence::{Accepted, Stage},
    load, save,
};
use crate::{
    Encoder,
    crypto::sha256,
    hub::{
        Hash, Id,
        client::{Error, Result},
        codec,
    },
    roster::durable::DurableRoster,
    wire::Form,
};

/// Commits tried for one accepted position before it is left unconfirmed.
pub const MAX_ATTEMPTS: u8 = 3;

const APPLY: &[u8] = b"newt-hub apply 1";
const LOCATOR_VERSION: u64 = 1;
const MAX_LOCATOR: usize = 512;

/// A layout-independent locator (SPEC-RECORD-1), as the wire schema
/// checks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Locator<'a> {
    pub text_model: u64,
    pub spine: u64,
    pub href: &'a str,
    /// Normalized Unicode code points before the passage.
    pub offset: u64,
    /// The chapter's length in the same code points.
    pub length: u64,
    pub quote: &'a str,
}

impl<'a> Locator<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        let view = codec().decode(Form::Locator, bytes)?;
        let field = |index| view.field(index);
        Ok(Self {
            text_model: field(1)?.uint()?,
            spine: field(2)?.uint()?,
            href: field(3)?.text()?,
            offset: field(4)?.uint()?,
            length: field(5)?.uint()?,
            quote: field(6)?.text()?,
        })
    }

    /// The wire bytes, refused when a field is out of bounds.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = [0; MAX_LOCATOR];
        let mut out = Encoder::new(&mut bytes);
        out.array(8)?;
        out.uint(Form::Locator.tag().ok_or(Error::Invalid)?)?;
        out.uint(LOCATOR_VERSION)?;
        out.uint(self.text_model)?;
        out.uint(self.spine)?;
        out.text(self.href)?;
        out.uint(self.offset)?;
        out.uint(self.length)?;
        out.text(self.quote)?;
        Ok(codec().validate(Form::Locator, out.finish())?.into())
    }
}

/// The reader engine's text model of the book on this device.
pub trait Passage {
    /// A position in the reader's own terms.
    type Position;

    /// Find `locator`'s passage by SPEC-RECORD-1. It may load or cache the
    /// chapter as it goes.
    fn resolve(&mut self, locator: &Locator<'_>) -> Resolved<Self::Position>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolved<P> {
    /// Book, spine, text model, length and anchor all match.
    Exact(P),
    /// The chapter drifted and its bounded quote is unique in it.
    Recovered(P),
    /// Only the chapter fraction places it, so the prompt labels it.
    Approximate(P),
    /// Another edition, an invalid locator or no passage.
    Refused,
    /// The text could not be read now. Never a refusal: what waits keeps
    /// waiting.
    Unavailable,
}

/// The reader's durable progress for the book.
pub trait Progress {
    type Position;

    /// Identifies the durable progress record. Every commit changes it,
    /// even one back to an earlier position, so an approval holds only
    /// for the progress the reader had.
    fn identity(&self) -> Hash;

    /// Durable progress carries the apply `apply` at `target`.
    fn applied(&self, apply: &Hash, target: &Self::Position) -> bool;

    /// Commit `position` and `apply` in one write. Confirmed only after
    /// sync and read-back; read-back alone is unconfirmed.
    fn commit(&mut self, position: Self::Position, apply: Hash) -> Commit;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Commit {
    Confirmed,
    /// The write may or may not have landed.
    Unconfirmed,
    /// Nothing was written.
    Failed,
}

/// The one approve/decline prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prompt<P> {
    pub position: P,
    pub labels: Labels,
    /// Binds the answer to this prompt.
    pub token: Token,
}

/// Text on the prompt, not another screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Labels {
    /// Placed by chapter fraction only.
    pub approximate: bool,
    /// Past records this reader never saw.
    pub gap: bool,
    /// Another device's edit competes with this reader's unsent one.
    /// Approving moves there; declining keeps this reader's position.
    pub choice: bool,
}

/// What a prompt asked: the offered record's apply identity and every
/// label shown. An answer to anything else is stale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    apply: Hash,
    labels: Labels,
}

/// What the reader boot did with the book's accepted position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boot {
    /// Nothing accepted.
    Idle,
    /// The accepted position is local progress.
    Applied,
    /// Local progress changed or the passage became approximate: the same
    /// prompt asks again.
    Ask,
    /// The passage was refused. Local progress stays, and nothing is said.
    Kept,
    /// Not applied, and why. Never shown as applied. The stage waits for
    /// the next boot, within the bound.
    Unconfirmed(Reason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Nothing was written; the next boot tries again.
    Failed,
    /// The write may have landed; the next boot checks.
    Uncertain,
    /// The text could not be read; the next boot tries again.
    Unavailable,
    /// Every attempt is used. The same prompt asks again, and a landed
    /// write is still seen by its apply identity. Text still unreadable
    /// then holds the prompt back until it reads; nothing was written, so
    /// nothing is written twice.
    Exhausted,
}

/// A book's offer as the ordinary reader sees it. A call that fails never
/// blocks reading: the book opens on local progress as before. `Err(Frozen)`
/// saves nothing; a save left unconfirmed may have landed whole, and the
/// next call after a reopen sees it.
pub struct Reader<'a> {
    pub roster: &'a mut DurableRoster,
}

impl Reader<'_> {
    pub fn journal(&self, book: &Id) -> Result<Journal> {
        load(self.roster, book)
    }

    /// The prompt for `book`'s waiting offer, once accepted work has
    /// settled. A passage the text model refuses is answered as declined
    /// without a word: local progress stays and nothing is offered. Text
    /// that cannot be read now asks nothing yet.
    pub fn prompt<P: Passage>(
        &mut self,
        book: &Id,
        passage: &mut P,
    ) -> Result<Option<Prompt<P::Position>>> {
        let mut journal = self.journal(book)?;
        let Some(offer) = journal.offer().filter(|_| journal.staged().is_none()) else {
            return Ok(None);
        };
        let candidate = &offer.candidate;
        let (position, approximate) = match passage.resolve(&Locator::decode(&candidate.locator)?) {
            Resolved::Exact(position) | Resolved::Recovered(position) => (position, false),
            Resolved::Approximate(position) => (position, true),
            Resolved::Unavailable => return Ok(None),
            Resolved::Refused => {
                journal.answer(None);
                self.save(book, &journal)?;
                return Ok(None);
            }
        };
        let labels = Labels {
            approximate,
            gap: candidate.gap,
            choice: offer.rival,
        };
        Ok(Some(Prompt {
            position,
            labels,
            token: Token {
                apply: identity(book, &candidate.record.digest, &candidate.locator),
                labels,
            },
        }))
    }

    /// The reader's answer to the prompt that gave `token`, saved before
    /// the reboot into the reader. Either answer observes the offered
    /// record and clears a held rival with its intent in one save. Approval
    /// stages the position with its apply identity and the local progress
    /// it replaces. Returns false when `token` is not the current prompt's:
    /// the current prompt asks instead, and the answer changes nothing. A
    /// passage the text model now refuses is declined without a word and
    /// saved, as at the prompt.
    pub fn answer<P: Passage, R: Progress>(
        &mut self,
        book: &Id,
        token: Token,
        approve: bool,
        passage: &mut P,
        progress: &R,
    ) -> Result<bool> {
        if self.prompt(book, passage)?.map(|prompt| prompt.token) != Some(token) {
            return Ok(false);
        }
        let mut journal = self.journal(book)?;
        journal.answer(approve.then(|| Accepted {
            apply: token.apply,
            progress: progress.identity(),
            approximate: token.labels.approximate,
            attempts: 0,
        }));
        self.save(book, &journal)?;
        Ok(true)
    }

    /// Apply `book`'s accepted position in the ordinary reader boot. A
    /// restart retires it only once local progress carries its apply
    /// identity, so a commit that landed before a cut is never applied
    /// twice. Changed progress or a passage that became approximate asks
    /// again; a refused passage keeps local progress without a word.
    pub fn boot<P: Passage, R: Progress<Position = P::Position>>(
        &mut self,
        book: &Id,
        passage: &mut P,
        progress: &mut R,
    ) -> Result<Boot> {
        let mut journal = self.journal(book)?;
        let Some(Stage {
            candidate,
            accepted,
        }) = journal.staged().cloned()
        else {
            return Ok(Boot::Idle);
        };
        let boot = match passage.resolve(&Locator::decode(&candidate.locator)?) {
            Resolved::Refused => {
                journal.retire();
                Boot::Kept
            }
            Resolved::Unavailable => return self.commit(book, journal, accepted, None, progress),
            Resolved::Exact(position)
            | Resolved::Recovered(position)
            | Resolved::Approximate(position)
                if progress.applied(&accepted.apply, &position) =>
            {
                journal.retire();
                Boot::Applied
            }
            Resolved::Approximate(_) if !accepted.approximate => {
                journal.reask();
                Boot::Ask
            }
            _ if progress.identity() != accepted.progress => {
                journal.reask();
                Boot::Ask
            }
            Resolved::Exact(position)
            | Resolved::Recovered(position)
            | Resolved::Approximate(position) => {
                return self.commit(book, journal, accepted, Some(position), progress);
            }
        };
        self.save(book, &journal)?;
        Ok(boot)
    }

    /// One bounded attempt: the count is saved before the commit is tried,
    /// so a commit that resets the device is bounded too. Text that cannot
    /// be read counts as an attempt with nothing written.
    fn commit<R: Progress>(
        &mut self,
        book: &Id,
        mut journal: Journal,
        accepted: Accepted,
        position: Option<R::Position>,
        progress: &mut R,
    ) -> Result<Boot> {
        if accepted.attempts >= MAX_ATTEMPTS {
            journal.reask();
            self.save(book, &journal)?;
            return Ok(Boot::Unconfirmed(Reason::Exhausted));
        }
        journal.attempt();
        self.save(book, &journal)?;
        let Some(position) = position else {
            return Ok(Boot::Unconfirmed(Reason::Unavailable));
        };
        let reason = match progress.commit(position, accepted.apply) {
            Commit::Confirmed => {
                journal.retire();
                self.save(book, &journal)?;
                return Ok(Boot::Applied);
            }
            Commit::Unconfirmed => Reason::Uncertain,
            Commit::Failed => Reason::Failed,
        };
        Ok(Boot::Unconfirmed(reason))
    }

    fn save(&mut self, book: &Id, journal: &Journal) -> Result<()> {
        save(self.roster, book, journal)
    }
}

/// Names one record's position for one book, committed with local
/// progress. The purpose keeps it apart from every other hash.
pub fn identity(book: &Id, record: &Hash, locator: &[u8]) -> Hash {
    let mut input = Vec::with_capacity(APPLY.len() + book.len() + record.len() + locator.len());
    for part in [APPLY, book, record, locator] {
        input.extend_from_slice(part);
    }
    sha256(&input)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The identity names book, record and locator, so the same locator
    // from another record or book is another apply.
    #[test]
    fn the_apply_identity_names_book_record_and_locator() {
        let base = identity(&[1; 16], &[2; 32], &[3]);
        assert_ne!(base, identity(&[9; 16], &[2; 32], &[3]));
        assert_ne!(base, identity(&[1; 16], &[9; 32], &[3]));
        assert_ne!(base, identity(&[1; 16], &[2; 32], &[9]));
        assert_eq!(base, identity(&[1; 16], &[2; 32], &[3]));
    }

    // The purpose keeps an apply identity apart from a bare hash of the
    // same parts, so no other hash of them can stand in for one. Negative
    // control: the same input with the purpose is the identity.
    #[test]
    fn the_apply_identity_has_its_own_purpose() {
        let parts = [[1; 16].as_slice(), &[2; 32], &[3]].concat();
        let apply = identity(&[1; 16], &[2; 32], &[3]);
        assert_ne!(apply, sha256(&parts));
        assert_eq!(apply, sha256(&[APPLY, &parts].concat()));
    }
}
