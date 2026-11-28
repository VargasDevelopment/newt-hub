//! SPEC-SCOPE-1, SPEC-RECORD-1 and SPEC-REPLAY-2 on the host: the reader's
//! answer to an offered position and its durable local apply in the
//! ordinary reader boot. Nothing here holds a Hub key or uses the network.
//! The reader engine supplies its text model (`Passage`) and its durable
//! progress (`Progress`); this side keeps the stage and its apply identity.

use std::vec::Vec;

use super::{Journal, evidence::Accepted, load, save};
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

    /// Find `locator`'s passage by SPEC-RECORD-1.
    fn resolve(&self, locator: &Locator<'_>) -> Resolved<Self::Position>;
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
}

/// The reader's durable progress for the book.
pub trait Progress {
    type Position;

    /// Identifies the durable progress record. Every commit changes it.
    fn identity(&self) -> Hash;

    /// The apply identity committed with the durable record, if any.
    fn applied(&self) -> Option<Hash>;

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

/// The one approve/decline prompt. The labels are text on it, not another
/// screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prompt<P> {
    pub position: P,
    /// Placed by chapter fraction only.
    pub approximate: bool,
    /// Past records this reader never saw.
    pub gap: bool,
    /// Another device's edit competes with this reader's unsent one.
    /// Approving moves there; declining keeps this reader's position.
    pub choice: bool,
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
    /// Not applied, and why. Never shown as applied.
    Unconfirmed(Reason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Nothing was written; the next boot tries again.
    Failed,
    /// The write may have landed; the next boot checks.
    Uncertain,
    /// Every attempt is used. Only a landed write, seen by its apply
    /// identity, settles it now.
    Exhausted,
}

/// A book's offer as the ordinary reader sees it.
pub struct Reader<'a> {
    pub roster: &'a mut DurableRoster,
}

impl Reader<'_> {
    pub fn journal(&self, book: &Id) -> Result<Journal> {
        load(self.roster, book)
    }

    /// The prompt for `book`'s pending offer. A passage the text model
    /// refuses is answered as declined without a word: local progress
    /// stays and nothing is offered. A held signed drop has no position
    /// to offer; `answer` settles it.
    pub fn prompt<P: Passage>(
        &mut self,
        book: &Id,
        passage: &P,
    ) -> Result<Option<Prompt<P::Position>>> {
        let mut journal = self.journal(book)?;
        let Some(candidate) = journal.pending() else {
            return Ok(None);
        };
        let (position, approximate) = match passage.resolve(&Locator::decode(&candidate.locator)?) {
            Resolved::Exact(position) | Resolved::Recovered(position) => (position, false),
            Resolved::Approximate(position) => (position, true),
            Resolved::Refused => {
                journal.answer(None);
                self.save(book, &journal)?;
                return Ok(None);
            }
        };
        Ok(Some(Prompt {
            position,
            approximate,
            gap: candidate.gap,
            choice: journal.rival().is_some(),
        }))
    }

    /// The reader's answer to the prompt, saved before the reboot into the
    /// reader. Either answer observes the offered record and clears a held
    /// rival with its intent in one save. Approval stages the position
    /// with its apply identity and the local progress it replaces.
    pub fn answer<P: Passage, R: Progress>(
        &mut self,
        book: &Id,
        approve: bool,
        passage: &P,
        progress: &R,
    ) -> Result<()> {
        let mut journal = self.journal(book)?;
        let accepted = match journal.pending().filter(|_| approve) {
            Some(candidate) => {
                let resolved = passage.resolve(&Locator::decode(&candidate.locator)?);
                (!matches!(resolved, Resolved::Refused)).then(|| Accepted {
                    apply: identity(book, &candidate.record.digest, &candidate.locator),
                    progress: progress.identity(),
                    approximate: matches!(resolved, Resolved::Approximate(_)),
                    attempts: 0,
                })
            }
            None => None,
        };
        journal.answer(accepted);
        self.save(book, &journal)
    }

    /// Apply `book`'s accepted position in the ordinary reader boot. A
    /// restart retires it only once local progress carries its apply
    /// identity, so a commit that landed before a cut is never applied
    /// twice. Changed progress or a passage that became approximate asks
    /// again; a refused passage keeps local progress without a word.
    pub fn boot<P: Passage, R: Progress<Position = P::Position>>(
        &mut self,
        book: &Id,
        passage: &P,
        progress: &mut R,
    ) -> Result<Boot> {
        let mut journal = self.journal(book)?;
        let Some((candidate, accepted)) = journal
            .offer()
            .and_then(|offer| Some((offer.candidate.clone(), offer.accepted?)))
        else {
            return Ok(Boot::Idle);
        };
        let boot = if progress.applied() == Some(accepted.apply) {
            journal.retire();
            Boot::Applied
        } else if progress.identity() != accepted.progress {
            journal.reask();
            Boot::Ask
        } else {
            match passage.resolve(&Locator::decode(&candidate.locator)?) {
                Resolved::Refused => {
                    journal.retire();
                    Boot::Kept
                }
                Resolved::Approximate(_) if !accepted.approximate => {
                    journal.reask();
                    Boot::Ask
                }
                Resolved::Exact(position)
                | Resolved::Recovered(position)
                | Resolved::Approximate(position) => {
                    return self.commit(book, journal, accepted, position, progress);
                }
            }
        };
        self.save(book, &journal)?;
        Ok(boot)
    }

    fn commit<R: Progress>(
        &mut self,
        book: &Id,
        mut journal: Journal,
        accepted: Accepted,
        position: R::Position,
        progress: &mut R,
    ) -> Result<Boot> {
        if accepted.attempts >= MAX_ATTEMPTS {
            return Ok(Boot::Unconfirmed(Reason::Exhausted));
        }
        journal.attempt();
        self.save(book, &journal)?;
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
}
