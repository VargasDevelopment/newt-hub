//! SPEC-REPLAY-1 to 3 on the host: the network, the durable journal and
//! acting on verdicts. Each book's journal holds the last verified
//! observation, at most one saved upload, the position waiting for the
//! reader (a competing record verified while the upload is saved, or a
//! newer record) and the position the reader accepted. Every verdict, and
//! every move of a journal, comes from `evidence::judge`; a Hub reply or
//! receipt alone decides nothing.

mod apply;
mod evidence;
mod live;

use std::vec::Vec;

use super::{
    Hash, Id, Operation,
    client::{self, Client, Error, Outcome, Result, Signer, Transport},
};
use crate::{
    crypto::{NetworkEntropy, TryCryptoRng},
    record::{Settle, Verdict},
    roster::{
        Checkpoint,
        durable::{DurableRoster, StoreError},
    },
};
pub use apply::{
    Boot, Commit, Labels, Locator, MAX_ATTEMPTS, Passage, Progress, Prompt, Reader, Reason,
    Resolved, Token, identity,
};
pub use evidence::{Accepted, Candidate, Intent, Journal, Offer, Stage};
use evidence::{Decision, Evidence, Settlement, judge};

const MAX_JOURNAL: usize = 4096;

/// What asked for a judgement.
#[derive(Clone, Copy)]
enum Action {
    /// Reads, and moves the observation to the record it reports.
    Observe,
    /// Reads nothing.
    Upload,
    /// Reads while an upload is saved; `sent` once this pass sent it.
    Reconcile { sent: bool },
}

/// One sync pass holding the content key of `epoch`. A record `observe`
/// reports as new, a successor or past a gap is journaled as the offer, and
/// a held rival replaces a waiting offer. Any waiting offer blocks further
/// uploads of the book until the reader answers through `Reader::answer`,
/// and accepted work blocks them until the reader boot settles it.
pub struct Session<'a, S, T> {
    pub client: &'a Client<S>,
    pub transport: &'a mut T,
    pub roster: &'a mut DurableRoster,
    pub epoch: u64,
    pub content_key: &'a [u8; 32],
}

impl<S: Signer, T: Transport> Session<'_, S, T> {
    pub fn journal(&self, book: &Id) -> Result<Journal> {
        load(self.roster, book)
    }

    /// Catch up, read `book`'s live record and judge it against the signed
    /// path from this reader's observation. A new observation is saved
    /// before the verdict returns. A stop or a gap keeps the old one.
    pub fn observe(&mut self, book: &Id) -> Result<Verdict> {
        self.decide(book, Action::Observe)?.1.verdict
    }

    /// Seal `locator` as the next revision `judge` allows and journal it
    /// before the first send, then settle it.
    pub fn upload(
        &mut self,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        book: &Id,
        locator: &[u8],
    ) -> Result<Option<Settle>> {
        let (mut journal, decision) = self.decide(book, Action::Upload)?;
        let staged = decision
            .next?
            .seal(entropy, self.content_key, book, locator.into())?;
        journal.stage(staged);
        self.save(book, &journal)?;
        self.reconcile(entropy, book)
    }

    /// Settle `book`'s saved upload by SPEC-REPLAY-3: confirm it, send its
    /// exact bytes again, or reseal its locator over a verified migrated
    /// base, journaling the new bytes before they are sent. Reader choice
    /// and missing evidence keep the intent; a signed drop that leaves
    /// nothing to choose clears it as `Kept`. A confirmed upload that a
    /// signed drop removed is reported by the next `observe`. None when
    /// nothing is saved, and then nothing is read.
    pub fn reconcile(
        &mut self,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        book: &Id,
    ) -> Result<Option<Settle>> {
        let mut sent = false;
        loop {
            let (mut journal, decision) = self.decide(book, Action::Reconcile { sent })?;
            match decision.settle {
                None => return Ok(None),
                Some(Settlement::Done(settled)) => return settled.map(Some),
                Some(Settlement::Retry) => {}
                Some(Settlement::Reseal(plan)) => {
                    let locator = journal.intent().ok_or(Error::Store)?.locator.clone();
                    journal.stage(plan.seal(entropy, self.content_key, book, locator)?);
                    self.save(book, &journal)?;
                }
            }
            self.send(book)?;
            sent = true;
        }
    }

    /// Judge `book` for `action` from its journal, the adopted chain and
    /// any admitted live read. The journal keeps everything the judgement
    /// proves, durably, before anything acts on it, so a confirmation that
    /// any action proves is never lost to a later step.
    fn decide(&mut self, book: &Id, action: Action) -> Result<(Journal, Decision)> {
        let mut journal = self.journal(book)?;
        let (read, sent) = match action {
            Action::Observe => (true, false),
            Action::Upload => (false, false),
            Action::Reconcile { sent } => (journal.intent().is_some(), sent),
        };
        let read = read.then(|| self.read(book));
        let evidence = Evidence::gather(self.roster, self.epoch, book, &journal, read, sent)?;
        let observes = matches!(action, Action::Observe);
        let (grew, decision) = journal.apply(judge(&evidence), observes);
        if grew {
            self.save(book, &journal)?;
        }
        Ok((journal, decision))
    }

    /// Send the durably saved envelope over its base revision. Its outcome
    /// settles from the record read back, never from the receipt.
    fn send(&mut self, book: &Id) -> Result<()> {
        let journal = self.journal(book)?;
        let intent = journal.intent().ok_or(Error::Store)?;
        let revision = evidence::header(&intent.envelope)?.0.revision;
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

    fn save(&mut self, book: &Id, journal: &Journal) -> Result<()> {
        save(self.roster, book, journal)
    }
}

fn load(roster: &DurableRoster, book: &Id) -> Result<Journal> {
    let collection = roster.verified().map_err(store)?.checkpoint().collection;
    match roster.journal(book, MAX_JOURNAL).map_err(store)? {
        Some(bytes) => Journal::decode(&bytes, collection),
        None => Ok(Journal::default()),
    }
}

fn save(roster: &mut DurableRoster, book: &Id, journal: &Journal) -> Result<()> {
    roster.save_journal(book, &journal.encode()?).map_err(store)
}

fn store(error: StoreError) -> Error {
    match error {
        StoreError::Frozen => Error::Frozen,
        _ => Error::Store,
    }
}
