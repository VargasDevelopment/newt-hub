//! SPEC-REPLAY-1 to 3 on the host: the network, the durable journal and
//! acting on verdicts. Each book's journal holds the last verified
//! observation and at most one saved upload. Every verdict, and every move
//! of a journal, comes from `evidence::judge`; a Hub reply or receipt alone
//! decides nothing.

mod evidence;

use std::vec::Vec;

use super::{
    Hash, Id, Operation,
    client::{self, Binding, Client, Error, Outcome, Position, Result, Signer, Transport},
};
use crate::{
    crypto::{NetworkEntropy, TryCryptoRng, sha256},
    record::{Settle, Verdict},
    roster::{
        Checkpoint,
        durable::{DurableRoster, Observation, StoreError},
    },
};
use evidence::{Evidence, Reply, judge};
pub use evidence::{Intent, Journal};

const MAX_JOURNAL: usize = 4096;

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

    /// Catch up, read `book`'s live record and judge it against the signed
    /// path from this reader's observation. A new observation is saved
    /// before the verdict returns. A stop or a gap keeps the old one.
    pub fn observe(&mut self, book: &Id) -> Result<Verdict> {
        let mut journal = self.journal(book)?;
        let reply = self.reply(book);
        let judgement = judge(&self.evidence(book, &journal, Some(reply))?);
        if let Some(advance) = judgement.observe
            && journal.advance(advance)
        {
            self.save(book, &journal)?;
        }
        judgement.verdict
    }

    /// Seal `locator` as the next revision `judge` allows and journal it
    /// before the first send, then settle it.
    pub fn upload(
        &mut self,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        book: &Id,
        locator: &[u8],
    ) -> Result<Option<Settle>> {
        let mut journal = self.journal(book)?;
        let (revision, predecessor) = judge(&self.evidence(book, &journal, None)?).next?;
        let envelope = client::seal_position(
            entropy,
            self.content_key,
            &Position {
                book: *book,
                revision,
                predecessor,
                binding: Binding::Writer(self.current()?),
                locator,
            },
        )?;
        journal.stage(Intent {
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

    /// Catch up, read the live record and act on `judge`'s settlement of
    /// the saved upload. With nothing saved, nothing is read.
    fn settle(&mut self, book: &Id) -> Result<Option<Settle>> {
        let mut journal = self.journal(book)?;
        let reply = journal.intent().is_some().then(|| self.reply(book));
        let Some((settled, advance)) = judge(&self.evidence(book, &journal, reply)?).settle else {
            return Ok(None);
        };
        if let Some(advance) = advance {
            journal.advance(advance);
            self.save(book, &journal)?;
        }
        settled.map(Some)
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
        let locator = journal.intent().ok_or(Error::Store)?.locator.clone();
        let envelope = client::seal_position(
            entropy,
            self.content_key,
            &Position {
                book: *book,
                revision,
                predecessor,
                binding: Binding::Writer(head),
                locator: &locator,
            },
        )?;
        journal.stage(Intent { envelope, locator });
        self.save(book, &journal)
    }

    /// Send the saved envelope over its base revision. Its outcome settles
    /// from the record read back, never from the receipt.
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

    /// One live read: catch up to the Hub's chain, then read the record.
    /// Each outcome, failure included, is evidence for `judge` to weigh.
    fn reply(&mut self, book: &Id) -> Reply {
        let roster = self.catch_up();
        let record = self.client.call(
            self.transport,
            Operation::RecordRead,
            &client::record_read(book),
        );
        Reply { roster, record }
    }

    /// Everything `judge` may use for `book`.
    fn evidence(&self, book: &Id, journal: &Journal, reply: Option<Reply>) -> Result<Evidence> {
        let key = (self.epoch, self.content_key);
        Evidence::gather(self.roster, key, book, journal, reply)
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
