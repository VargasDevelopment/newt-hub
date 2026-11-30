//! Live reads, in their own module so nothing else can make the proofs
//! they return. Signed roster material from any reply enters only through
//! the durable roster's verification, so a fork freezes sync before
//! anything is judged. A record is read only after a catch-up that ends at
//! the pinned head, and judged only once this reader holds every roster
//! state it cites.

use std::vec::Vec;

use super::{Session, store};
use crate::{
    crypto::sha256,
    hub::{
        Id, Operation,
        client::{self, Error, Opened, Result, Signer, Transport},
    },
    roster::durable::Observation,
};

/// Reads per live read. The roster can move between a catch-up and the
/// record read, so a record citing newer state gets another of each.
const READS: usize = 3;

/// Proof that a catch-up just reached the pinned head and froze nothing:
/// the only way to read a record.
struct CaughtUp(());

/// What a record read returned.
// One lives per read and moves straight into judging; a box would add a
// heap allocation on the reader.
#[expect(clippy::large_enum_variant)]
pub(super) enum Reply {
    Absent,
    /// A drop proof whose signed rotation this reader holds.
    Dropped(Vec<u8>),
    /// An envelope opened under the session key, or why it would not open.
    Record(Result<Opened>),
}

/// A record read that cites only roster state this reader holds.
pub(super) struct Admitted(Reply);

impl Admitted {
    pub(super) fn into_reply(self) -> Reply {
        self.0
    }
}

impl<S: Signer, T: Transport> Session<'_, S, T> {
    /// Adopt every verified successor after the durable head, for a caller
    /// that reads nothing.
    pub fn catch_up(&mut self) -> Result<()> {
        self.adopt().map(|_| ())
    }

    /// One live read of `book`: catch up, read the record, refuse it if it
    /// is another collection's or book's, then admit it.
    /// A drop proof's rotation goes through the durable roster like any
    /// successor. A record citing state past the head gets another catch-up
    /// and read; it stays pending only once every read still cites state
    /// this reader cannot verify. A failed read is evidence for `judge` to
    /// weigh like any other.
    pub(super) fn read(&mut self, book: &Id) -> Result<Admitted> {
        for _ in 0..READS {
            let caught_up = self.adopt()?;
            let reply = self.read_record(caught_up, book)?;
            client::scoped(&reply, &self.head()?.collection, book)?;
            let reply = match reply.first() {
                Some(0xf6) if reply.len() == 1 => Reply::Absent,
                Some(0x82) => {
                    // A held state's exact bytes are checked when judged.
                    let proof = client::drop_proof(&reply)?;
                    let held = self.roster.find(&proof.head).map_err(store)?.is_some();
                    if !held && !self.admit(proof.successor.encoded())? {
                        continue;
                    }
                    Reply::Dropped(reply)
                }
                _ => match client::open_position(self.roster, self.content_key, book, &reply) {
                    Err(Error::Ahead) => continue,
                    opened => Reply::Record(opened),
                },
            };
            return Ok(Admitted(reply));
        }
        Err(Error::Pending)
    }

    /// Fetch and adopt every verified successor after the durable head. A
    /// Hub that no longer serves this head sends its full chain instead, in
    /// which a valid alternate child proves a fork and freezes sync. A
    /// reply that does not end at the durable head, such as a shorter or
    /// repeated chain, is a Hub behind this reader. The tip is the reply's
    /// own: its last successor, else its genesis, else the suffix start.
    fn adopt(&mut self) -> Result<CaughtUp> {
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
            if !self.admit(successor)? {
                return Err(Error::Pending);
            }
        }
        if tip != self.head()?.head {
            return Err(Error::Behind);
        }
        Ok(CaughtUp(()))
    }

    /// The one way in for a signed successor: durable verification. A
    /// valid competing child freezes sync. Returns whether this reader now
    /// holds it; unknown ancestry leaves it pending.
    fn admit(&mut self, signed: &[u8]) -> Result<bool> {
        match self.roster.observe(signed).map_err(store)? {
            Observation::Adopted | Observation::Known => Ok(true),
            Observation::Frozen => Err(Error::Frozen),
            Observation::Pending => Ok(false),
        }
    }

    fn read_record(&mut self, _: CaughtUp, book: &Id) -> Result<Vec<u8>> {
        self.client.call(
            self.transport,
            Operation::RecordRead,
            &client::record_read(book),
        )
    }
}
