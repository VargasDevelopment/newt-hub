//! A read-only check of one stored collection, for offline tools such as a
//! storage migration: the stored state must be one the serving Hub accepts.

use std::vec::Vec;

use super::{Hash, Id, VerifiedRoster, storage::Transaction, verify_chain};
use crate::{roster::Checkpoint, wire::Suite};

/// What [`audit`] read from one verified collection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Audit {
    pub head: Checkpoint,
    pub suite: Suite,
    pub min_suite: Suite,
    pub devices: usize,
    pub records: usize,
    pub fenced: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditError {
    Storage,
    /// No collection has this ID.
    Absent,
    /// The genesis or a successor does not verify.
    Chain,
    /// The head commits to a wrap for this recipient that is missing, or
    /// stored but not the committed one.
    Wrap(Id),
}

/// Verify a stored collection as the Hub serves it: the chain from its
/// genesis, and for every recipient of the head, the committed wrap under the
/// successor head that issued it. A Suite 2 head therefore holds Suite 2
/// wraps only.
pub fn audit(tx: &mut impl Transaction, id: &Hash) -> Result<Audit, AuditError> {
    let collection = tx
        .collection(id)
        .map_err(|_| AuditError::Storage)?
        .ok_or(AuditError::Absent)?;
    let chain: Vec<VerifiedRoster> =
        verify_chain(id, &collection).map_err(|_| AuditError::Chain)?;
    let head = chain.last().ok_or(AuditError::Chain)?;
    for (recipient, version) in head.committed() {
        let issuing = usize::try_from(version)
            .ok()
            .and_then(|index| chain.get(index))
            .ok_or(AuditError::Chain)?;
        let wrap = tx
            .wrap(id, &issuing.checkpoint().head, &recipient)
            .map_err(|_| AuditError::Storage)?
            .ok_or(AuditError::Wrap(recipient))?;
        head.verify_wrap(issuing, &recipient, &wrap)
            .map_err(|_| AuditError::Wrap(recipient))?;
    }
    Ok(Audit {
        head: head.checkpoint(),
        suite: head.suite(),
        min_suite: head.min_suite(),
        devices: head.device_ids().count(),
        records: tx.record_count(id).map_err(|_| AuditError::Storage)?,
        fenced: collection.fenced,
    })
}
