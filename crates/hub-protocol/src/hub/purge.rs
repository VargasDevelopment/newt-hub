//! Operator deletion of a whole retired collection. Its ID is the SHA-256 of
//! its Genesis and public first enrollment is a deterministic, retryable
//! request, so deleting the rows alone would let a saved enrollment create
//! the collection again. A purge therefore keeps a marker for the collection
//! and for every grant it held, and storage refuses those IDs for good.

use super::{Error, Hash, Transaction, storage::Purged, verify_chain};

/// Why an operator purge was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeError {
    /// Neither the collection nor its purge marker exists.
    UnknownCollection,
    /// Not wholly retired: unfenced, mid-cutover, or a head member that
    /// `retire_collection` has not retired.
    NotRetired,
    /// State a purge cannot account for: an invalid stored chain, rows that
    /// tie grants across collections, or rows beside a purge marker.
    Inconsistent,
    Storage,
}

impl From<Error> for PurgeError {
    fn from(_: Error) -> Self {
        Self::Storage
    }
}

/// Local operator only. Delete every row of a collection that
/// `retire_collection` retired. Returns `false` when an earlier purge already
/// removed it, so a retry after an unconfirmed commit is safe. Run it as one
/// transaction and commit only on `Ok`: a refusal can follow writes.
pub fn purge_collection(tx: &mut impl Transaction, collection: &Hash) -> Result<bool, PurgeError> {
    if tx.purged(Purged::collection(collection))? {
        return match tx.holds(collection)? {
            true => Err(PurgeError::Inconsistent),
            false => Ok(false),
        };
    }
    let stored = tx
        .collection(collection)?
        .ok_or(PurgeError::UnknownCollection)?;
    let chain = verify_chain(collection, &stored).map_err(|_| PurgeError::Inconsistent)?;
    let head = chain.last().ok_or(PurgeError::Inconsistent)?;
    // Removal and suite rotation fence too, so the fence alone does not show
    // retirement. Every head member, the authority included, must be retired.
    if !stored.fenced || tx.cutover(collection)?.is_some() {
        return Err(PurgeError::NotRetired);
    }
    for device in head.device_ids() {
        if !tx.retired(collection, device)? {
            return Err(PurgeError::NotRetired);
        }
    }
    match tx.purge(collection) {
        Err(Error::Refused) => return Err(PurgeError::Inconsistent),
        result => result?,
    }
    if tx.holds(collection)? {
        return Err(PurgeError::Inconsistent);
    }
    Ok(true)
}
