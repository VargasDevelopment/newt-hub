use std::{collections::BTreeMap, vec::Vec};

use super::{Collection, Hash, Result, VerifiedRoster, verify_chain};

#[derive(Default)]
pub(super) struct RosterCache(BTreeMap<Hash, Entry>);

struct Entry {
    genesis: Vec<u8>,
    successors: Vec<Vec<u8>>,
    states: Vec<VerifiedRoster>,
}

impl RosterCache {
    pub(super) fn verified(&mut self, id: Hash, stored: &Collection) -> Result<&[VerifiedRoster]> {
        use std::collections::btree_map::Entry::{Occupied, Vacant};

        // The head hash covers the last successor body, not the signatures
        // or stored ancestry. Reuse only the exact bytes previously verified.
        let entry = match self.0.entry(id) {
            Occupied(hit)
                if hit.get().genesis == stored.genesis
                    && hit.get().successors == stored.successors =>
            {
                hit.into_mut()
            }
            Occupied(mut stale) => {
                stale.insert(Entry::verify(&id, stored)?);
                stale.into_mut()
            }
            Vacant(empty) => empty.insert(Entry::verify(&id, stored)?),
        };
        Ok(&entry.states)
    }
}

impl Entry {
    fn verify(id: &Hash, stored: &Collection) -> Result<Self> {
        let states = verify_chain(id, stored)?;
        Ok(Self {
            genesis: stored.genesis.clone(),
            successors: stored.successors.clone(),
            states,
        })
    }
}
