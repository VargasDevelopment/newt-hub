use std::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

use super::{Error, Hash, Id, Result};
use crate::crypto::sha256;

#[derive(Clone, Copy)]
pub struct Invite {
    pub digest: Hash,
    pub collection: Option<Hash>,
    pub expires: u64,
}

#[derive(Clone)]
pub struct PendingJoin {
    pub collection: Hash,
    pub grant: Id,
    pub expires: u64,
    pub descriptor: Vec<u8>,
}

#[derive(Clone)]
pub struct Rendezvous {
    pub collection: Hash,
    pub attempt: Id,
    pub expires: u64,
    pub code: u32,
    pub joiner: Option<RendezvousJoiner>,
}

#[derive(Clone)]
pub struct RendezvousJoiner {
    pub grant: Id,
    pub descriptor: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collection {
    pub genesis: Vec<u8>,
    pub successors: Vec<Vec<u8>>,
    pub fenced: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub collection: Hash,
    pub service_key: [u8; 65],
    pub scope: Scope,
}

/// A device grant stays active while the head roster lists the device with
/// the grant's service key. A pairing grant serves only its relay attempt and
/// keeps that relay's expiry, so a later relay that reuses the attempt ID
/// cannot revive it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Device(Id),
    Pairing { attempt: Id, expires: u64 },
}

/// The one active pairing relay of a collection. Step n is messages[n - 1].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relay {
    pub attempt: Id,
    pub expires: u64,
    pub messages: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Challenge {
    pub nonce: Hash,
    pub expires: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub revision: u32,
    pub digest: Hash,
    pub envelope: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cutover {
    pub intent: Hash,
    pub core: Hash,
    pub fence: Hash,
    pub inventory: Option<crate::merkle::Root>,
}

pub use crate::client::cutover::Source;

/// Drop rows are deferred; every persisted row has a live replacement.
#[derive(Clone, Copy)]
pub struct ManifestEntry {
    pub source: Source,
    pub replacement: Hash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReceiptKey {
    pub grant: Id,
    pub operation: u64,
    pub request: Hash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    pub collection: Hash,
    pub epoch: u64,
    pub outcome: u64,
    pub identity: Option<Hash>,
    pub expires: u64,
}

/// What a purged ID was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PurgedKind {
    Collection,
    Grant,
}

/// A purged collection or grant ID, kept only as its SHA-256 so the store
/// holds no raw ID of a deleted collection. The ID stays refused for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Purged {
    pub kind: PurgedKind,
    pub digest: Hash,
}

impl Purged {
    pub fn collection(id: &Hash) -> Self {
        Self {
            kind: PurgedKind::Collection,
            digest: sha256(id),
        }
    }

    pub fn grant(id: &Id) -> Self {
        Self {
            kind: PurgedKind::Grant,
            digest: sha256(id),
        }
    }
}

/// The adapter MUST commit all effects of a successful callback together and
/// roll back on error. Concurrent callers must see serializable transactions.
pub trait Storage {
    type Tx<'a>: Transaction
    where
        Self: 'a;

    fn transaction<T>(
        &mut self,
        operation: impl FnOnce(&mut Self::Tx<'_>) -> Result<T>,
    ) -> Result<T>;
}

pub trait Transaction {
    /// All retained collections count, including fenced ones.
    fn collection_count(&mut self) -> Result<usize>;
    /// The private setup command serves one collection per Hub database.
    fn setup_collection(&mut self) -> Result<Option<Hash>>;
    fn invite(&mut self) -> Result<Option<Invite>>;
    fn set_invite(&mut self, invite: Option<Invite>) -> Result<()>;
    fn pending_join(&mut self) -> Result<Option<PendingJoin>>;
    fn set_pending_join(&mut self, pending: Option<PendingJoin>) -> Result<()>;
    fn rendezvous(&mut self, collection: &Hash) -> Result<Option<Rendezvous>>;
    fn rendezvous_by_code(&mut self, code: u32) -> Result<Option<Rendezvous>>;
    fn save_rendezvous(&mut self, rendezvous: Rendezvous) -> Result<()>;
    fn delete_rendezvous(&mut self, collection: &Hash) -> Result<()>;
    fn prune_rendezvous(&mut self, now: u64) -> Result<()>;
    fn expire_pairing_grant(&mut self, id: &Id) -> Result<()>;
    fn record_setup_join(&mut self, collection: Hash, descriptor: Vec<u8>) -> Result<()>;
    fn has_setup_join(&mut self, collection: &Hash, descriptor: &[u8]) -> Result<bool>;
    fn clear_setup_join(&mut self, collection: &Hash, descriptor: &[u8]) -> Result<()>;
    fn activate_join_grant(&mut self, id: &Id, device: Id) -> Result<()>;
    fn manage_setup(&mut self, collection: Hash) -> Result<()>;
    fn setup_managed(&mut self, collection: &Hash) -> Result<bool>;

    fn collection(&mut self, id: &Hash) -> Result<Option<Collection>>;
    /// Refuse (`Error::Refused`) a purged ID.
    fn save_collection(&mut self, id: Hash, value: Collection) -> Result<()>;
    fn grant(&mut self, id: &Id) -> Result<Option<Grant>>;
    /// Whether `collection` currently holds an active device grant for
    /// `device` bound to `service_key` (not a pairing grant).
    fn has_device_grant(
        &mut self,
        collection: &Hash,
        device: &Id,
        service_key: &[u8; 65],
    ) -> Result<bool>;
    /// Refuse an ID that was ever issued: a live one with `Error::Entropy`,
    /// a purged one, or a grant of a purged collection, with `Error::Refused`.
    fn save_grant(&mut self, id: Id, grant: Grant) -> Result<()>;
    fn challenge(&mut self, grant: &Id) -> Result<Option<Challenge>>;
    fn save_challenge(&mut self, grant: Id, challenge: Option<Challenge>) -> Result<()>;
    /// The wrap that the successor with head `issuing` issued to `recipient`.
    fn wrap(
        &mut self,
        collection: &Hash,
        issuing: &Hash,
        recipient: &Id,
    ) -> Result<Option<Vec<u8>>>;
    fn save_wrap(
        &mut self,
        collection: Hash,
        issuing: Hash,
        recipient: Id,
        wrap: Vec<u8>,
    ) -> Result<()>;
    fn delete_wrap(&mut self, collection: &Hash, issuing: &Hash, recipient: &Id) -> Result<()>;
    fn relay(&mut self, collection: &Hash) -> Result<Option<Relay>>;
    fn save_relay(&mut self, collection: Hash, relay: Relay) -> Result<()>;
    fn record(&mut self, collection: &Hash, book: &Id) -> Result<Option<Record>>;
    fn record_count(&mut self, collection: &Hash) -> Result<usize>;
    fn save_record(&mut self, collection: Hash, book: Id, record: Record) -> Result<()>;
    /// Live metadata in book-ID order. The write fence keeps it frozen.
    fn inventory(&mut self, collection: &Hash) -> Result<Vec<Source>>;
    fn cutover(&mut self, collection: &Hash) -> Result<Option<Cutover>>;
    fn save_cutover(&mut self, collection: Hash, cutover: Option<Cutover>) -> Result<()>;
    fn manifest(&mut self, collection: &Hash, version: u64) -> Result<Vec<ManifestEntry>>;
    fn save_manifest(
        &mut self,
        collection: Hash,
        version: u64,
        rows: Vec<ManifestEntry>,
    ) -> Result<()>;
    fn retired(&mut self, collection: &Hash, device: &Id) -> Result<bool>;
    fn retire(&mut self, collection: Hash, device: Id) -> Result<()>;
    fn staged_record(&mut self, collection: &Hash, book: &Id) -> Result<Option<Record>>;
    fn stage_record(&mut self, collection: Hash, book: Id, record: Record) -> Result<()>;
    fn receipt(&mut self, key: &ReceiptKey) -> Result<Option<Receipt>>;
    /// Discard expired entries and retain at most 256 receipts per collection.
    /// Only committed outcomes are saved.
    fn save_receipt(&mut self, key: ReceiptKey, receipt: Receipt, now: u64) -> Result<()>;

    fn purged(&mut self, id: Purged) -> Result<bool>;
    /// Whether any row still belongs to `collection`, or a challenge
    /// outlives its grant. Only a purge deletes grants, so such a challenge
    /// is a purge's leftover even when no purge can attribute it.
    fn holds(&mut self, collection: &Hash) -> Result<bool>;
    /// Delete every row that belongs to `collection`, including the
    /// challenges of every grant it ever held, and mark the collection and
    /// those grants purged. Rows of other collections and the global rows
    /// stay. Refuse (`Error::Refused`) an unknown collection, a challenge
    /// whose grant is gone, or a receipt, pending join or rendezvous that
    /// ties one of the collection's grants to another collection or another
    /// collection's grant to it. A refusal may follow writes, so the caller
    /// must roll back.
    fn purge(&mut self, collection: &Hash) -> Result<()>;
}

/// Reference store for direct-call tests and host simulations.
#[derive(Clone, Default)]
pub struct MemoryStorage {
    invite: Option<Invite>,
    pending: Option<PendingJoin>,
    rendezvous: BTreeMap<Hash, Rendezvous>,
    setup_joins: BTreeSet<(Hash, Vec<u8>)>,
    setup_managed: BTreeSet<Hash>,
    collections: BTreeMap<Hash, Collection>,
    grants: BTreeMap<Id, Grant>,
    challenges: BTreeMap<Id, Challenge>,
    wraps: BTreeMap<(Hash, Hash, Id), Vec<u8>>,
    relays: BTreeMap<Hash, Relay>,
    records: BTreeMap<(Hash, Id), Record>,
    receipts: BTreeMap<ReceiptKey, Receipt>,
    cutovers: BTreeMap<Hash, Cutover>,
    retired: BTreeSet<(Hash, Id)>,
    staged: BTreeMap<(Hash, Id), Record>,
    manifests: BTreeMap<(Hash, u64), Vec<ManifestEntry>>,
    purged: BTreeSet<Purged>,
}

impl Storage for MemoryStorage {
    type Tx<'a> = Self;

    fn transaction<T>(&mut self, operation: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let mut next = self.clone();
        let result = operation(&mut next)?;
        *self = next;
        Ok(result)
    }
}

impl Transaction for MemoryStorage {
    fn collection_count(&mut self) -> Result<usize> {
        Ok(self.collections.len())
    }

    fn setup_collection(&mut self) -> Result<Option<Hash>> {
        if self.collections.len() > 1 {
            return Err(Error::Refused);
        }
        Ok(self.collections.keys().next().copied())
    }

    fn invite(&mut self) -> Result<Option<Invite>> {
        Ok(self.invite)
    }

    fn set_invite(&mut self, invite: Option<Invite>) -> Result<()> {
        self.invite = invite;
        Ok(())
    }

    fn pending_join(&mut self) -> Result<Option<PendingJoin>> {
        Ok(self.pending.clone())
    }

    fn set_pending_join(&mut self, pending: Option<PendingJoin>) -> Result<()> {
        self.pending = pending;
        Ok(())
    }

    fn rendezvous(&mut self, collection: &Hash) -> Result<Option<Rendezvous>> {
        Ok(self.rendezvous.get(collection).cloned())
    }

    fn rendezvous_by_code(&mut self, code: u32) -> Result<Option<Rendezvous>> {
        Ok(self
            .rendezvous
            .values()
            .find(|row| row.code == code)
            .cloned())
    }

    fn save_rendezvous(&mut self, rendezvous: Rendezvous) -> Result<()> {
        self.rendezvous.insert(rendezvous.collection, rendezvous);
        Ok(())
    }

    fn delete_rendezvous(&mut self, collection: &Hash) -> Result<()> {
        self.rendezvous.remove(collection);
        Ok(())
    }

    fn prune_rendezvous(&mut self, now: u64) -> Result<()> {
        self.rendezvous.retain(|_, row| row.expires > now);
        Ok(())
    }

    fn expire_pairing_grant(&mut self, id: &Id) -> Result<()> {
        if let Some(grant) = self.grants.get_mut(id)
            && let Scope::Pairing { expires, .. } = &mut grant.scope
        {
            *expires = 0;
        }
        Ok(())
    }

    fn record_setup_join(&mut self, collection: Hash, descriptor: Vec<u8>) -> Result<()> {
        self.setup_joins.insert((collection, descriptor));
        Ok(())
    }

    fn has_setup_join(&mut self, collection: &Hash, descriptor: &[u8]) -> Result<bool> {
        Ok(self
            .setup_joins
            .contains(&(*collection, descriptor.to_vec())))
    }

    fn clear_setup_join(&mut self, collection: &Hash, descriptor: &[u8]) -> Result<()> {
        self.setup_joins.remove(&(*collection, descriptor.to_vec()));
        Ok(())
    }

    fn activate_join_grant(&mut self, id: &Id, device: Id) -> Result<()> {
        let grant = self.grants.get_mut(id).ok_or(Error::Storage)?;
        if !matches!(grant.scope, Scope::Pairing { .. }) {
            return Err(Error::Storage);
        }
        grant.scope = Scope::Device(device);
        Ok(())
    }

    fn manage_setup(&mut self, collection: Hash) -> Result<()> {
        self.setup_managed.insert(collection);
        Ok(())
    }

    fn setup_managed(&mut self, collection: &Hash) -> Result<bool> {
        Ok(self.setup_managed.contains(collection))
    }

    fn collection(&mut self, id: &Hash) -> Result<Option<Collection>> {
        Ok(self.collections.get(id).cloned())
    }

    fn save_collection(&mut self, id: Hash, value: Collection) -> Result<()> {
        if self.purged.contains(&Purged::collection(&id)) {
            return Err(Error::Refused);
        }
        self.collections.insert(id, value);
        Ok(())
    }

    fn grant(&mut self, id: &Id) -> Result<Option<Grant>> {
        Ok(self.grants.get(id).copied())
    }

    fn has_device_grant(
        &mut self,
        collection: &Hash,
        device: &Id,
        service_key: &[u8; 65],
    ) -> Result<bool> {
        Ok(self.grants.values().any(|grant| {
            grant.collection == *collection
                && grant.scope == Scope::Device(*device)
                && grant.service_key == *service_key
        }))
    }

    fn save_grant(&mut self, id: Id, grant: Grant) -> Result<()> {
        if self.purged.contains(&Purged::grant(&id))
            || self.purged.contains(&Purged::collection(&grant.collection))
        {
            return Err(Error::Refused);
        }
        if self.grants.contains_key(&id) {
            return Err(Error::Entropy);
        }
        self.grants.insert(id, grant);
        Ok(())
    }

    fn challenge(&mut self, grant: &Id) -> Result<Option<Challenge>> {
        Ok(self.challenges.get(grant).copied())
    }

    fn save_challenge(&mut self, grant: Id, challenge: Option<Challenge>) -> Result<()> {
        if let Some(challenge) = challenge {
            self.challenges.insert(grant, challenge);
        } else {
            self.challenges.remove(&grant);
        }
        Ok(())
    }

    fn wrap(
        &mut self,
        collection: &Hash,
        issuing: &Hash,
        recipient: &Id,
    ) -> Result<Option<Vec<u8>>> {
        Ok(self
            .wraps
            .get(&(*collection, *issuing, *recipient))
            .cloned())
    }

    fn save_wrap(
        &mut self,
        collection: Hash,
        issuing: Hash,
        recipient: Id,
        wrap: Vec<u8>,
    ) -> Result<()> {
        self.wraps.insert((collection, issuing, recipient), wrap);
        Ok(())
    }

    fn delete_wrap(&mut self, collection: &Hash, issuing: &Hash, recipient: &Id) -> Result<()> {
        self.wraps.remove(&(*collection, *issuing, *recipient));
        Ok(())
    }

    fn relay(&mut self, collection: &Hash) -> Result<Option<Relay>> {
        Ok(self.relays.get(collection).cloned())
    }

    fn save_relay(&mut self, collection: Hash, relay: Relay) -> Result<()> {
        self.relays.insert(collection, relay);
        Ok(())
    }

    fn record(&mut self, collection: &Hash, book: &Id) -> Result<Option<Record>> {
        Ok(self.records.get(&(*collection, *book)).cloned())
    }

    fn record_count(&mut self, collection: &Hash) -> Result<usize> {
        Ok(self
            .records
            .range((*collection, [0; 16])..=(*collection, [255; 16]))
            .count())
    }

    fn save_record(&mut self, collection: Hash, book: Id, record: Record) -> Result<()> {
        self.records.insert((collection, book), record);
        Ok(())
    }

    fn inventory(&mut self, collection: &Hash) -> Result<Vec<Source>> {
        Ok(self
            .records
            .range((*collection, [0; 16])..=(*collection, [255; 16]))
            .map(|((_, book), record)| Source {
                book: *book,
                revision: record.revision,
                digest: record.digest,
            })
            .collect())
    }

    fn cutover(&mut self, collection: &Hash) -> Result<Option<Cutover>> {
        Ok(self.cutovers.get(collection).copied())
    }

    fn save_cutover(&mut self, collection: Hash, cutover: Option<Cutover>) -> Result<()> {
        if let Some(cutover) = cutover {
            self.cutovers.insert(collection, cutover);
        } else {
            self.cutovers.remove(&collection);
            self.staged.retain(|(scope, _), _| *scope != collection);
        }
        Ok(())
    }

    fn manifest(&mut self, collection: &Hash, version: u64) -> Result<Vec<ManifestEntry>> {
        Ok(self
            .manifests
            .get(&(*collection, version))
            .cloned()
            .unwrap_or_default())
    }

    fn save_manifest(
        &mut self,
        collection: Hash,
        version: u64,
        rows: Vec<ManifestEntry>,
    ) -> Result<()> {
        self.manifests.insert((collection, version), rows);
        Ok(())
    }

    fn retired(&mut self, collection: &Hash, device: &Id) -> Result<bool> {
        Ok(self.retired.contains(&(*collection, *device)))
    }

    fn retire(&mut self, collection: Hash, device: Id) -> Result<()> {
        self.retired.insert((collection, device));
        Ok(())
    }

    fn staged_record(&mut self, collection: &Hash, book: &Id) -> Result<Option<Record>> {
        Ok(self.staged.get(&(*collection, *book)).cloned())
    }

    fn stage_record(&mut self, collection: Hash, book: Id, record: Record) -> Result<()> {
        self.staged.insert((collection, book), record);
        Ok(())
    }

    fn receipt(&mut self, key: &ReceiptKey) -> Result<Option<Receipt>> {
        Ok(self.receipts.get(key).copied())
    }

    fn save_receipt(&mut self, key: ReceiptKey, receipt: Receipt, now: u64) -> Result<()> {
        self.receipts.retain(|_, existing| existing.expires > now);
        if !self.receipts.contains_key(&key) {
            let mut scoped = self
                .receipts
                .iter()
                .filter(|(_, row)| row.collection == receipt.collection);
            if scoped.clone().count() >= 256 {
                let oldest = scoped
                    .by_ref()
                    .min_by_key(|(_, row)| row.expires)
                    .map(|(key, _)| *key);
                if let Some(oldest) = oldest {
                    self.receipts.remove(&oldest);
                }
            }
        }
        self.receipts.insert(key, receipt);
        Ok(())
    }

    fn purged(&mut self, id: Purged) -> Result<bool> {
        Ok(self.purged.contains(&id))
    }

    fn holds(&mut self, collection: &Hash) -> Result<bool> {
        let id = *collection;
        Ok(self
            .challenges
            .keys()
            .any(|grant| !self.grants.contains_key(grant))
            || self
                .invite
                .is_some_and(|invite| invite.collection == Some(id))
            || self
                .pending
                .as_ref()
                .is_some_and(|join| join.collection == id)
            || self.rendezvous.contains_key(&id)
            || self.setup_joins.iter().any(|(scope, _)| *scope == id)
            || self.setup_managed.contains(&id)
            || self.collections.contains_key(&id)
            || self.grants.values().any(|grant| grant.collection == id)
            || self.wraps.keys().any(|(scope, ..)| *scope == id)
            || self.relays.contains_key(&id)
            || self.records.keys().any(|(scope, _)| *scope == id)
            || self
                .receipts
                .values()
                .any(|receipt| receipt.collection == id)
            || self.cutovers.contains_key(&id)
            || self.retired.iter().any(|(scope, _)| *scope == id)
            || self.staged.keys().any(|(scope, _)| *scope == id)
            || self
                .manifests
                .iter()
                .any(|((scope, _), rows)| *scope == id && !rows.is_empty()))
    }

    fn purge(&mut self, collection: &Hash) -> Result<()> {
        let id = *collection;
        let grants: BTreeSet<Id> = self
            .grants
            .iter()
            .filter(|(_, grant)| grant.collection == id)
            .map(|(grant, _)| *grant)
            .collect();
        let owned = |scope: &Hash, grant: &Id| (*scope == id) == grants.contains(grant);
        // Grants are never deleted outside a purge, so a challenge without
        // its grant is damage no purge can attribute.
        let consistent = self
            .challenges
            .keys()
            .all(|grant| self.grants.contains_key(grant))
            && self
                .receipts
                .iter()
                .all(|(key, receipt)| owned(&receipt.collection, &key.grant))
            && self
                .pending
                .as_ref()
                .is_none_or(|join| owned(&join.collection, &join.grant))
            && self.rendezvous.values().all(|row| {
                row.joiner
                    .as_ref()
                    .is_none_or(|joiner| owned(&row.collection, &joiner.grant))
            });
        if !consistent || !self.collections.contains_key(&id) {
            return Err(Error::Refused);
        }
        self.purged.insert(Purged::collection(&id));
        self.purged.extend(grants.iter().map(Purged::grant));
        self.challenges.retain(|grant, _| !grants.contains(grant));
        self.receipts.retain(|_, receipt| receipt.collection != id);
        if self
            .invite
            .is_some_and(|invite| invite.collection == Some(id))
        {
            self.invite = None;
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|join| join.collection == id)
        {
            self.pending = None;
        }
        self.rendezvous.remove(&id);
        self.setup_joins.retain(|(scope, _)| *scope != id);
        self.setup_managed.remove(&id);
        self.relays.remove(&id);
        self.staged.retain(|(scope, _), _| *scope != id);
        self.manifests.retain(|(scope, _), _| *scope != id);
        self.cutovers.remove(&id);
        self.records.retain(|(scope, _), _| *scope != id);
        self.wraps.retain(|(scope, ..), _| *scope != id);
        self.retired.retain(|(scope, _)| *scope != id);
        self.grants.retain(|_, grant| grant.collection != id);
        self.collections.remove(&id);
        Ok(())
    }
}
