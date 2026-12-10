//! Transactional freeze, bounded encrypted staging and atomic publication for
//! removal and suite-upgrade rotations. The Hub verifies metadata and
//! signatures; only Newts hold keys.
use std::{vec, vec::Vec};

/// Work buffer for constructing a Suite 1 or Suite 2 `Core` (8 devices +
/// recovery reaches ~12.5 KiB in Suite 2).
const MAX_CORE_WORK: usize = 16 * 1024;

use super::{
    Context, Entropy, Error, Form, Hash, Hub, Id, Name, Result, Storage, Transaction,
    VerifiedRoster, codec, encode, encode_form, fixed, next_revision, sha256,
    storage::{Cutover, ManifestEntry, Record, Source},
    verify_chain,
};
use crate::{
    client::{cutover::abort_digest, merkle::Fence},
    merkle::Root,
    roster::Checkpoint,
    wire::View,
};

/// Why an operator device retirement was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetireError {
    UnknownCollection,
    UnknownDevice,
    Authority,
    Storage,
}

/// Persist retirement of one device in `collection`. Both protocol cutover
/// and the operator control path share this single retirement write; it
/// never starts a cutover fence on its own.
fn retire(tx: &mut impl Transaction, collection: Hash, device: Id) -> Result<()> {
    tx.retire(collection, device)
}

impl<S: Storage, E: Entropy> Hub<S, E> {
    /// Local operator only. Retire one non-authority device of one collection
    /// without starting a cutover fence. Validates the collection and device
    /// before any write and rolls back on every refusal; idempotent when the
    /// device is already retired.
    pub fn retire_device(
        &mut self,
        collection: Hash,
        device: Id,
    ) -> core::result::Result<bool, RetireError> {
        let mut refusal = None;
        let result = self.storage.transaction(|tx| {
            let Some(stored) = tx.collection(&collection)? else {
                refusal = Some(RetireError::UnknownCollection);
                return Err(Error::Refused);
            };
            let chain = verify_chain(&collection, &stored)?;
            let head = chain.last().ok_or(Error::Storage)?;
            if let Some((_, true)) = head.device_service(&device) {
                refusal = Some(RetireError::Authority);
                return Err(Error::Refused);
            }
            let already = tx.retired(&collection, &device)?;
            if !already && head.device_service(&device).is_none() {
                refusal = Some(RetireError::UnknownDevice);
                return Err(Error::Refused);
            }
            retire(tx, collection, device)?;
            Ok(!already)
        });
        match result {
            Ok(changed) => Ok(changed),
            Err(_) => Err(refusal.unwrap_or(RetireError::Storage)),
        }
    }

    /// Local operator only. Retire an entire collection (its authority and all
    /// member devices) for per-collection stolen-main containment on shared
    /// infrastructure, without interrupting unrelated collections. Fences the
    /// collection, clears any active cutover, invite or pairing state, and
    /// rolls back on every refusal; idempotent when repeated.
    pub fn retire_collection(
        &mut self,
        collection: Hash,
    ) -> core::result::Result<bool, RetireError> {
        let mut refusal = None;
        let result = self.storage.transaction(|tx| {
            let Some(mut stored) = tx.collection(&collection)? else {
                refusal = Some(RetireError::UnknownCollection);
                return Err(Error::Refused);
            };
            let chain = verify_chain(&collection, &stored)?;
            let head = chain.last().ok_or(Error::Storage)?;
            let mut changed = !stored.fenced;
            for &device in head.device_ids() {
                if !tx.retired(&collection, &device)? {
                    changed = true;
                }
                retire(tx, collection, device)?;
            }
            if !stored.fenced {
                stored.fenced = true;
                tx.save_collection(collection, stored)?;
            }
            if tx.cutover(&collection)?.is_some() {
                changed = true;
                tx.save_cutover(collection, None)?;
            }
            if tx
                .invite()?
                .is_some_and(|invite| invite.collection == Some(collection))
            {
                changed = true;
                tx.set_invite(None)?;
            }
            if tx.rendezvous(&collection)?.is_some()
                || tx
                    .pending_join()?
                    .is_some_and(|join| join.collection == collection)
                || tx
                    .relay(&collection)?
                    .is_some_and(|relay| relay.expires != 0 || !relay.messages.is_empty())
            {
                changed = true;
            }
            super::setup::end_pairing(tx, collection, 0, None)?;
            Ok(changed)
        });
        match result {
            Ok(changed) => Ok(changed),
            Err(_) => Err(refusal.unwrap_or(RetireError::Storage)),
        }
    }
}

impl Context<'_> {
    pub(super) fn cutover_begin(
        &self,
        tx: &mut impl Transaction,
        head: &VerifiedRoster,
        intent: View<'_>,
        signature: &[u8; 64],
        max_sources: Option<usize>,
    ) -> Result<Vec<u8>> {
        let at = head.checkpoint();
        let digest = sha256(intent.encoded());
        if !self.authority
            || intent.field(2)?.bytes()? != self.scope
            || intent.field(3)?.bytes()? != at.head
            || !head
                .permits_cutover(&digest, signature)
                .map_err(|_| Error::Refused)?
        {
            return Err(Error::Refused);
        }
        let core = fixed(intent.field(4)?)?;
        let existing = tx.cutover(&self.scope)?;
        let (active, begin_fence, targets) = match existing {
            Some(saved)
                if self.collection.fenced
                    && saved.intent == digest
                    && saved.core == core
                    && saved.inventory.is_none() == max_sources.is_some() =>
            {
                (saved, false, Vec::new())
            }
            None if !self.collection.fenced => {
                if at.version >= crate::wire::MAX_SUCCESSORS || at.epoch == u64::MAX {
                    return Err(Error::Refused);
                }
                let mut work = vec![0; MAX_CORE_WORK];
                let targets = head
                    .removal_targets(self.parent_cbor(), &core, &mut work)
                    .map_err(|_| Error::Refused)?;
                let inventory = if max_sources.is_none() {
                    let sources = tx.inventory(&self.scope)?;
                    if sources.iter().any(|source| source.revision == u32::MAX) {
                        return Err(Error::Refused);
                    }
                    Some(super::merkle::inventory_root(&sources)?)
                } else {
                    None
                };
                (
                    Cutover {
                        intent: digest,
                        core,
                        fence: self.challenge,
                        inventory,
                    },
                    true,
                    targets,
                )
            }
            _ => return Err(Error::Refused),
        };
        let inventory = if let Some(limit) = max_sources {
            let sources = tx.inventory(&self.scope)?;
            if sources.len() > limit || sources.iter().any(|entry| entry.revision == u32::MAX) {
                return Err(Error::Refused);
            }
            encode_form(Form::Inventory, 64 * sources.len() + 8, |out| {
                out.array(sources.len())?;
                for source in &sources {
                    source.write(out)?;
                }
                Ok(())
            })?
        } else {
            Vec::new()
        };
        if begin_fence {
            let mut collection = self.collection.clone();
            collection.fenced = true;
            tx.save_collection(self.scope, collection)?;
            tx.save_cutover(self.scope, Some(active))?;
            for target in targets {
                retire(tx, self.scope, target)?;
            }
            super::setup::end_pairing(tx, self.scope, self.now, None)?;
            if tx
                .invite()?
                .is_some_and(|invite| invite.collection == Some(self.scope))
            {
                tx.set_invite(None)?;
            }
        }
        let receipt = self.remember(tx, at.epoch, Some(digest))?;
        encode(receipt.len() + inventory.len() + 74, |out| {
            if let Some(root) = active.inventory {
                out.array(4)?;
                out.raw(&receipt)?;
                out.bytes(&active.fence)?;
                out.uint(root.count.into())?;
                out.bytes(&root.hash)
            } else {
                out.array(3)?;
                out.raw(&receipt)?;
                out.raw(&inventory)?;
                out.bytes(&active.fence)
            }
        })
    }

    pub(super) fn cutover_abort(
        &self,
        tx: &mut impl Transaction,
        head: &VerifiedRoster,
        intent: &Hash,
        fence: &Hash,
        signature: &[u8; 64],
    ) -> Result<Vec<u8>> {
        if !self.authority {
            return Err(Error::Refused);
        }
        let epoch = head.checkpoint().epoch;
        if let Some(receipt) = self.receipt(tx, &self.key, epoch)? {
            return self.encode_receipt(&self.key, receipt);
        }
        let active = self.active_cutover(tx, intent)?;
        let digest = abort_digest(intent, fence).map_err(|_| Error::Invalid)?;
        if active.fence != *fence
            || !head
                .permits_cutover(&digest, signature)
                .map_err(|_| Error::Refused)?
        {
            return Err(Error::Refused);
        }
        let mut collection = self.collection.clone();
        collection.fenced = false;
        tx.save_collection(self.scope, collection)?;
        tx.save_cutover(self.scope, None)?;
        self.remember(tx, epoch, Some(*fence))
    }

    pub(super) fn active_cutover(
        &self,
        tx: &mut impl Transaction,
        intent: &Hash,
    ) -> Result<Cutover> {
        if !self.authority || !self.collection.fenced {
            return Err(Error::Refused);
        }
        tx.cutover(&self.scope)?
            .filter(|cutover| cutover.intent == *intent)
            .ok_or(Error::Refused)
    }

    pub(super) fn cutover_stage(
        &self,
        tx: &mut impl Transaction,
        at: Checkpoint,
        intent: &Hash,
        envelope: View<'_>,
    ) -> Result<Vec<u8>> {
        let cutover = self.active_cutover(tx, intent)?;
        if cutover.inventory.is_some() {
            return Err(Error::Refused);
        }
        let (book, record) = self.staging_record(tx, &cutover, &at, envelope)?;
        let digest = record.digest;
        tx.stage_record(self.scope, book, record)?;
        self.remember(tx, at.epoch, Some(digest))
    }

    pub(super) fn active_merkle(
        &self,
        tx: &mut impl Transaction,
        fence: Fence,
    ) -> Result<(Cutover, Root)> {
        let active = self.active_cutover(tx, &fence.intent)?;
        let root = active
            .inventory
            .filter(|_| active.fence == fence.fence)
            .ok_or(Error::Refused)?;
        Ok((active, root))
    }

    pub(super) fn staging_record(
        &self,
        tx: &mut impl Transaction,
        cutover: &Cutover,
        at: &Checkpoint,
        envelope: View<'_>,
    ) -> Result<(Id, Record)> {
        let header = envelope.field(0)?.view(Form::RecordHeader);
        let book = fixed(header.field(3)?)?;
        let source = tx.record(&self.scope, &book)?.ok_or(Error::Refused)?;
        let source = Source {
            book,
            revision: source.revision,
            digest: source.digest,
        };
        let revision = migration(header, cutover, at, &source)?;
        Ok((
            book,
            Record {
                revision,
                digest: sha256(envelope.encoded()),
                envelope: envelope.encoded().into(),
            },
        ))
    }

    pub(super) fn cutover_commit(
        &self,
        tx: &mut impl Transaction,
        head: &VerifiedRoster,
        intent: &Hash,
        signed: &[u8],
        wraps: Vec<&[u8]>,
    ) -> Result<Vec<u8>> {
        if !self.authority {
            return Err(Error::Refused);
        }
        let at = head.checkpoint();
        if let Some(receipt) = self.receipt(tx, &self.key, at.epoch)? {
            return self.encode_receipt(&self.key, receipt);
        }
        let cutover = self.active_cutover(tx, intent)?;
        let next = head.advance(signed).map_err(|_| Error::Refused)?;
        if next.core_hash() != Some(cutover.core)
            || at.epoch.checked_add(1) != Some(next.checkpoint().epoch)
        {
            return Err(Error::Refused);
        }
        next.verify_issued(wraps.iter().copied())
            .map_err(|_| Error::Refused)?;
        for device in next.device_ids() {
            if next.device_service(device).is_some_and(|(_, auth)| auth)
                && tx.retired(&self.scope, device)?
            {
                return Err(Error::Refused);
            }
        }
        let signed = codec().decode(Form::SignedSuccessor, signed)?;
        let body = signed.field(0)?.view(Form::SignedBody);
        let manifest = body.field(2)?;
        let sources = tx.inventory(&self.scope)?;
        if let Some(root) = cutover.inventory
            && super::merkle::inventory_root(&sources)? != root
        {
            return Err(Error::Storage);
        }
        self.verify_carried_sources(tx, &at, &sources)?;
        let replacements = self.replacements(tx, &cutover, &at, sources)?;
        let entries = replacements.iter().map(|(entry, _)| *entry);
        if cutover.inventory.is_some() {
            let claimed = Root::decode(manifest.encoded()).map_err(|_| Error::Refused)?;
            if super::merkle::manifest_root(entries.clone())? != claimed {
                return Err(Error::Refused);
            }
            tx.save_manifest(self.scope, next.checkpoint().version, entries.collect())?;
        } else {
            let expected = encode_form(Form::RotationManifest, 5 + 93 * entries.len(), |out| {
                out.array(2)?;
                out.uint(Form::RotationManifest as u64)?;
                out.array(entries.len())?;
                for entry in entries {
                    super::merkle::write_entry(entry, out)?;
                }
                Ok(())
            })?;
            if expected != manifest.encoded() {
                return Err(Error::Refused);
            }
        }
        // Refusals still commit the consumed challenge, so complete
        // validation before changing any live roster, wrap or place.
        for &old in head.device_ids() {
            if next.device_service(&old).is_none() {
                retire(tx, self.scope, old)?;
            }
        }
        for (entry, staged) in replacements {
            tx.save_record(self.scope, entry.source.book, staged)?;
        }
        self.publish(tx, head, &next, signed.encoded(), wraps, false)?;
        tx.save_cutover(self.scope, None)?;
        let next = next.checkpoint();
        self.remember(tx, next.epoch, Some(next.head))
    }

    fn replacements(
        &self,
        tx: &mut impl Transaction,
        cutover: &Cutover,
        at: &Checkpoint,
        sources: Vec<Source>,
    ) -> Result<Vec<(ManifestEntry, Record)>> {
        sources
            .into_iter()
            .map(|source| {
                let staged = tx
                    .staged_record(&self.scope, &source.book)?
                    .ok_or(Error::Refused)?;
                let envelope = codec().decode(Form::Envelope, &staged.envelope)?;
                if staged.digest != sha256(&staged.envelope)
                    || staged.revision
                        != migration(
                            envelope.field(0)?.view(Form::RecordHeader),
                            cutover,
                            at,
                            &source,
                        )?
                {
                    return Err(Error::Refused);
                }
                Ok((
                    ManifestEntry {
                        source,
                        replacement: staged.digest,
                    },
                    staged,
                ))
            })
            .collect()
    }
}

fn migration(
    header: View<'_>,
    cutover: &Cutover,
    parent: &Checkpoint,
    source: &Source,
) -> Result<u32> {
    let revision = next_revision(source.revision).map_err(|_| Error::Refused)?;
    let binding = header.named(Name::Binding)?;
    if header.field(2)?.bytes()? != parent.collection
        || header.field(3)?.bytes()? != source.book
        || header.field(4)?.uint()? != u64::from(revision)
        || Some(header.field(5)?.uint()?) != parent.epoch.checked_add(1)
        || header.named(Name::Predecessor)?.is_null()
        || header.named(Name::Predecessor)?.bytes()? != source.digest
        || Some(binding.tag()?) != Form::MigrationBinding.tag()
    {
        return Err(Error::Refused);
    }
    let binding = binding.view(Form::MigrationBinding);
    if binding.field(0)?.uint()? != parent.version
        || binding.field(1)?.bytes()? != parent.head
        || Some(binding.field(2)?.uint()?) != parent.version.checked_add(1)
        || binding.field(3)?.bytes()? != cutover.core
        || binding.named(Name::Digest)?.bytes()? != source.digest
    {
        return Err(Error::Refused);
    }
    Ok(revision)
}
