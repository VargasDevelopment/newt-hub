//! Transactional freeze, bounded encrypted staging and atomic publication for
//! removal. The Hub verifies metadata and signatures; only Newts hold keys.
use std::vec::Vec;

use super::{
    Context, Entropy, Error, Form, Hash, Hub, Id, Name, Result, Storage, Transaction,
    VerifiedRoster, codec, encode, encode_form, fixed, next_revision, sha256,
    storage::{Cutover, Record, Source},
    verify_chain,
};
use crate::{client::cutover::abort_digest, roster::Checkpoint, wire::View};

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
}

impl Context<'_> {
    pub(super) fn cutover_begin(
        &self,
        tx: &mut impl Transaction,
        head: &VerifiedRoster,
        intent: View<'_>,
        signature: &[u8; 64],
        max_sources: usize,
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
        let (active, target) = match tx.cutover(&self.scope)? {
            Some(saved) if self.collection.fenced && saved.intent == digest && saved.core == core => {
                (saved, None)
            }
            None if !self.collection.fenced => (
                Cutover { intent: digest, core, fence: self.challenge },
                Some(head.removal_target(&core, &mut [0; 2048]).ok_or(Error::Refused)?),
            ),
            _ => return Err(Error::Refused),
        };
        let sources = tx.inventory(&self.scope)?;
        if sources.len() > max_sources
            || sources.iter().any(|entry| entry.revision == u32::MAX)
        {
            return Err(Error::Refused);
        }
        let inventory = encode_form(Form::Inventory, 64 * sources.len() + 8, |out| {
            out.array(sources.len())?;
            for source in &sources {
                source.write(out)?;
            }
            Ok(())
        })?;
        if let Some(target) = target {
            let mut collection = self.collection.clone();
            collection.fenced = true;
            tx.save_collection(self.scope, collection)?;
            tx.save_cutover(self.scope, Some(active))?;
            retire(tx, self.scope, target)?;
            if let Some(mut relay) = tx.relay(&self.scope)? {
                relay.expires = self.now;
                tx.save_relay(self.scope, relay)?;
            }
            if tx
                .pending_join()?
                .is_some_and(|pending| pending.collection == self.scope)
            {
                tx.set_pending_join(None)?;
            }
            if tx
                .invite()?
                .is_some_and(|invite| invite.collection == Some(self.scope))
            {
                tx.set_invite(None)?;
            }
        }
        let receipt = self.remember(tx, at.epoch, Some(digest))?;
        encode(receipt.len() + inventory.len() + 35, |out| {
            out.array(3)?;
            out.raw(&receipt)?;
            out.raw(&inventory)?;
            out.bytes(&active.fence)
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
        if active.fence != *fence || !head.permits_cutover(&digest, signature).map_err(|_| Error::Refused)? {
            return Err(Error::Refused);
        }
        let mut collection = self.collection.clone();
        collection.fenced = false;
        tx.save_collection(self.scope, collection)?;
        tx.save_cutover(self.scope, None)?;
        self.remember(tx, epoch, Some(*fence))
    }

    fn active_cutover(&self, tx: &mut impl Transaction, intent: &Hash) -> Result<Cutover> {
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
        let header = envelope.field(0)?.view(Form::RecordHeader);
        let book = fixed(header.field(3)?)?;
        let source = tx.record(&self.scope, &book)?.ok_or(Error::Refused)?;
        let source = Source {
            book,
            revision: source.revision,
            digest: source.digest,
        };
        let revision = migration(header, &cutover, &at, &source)?;
        let digest = sha256(envelope.encoded());
        tx.stage_record(
            self.scope,
            book,
            Record {
                revision,
                digest,
                envelope: envelope.encoded().into(),
            },
        )?;
        self.remember(tx, at.epoch, Some(digest))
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
        let signed = codec().decode(Form::SignedSuccessor, signed)?;
        let body = signed.field(0)?.view(Form::SignedBody);
        let manifest = body.field(2)?.view(Form::RotationManifest);
        let mut rows = manifest.named(Name::Rows)?.items()?;
        let sources = tx.inventory(&self.scope)?;
        // Every live source must be carried through this operation. Repair is
        // required if a source can't be authenticated by the main Newt.
        let mut replacements = Vec::with_capacity(sources.len());
        for source in sources {
            let row = rows.next().ok_or(Error::Refused)??.view(Form::ManifestRow);
            let cited = Source::read(row.named(Name::Source)?.view(Form::InventoryRow))
                .map_err(|_| Error::Invalid)?;
            let digest = row.named(Name::Replacement)?;
            if cited != source || digest.is_null() {
                return Err(Error::Refused);
            }
            let staged = tx
                .staged_record(&self.scope, &source.book)?
                .ok_or(Error::Refused)?;
            let envelope = codec().decode(Form::Envelope, &staged.envelope)?;
            if staged.digest != sha256(&staged.envelope)
                || staged.digest != fixed(digest)?
                || staged.revision
                    != migration(
                        envelope.field(0)?.view(Form::RecordHeader),
                        &cutover,
                        &at,
                        &source,
                    )?
            {
                return Err(Error::Refused);
            }
            replacements.push((source.book, staged));
        }
        if rows.next().is_some() {
            return Err(Error::Refused);
        }
        // Refusals still commit the consumed challenge, so complete
        // validation before changing any live roster, wrap or place.
        for (book, staged) in replacements {
            tx.save_record(self.scope, book, staged)?;
        }
        self.publish(tx, head, &next, signed.encoded(), wraps, false)?;
        tx.save_cutover(self.scope, None)?;
        let next = next.checkpoint();
        self.remember(tx, next.epoch, Some(next.head))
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
