mod tree;

use std::vec::Vec;

use super::{
    Context, Error, Form, Hash, Id, Name, Result, Transaction, codec, encode,
    storage::{ManifestEntry, Source},
};
use crate::{
    Encoder,
    client::merkle::{Fence, MAX_BATCH_REPLY, MAX_MANIFEST_ROW},
    crypto::FileHash,
    merkle::{Frontier, Root, Row},
    roster::Checkpoint,
    wire::View,
};
use tree::Tree;

fn inventory_hash(source: &Source) -> Result<Hash> {
    let mut buf = [0; 57];
    let mut out = Encoder::new(&mut buf);
    source.write(&mut out)?;
    Ok(Row::inventory(out.finish())?.hash())
}

pub(super) fn inventory_root(sources: &[Source]) -> Result<Root> {
    let mut frontier = Frontier::new();
    let mut buf = [0; 57];
    for source in sources {
        let mut out = Encoder::new(&mut buf);
        source.write(&mut out)?;
        frontier.push(Row::inventory(out.finish())?)?;
    }
    Ok(frontier.root())
}

pub(super) fn write_entry(
    entry: ManifestEntry,
    out: &mut Encoder<'_>,
) -> core::result::Result<(), crate::Error> {
    out.array(3)?;
    entry.source.write(out)?;
    out.bytes(&entry.replacement)?;
    out.null()
}

pub(super) fn manifest_root(entries: impl Iterator<Item = ManifestEntry>) -> Result<Root> {
    let mut frontier = Frontier::new();
    let mut buf = [0; MAX_MANIFEST_ROW];
    for entry in entries {
        let mut out = Encoder::new(&mut buf);
        write_entry(entry, &mut out)?;
        frontier.push(Row::manifest(out.finish())?)?;
    }
    Ok(frontier.root())
}

struct Manifest {
    entries: Vec<ManifestEntry>,
    tree: Tree,
}

impl Manifest {
    fn load(tx: &mut impl Transaction, at: &Checkpoint, signed: Root) -> Result<Self> {
        let entries = tx.manifest(&at.collection, at.version)?;
        if entries.len() != signed.count as usize
            || entries
                .windows(2)
                .any(|pair| pair[0].source.book >= pair[1].source.book)
        {
            return Err(Error::Storage);
        }
        let mut buf = [0; MAX_MANIFEST_ROW];
        let leaves = entries.iter().map_while(|entry| {
            let mut out = Encoder::new(&mut buf);
            write_entry(*entry, &mut out).ok()?;
            Some(Row::manifest(out.finish()).ok()?.hash())
        });
        let tree = Tree::new(signed.count, leaves).ok_or(Error::Storage)?;
        if tree.root() != signed {
            return Err(Error::Storage);
        }
        Ok(Self { entries, tree })
    }

    fn seek(&self, book: &Id) -> core::result::Result<usize, usize> {
        self.entries
            .binary_search_by_key(book, |entry| entry.source.book)
    }

    fn witness(
        &self,
        index: usize,
        out: &mut Encoder<'_>,
    ) -> core::result::Result<(), crate::Error> {
        out.array(3)?;
        write_entry(self.entries[index], out)?;
        out.uint(index as u64)?;
        write_proof(out, &self.tree.proof(index as u32, index as u32 + 1))
    }
}

impl Context<'_> {
    fn signed_manifest(&self, at: &Checkpoint) -> Result<View<'_>> {
        let index = usize::try_from(at.version).map_err(|_| Error::Storage)?;
        let signed = self
            .collection
            .successors
            .get(index.checked_sub(1).ok_or(Error::Refused)?)
            .ok_or(Error::Storage)?;
        let body = codec()
            .decode(Form::SignedSuccessor, signed)?
            .field(0)?
            .view(Form::SignedBody);
        let manifest = body.field(2)?;
        if manifest.is_null() {
            return Err(Error::Refused);
        }
        Ok(
            manifest.view(if Some(manifest.tag()?) == Form::ManifestRoot.tag() {
                Form::ManifestRoot
            } else {
                Form::RotationManifest
            }),
        )
    }

    fn prior_rotation(&self, at: &Checkpoint) -> Result<Option<(Checkpoint, View<'_>)>> {
        if at.epoch == 0 {
            return Ok(None);
        }
        let rotation = self
            .chain
            .iter()
            .map(|state| state.checkpoint())
            .find(|state| state.epoch == at.epoch)
            .ok_or(Error::Storage)?;
        Ok(Some((rotation, self.signed_manifest(&rotation)?)))
    }

    fn published_manifest(&self, tx: &mut impl Transaction, head: &Hash) -> Result<Manifest> {
        let at = self
            .chain
            .iter()
            .map(|state| state.checkpoint())
            .find(|state| &state.head == head)
            .ok_or(Error::Refused)?;
        let root =
            Root::decode(self.signed_manifest(&at)?.encoded()).map_err(|_| Error::Refused)?;
        Manifest::load(tx, &at, root)
    }

    pub(super) fn manifest_page(
        &self,
        tx: &mut impl Transaction,
        head: &Hash,
        start: u32,
        count: usize,
    ) -> Result<Vec<u8>> {
        let manifest = self.published_manifest(tx, head)?;
        let end = end_of_range(manifest.tree.root(), start, count)?;
        let proof = manifest.tree.proof(start, end);
        encode(5 + count * MAX_MANIFEST_ROW + 34 * proof.len(), |out| {
            out.array(2)?;
            out.array(count)?;
            for entry in &manifest.entries[start as usize..end as usize] {
                write_entry(*entry, out)?;
            }
            write_proof(out, &proof)
        })
    }

    pub(super) fn manifest_proof(
        &self,
        tx: &mut impl Transaction,
        head: &Hash,
        book: &Id,
    ) -> Result<Vec<u8>> {
        let manifest = self.published_manifest(tx, head)?;
        encode(
            2 * (MAX_MANIFEST_ROW + 8 + 34 * crate::merkle::DEPTH) + 3,
            |out| match manifest.seek(book) {
                Ok(index) => {
                    out.array(2)?;
                    out.uint(1)?;
                    manifest.witness(index, out)
                }
                Err(index) => {
                    out.array(3)?;
                    out.uint(0)?;
                    match index.checked_sub(1) {
                        Some(left) => manifest.witness(left, out)?,
                        None => out.null()?,
                    }
                    if index < manifest.entries.len() {
                        manifest.witness(index, out)
                    } else {
                        out.null()
                    }
                }
            },
        )
    }

    pub(super) fn cutover_read_batch(
        &self,
        tx: &mut impl Transaction,
        at: Checkpoint,
        fence: Fence,
        start: u32,
        count: usize,
    ) -> Result<Vec<u8>> {
        let (_, root) = self.active_merkle(tx, fence)?;
        let end = end_of_range(root, start, count)?;
        let sources = tx.inventory(&self.scope)?;
        let tree = Tree::new(
            root.count,
            sources
                .iter()
                .map_while(|source| inventory_hash(source).ok()),
        )
        .filter(|tree| tree.root() == root)
        .ok_or(Error::Storage)?;
        let prior =
            match self.prior_rotation(&at)? {
                Some((rotation, view)) if view.form() == Form::ManifestRoot => Some(
                    Manifest::load(tx, &rotation, Root::decode(view.encoded())?)?,
                ),
                _ => None,
            };
        let mut rows = Vec::with_capacity(count);
        for source in &sources[start as usize..end as usize] {
            let record = tx
                .record(&self.scope, &source.book)?
                .ok_or(Error::Storage)?;
            if record.digest != source.digest
                || crate::crypto::sha256(&record.envelope) != record.digest
            {
                return Err(Error::Storage);
            }
            let envelope = codec().decode(Form::Envelope, &record.envelope)?;
            let header = envelope.field(0)?.view(Form::RecordHeader);
            let binding = header.named(Name::Binding)?;
            let witness = match &prior {
                Some(prior) if Some(binding.tag()?) == Form::MigrationBinding.tag() => {
                    let index = prior.seek(&source.book).map_err(|_| Error::Storage)?;
                    if prior.entries[index].replacement != source.digest {
                        return Err(Error::Storage);
                    }
                    Some(index)
                }
                _ => None,
            };
            rows.push((record.envelope, witness));
        }
        encode(MAX_BATCH_REPLY, |out| {
            out.array(2)?;
            out.array(rows.len())?;
            for (envelope, witness) in rows {
                out.array(2)?;
                out.raw(&envelope)?;
                match witness.zip(prior.as_ref()) {
                    Some((index, manifest)) => manifest.witness(index, out)?,
                    None => out.null()?,
                }
            }
            write_proof(out, &tree.proof(start, end))
        })
    }

    pub(super) fn cutover_stage_batch(
        &self,
        tx: &mut impl Transaction,
        at: Checkpoint,
        fence: Fence,
        envelopes: &[View<'_>],
    ) -> Result<Vec<u8>> {
        let (active, _) = self.active_merkle(tx, fence)?;
        if let Some(receipt) = self.receipt(tx, &self.key, at.epoch)? {
            return self.encode_receipt(&self.key, receipt);
        }
        let mut records = Vec::with_capacity(envelopes.len());
        let mut hash = FileHash::default();
        for &envelope in envelopes {
            let (book, record) = self.staging_record(tx, &active, &at, envelope)?;
            if records
                .last()
                .is_some_and(|(previous, _)| previous >= &book)
            {
                return Err(Error::Refused);
            }
            hash.update(&record.digest);
            records.push((book, record));
        }
        for (book, record) in records {
            tx.stage_record(self.scope, book, record)?;
        }
        self.remember(tx, at.epoch, Some(hash.finish()))
    }

    pub(super) fn verify_carried_sources(
        &self,
        tx: &mut impl Transaction,
        at: &Checkpoint,
        sources: &[Source],
    ) -> Result<()> {
        let Some((rotation, prior)) = self.prior_rotation(at)? else {
            return Ok(());
        };
        let entries = if prior.form() == Form::ManifestRoot {
            Manifest::load(tx, &rotation, Root::decode(prior.encoded())?)?.entries
        } else {
            prior
                .named(Name::Rows)?
                .items()?
                .map(|value| {
                    let row = value?.view(Form::ManifestRow);
                    let source = Source::read(row.named(Name::Source)?.view(Form::InventoryRow))
                        .map_err(|_| Error::Storage)?;
                    let digest = row.named(Name::Replacement)?;
                    Ok(if digest.is_null() {
                        None
                    } else {
                        Some(ManifestEntry {
                            source,
                            replacement: super::fixed(digest)?,
                        })
                    })
                })
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect()
        };
        let mut frozen = sources.iter().peekable();
        for entry in entries {
            while frozen
                .peek()
                .is_some_and(|source| source.book < entry.source.book)
            {
                frozen.next();
            }
            let source = frozen
                .next()
                .filter(|source| source.book == entry.source.book)
                .ok_or(Error::Refused)?;
            let replacement_revision =
                entry.source.revision.checked_add(1).ok_or(Error::Storage)?;
            match source.revision.checked_sub(replacement_revision) {
                Some(0) if source.digest == entry.replacement => {}
                Some(1) => {
                    let record = tx
                        .record(&self.scope, &source.book)?
                        .ok_or(Error::Storage)?;
                    let envelope = codec().decode(Form::Envelope, &record.envelope)?;
                    let header = envelope.field(0)?.view(Form::RecordHeader);
                    let predecessor = header.named(Name::Predecessor)?;
                    if predecessor.is_null() || predecessor.bytes()? != entry.replacement {
                        return Err(Error::Refused);
                    }
                }
                Some(2..) => {}
                _ => return Err(Error::Refused),
            }
        }
        Ok(())
    }
}

fn end_of_range(root: Root, start: u32, count: usize) -> Result<u32> {
    start
        .checked_add(count as u32)
        .filter(|end| *end <= root.count)
        .ok_or(Error::Refused)
}

fn write_proof(out: &mut Encoder<'_>, proof: &[Hash]) -> core::result::Result<(), crate::Error> {
    out.array(proof.len())?;
    for sibling in proof {
        out.bytes(sibling)?;
    }
    Ok(())
}
