//! Bounded, caller-owned wire buffers for a removal cutover.
use super::{
    Body, Error, Hash, Id, Operation, Outcome, Read, Result, Service, array, codec, end, fixed,
};
use crate::{
    Decoder, Encoder,
    crypto::sha256,
    roster::{Checkpoint, P256, SignedSuccessor, VerifiedRoster},
    wire::{Form, MAX_DEVICES, Name, View},
};
use zeroize::Zeroize;

/// One place fixed at the moment the Hub fences live writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub book: Id,
    pub revision: u32,
    pub digest: Hash,
}

impl Source {
    pub(crate) fn write(&self, output: &mut Encoder<'_>) -> core::result::Result<(), crate::Error> {
        output.array(3)?;
        output.bytes(&self.book)?;
        output.uint(u64::from(self.revision))?;
        output.bytes(&self.digest)
    }

    pub(crate) fn read(row: View<'_>) -> Result<Self> {
        Ok(Self {
            book: fixed(row.named(Name::Id)?)?,
            revision: u32::try_from(row.named(Name::Revision)?.uint()?)
                .map_err(|_| Error::Invalid)?,
            digest: fixed(row.named(Name::Digest)?)?,
        })
    }
}

/// The exact bytes the main Newt signs before asking the Hub to fence.
pub fn intent<'a>(at: &Checkpoint, core: &Hash, output: &'a mut [u8]) -> Result<&'a [u8]> {
    let mut out = Encoder::new(output);
    out.array(6)?;
    for value in [Form::CutoverIntent as u64, 1, 1] {
        out.uint(value)?;
    }
    out.bytes(&at.collection)?;
    out.bytes(&at.head)?;
    out.bytes(core)?;
    Ok(out.finish())
}

pub fn begin<'a>(intent: &[u8], signature: &[u8; 64], output: &'a mut [u8]) -> Result<Body<'a>> {
    codec().validate(Form::CutoverIntent, intent)?;
    Body::write(Operation::CutoverBegin, output, |out| {
        write_begin(out, intent, signature)
    })
}

/// Begin only if the Hub can freeze an inventory this client can stage.
pub fn begin_bounded<'a>(
    intent: &[u8],
    signature: &[u8; 64],
    max_sources: u8,
    output: &'a mut [u8],
) -> Result<Body<'a>> {
    codec().validate(Form::CutoverIntent, intent)?;
    if usize::from(max_sources) > crate::wire::MAX_ROTATION_ROWS {
        return Err(crate::Error::Bound.into());
    }
    Body::write(Operation::CutoverBegin, output, |out| {
        out.array(3)?;
        out.raw(intent)?;
        out.bytes(signature)?;
        out.uint(u64::from(max_sources))
    })
}

pub(crate) fn write_begin(
    out: &mut Encoder<'_>,
    intent: &[u8],
    signature: &[u8; 64],
) -> core::result::Result<(), crate::Error> {
    out.array(2)?;
    out.raw(intent)?;
    out.bytes(signature)
}

/// The frozen inventory for the exact signed intent. Completeness still
/// needs the Newt's durable observations and authenticated source envelopes.
pub struct Inventory<'a> {
    rows: View<'a>,
    fence: Option<Hash>,
}

/// Two signed observations (source and replacement) plus the card's settled
/// observation and any still-held authenticated offer, per frozen source.
pub type HeldObservations = [[u8; 36]; 4];

impl<'a> Inventory<'a> {
    /// The unique fence instance, available on Hubs that support abort.
    pub fn fence(&self) -> Option<Hash> {
        self.fence
    }

    pub fn sources(&self) -> Result<impl Iterator<Item = Result<Source>> + 'a> {
        Ok(self
            .rows
            .named(Name::Rows)?
            .items()?
            .map(|row| Source::read(row?.view(Form::InventoryRow))))
    }

    /// Compare the frozen set with the device's durable observations before
    /// staging anything. A higher revision still needs source authentication.
    pub fn covers(&self, observed: &[Source]) -> Result<bool> {
        for old in observed {
            if self.evidence(old)?.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Match a durable observation against its frozen row. A one-step
    /// advance must name the exact predecessor when the envelope opens.
    pub fn evidence(&self, old: &Source) -> Result<Option<(usize, Option<Hash>)>> {
        for (index, source) in self.sources()?.enumerate() {
            let source = source?;
            if source.book != old.book {
                continue;
            }
            return Ok(match source.revision.checked_sub(old.revision) {
                Some(0) if source.digest == old.digest => Some((index, None)),
                Some(1) => Some((index, Some(old.digest))),
                Some(2..) => Some((index, None)),
                _ => None,
            });
        }
        Ok(None)
    }

    /// A later frozen record cannot erase a conflict already seen between
    /// two authenticated versions.
    pub fn observe(&self, old: &Source, held: &mut [HeldObservations]) -> Result<()> {
        let (index, _) = self.evidence(old)?.ok_or(Error::Refused)?;
        if old.revision == 0 {
            return Err(Error::Refused);
        }
        let observed = held.get_mut(index).ok_or(Error::Refused)?;
        let revision = old.revision.to_le_bytes();
        for slot in observed {
            let (seen, digest) = slot.split_first_chunk_mut::<4>().ok_or(Error::Refused)?;
            if *seen == revision {
                return if digest == old.digest {
                    Ok(())
                } else {
                    Err(Error::Refused)
                };
            }
            if *seen == [0; 4] {
                *seen = revision;
                digest.copy_from_slice(&old.digest);
                return Ok(());
            }
        }
        Err(Error::Refused)
    }
}

pub fn held_predecessor(held: &HeldObservations, source: &Source) -> Option<Hash> {
    let revision = source.revision.checked_sub(1)?.to_le_bytes();
    if revision == [0; 4] {
        return None;
    }
    held.iter().find_map(|item| {
        let (seen, digest) = item.split_first_chunk::<4>()?;
        (*seen == revision).then(|| digest.try_into().unwrap())
    })
}

/// Encode one replacement row. A replacement always names the complete
/// staged envelope's hash and preserves the frozen source tuple.
pub fn replacement(out: &mut Encoder<'_>, source: &Source, digest: &Hash) -> Result<()> {
    out.array(3)?;
    source.write(out)?;
    out.bytes(digest)?;
    out.null()?;
    Ok(())
}

/// The prior rotation's live replacements are durable observations even
/// when this Newt has never synced the individual books.
pub fn carried_sources<'a>(
    signed: &SignedSuccessor<'a>,
    adopted: &Checkpoint,
) -> Result<impl Iterator<Item = Result<[Source; 2]>> + 'a> {
    let body = signed.body()?;
    let core = body.field(0)?.view(Form::Core);
    if signed.head()? != adopted.head
        || core.field(2)?.bytes()? != adopted.collection
        || !crate::roster::is_rotation_kind(core.field(4)?.uint()?)
        || core.field(5)?.uint()? != adopted.version
        || core.field(6)?.uint()? != adopted.epoch
    {
        return Err(Error::Refused);
    }
    Ok(body
        .field(2)?
        .view(Form::RotationManifest)
        .named(Name::Rows)?
        .items()?
        .map(|row| {
            let row = row?.view(Form::ManifestRow);
            let before = Source::read(row.named(Name::Source)?.view(Form::InventoryRow))?;
            Ok([
                before,
                Source {
                    revision: before.revision.checked_add(1).ok_or(Error::Refused)?,
                    digest: fixed(row.named(Name::Replacement)?)?,
                    ..before
                },
            ])
        }))
}

pub fn began<'a>(
    service: &Service<'_>,
    begin: &Hash,
    intent: &[u8],
    reply: &'a [u8],
) -> Result<Inventory<'a>> {
    let mut input = Decoder::new(reply);
    let count = input.array(3)?;
    if !matches!(count, 2 | 3) {
        return Err(Error::Invalid);
    }
    let receipt = codec().take(Form::Receipt, &mut input)?;
    if service.outcome(receipt.encoded(), Operation::CutoverBegin, begin)?
        != Outcome::Committed(sha256(intent))
    {
        return Err(Error::Invalid);
    }
    let rows = codec().take(Form::Inventory, &mut input)?;
    let fence = if count == 3 {
        Some(*input.fixed()?)
    } else {
        None
    };
    end(&input)?;
    Ok(Inventory { rows, fence })
}

/// Digest signed by the current roster authority to abandon one fence.
pub fn abort_digest(intent: &Hash, fence: &Hash) -> Result<Hash> {
    let mut bytes = [0; 72];
    let preimage = crate::wire::encode(&codec(), Form::CutoverAbort, &mut bytes, |out| {
        out.array(4)?;
        out.uint(Form::CutoverAbort as u64)?;
        out.uint(1)?;
        out.bytes(intent)?;
        out.bytes(fence)
    })?;
    Ok(sha256(preimage))
}

pub fn abort<'a>(
    intent: &Hash,
    fence: &Hash,
    signature: &[u8; 64],
    output: &'a mut [u8],
) -> Result<Body<'a>> {
    Body::write(Operation::CutoverAbort, output, |out| {
        out.array(3)?;
        out.bytes(intent)?;
        out.bytes(fence)?;
        out.bytes(signature)
    })
}

pub fn stage<'a>(intent: &Hash, envelope: &[u8], output: &'a mut [u8]) -> Result<Body<'a>> {
    codec().validate(Form::Envelope, envelope)?;
    Body::write(Operation::CutoverStage, output, |out| {
        write_stage(out, intent, envelope)
    })
}

/// Open the exact local ciphertext that will be submitted for staging. Call
/// before signing the manifest, with the same key the wraps will carry.
pub fn verify_replacement(
    p256: P256,
    envelope: &[u8],
    at: &Checkpoint,
    book: &Id,
    key: &[u8; 32],
    locator: &Hash,
    bucket: &mut [u8; crate::wire::RECORD_BUCKET],
) -> Result<()> {
    let checked = (|| {
        let Read::Record(record) = Read::decode(p256, envelope, &at.collection, book)? else {
            return Err(Error::Invalid);
        };
        record.current(at)?;
        if record.migration_parent()?.is_none() || sha256(record.open(key, bucket)?) != *locator {
            return Err(Error::Invalid);
        }
        Ok(())
    })();
    bucket.zeroize();
    checked
}

pub(crate) fn write_stage(
    out: &mut Encoder<'_>,
    intent: &Hash,
    envelope: &[u8],
) -> core::result::Result<(), crate::Error> {
    out.array(2)?;
    out.bytes(intent)?;
    out.raw(envelope)
}

pub fn commit<'a>(
    p256: P256,
    intent: &Hash,
    signed: &[u8],
    wraps: impl ExactSizeIterator<Item = &'a [u8]> + Clone,
    output: &'a mut [u8],
) -> Result<Body<'a>> {
    p256.codec().validate(Form::SignedSuccessor, signed)?;
    if wraps.len() > MAX_DEVICES + 1 {
        return Err(crate::Error::Bound.into());
    }
    for wrap in wraps.clone() {
        p256.codec().validate(Form::Wrap, wrap)?;
    }
    Body::write(Operation::CutoverCommit, output, |out| {
        write_commit(out, intent, signed, wraps)
    })
}

/// The persisted request, before it has been checked against the held roster.
pub struct SavedCommit<'a> {
    request: &'a [u8],
    intent: Hash,
    signed: View<'a>,
    wraps: [&'a [u8]; MAX_DEVICES + 1],
    count: usize,
}

impl<'a> SavedCommit<'a> {
    pub fn decode(p256: P256, request: &'a [u8]) -> Result<Self> {
        let mut input = Decoder::new(request);
        array(&mut input, 3)?;
        let intent = *input.fixed()?;
        let signed = p256.codec().take(Form::SignedSuccessor, &mut input)?;
        let count = input.array(MAX_DEVICES + 1)?;
        let mut wraps = [&[][..]; MAX_DEVICES + 1];
        for wrap in &mut wraps[..count] {
            *wrap = p256.codec().take(Form::Wrap, &mut input)?.encoded();
        }
        end(&input)?;
        Ok(Self {
            request,
            intent,
            signed,
            wraps,
            count,
        })
    }

    fn core(&self) -> Result<View<'a>> {
        Ok(self
            .signed
            .field(0)?
            .view(Form::SignedBody)
            .field(0)?
            .view(Form::Core))
    }

    /// The claimed rotation checkpoint. For clearing a completed attempt the
    /// caller must compare this to the exact durable, adopted checkpoint.
    pub fn checkpoint(&self) -> Result<Checkpoint> {
        let core = self.core()?;
        if !crate::roster::is_rotation_kind(core.field(4)?.uint()?) {
            return Err(Error::Refused);
        }
        Ok(Checkpoint {
            collection: fixed(core.field(2)?)?,
            version: core.field(5)?.uint()?,
            epoch: core.field(6)?.uint()?,
            head: sha256(self.signed.field(0)?.encoded()),
        })
    }

    /// Authenticate a retry against the same intent, current authority and
    /// exact child of the locally verified parent. Keep the original bytes.
    pub fn verify(
        self,
        parent: &mut VerifiedRoster,
        intent: &Hash,
        core: &Hash,
    ) -> Result<VerifiedCommit<'a>> {
        let at = self.checkpoint()?;
        if &self.intent != intent || sha256(self.core()?.encoded()) != *core {
            return Err(Error::Refused);
        }
        parent
            .advance_in_place(self.signed.encoded())
            .map_err(|_| Error::Refused)?;
        parent
            .verify_issued(self.wraps[..self.count].iter().copied())
            .map_err(|_| Error::Refused)?;
        Ok(VerifiedCommit {
            request: self.request,
            at,
        })
    }
}

pub struct VerifiedCommit<'a> {
    request: &'a [u8],
    at: Checkpoint,
}

impl VerifiedCommit<'_> {
    pub fn head(&self) -> &Hash {
        &self.at.head
    }

    pub fn body<'b>(&self, output: &'b mut [u8]) -> Result<Body<'b>> {
        Body::write(Operation::CutoverCommit, output, |out| {
            out.raw(self.request)
        })
    }
}

pub(crate) fn write_commit<'a>(
    out: &mut Encoder<'_>,
    intent: &Hash,
    signed: &[u8],
    wraps: impl ExactSizeIterator<Item = &'a [u8]>,
) -> core::result::Result<(), crate::Error> {
    out.array(3)?;
    out.bytes(intent)?;
    out.raw(signed)?;
    out.array(wraps.len())?;
    for wrap in wraps {
        out.raw(wrap)?;
    }
    Ok(())
}
