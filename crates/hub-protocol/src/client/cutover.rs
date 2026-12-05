//! Bounded, caller-owned wire buffers for a removal cutover.
use super::{Body, Error, Hash, Id, Operation, Outcome, Read, Result, Service, array, codec, end, fixed};
use crate::{
    Decoder, Encoder,
    crypto::sha256,
    roster::{Checkpoint, P256},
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
    intent: &[u8], signature: &[u8; 64], max_sources: u8, output: &'a mut [u8],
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
pub struct Inventory<'a>(View<'a>);

impl<'a> Inventory<'a> {
    pub fn sources(&self) -> Result<impl Iterator<Item = Result<Source>> + 'a> {
        Ok(self
            .0
            .named(Name::Rows)?
            .items()?
            .map(|row| Source::read(row?.view(Form::InventoryRow))))
    }

    /// Compare the frozen set with the device's durable observations before
    /// staging anything. A higher revision still needs source authentication.
    pub fn covers(&self, observed: &[Source]) -> Result<bool> {
        for old in observed {
            let mut found = false;
            for source in self.sources()? {
                let source = source?;
                if source.book == old.book {
                    found = source.revision > old.revision
                        || (source.revision == old.revision && source.digest == old.digest);
                    break;
                }
            }
            if !found {
                return Ok(false);
            }
        }
        Ok(true)
    }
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

pub fn began<'a>(
    service: &Service<'_>,
    begin: &Hash,
    intent: &[u8],
    reply: &'a [u8],
) -> Result<Inventory<'a>> {
    let mut input = Decoder::new(reply);
    array(&mut input, 2)?;
    let receipt = codec().take(Form::Receipt, &mut input)?;
    if service.outcome(receipt.encoded(), Operation::CutoverBegin, begin)?
        != Outcome::Committed(sha256(intent))
    {
        return Err(Error::Invalid);
    }
    let inventory = codec().take(Form::Inventory, &mut input)?;
    end(&input)?;
    Ok(Inventory(inventory))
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
    p256: P256, envelope: &[u8], at: &Checkpoint, book: &Id, key: &[u8; 32],
    locator: &Hash, bucket: &mut [u8; crate::wire::RECORD_BUCKET],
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

/// The previously saved commit request, without the per-attempt challenge.
pub fn saved_commit<'a>(
    p256: P256, request: &[u8], output: &'a mut [u8],
) -> Result<(Body<'a>, Hash)> {
    let mut input = Decoder::new(request);
    array(&mut input, 3)?;
    let _: [u8; 32] = *input.fixed()?;
    let signed = p256.codec().take(Form::SignedSuccessor, &mut input)?;
    let head = sha256(signed.field(0)?.encoded());
    let count = input.array(MAX_DEVICES + 1)?;
    for _ in 0..count {
        p256.codec().take(Form::Wrap, &mut input)?;
    }
    end(&input)?;
    let body = Body::write(Operation::CutoverCommit, output, |out| out.raw(request))?;
    Ok((body, head))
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
