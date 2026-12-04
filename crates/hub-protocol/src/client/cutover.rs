//! Bounded, caller-owned wire buffers for a removal cutover.
use super::{Body, Error, Hash, Id, Operation, Outcome, Result, Service, array, codec, end, fixed};
use crate::{
    Decoder, Encoder,
    crypto::sha256,
    roster::{Checkpoint, P256},
    wire::{Form, MAX_DEVICES, Name, View},
};

/// One place fixed at the moment the Hub fences live writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub book: Id,
    pub revision: u32,
    pub digest: Hash,
}

impl Source {
    #[cfg(all(feature = "host-verify", not(target_os = "none")))]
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
    wraps: &[&[u8]],
    output: &'a mut [u8],
) -> Result<Body<'a>> {
    p256.codec().validate(Form::SignedSuccessor, signed)?;
    if wraps.len() > MAX_DEVICES + 1 {
        return Err(crate::Error::Bound.into());
    }
    for wrap in wraps {
        p256.codec().validate(Form::Wrap, wrap)?;
    }
    Body::write(Operation::CutoverCommit, output, |out| {
        write_commit(out, intent, signed, wraps.iter().copied())
    })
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
