//! Caller-buffer encoding for the signed pairing routes.
use super::{Body, Hash, Id, Operation, Result, codec, end};
use crate::{Decoder, Encoder};
use crate::{
    roster::P256,
    wire::{Form, MAX_DEVICES},
};

pub const LAST_STEP: u64 = 11;
pub const MAX_MESSAGE: usize = 2048;
pub const CODE_DIGITS: usize = 6;
pub const CODE_SPACE: u32 = 10_u32.pow(CODE_DIGITS as u32);

/// Access is still decided by the Hub's grant, deadline and expected step.
pub enum PairingRequest<'a> {
    Open,
    Pending,
    Cancel(&'a Id),
    Relay {
        attempt: &'a Id,
        step: u64,
        message: Option<&'a [u8]>,
    },
}

impl PairingRequest<'_> {
    pub fn operation(&self) -> Operation {
        match self {
            Self::Open => Operation::PairingOpen,
            Self::Pending => Operation::PairingPending,
            Self::Cancel(_) => Operation::PairingCancel,
            Self::Relay { .. } => Operation::Relay,
        }
    }

    pub fn encode<'o>(&self, output: &'o mut [u8]) -> Result<&'o [u8]> {
        let mut out = Encoder::new(output);
        self.write(&mut out)?;
        Ok(out.finish())
    }

    pub fn body<'o>(&self, output: &'o mut [u8]) -> Result<Body<'o>> {
        Body::write(self.operation(), output, |out| self.write(out))
    }

    fn write(&self, out: &mut Encoder<'_>) -> core::result::Result<(), crate::Error> {
        match *self {
            Self::Open | Self::Pending => out.array(0),
            Self::Cancel(attempt) => {
                out.array(1)?;
                out.bytes(attempt)
            }
            Self::Relay {
                attempt,
                step,
                message,
            } => {
                if !(1..=LAST_STEP).contains(&step)
                    || message.is_some_and(|bytes| bytes.len() > MAX_MESSAGE)
                {
                    return Err(crate::Error::Schema);
                }
                out.array(3)?;
                out.bytes(attempt)?;
                out.uint(step)?;
                match message {
                    Some(message) => out.bytes(message),
                    None => out.null(),
                }
            }
        }
    }
}

pub struct Opened {
    pub attempt: Id,
    /// Display with leading zeroes to make exactly six digits.
    pub code: u32,
    /// The Hub's Unix timestamp, in seconds.
    pub expires_at: u64,
}

impl Opened {
    pub fn decode(reply: &[u8]) -> Result<Self> {
        let mut input = Decoder::new(reply);
        if input.array(3)? != 3 {
            return Err(crate::Error::Schema.into());
        }
        let attempt = *input.fixed()?;
        let code = input.uint()?;
        let expires_at = input.uint()?;
        if code >= u64::from(CODE_SPACE) {
            return Err(crate::Error::Schema.into());
        }
        end(&input)?;
        Ok(Self {
            attempt,
            code: code as u32,
            expires_at,
        })
    }
}

/// Unsigned redemption. Possession of the descriptor's service key is
/// required by the existing challenge before the returned grant can be used.
pub fn redeem_code<'a>(code: u32, descriptor: &[u8], output: &'a mut [u8]) -> Result<&'a [u8]> {
    if code >= CODE_SPACE {
        return Err(crate::Error::Schema.into());
    }
    let mut out = Encoder::new(output);
    out.array(2)?;
    out.uint(u64::from(code))?;
    out.raw(descriptor)?;
    Ok(out.finish())
}

pub struct Redeemed {
    pub collection: Hash,
    pub attempt: Id,
    pub grant: Id,
}

impl Redeemed {
    pub fn decode(reply: &[u8]) -> Result<Self> {
        let mut input = Decoder::new(reply);
        if input.array(3)? != 3 {
            return Err(crate::Error::Schema.into());
        }
        let result = Self {
            collection: *input.fixed()?,
            attempt: *input.fixed()?,
            grant: *input.fixed()?,
        };
        end(&input)?;
        Ok(result)
    }
}

pub fn pending(reply: &[u8]) -> Result<Option<Id>> {
    optional(reply, |input| Ok(*input.fixed()?))
}

pub fn relay_message(reply: &[u8]) -> Result<Option<&[u8]>> {
    optional(reply, |input| Ok(input.bytes(MAX_MESSAGE)?))
}

/// Publish the signed successor and wraps that the main Newt saved before
/// sending. The caller keeps this body (or its digest) to reconcile a cut.
pub fn commit<'a>(
    p256: P256,
    successor: &[u8],
    wraps: &[&[u8]],
    output: &'a mut [u8],
) -> Result<Body<'a>> {
    let codec = p256.codec();
    codec.validate(Form::SignedSuccessor, successor)?;
    if wraps.len() > MAX_DEVICES + 1 {
        return Err(crate::Error::Bound.into());
    }
    for wrap in wraps {
        codec.validate(Form::Wrap, wrap)?;
    }
    Body::write(Operation::RosterCommit, output, |out| {
        write_commit(out, successor, wraps.iter().copied())
    })
}

pub(crate) fn write_commit<'a>(
    out: &mut Encoder<'_>,
    successor: &[u8],
    wraps: impl ExactSizeIterator<Item = &'a [u8]>,
) -> core::result::Result<(), crate::Error> {
    out.array(2)?;
    out.raw(successor)?;
    out.array(wraps.len())?;
    for wrap in wraps {
        out.raw(wrap)?;
    }
    Ok(())
}

pub fn commit_status<'a>(commit: &Hash, output: &'a mut [u8]) -> Result<Body<'a>> {
    Body::write(Operation::MutationStatus, output, |out| {
        out.array(2)?;
        out.uint(Operation::RosterCommit as u64)?;
        out.bytes(commit)
    })
}

pub fn read_wrap<'a>(head: &Hash, device: &Id, output: &'a mut [u8]) -> Result<Body<'a>> {
    Body::write(Operation::WrapRead, output, |out| {
        write_wrap_read(out, head, device)
    })
}

pub(crate) fn write_wrap_read(
    out: &mut Encoder<'_>,
    head: &Hash,
    device: &Id,
) -> core::result::Result<(), crate::Error> {
    out.array(2)?;
    out.bytes(head)?;
    out.bytes(device)
}

/// Verify a returned wrap against its roster commitment before opening it.
pub fn wrap(reply: &[u8]) -> Result<Option<&[u8]>> {
    if reply == [0xf6] {
        return Ok(None);
    }
    Ok(Some(codec().decode(Form::Wrap, reply)?.encoded()))
}

fn optional<'a, T>(
    bytes: &'a [u8],
    read: impl FnOnce(&mut Decoder<'a>) -> Result<T>,
) -> Result<Option<T>> {
    let mut decoder = Decoder::new(bytes);
    let value = if decoder.next()? == 0xf6 {
        decoder.null()?;
        None
    } else {
        Some(read(&mut decoder)?)
    };
    end(&decoder)?;
    Ok(value)
}
