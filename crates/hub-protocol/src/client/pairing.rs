//! Caller-buffer encoding for the signed pairing routes.
use super::{Body, Id, Operation, Result, end};
use crate::{Decoder, Encoder};

pub const LAST_STEP: u64 = 11;
pub const MAX_MESSAGE: usize = 2048;

/// Access is still decided by the Hub's grant, deadline and expected step.
pub enum PairingRequest<'a> {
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
            Self::Pending => out.array(0),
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

pub fn pending(reply: &[u8]) -> Result<Option<Id>> {
    optional(reply, |input| Ok(*input.fixed()?))
}

pub fn relay_message(reply: &[u8]) -> Result<Option<&[u8]>> {
    optional(reply, |input| Ok(input.bytes(MAX_MESSAGE)?))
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
