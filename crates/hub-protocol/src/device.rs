//! Device-side network boot state (SPEC-NET-1, SPEC-NET-2): local sealing of
//! device credentials, the activation journal and the endpoint trust
//! decision. Everything here is platform-neutral. The firmware supplies
//! storage, the NVS sealing key and the radio through small ports.

pub mod activation;
pub mod credentials;
pub mod pairing;
mod pairing_suite2;
pub mod seal;
pub mod trust;

use crate::{
    Decoder,
    wire::{Codec, Fault, Form, V1Bounds},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Codec(Fault),
    Crypto(crate::crypto::Error),
    /// The record is for another purpose or collection.
    Mismatch,
    /// A caller buffer is too small or a value is out of bounds.
    Bounds,
    /// Known record tag with a version or suite this image does not know.
    Newer,
}

impl From<Fault> for Error {
    fn from(fault: Fault) -> Self {
        Self::Codec(fault)
    }
}

impl From<crate::Error> for Error {
    fn from(error: crate::Error) -> Self {
        Self::Codec(error.into())
    }
}

impl From<crate::crypto::Error> for Error {
    fn from(error: crate::crypto::Error) -> Self {
        Self::Crypto(error)
    }
}

fn codec() -> Codec<'static> {
    Codec::without_points(&V1Bounds)
}

/// True when `bytes` is a canonical CBOR array beginning with `form`'s tag and
/// any unsigned-integer version this image does not know (anything other than 1).
pub(crate) fn newer_tagged_version(bytes: &[u8], form: Form) -> bool {
    let mut input = Decoder::new(bytes);
    let Ok(count) = input.array(bytes.len()) else {
        return false;
    };
    let Some(tag) = form.tag() else { return false };
    count >= 2 && input.uint() == Ok(tag) && matches!(input.uint(), Ok(version) if version != 1)
}
