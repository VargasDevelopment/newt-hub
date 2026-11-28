//! Device-side network boot state (SPEC-NET-1, SPEC-NET-2): local sealing of
//! device credentials, the activation journal and the endpoint trust
//! decision. Everything here is platform-neutral. The firmware supplies
//! storage, the NVS sealing key and the radio through small ports.

pub mod activation;
pub mod credentials;
pub mod seal;
pub mod trust;

use crate::wire::{Codec, V1Bounds};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Codec(crate::Error),
    Crypto(crate::crypto::Error),
    /// The record is for another purpose or collection.
    Mismatch,
    /// A caller buffer is too small or a value is out of bounds.
    Bounds,
}

impl From<crate::Error> for Error {
    fn from(error: crate::Error) -> Self {
        Self::Codec(error)
    }
}

impl From<crate::crypto::Error> for Error {
    fn from(error: crate::crypto::Error) -> Self {
        Self::Crypto(error)
    }
}

// The forms decoded here carry no P-256 keys, so the point check is unused.
fn codec() -> Codec<'static> {
    Codec::new(&V1Bounds, |_| false)
}
