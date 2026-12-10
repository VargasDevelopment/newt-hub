#![no_std]
#![deny(unsafe_code)]

mod cbor;
pub mod wire;

pub use cbor::{
    Decoder, Encoder, Error, canonical_mlkem768_ek, canonical_x25519, canonical_xwing_pk,
    is_low_order_x25519,
};

#[cfg(feature = "client-crypto")]
pub mod backup;
#[cfg(feature = "client-crypto")]
pub mod client;
#[cfg(feature = "client-crypto")]
pub mod crypto;
#[cfg(feature = "client-crypto")]
pub mod device;
#[cfg(feature = "client-crypto")]
pub mod ecdsa;
#[cfg(feature = "client-crypto")]
pub mod merkle;
#[cfg(all(feature = "host-verify", not(target_os = "none")))]
pub mod verify;

#[cfg(all(
    feature = "client-crypto",
    feature = "host-verify",
    not(target_os = "none")
))]
pub mod hub;
#[cfg(feature = "client-crypto")]
pub mod record;
#[cfg(feature = "client-crypto")]
pub mod roster;
#[cfg(all(
    not(target_os = "none"),
    any(test, all(feature = "client-crypto", feature = "host-verify"))
))]
extern crate std;
