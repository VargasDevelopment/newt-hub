//! The P-256 ECDSA profile (SPEC-CRYPTO-1) over a platform port: deterministic
//! nonces (RFC 6979 with HMAC-SHA-256), low-s signatures, `r ‖ s`. The profile
//! lives here once, so a port supplies only the curve arithmetic.
//!
//! What signing leaves behind: the key and the nonces are wiped where this
//! crate and the port hold them, and the stack below `sign` is scrubbed.
//! Outside that promise are the registers, the copies a task switch or an
//! interrupt saves, the big numbers the SDK keeps on its heap until it frees
//! and wipes them, and its arithmetic peripheral. So is an injected fault: no
//! signature is verified after it is made, and its challenge is fresh.

use core::marker::PhantomData;

#[cfg(not(target_os = "none"))]
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

pub use crate::{crypto::Blinding, wire::Unavailable};

use crate::crypto::{NetworkEntropy, TryCryptoRng};

// The P-256 group order n and floor(n / 2). Checking 1 <= r < n and
// 1 <= s <= n / 2 here keeps every platform port inside the signature profile.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
const HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

fn in_profile(signature: &[u8; 64]) -> bool {
    let (r, s) = signature.split_at(32);
    let zero = [0; 32];
    r != zero && r < &ORDER[..] && s != zero && s <= &HALF_ORDER[..]
}

/// `left - right`, which the caller knows is not negative.
fn minus(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let mut borrow = false;
    for at in (0..32).rev() {
        let (byte, first) = left[at].overflowing_sub(right[at]);
        let (byte, second) = byte.overflowing_sub(borrow.into());
        out[at] = byte;
        borrow = first || second;
    }
    out
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignError {
    /// The secret is not a P-256 scalar.
    Key,
    /// No live entropy to blind with. The source is closed.
    Entropy,
    Unavailable,
}

/// P-256 arithmetic, so the host and the device run the same profile.
pub trait P256Port {
    /// Whether `encoded` is an uncompressed point on the curve, not infinity.
    fn point(encoded: &[u8; 65]) -> Result<bool, Unavailable>;

    /// Verify a signature that `in_profile` has accepted. An invalid public
    /// key is false.
    fn verify(
        public: &[u8; 65],
        digest: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<bool, Unavailable>;

    /// Sign with the first usable nonce of `nonces`, its arithmetic blinded
    /// by `blinding`, which every signature draws from. `secret` is a scalar
    /// in `1..n`. The port keeps no copy of any of them on any path.
    fn sign(
        secret: &[u8; 32],
        digest: &[u8; 32],
        nonces: &mut Nonces,
        blinding: &mut Blinding,
        signature: &mut [u8; 64],
    ) -> Result<(), Unavailable>;

    /// Overwrite the stack below the caller, as deep as `sign` and the nonces
    /// reach: hash blocks and scalars leave residues there.
    fn scrub();
}

/// Verify `signature` inside the profile.
pub fn verify<P: P256Port>(
    public: &[u8; 65],
    digest: &[u8; 32],
    signature: &[u8; 64],
) -> Result<bool, Unavailable> {
    Ok(in_profile(signature) && P::verify(public, digest, signature)?)
}

/// Sign `digest` inside the profile, blinded by live entropy or not at all.
/// Every path ends with the port's scrub.
pub fn sign<P: P256Port>(
    secret: &[u8; 32],
    digest: &[u8; 32],
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
) -> Result<[u8; 64], SignError> {
    let mut blinding = Blinding::new();
    entropy
        .blind(&mut blinding)
        .map_err(|_| SignError::Entropy)?;
    let _scrub = Scrub::<P>(PhantomData);
    sign_below::<P>(secret, digest, &mut blinding)
}

/// A platform that can derive the public point from a private scalar.
pub trait PublicKeyPort: P256Port {
    fn public(
        secret: &[u8; 32],
        blinding: &mut Blinding,
        output: &mut [u8; 65],
    ) -> Result<(), Unavailable>;
}

/// Derive a public key under the same entropy and stack discipline as signing.
pub fn public_key<P: PublicKeyPort>(
    secret: &[u8; 32],
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
) -> Result<[u8; 65], SignError> {
    if !is_scalar(secret) {
        return Err(SignError::Key);
    }
    let mut blinding = Blinding::new();
    entropy
        .blind(&mut blinding)
        .map_err(|_| SignError::Entropy)?;
    let _scrub = Scrub::<P>(PhantomData);
    public_below::<P>(secret, &mut blinding)
}

#[inline(never)]
fn public_below<P: PublicKeyPort>(
    secret: &[u8; 32],
    blinding: &mut Blinding,
) -> Result<[u8; 65], SignError> {
    let mut output = [0; 65];
    let result = P::public(secret, blinding, &mut output);
    if blinding.failed() || !blinding.used() {
        return Err(SignError::Entropy);
    }
    result.map_err(|Unavailable| SignError::Unavailable)?;
    Ok(output)
}

struct Scrub<P: P256Port>(PhantomData<P>);

impl<P: P256Port> Drop for Scrub<P> {
    fn drop(&mut self) {
        P::scrub();
    }
}

/// Kept out of line: its frame and everything under it is what `scrub` covers.
#[inline(never)]
fn sign_below<P: P256Port>(
    secret: &[u8; 32],
    digest: &[u8; 32],
    blinding: &mut Blinding,
) -> Result<[u8; 64], SignError> {
    if !is_scalar(secret) {
        return Err(SignError::Key);
    }
    let mut signature = [0; 64];
    let mut nonces = Nonces::new(secret, digest);
    let signed = P::sign(secret, digest, &mut nonces, blinding, &mut signature);
    // First, as a port that stops when its blinding ends is also unavailable.
    if blinding.failed() {
        return Err(SignError::Entropy);
    }
    signed.map_err(|Unavailable| SignError::Unavailable)?;
    if !blinding.used() {
        return Err(SignError::Entropy);
    }
    let (_, s) = signature
        .split_last_chunk_mut()
        .ok_or(SignError::Unavailable)?;
    if *s > HALF_ORDER && *s < ORDER {
        *s = minus(&ORDER, s);
    }
    if in_profile(&signature) {
        Ok(signature)
    } else {
        Err(SignError::Unavailable)
    }
}

/// Whether the secret is in `1..n`, in the same time for any secret.
fn is_scalar(secret: &[u8; 32]) -> bool {
    let mut borrow = 0;
    for at in (0..32).rev() {
        // The top byte of the difference is all ones after a borrow.
        borrow = (u16::from(secret[at])
            .wrapping_sub(u16::from(ORDER[at]))
            .wrapping_sub(borrow)
            >> 8)
            & 1;
    }
    bool::from(Choice::from(borrow as u8) & !secret.ct_eq(&[0; 32]))
}

/// The candidates of RFC 6979 section 3.2 step h for one secret and digest.
/// Each draw that yields no signature is followed by the next one.
pub struct Nonces {
    key: Zeroizing<[u8; 32]>,
    value: Zeroizing<[u8; 32]>,
    drawn: bool,
}

impl Nonces {
    fn new(secret: &[u8; 32], digest: &[u8; 32]) -> Self {
        // n is above 2^255, so one subtraction reduces any digest.
        let reduced = if *digest < ORDER {
            *digest
        } else {
            minus(digest, &ORDER)
        };
        let mut nonces = Self {
            key: Zeroizing::new([0; 32]),
            value: Zeroizing::new([1; 32]),
            drawn: false,
        };
        nonces.rekey([&[0], secret, &reduced]);
        nonces.rekey([&[1], secret, &reduced]);
        nonces
    }

    /// Write the next candidate. It may be zero or at least n; the port
    /// refuses those and draws again.
    pub fn draw(&mut self, candidate: &mut [u8; 32]) {
        if self.drawn {
            self.rekey([&[0], &[], &[]]);
        }
        self.drawn = true;
        self.step();
        candidate.copy_from_slice(&*self.value);
    }

    fn rekey(&mut self, data: [&[u8]; 3]) {
        let mut key = Zeroizing::new([0; 32]);
        mac(&self.key, &self.value, data, &mut key);
        self.key = key;
        self.step();
    }

    fn step(&mut self) {
        let mut value = Zeroizing::new([0; 32]);
        mac(&self.key, &self.value, [&[]; 3], &mut value);
        self.value = value;
    }
}

#[cfg(target_os = "none")]
fn mac(key: &[u8; 32], value: &[u8; 32], data: [&[u8]; 3], out: &mut [u8; 32]) {
    crate::crypto::hmac_parts(key, [&value[..], data[0], data[1], data[2]], out);
}

/// HMAC-SHA-256 of `value ‖ data`. The `hmac` crate leaves its padded key on
/// the stack; this one's are wiped, and its frame ends before the next MAC.
#[cfg(not(target_os = "none"))]
#[inline(never)]
fn mac(key: &[u8; 32], value: &[u8; 32], data: [&[u8]; 3], out: &mut [u8; 32]) {
    let mut pad = Zeroizing::new([0x36; 64]);
    pad.iter_mut().zip(key).for_each(|(pad, key)| *pad ^= key);
    let mut hash = Sha256::new();
    hash.update(&pad[..]);
    hash.update(value);
    data.iter().for_each(|part| hash.update(part));
    hash.finalize_into_reset(out.into());
    // 0x36 becomes 0x5c.
    pad.iter_mut().for_each(|pad| *pad ^= 0x6a);
    hash.update(&pad[..]);
    hash.update(&out[..]);
    hash.finalize_into_reset(out.into());
}
