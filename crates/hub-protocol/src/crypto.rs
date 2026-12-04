mod hpke_base;
mod radio;

use aes_gcm_siv::{
    Aes256GcmSiv, Nonce, Tag,
    aead::{AeadInOut, KeyInit},
};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret, X25519_BASEPOINT_BYTES};
use zeroize::{Zeroize, Zeroizing};

use crate::canonical_x25519;

pub use hpke::rand_core::{TryCryptoRng, TryRng};
pub use hpke_base::{WrapSeal, open_wrap, seal_wrap};
pub use radio::{RadioEntropy, RadioPort};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Entropy,
    ClonedState,
    Key,
    Bounds,
    Seal,
    Authentication,
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn mac(key: &[u8], bytes: &[u8]) -> Hmac<Sha256> {
    let mut state =
        <Hmac<Sha256> as HmacKeyInit>::new_from_slice(key).expect("HMAC accepts all key lengths");
    state.update(bytes);
    state
}

pub fn hmac_sha256(key: &[u8], bytes: &[u8]) -> [u8; 32] {
    mac(key, bytes).finalize().into_bytes().into()
}

pub fn verify_hmac_sha256(key: &[u8], bytes: &[u8], expected: &[u8; 32]) -> bool {
    // Fixed-size verification compares through the MAC's zeroizing output.
    mac(key, bytes).verify(expected.into()).is_ok()
}

pub fn hkdf_sha256(
    salt: Option<&[u8]>,
    input: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    let (mut prk, expander) = hkdf::Hkdf::<Sha256>::extract(salt, input);
    // The expander retains keyed HMAC state, so it no longer needs the raw PRK.
    prk.as_mut_slice().zeroize();
    expander.expand(info, output).map_err(|_| Error::Bounds)
}

/// Owns entropy availability for one network boot. The firmware must open it
/// only after validating live RF entropy or a freshly seeded CSPRNG.
/// On the reader that is `RadioEntropy::open`.
/// A source with secret state must provide its own cleanup on drop.
pub struct NetworkEntropy<R> {
    source: R,
    suspended: Option<Error>,
}

impl<R: TryCryptoRng> NetworkEntropy<R> {
    pub fn from_ready_source(source: R) -> Self {
        Self {
            source,
            suspended: None,
        }
    }

    pub fn suspend_for_clone(&mut self) {
        self.suspended = Some(Error::ClonedState);
    }

    pub fn suspend_for_entropy_failure(&mut self) {
        self.suspended.get_or_insert(Error::Entropy);
    }

    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        let result = match self.suspended {
            Some(error) => Err(error),
            None => self
                .source
                .try_fill_bytes(output)
                .map_err(|_| Error::Entropy),
        };
        if let Err(error) = result {
            self.suspended = Some(error);
            output.zeroize();
        }
        result
    }

    /// Draw everything one signature blinds with. Drawn before the key is
    /// used, so no draw runs on the signing stack, and in place, so no moved
    /// copy outlives it.
    pub(crate) fn blind(&mut self, blinding: &mut Blinding) -> Result<(), Error> {
        self.fill(&mut *blinding.pool)
    }

    pub fn key(&mut self) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut key = Zeroizing::new([0; 32]);
        self.fill(&mut *key)?;
        Ok(key)
    }
}

/// Live entropy for one signature. Only `NetworkEntropy` makes one.
pub struct Blinding {
    pool: Zeroizing<[u8; BLINDING]>,
    used: usize,
    failed: bool,
}

impl Blinding {
    pub(crate) fn new() -> Self {
        Self {
            pool: Zeroizing::new([0; BLINDING]),
            used: 0,
            failed: false,
        }
    }

    /// Take the next bytes. The pool is finite: a request it cannot meet ends
    /// the signature rather than blind with a repeat.
    pub fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        let left = self.pool.get(self.used..).unwrap_or_default();
        let Some(bytes) = left.get(..output.len()) else {
            self.failed = true;
            output.zeroize();
            return Err(Error::Entropy);
        };
        output.copy_from_slice(bytes);
        self.used += output.len();
        Ok(())
    }

    /// Whether a request ever asked for more than it held.
    pub(crate) fn failed(&self) -> bool {
        self.failed
    }

    pub(crate) fn used(&self) -> bool {
        self.used != 0
    }
}

/// The public key for a saved X25519 wrapping secret.
pub fn wrap_public(secret: &[u8; 32]) -> [u8; 32] {
    x25519_public(&StaticSecret::from(*secret))
}

// Use the same Montgomery multiplication as key agreement. The firmware
// can then omit the separate Edwards implementation for base multiplication.
fn x25519_public(secret: &StaticSecret) -> [u8; 32] {
    secret
        .diffie_hellman(&PublicKey::from(X25519_BASEPOINT_BYTES))
        .to_bytes()
}

pub struct PairingSecret(StaticSecret);

impl PairingSecret {
    pub fn generate(entropy: &mut NetworkEntropy<impl TryCryptoRng>) -> Result<Self, Error> {
        Ok(Self(StaticSecret::from(*entropy.key()?)))
    }

    pub fn public_key(&self) -> [u8; 32] {
        x25519_public(&self.0)
    }

    /// Consume the ephemeral secret so one attempt can derive only one DH value.
    pub fn agree(self, public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error> {
        if !canonical_x25519(public) {
            return Err(Error::Key);
        }
        let shared = self.0.diffie_hellman(&PublicKey::from(*public));
        if bool::from(shared.as_bytes().ct_eq(&[0; 32])) {
            return Err(Error::Key);
        }
        Ok(Zeroizing::new(*shared.as_bytes()))
    }
}

pub struct RecordSeal {
    pub nonce: [u8; 12],
    pub tag: [u8; 16],
}

// A signature's blinding is a few 32-byte scalars, one nonce retry included.
const BLINDING: usize = 8 * 32;
const MAX_RECORD_AAD: usize = 1024;

/// Use this for fresh seals. A retry sends the saved nonce, ciphertext and
/// tag verbatim. The key lifecycle limits fresh seals to 2^32 per content key.
pub fn seal_record(
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    key: &[u8; 32],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<RecordSeal, Error> {
    if aad.len() > MAX_RECORD_AAD {
        return Err(Error::Bounds);
    }
    let mut nonce = [0; 12];
    entropy.fill(&mut nonce)?;
    let result = Aes256GcmSiv::new(key.into()).encrypt_inout_detached(
        &Nonce::from(nonce),
        aad,
        buffer.into(),
    );
    match result {
        Ok(tag) => Ok(RecordSeal {
            nonce,
            tag: tag.into(),
        }),
        Err(_) => {
            buffer.zeroize();
            Err(Error::Seal)
        }
    }
}

pub fn open_record(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    tag: &[u8; 16],
    buffer: &mut [u8],
) -> Result<(), Error> {
    if aad.len() > MAX_RECORD_AAD {
        return Err(Error::Bounds);
    }
    if Aes256GcmSiv::new(key.into())
        .decrypt_inout_detached(&Nonce::from(*nonce), aad, buffer.into(), &Tag::from(*tag))
        .is_err()
    {
        buffer.zeroize();
        return Err(Error::Authentication);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::digest::CtOutput;
    use x25519_dalek::SharedSecret;
    use zeroize::ZeroizeOnDrop;

    #[test]
    fn secret_types_zeroize_on_drop() {
        fn requires_zeroizing_drop<T: ZeroizeOnDrop>() {}

        requires_zeroizing_drop::<Sha256>();
        requires_zeroizing_drop::<CtOutput<Hmac<Sha256>>>();
        requires_zeroizing_drop::<StaticSecret>();
        requires_zeroizing_drop::<SharedSecret>();
    }
}
