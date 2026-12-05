mod hpke_base;
mod radio;
#[cfg(target_os = "none")]
#[allow(unsafe_code)]
mod sdk;
#[cfg(any(test, feature = "crypto-vectors"))]
pub mod vectors;

#[cfg(target_os = "none")]
pub(crate) use sdk::Sha256 as FileHash;
#[cfg(not(target_os = "none"))]
#[derive(Default)]
pub(crate) struct FileHash(Sha256);

#[cfg(not(target_os = "none"))]
impl FileHash {
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
    pub(crate) fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

use aes_gcm_siv::{
    Aes256GcmSiv, Nonce, Tag,
    aead::{AeadInOut, KeyInit},
};
#[cfg(not(target_os = "none"))]
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
#[cfg(not(target_os = "none"))]
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
#[cfg(not(target_os = "none"))]
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::canonical_x25519;

pub use hpke_base::{WrapSeal, open_wrap, seal_wrap};
pub use radio::{RadioEntropy, RadioPort};
pub use rand_core::{TryCryptoRng, TryRng};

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
    let mut hash = FileHash::default();
    hash.update(bytes);
    hash.finish()
}

fn hmac_parts<const N: usize>(key: &[u8], parts: [&[u8]; N], output: &mut [u8; 32]) {
    #[cfg(not(target_os = "none"))]
    {
        let mut state = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(key)
            .expect("HMAC accepts all key lengths");
        for part in parts {
            state.update(part);
        }
        output.copy_from_slice(state.finalize().into_bytes().as_slice());
    }
    #[cfg(target_os = "none")]
    sdk::hmac(key, parts, output);
}

pub fn hmac_sha256(key: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut output = [0; 32];
    hmac_parts(key, [bytes], &mut output);
    output
}

pub fn verify_hmac_sha256(key: &[u8], bytes: &[u8], expected: &[u8; 32]) -> bool {
    let actual = Zeroizing::new(hmac_sha256(key, bytes));
    bool::from(actual.ct_eq(expected))
}

#[cfg(not(target_os = "none"))]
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

#[cfg(target_os = "none")]
pub(crate) fn nonce_mac(key: &[u8; 32], value: &[u8; 32], data: &[&[u8]], out: &mut [u8; 32]) {
    let mut parts = [&[][..]; 4];
    parts[0] = value;
    parts[1..1 + data.len()].copy_from_slice(data);
    sdk::hmac(key, parts, out);
}

#[cfg(target_os = "none")]
pub fn hkdf_sha256(
    salt: Option<&[u8]>,
    input: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    sdk::hkdf(salt, input, info, output)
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

const X25519_BASE: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[cfg(not(target_os = "none"))]
pub fn wrap_public(secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

/// Derive the public key using the network boot's live blinding source.
pub fn wrap_public_live(
    secret: &[u8; 32],
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
) -> Result<[u8; 32], Error> {
    x25519_live(secret, &X25519_BASE, entropy).map(|public| *public)
}

fn x25519_live(
    secret: &[u8; 32],
    public: &[u8; 32],
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    #[cfg(target_os = "none")]
    {
        if !canonical_x25519(public) {
            return Err(Error::Key);
        }
        let mut output = Zeroizing::new([0; 32]);
        let mut pool = Blinding::new();
        entropy.blind(&mut pool)?;
        sdk::x25519(secret, public, &mut pool, &mut output)?;
        reject_zero(output)
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = entropy;
        x25519_host(secret, public)
    }
}

#[cfg(not(target_os = "none"))]
fn x25519_host(secret: &[u8; 32], public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error> {
    if !canonical_x25519(public) {
        return Err(Error::Key);
    }
    let shared = StaticSecret::from(*secret).diffie_hellman(&PublicKey::from(*public));
    reject_zero(Zeroizing::new(*shared.as_bytes()))
}

fn reject_zero(output: Zeroizing<[u8; 32]>) -> Result<Zeroizing<[u8; 32]>, Error> {
    if bool::from(output.ct_eq(&[0; 32])) {
        return Err(Error::Key);
    }
    Ok(output)
}

pub struct PairingSecret {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl PairingSecret {
    pub fn generate(entropy: &mut NetworkEntropy<impl TryCryptoRng>) -> Result<Self, Error> {
        let secret = entropy.key()?;
        let public = wrap_public_live(&secret, entropy)?;
        Ok(Self { secret, public })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    #[cfg(not(target_os = "none"))]
    pub fn agree(self, public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error> {
        x25519_host(&self.secret, public)
    }

    pub fn agree_live(
        self,
        public: &[u8; 32],
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        x25519_live(&self.secret, public, entropy)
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
