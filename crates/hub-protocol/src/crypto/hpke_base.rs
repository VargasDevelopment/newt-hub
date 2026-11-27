use core::convert::Infallible;

use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable,
    aead::{AeadTag, AesGcm128},
    kdf::HkdfSha256,
    kem::X25519HkdfSha256,
    single_shot_open_inout_detached, single_shot_seal_inout_detached_with_rng,
};
use zeroize::{Zeroize, Zeroizing};

use super::{Error, NetworkEntropy, TryCryptoRng, TryRng};
use crate::canonical_x25519;

type SuiteKem = X25519HkdfSha256;

pub struct WrapSeal {
    pub encapsulation: [u8; 32],
    pub tag: [u8; 16],
}

/// A single checked entropy draw supplies the pinned KEM's seed. The seal
/// result is discarded if a backend ever requests any other draw pattern.
struct KemSeed {
    bytes: Zeroizing<[u8; 32]>,
    calls: usize,
    invalid: bool,
}

impl TryRng for KemSeed {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.invalid = true;
        Ok(0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.invalid = true;
        Ok(0)
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), Self::Error> {
        self.calls += 1;
        if self.calls == 1 && output.len() == self.bytes.len() {
            output.copy_from_slice(&*self.bytes);
        } else {
            self.invalid = true;
            output.fill(0);
        }
        Ok(())
    }
}

impl TryCryptoRng for KemSeed {}

/// The caller supplies the canonical wrap header as AAD and wrap info as info.
pub fn seal_wrap(
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    recipient: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<WrapSeal, Error> {
    if !canonical_x25519(recipient) {
        return Err(Error::Key);
    }
    let public = <SuiteKem as Kem>::PublicKey::from_bytes(recipient).map_err(|_| Error::Key)?;
    let mut seed = KemSeed {
        bytes: entropy.key()?,
        calls: 0,
        invalid: false,
    };
    let result = single_shot_seal_inout_detached_with_rng::<AesGcm128, HkdfSha256, SuiteKem>(
        &OpModeS::Base,
        &public,
        info,
        buffer.into(),
        aad,
        &mut seed,
    );
    finish_seed(&seed, entropy, buffer)?;
    match result {
        Ok((encapsulation, tag)) => Ok(WrapSeal {
            encapsulation: encapsulation.to_bytes().into(),
            tag: tag.to_bytes().into(),
        }),
        Err(_) => {
            buffer.zeroize();
            Err(Error::Seal)
        }
    }
}

pub fn open_wrap(
    recipient_secret: &[u8; 32],
    encapsulation: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    tag: &[u8; 16],
    buffer: &mut [u8],
) -> Result<(), Error> {
    if !canonical_x25519(encapsulation) {
        return Err(Error::Key);
    }
    let private =
        <SuiteKem as Kem>::PrivateKey::from_bytes(recipient_secret).map_err(|_| Error::Key)?;
    let encapsulated =
        <SuiteKem as Kem>::EncappedKey::from_bytes(encapsulation).map_err(|_| Error::Key)?;
    let tag = AeadTag::<AesGcm128>::from_bytes(tag).map_err(|_| Error::Bounds)?;
    if single_shot_open_inout_detached::<AesGcm128, HkdfSha256, SuiteKem>(
        &OpModeR::Base,
        &private,
        &encapsulated,
        info,
        buffer.into(),
        aad,
        &tag,
    )
    .is_err()
    {
        buffer.zeroize();
        return Err(Error::Authentication);
    }
    Ok(())
}

fn finish_seed(
    seed: &KemSeed,
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    buffer: &mut [u8],
) -> Result<(), Error> {
    if seed.invalid || seed.calls != 1 {
        entropy.suspend_for_entropy_failure();
        buffer.zeroize();
        return Err(Error::Entropy);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kem_seed_guard_fails_closed() {
        for pattern in 0..5 {
            let mut seed = KemSeed {
                bytes: Zeroizing::new([7; 32]),
                calls: 0,
                invalid: false,
            };
            let mut entropy = NetworkEntropy::from_ready_source(KemSeed {
                bytes: Zeroizing::new([9; 32]),
                calls: 0,
                invalid: false,
            });
            let mut output = [1; 32];
            if matches!(pattern, 1 | 2) {
                seed.try_fill_bytes(&mut [0; 32]).unwrap();
            }
            if pattern == 2 {
                seed.try_fill_bytes(&mut [0; 32]).unwrap();
            }
            if pattern == 3 {
                seed.try_fill_bytes(&mut [0; 31]).unwrap();
            }
            if pattern == 4 {
                seed.try_next_u32().unwrap();
            }
            if pattern == 1 {
                assert_eq!(finish_seed(&seed, &mut entropy, &mut output), Ok(()));
                assert_eq!(output, [1; 32]);
                assert!(entropy.key().is_ok());
            } else {
                assert_eq!(
                    finish_seed(&seed, &mut entropy, &mut output),
                    Err(Error::Entropy)
                );
                assert_eq!(output, [0; 32]);
                assert_eq!(entropy.key().err(), Some(Error::Entropy));
            }
        }
    }
}
