//! RFC 9180 base mode, sequence zero:
//! - Suite 1 (`SPEC-WRAP-1`): DHKEM(X25519, HKDF-SHA256) `0x0020`, HKDF-SHA256
//!   `0x0001`, AES-128-GCM `0x0001`.
//! - Suite 2 (`SPEC-WRAP-2`): X-Wing `0x647a`, HKDF-SHA256 `0x0001`,
//!   AES-256-GCM `0x0002`.
//!
//! HPKE labels and key schedules are shared across host and SDK backends.
use zeroize::{Zeroize, Zeroizing};

use super::{
    Error, NetworkEntropy, TryCryptoRng, hmac_parts, wrap_public, x25519_agree,
    xwing::{self, CT_LEN, ENCAPS_SEED_LEN, PK_LEN, SEED_LEN},
};
use crate::canonical_x25519;

const PREFIX: &[u8] = b"HPKE-v1";
const KEM: &[u8] = b"KEM\x00\x20";
const SUITE: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x01";
const SUITE_V2: &[u8] = b"HPKE\x64\x7a\x00\x01\x00\x02";
const BASE_MODE: &[u8] = &[0];

pub struct WrapSeal {
    pub encapsulation: [u8; 32],
    pub tag: [u8; 16],
}

pub struct WrapSealV2 {
    pub encapsulation: [u8; CT_LEN],
    pub tag: [u8; 16],
}

type Secret = Zeroizing<[u8; 32]>;

fn extract(salt: &[u8], suite: &[u8], label: &[u8], input: &[u8]) -> Secret {
    let mut result = Zeroizing::new([0; 32]);
    hmac_parts(salt, [PREFIX, suite, label, input], &mut result);
    result
}

fn expand<const N: usize>(
    prk: &Secret,
    suite: &[u8],
    label: &[u8],
    context: &[u8],
) -> Zeroizing<[u8; N]> {
    // Each output in Suite 1 (16/12 B) and Suite 2 (32/12 B) fits in one
    // HKDF-SHA256 Expand block.
    const { assert!(N > 0 && N <= 32) };
    let mut block = Zeroizing::new([0; 32]);
    let length = (N as u16).to_be_bytes();
    hmac_parts(
        &prk[..],
        [&length, PREFIX, suite, label, context, &[1]],
        &mut block,
    );
    let mut out = Zeroizing::new([0; N]);
    out.copy_from_slice(&block[..N]);
    out
}

fn key_schedule<const NK: usize>(
    suite: &[u8],
    shared: &Secret,
    info: &[u8],
) -> (Zeroizing<[u8; NK]>, Zeroizing<[u8; 12]>) {
    let psk_id = extract(&[], suite, b"psk_id_hash", &[]);
    let info = extract(&[], suite, b"info_hash", info);
    let mut context = [0; 65];
    context[..1].copy_from_slice(BASE_MODE);
    context[1..33].copy_from_slice(&psk_id[..]);
    context[33..].copy_from_slice(&info[..]);
    let secret = extract(&shared[..], suite, b"secret", &[]);
    (
        expand(&secret, suite, b"key", &context),
        expand(&secret, suite, b"base_nonce", &context),
    )
}

fn schedule(
    dh: &Secret,
    enc: &[u8; 32],
    recipient: &[u8; 32],
    info: &[u8],
) -> (Zeroizing<[u8; 16]>, Zeroizing<[u8; 12]>) {
    let mut kem_context = [0; 64];
    kem_context[..32].copy_from_slice(enc);
    kem_context[32..].copy_from_slice(recipient);
    let eae = extract(&[], KEM, b"eae_prk", &dh[..]);
    let shared: Secret = expand(&eae, KEM, b"shared_secret", &kem_context);
    key_schedule(SUITE, &shared, info)
}

/// Draw the RFC 9180 GenerateKeyPair seed once (Suite 1).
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
    let seed = entropy.key()?;
    let result = (|| {
        let prk = extract(&[], KEM, b"dkp_prk", &seed[..]);
        let secret: Secret = expand(&prk, KEM, b"sk", &[]);
        let encapsulation = wrap_public(&secret);
        let dh = x25519_agree(&secret, recipient).map_err(|_| Error::Seal)?;
        let (key, nonce) = schedule(&dh, &encapsulation, recipient, info);
        let mut tag = [0; 16];
        if !gcm(true, &key, &nonce, aad, buffer, &mut tag) {
            return Err(Error::Seal);
        }
        Ok(WrapSeal { encapsulation, tag })
    })();
    if result.is_err() {
        buffer.zeroize();
    }
    result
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
    let result = (|| {
        let recipient = wrap_public(recipient_secret);
        let dh =
            x25519_agree(recipient_secret, encapsulation).map_err(|_| Error::Authentication)?;
        let (key, nonce) = schedule(&dh, encapsulation, &recipient, info);
        let mut saved = *tag;
        if !gcm(false, &key, &nonce, aad, buffer, &mut saved) {
            return Err(Error::Authentication);
        }
        Ok(())
    })();
    if result.is_err() {
        buffer.zeroize();
    }
    result
}

/// Deterministic Suite 2 HPKE Base seal (`X-Wing 0x647a` / `HKDF-SHA256` /
/// `AES-256-GCM`) for known-answer tests and randomized `seal_wrap_v2`.
pub(crate) fn seal_wrap_v2_derand(
    eseed: &[u8; ENCAPS_SEED_LEN],
    recipient: &[u8; PK_LEN],
    info: &[u8],
    aad: &[u8],
    buffer: &mut [u8],
    scratch: &mut [u8],
) -> Result<WrapSealV2, Error> {
    let result = (|| {
        let (encapsulation, shared) = xwing::encaps_derand(recipient, eseed, scratch)?;
        let (key, nonce) = key_schedule::<32>(SUITE_V2, &shared, info);
        let mut tag = [0; 16];
        if !gcm256(true, &key, &nonce, aad, buffer, &mut tag) {
            return Err(Error::Seal);
        }
        Ok(WrapSealV2 { encapsulation, tag })
    })();
    if result.is_err() {
        buffer.zeroize();
    }
    result
}

/// Suite 2 HPKE Base seal (`X-Wing 0x647a` / `HKDF-SHA256` / `AES-256-GCM`).
pub fn seal_wrap_v2(
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    recipient: &[u8; PK_LEN],
    info: &[u8],
    aad: &[u8],
    buffer: &mut [u8],
    scratch: &mut [u8],
) -> Result<WrapSealV2, Error> {
    if !crate::canonical_xwing_pk(recipient) {
        buffer.zeroize();
        return Err(Error::Key);
    }
    let mut eseed = Zeroizing::new([0u8; ENCAPS_SEED_LEN]);
    if let Err(err) = entropy.fill(&mut *eseed) {
        buffer.zeroize();
        return Err(err);
    }
    seal_wrap_v2_derand(&eseed, recipient, info, aad, buffer, scratch)
}

/// Suite 2 HPKE Base open (`X-Wing 0x647a` / `HKDF-SHA256` / `AES-256-GCM`).
pub fn open_wrap_v2(
    recipient_seed: &[u8; SEED_LEN],
    encapsulation: &[u8; CT_LEN],
    info: &[u8],
    aad: &[u8],
    tag: &[u8; 16],
    buffer: &mut [u8],
    scratch: &mut [u8],
) -> Result<(), Error> {
    let result = (|| {
        let shared =
            xwing::decaps(recipient_seed, encapsulation, scratch).map_err(|err| match err {
                Error::Bounds => Error::Bounds,
                _ => Error::Authentication,
            })?;
        let (key, nonce) = key_schedule::<32>(SUITE_V2, &shared, info);
        let mut saved = *tag;
        if !gcm256(false, &key, &nonce, aad, buffer, &mut saved) {
            return Err(Error::Authentication);
        }
        Ok(())
    })();
    if result.is_err() {
        buffer.zeroize();
    }
    result
}

pub(super) fn gcm(
    sealing: bool,
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &mut [u8; 16],
) -> bool {
    use aes::cipher::consts::U12;
    use aes_gcm::{AesGcm, aead::AeadInOut};

    #[cfg(not(target_os = "none"))]
    let cipher = {
        use aes_gcm::aead::KeyInit;
        AesGcm::<aes::Aes128, U12>::new(key.into())
    };
    #[cfg(target_os = "none")]
    let failed = core::cell::Cell::new(false);
    #[cfg(target_os = "none")]
    let cipher = AesGcm::<_, U12>::from(super::sdk::Aes128 {
        key,
        failed: &failed,
    });

    // The SDK AES block engine is constant-time. The SDK's full GCM routine
    // uses secret-indexed GHASH tables on C3, so use the pinned RustCrypto GCM
    // mode over that engine. Its GHASH shares the already-linked POLYVAL.
    let success = if sealing {
        match cipher.encrypt_inout_detached(nonce.into(), aad, buffer.into()) {
            Ok(result) => {
                tag.copy_from_slice(result.as_slice());
                true
            }
            Err(_) => false,
        }
    } else {
        cipher
            .decrypt_inout_detached(nonce.into(), aad, buffer.into(), (&*tag).into())
            .is_ok()
    };
    #[cfg(target_os = "none")]
    let success = success && !failed.get();
    if !success {
        buffer.zeroize();
        if sealing {
            tag.zeroize();
        }
    }
    success
}

pub(super) fn gcm256(
    sealing: bool,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &mut [u8; 16],
) -> bool {
    use aes::cipher::consts::U12;
    use aes_gcm::{
        AesGcm,
        aead::{AeadInOut, KeyInit},
    };

    #[cfg(all(target_os = "none", feature = "sdk-crypto"))]
    let (ok, hw_failed) = super::sdk::with_aes256_latch(|| {
        let cipher = AesGcm::<super::sdk::Aes256, U12>::new(key.into());
        if sealing {
            match cipher.encrypt_inout_detached(nonce.into(), aad, buffer.into()) {
                Ok(result) => {
                    tag.copy_from_slice(result.as_slice());
                    true
                }
                Err(_) => false,
            }
        } else {
            cipher
                .decrypt_inout_detached(nonce.into(), aad, buffer.into(), (&*tag).into())
                .is_ok()
        }
    });
    #[cfg(all(target_os = "none", feature = "sdk-crypto"))]
    let success = ok && !hw_failed;

    #[cfg(not(all(target_os = "none", feature = "sdk-crypto")))]
    let success = {
        let cipher = AesGcm::<aes::Aes256, U12>::new(key.into());
        if sealing {
            match cipher.encrypt_inout_detached(nonce.into(), aad, buffer.into()) {
                Ok(result) => {
                    tag.copy_from_slice(result.as_slice());
                    true
                }
                Err(_) => false,
            }
        } else {
            cipher
                .decrypt_inout_detached(nonce.into(), aad, buffer.into(), (&*tag).into())
                .is_ok()
        }
    };

    if !success {
        buffer.zeroize();
        if sealing {
            tag.zeroize();
        }
    }
    success
}
