//! RFC 9180 base mode, X25519/HKDF-SHA256/AES-128-GCM, sequence zero.
//! HPKE labels and the KEM context are shared by the host and SDK backends.
use zeroize::{Zeroize, Zeroizing};

#[cfg(not(target_os = "none"))]
use super::x25519_host;
use super::{Error, NetworkEntropy, TryCryptoRng, X25519_BASE, hmac_parts, x25519_live};
use crate::canonical_x25519;

const PREFIX: &[u8] = b"HPKE-v1";
const KEM: &[u8] = b"KEM\x00\x20";
const SUITE: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x01";
const BASE_MODE: &[u8] = &[0];

pub struct WrapSeal {
    pub encapsulation: [u8; 32],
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
    // Each output in this suite fits in one HKDF-Expand block.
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
    let psk_id = extract(&[], SUITE, b"psk_id_hash", &[]);
    let info = extract(&[], SUITE, b"info_hash", info);
    let mut context = [0; 65];
    context[..1].copy_from_slice(BASE_MODE);
    context[1..33].copy_from_slice(&psk_id[..]);
    context[33..].copy_from_slice(&info[..]);
    let secret = extract(&shared[..], SUITE, b"secret", &[]);
    (
        expand(&secret, SUITE, b"key", &context),
        expand(&secret, SUITE, b"base_nonce", &context),
    )
}

/// Draw the RFC 9180 GenerateKeyPair seed once. Blinding draws in the SDK
/// port cannot affect the derived key, encapsulation or ciphertext.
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
        let encapsulation = *x25519_live(&secret, &X25519_BASE, entropy)?;
        let dh = x25519_live(&secret, recipient, entropy).map_err(|error| match error {
            Error::Key => Error::Seal,
            error => error,
        })?;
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
    #[cfg(target_os = "none")] entropy: &mut NetworkEntropy<impl TryCryptoRng>,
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
    #[cfg(target_os = "none")]
    let mut multiply = |peer: &[u8; 32]| x25519_live(recipient_secret, peer, entropy);
    #[cfg(not(target_os = "none"))]
    let multiply = |peer| x25519_host(recipient_secret, peer);
    let result = (|| {
        let recipient = multiply(&X25519_BASE)?;
        let dh = multiply(encapsulation).map_err(|error| match error {
            Error::Key => Error::Authentication,
            error => error,
        })?;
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
