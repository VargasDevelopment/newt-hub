use crate::wire::Unavailable;
use p256::{
    PublicKey,
    ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier},
};
#[cfg(feature = "client-crypto")]
use {
    crate::ecdsa::{Blinding, Nonces, P256Port},
    p256::{
        FieldBytes, NonZeroScalar, ProjectivePoint, Scalar,
        elliptic_curve::{
            Group,
            ops::{Invert, Reduce},
            point::AffineCoordinates,
        },
    },
    zeroize::Zeroizing,
};

/// A `wire::P256PointCheck`, which the host can always run.
pub fn p256_point(encoded: &[u8; 65]) -> Result<bool, Unavailable> {
    Ok(encoded[0] == 4 && PublicKey::from_sec1_bytes(encoded).is_ok())
}

pub fn p256_prehash(public: &[u8; 65], digest: &[u8; 32], signature: &[u8; 64]) -> bool {
    if public[0] != 4 {
        return false;
    }
    let Ok(key) = VerifyingKey::from_sec1_bytes(public) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    signature.normalize_s() == signature && key.verify_prehash(digest, &signature).is_ok()
}

/// The host's port, over the `p256` crate.
#[cfg(feature = "client-crypto")]
pub struct HostPort;

#[cfg(feature = "client-crypto")]
impl P256Port for HostPort {
    fn point(encoded: &[u8; 65]) -> Result<bool, Unavailable> {
        p256_point(encoded)
    }

    fn verify(
        public: &[u8; 65],
        digest: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<bool, Unavailable> {
        Ok(p256_prehash(public, digest, signature))
    }

    fn sign(
        secret: &[u8; 32],
        digest: &[u8; 32],
        nonces: &mut Nonces,
        blinding: &mut Blinding<'_>,
        signature: &mut [u8; 64],
    ) -> Result<(), Unavailable> {
        let secret = NonZeroScalar::try_from(&secret[..]).map_err(|_| Unavailable)?;
        let mut blind = Zeroizing::new([0; 32]);
        blinding.fill(&mut *blind).map_err(|_| Unavailable)?;
        let blind = NonZeroScalar::try_from(&blind[..]).map_err(|_| Unavailable)?;
        loop {
            let mut candidate = Zeroizing::new([0; 32]);
            nonces.draw(&mut candidate);
            let Ok(nonce) = NonZeroScalar::try_from(&candidate[..]) else {
                continue;
            };
            let point = ProjectivePoint::mul_by_generator(&nonce).to_affine();
            let r = Scalar::reduce(&point.x());
            let z = Scalar::reduce(&FieldBytes::from(*digest));
            // The blind cancels; only blinded values are inverted or summed.
            let s = *(nonce * blind).invert() * (*blind * z + *blind * r * secret.as_ref());
            if let Ok(raw) = Signature::from_scalars(r, s) {
                signature.copy_from_slice(&raw.to_bytes());
                return Ok(());
            }
        }
    }

    /// Host tools and tests hold no reader's keys.
    fn scrub() {}
}
