use p256::{
    PublicKey,
    ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier},
};

pub fn p256_point(encoded: &[u8; 65]) -> bool {
    encoded[0] == 4 && PublicKey::from_sec1_bytes(encoded).is_ok()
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
