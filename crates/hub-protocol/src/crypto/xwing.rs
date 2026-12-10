//! X-Wing (`0x647a`, `draft-connolly-cfrg-xwing-kem`): hybrid ML-KEM-768 + X25519
//! KEM with SHAKE256 seed expansion and SHA3-256 combiner.
//!
//! Under `all(target_os = "none", feature = "sdk-crypto")`, ML-KEM-768 and
//! FIPS-202 route through Salamander's formally verified `mlkem-native v2.1.0`
//! C ABI over caller-lent scratch (`>= 17,951 B` raw / `17,920 B` aligned).
//! On host and non-`sdk-crypto` builds, they use pinned pure-Rust `ml-kem` and
//! `sha3`. Constant-time X25519 always runs via `x25519-dalek`.

use zeroize::{Zeroize, Zeroizing};

use super::{Error, FileHash, NetworkEntropy, TryCryptoRng, wrap_public, x25519_agree};
use crate::{canonical_mlkem768_ek, canonical_x25519, is_low_order_x25519};

pub const SEED_LEN: usize = 32;
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const PK_LEN: usize = MLKEM768_EK_LEN + 32;
pub const CT_LEN: usize = MLKEM768_CT_LEN + 32;
pub const SS_LEN: usize = 32;
pub const ENCAPS_SEED_LEN: usize = 64;
/// Minimum 32-byte-aligned scratch for seed-expanded ML-KEM-768 decapsulation.
pub const SCRATCH_MIN_ALIGNED: usize = 17_920;
/// Minimum raw (arbitrarily aligned) scratch for seed-expanded decapsulation.
pub const SCRATCH_MIN_RAW: usize = 17_951;

const XWING_LABEL: [u8; 6] = *b"\\.//^\\";
const WRAP_PK_HASH_DOMAIN: &[u8] = b"newt-hub-wrap-pk-v2";

/// Domain-separated 32-byte digest of a Suite 2 (`1,216 B`) X-Wing wrap public
/// key: `SHA-256("newt-hub-wrap-pk-v2" || wrap_pk)`.
pub fn wrap_pk_hash_v2(wrap_pk: &[u8; PK_LEN]) -> [u8; 32] {
    let mut hash = FileHash::default();
    hash.update(WRAP_PK_HASH_DOMAIN);
    hash.update(wrap_pk);
    hash.finish()
}

fn shake256_expand_seed(seed: &[u8; SEED_LEN]) -> Result<Zeroizing<[u8; 96]>, Error> {
    let mut expanded = Zeroizing::new([0u8; 96]);
    #[cfg(all(target_os = "none", feature = "sdk-crypto"))]
    {
        super::sdk::shake256(seed, &mut *expanded)?;
    }
    #[cfg(not(all(target_os = "none", feature = "sdk-crypto")))]
    {
        use shake::digest::{ExtendableOutput, Update, XofReader};
        let mut xof = shake::Shake256::default();
        xof.update(seed);
        let mut reader = xof.finalize_xof();
        reader.read(&mut *expanded);
    }
    Ok(expanded)
}

fn combiner(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
) -> Result<Zeroizing<[u8; SS_LEN]>, Error> {
    let mut input = Zeroizing::new([0u8; 32 + 32 + 32 + 32 + 6]);
    input[0..32].copy_from_slice(ss_m);
    input[32..64].copy_from_slice(ss_x);
    input[64..96].copy_from_slice(ct_x);
    input[96..128].copy_from_slice(pk_x);
    input[128..134].copy_from_slice(&XWING_LABEL);
    let mut ss = Zeroizing::new([0u8; SS_LEN]);
    #[cfg(all(target_os = "none", feature = "sdk-crypto"))]
    {
        super::sdk::sha3_256(&*input, &mut *ss)?;
    }
    #[cfg(not(all(target_os = "none", feature = "sdk-crypto")))]
    {
        use sha3::digest::Digest;
        let mut hasher = sha3::Sha3_256::new();
        hasher.update(input.as_slice());
        hasher.finalize_into((&mut *ss).into());
    }
    Ok(ss)
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
fn mlkem_ek_from_seed(
    seed: &[u8; 64],
    ek: &mut [u8; MLKEM768_EK_LEN],
    scratch: &mut [u8],
) -> Result<(), Error> {
    super::sdk::mlkem768_ek_from_seed(seed, ek, scratch)
}

#[cfg(not(all(target_os = "none", feature = "sdk-crypto")))]
fn mlkem_ek_from_seed(
    seed: &[u8; 64],
    ek: &mut [u8; MLKEM768_EK_LEN],
    _scratch: &mut [u8],
) -> Result<(), Error> {
    use ml_kem::{DecapsulationKey, KeyExport, MlKem768, Seed};
    let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*seed));
    ek.copy_from_slice(dk.encapsulation_key().to_bytes().as_slice());
    Ok(())
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
fn mlkem_check_pk(ek: &[u8; MLKEM768_EK_LEN], scratch: &mut [u8]) -> Result<(), Error> {
    if !canonical_mlkem768_ek(ek) {
        return Err(Error::Key);
    }
    super::sdk::mlkem768_check_pk(ek, scratch)
}

#[cfg(not(all(target_os = "none", feature = "sdk-crypto")))]
fn mlkem_check_pk(ek: &[u8; MLKEM768_EK_LEN], _scratch: &mut [u8]) -> Result<(), Error> {
    use ml_kem::{EncapsulationKey, Key, MlKem768};
    if !canonical_mlkem768_ek(ek) {
        return Err(Error::Key);
    }
    let key = Key::<EncapsulationKey<MlKem768>>::try_from(ek.as_slice()).map_err(|_| Error::Key)?;
    EncapsulationKey::<MlKem768>::new(&key).map_err(|_| Error::Key)?;
    Ok(())
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
fn mlkem_encaps_from_seed(
    ek: &[u8; MLKEM768_EK_LEN],
    coins: &[u8; 32],
    ct: &mut [u8; MLKEM768_CT_LEN],
    ss: &mut [u8; 32],
    scratch: &mut [u8],
) -> Result<(), Error> {
    if !canonical_mlkem768_ek(ek) {
        return Err(Error::Key);
    }
    super::sdk::mlkem768_encaps_from_seed(ek, coins, ct, ss, scratch)
}

#[cfg(not(all(target_os = "none", feature = "sdk-crypto")))]
fn mlkem_encaps_from_seed(
    ek: &[u8; MLKEM768_EK_LEN],
    coins: &[u8; 32],
    ct: &mut [u8; MLKEM768_CT_LEN],
    ss: &mut [u8; 32],
    _scratch: &mut [u8],
) -> Result<(), Error> {
    use ml_kem::{B32, EncapsulationKey, Key, MlKem768};
    if !canonical_mlkem768_ek(ek) {
        return Err(Error::Key);
    }
    let key = Key::<EncapsulationKey<MlKem768>>::try_from(ek.as_slice()).map_err(|_| Error::Key)?;
    let parsed = EncapsulationKey::<MlKem768>::new(&key).map_err(|_| Error::Key)?;
    let mut m = B32::from(*coins);
    let (out_ct, mut out_ss) = parsed.encapsulate_deterministic(&m);
    m.as_mut_slice().zeroize();
    ct.copy_from_slice(out_ct.as_slice());
    ss.copy_from_slice(out_ss.as_slice());
    out_ss.as_mut_slice().zeroize();
    Ok(())
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
fn mlkem_decaps_from_seed(
    ct: &[u8; MLKEM768_CT_LEN],
    seed: &[u8; 64],
    ss: &mut [u8; 32],
    scratch: &mut [u8],
) -> Result<(), Error> {
    super::sdk::mlkem768_decaps_from_seed(ct, seed, ss, scratch)
}

#[cfg(not(all(target_os = "none", feature = "sdk-crypto")))]
fn mlkem_decaps_from_seed(
    ct: &[u8; MLKEM768_CT_LEN],
    seed: &[u8; 64],
    ss: &mut [u8; 32],
    _scratch: &mut [u8],
) -> Result<(), Error> {
    use ml_kem::{Ciphertext, Decapsulate, DecapsulationKey, MlKem768, Seed};
    let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*seed));
    let ct_arr = Ciphertext::<MlKem768>::try_from(ct.as_slice()).map_err(|_| Error::Bounds)?;
    let mut out_ss = dk.decapsulate(&ct_arr);
    ss.copy_from_slice(out_ss.as_slice());
    out_ss.as_mut_slice().zeroize();
    Ok(())
}

/// Derive the 1,216-byte X-Wing encapsulation key (`ek_M || pk_X`) from a
/// 32-byte X-Wing seed.
pub fn public_key(seed: &[u8; SEED_LEN], scratch: &mut [u8]) -> Result<[u8; PK_LEN], Error> {
    let mut pk = [0u8; PK_LEN];
    public_key_into(seed, &mut pk, scratch)?;
    Ok(pk)
}

/// Derive the X-Wing encapsulation key directly into caller-owned storage.
/// The embedded SDK uses and wipes `scratch`. The Rust backend leaves it
/// unused. On failure the output is cleared.
pub fn public_key_into(
    seed: &[u8; SEED_LEN],
    pk: &mut [u8; PK_LEN],
    scratch: &mut [u8],
) -> Result<(), Error> {
    if let Err(err) = derive_public_key(seed, pk, scratch) {
        pk.zeroize();
        return Err(err);
    }
    Ok(())
}

fn derive_public_key(
    seed: &[u8; SEED_LEN],
    pk: &mut [u8; PK_LEN],
    scratch: &mut [u8],
) -> Result<(), Error> {
    let expanded = shake256_expand_seed(seed)?;
    let mlkem_seed = expanded.first_chunk::<64>().ok_or(Error::Bounds)?;
    let sk_x = expanded.last_chunk::<32>().ok_or(Error::Bounds)?;
    let (ek_out, pk_x_slot) = pk
        .split_first_chunk_mut::<MLKEM768_EK_LEN>()
        .ok_or(Error::Bounds)?;
    mlkem_ek_from_seed(mlkem_seed, ek_out, scratch)?;
    pk_x_slot.copy_from_slice(&wrap_public(sk_x));
    Ok(())
}

/// Validate an X-Wing encapsulation key (`ek_M` modulus check `< 3329` and
/// canonical non-low-order X25519 `pk_X`).
pub fn check_public_key(pk: &[u8; PK_LEN], scratch: &mut [u8]) -> Result<(), Error> {
    let ek_m: &[u8; MLKEM768_EK_LEN] = pk.first_chunk().ok_or(Error::Key)?;
    let pk_x: &[u8; 32] = pk.last_chunk().ok_or(Error::Key)?;
    if !canonical_x25519(pk_x) || is_low_order_x25519(pk_x) {
        return Err(Error::Key);
    }
    mlkem_check_pk(ek_m, scratch)
}

/// Deterministic X-Wing encapsulation from `pk` (`1,216 B`) and `eseed` (`64 B`
/// = `m (32 B) || ek_X (32 B)`). Rejects malformed `ek_M` and small-order /
/// non-canonical `pk_X` (fail closed).
pub fn encaps_derand(
    pk: &[u8; PK_LEN],
    eseed: &[u8; ENCAPS_SEED_LEN],
    scratch: &mut [u8],
) -> Result<([u8; CT_LEN], Zeroizing<[u8; SS_LEN]>), Error> {
    let ek_m: &[u8; MLKEM768_EK_LEN] = pk.first_chunk().ok_or(Error::Key)?;
    let pk_x: &[u8; 32] = pk.last_chunk().ok_or(Error::Key)?;
    if !canonical_x25519(pk_x) || is_low_order_x25519(pk_x) {
        return Err(Error::Key);
    }
    let m: &[u8; 32] = eseed.first_chunk().ok_or(Error::Bounds)?;
    let ek_x: &[u8; 32] = eseed.last_chunk().ok_or(Error::Bounds)?;
    let ss_x = x25519_agree(ek_x, pk_x)?;
    let ct_x = wrap_public(ek_x);

    let mut ct = [0u8; CT_LEN];
    let mut ss_m = Zeroizing::new([0u8; 32]);
    let (ct_m_slot, ct_x_slot) = ct.split_at_mut(MLKEM768_CT_LEN);
    let ct_m_out: &mut [u8; MLKEM768_CT_LEN] = ct_m_slot.try_into().map_err(|_| Error::Bounds)?;
    if let Err(err) = mlkem_encaps_from_seed(ek_m, m, ct_m_out, &mut ss_m, scratch) {
        ct.zeroize();
        return Err(err);
    }
    ct_x_slot.copy_from_slice(&ct_x);
    let ss = match combiner(&ss_m, &ss_x, &ct_x, pk_x) {
        Ok(ss) => ss,
        Err(err) => {
            ct.zeroize();
            return Err(err);
        }
    };
    Ok((ct, ss))
}

/// Randomized X-Wing encapsulation drawing 64 bytes from `entropy`.
pub fn encaps(
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    pk: &[u8; PK_LEN],
    scratch: &mut [u8],
) -> Result<([u8; CT_LEN], Zeroizing<[u8; SS_LEN]>), Error> {
    let ek_m: &[u8; MLKEM768_EK_LEN] = pk.first_chunk().ok_or(Error::Key)?;
    let pk_x: &[u8; 32] = pk.last_chunk().ok_or(Error::Key)?;
    if !canonical_mlkem768_ek(ek_m) || !canonical_x25519(pk_x) || is_low_order_x25519(pk_x) {
        return Err(Error::Key);
    }
    let mut eseed = Zeroizing::new([0u8; ENCAPS_SEED_LEN]);
    entropy.fill(&mut *eseed)?;
    encaps_derand(pk, &eseed, scratch)
}

/// X-Wing decapsulation from 32-byte `seed` and 1,120-byte `ct`. Rejects
/// non-canonical or small-order `ct_X` (fail closed), and propagates ML-KEM-768
/// implicit rejection cleanly through the combiner on corrupted `ct_M`.
pub fn decaps(
    seed: &[u8; SEED_LEN],
    ct: &[u8; CT_LEN],
    scratch: &mut [u8],
) -> Result<Zeroizing<[u8; SS_LEN]>, Error> {
    let ct_m: &[u8; MLKEM768_CT_LEN] = ct.first_chunk().ok_or(Error::Key)?;
    let ct_x: &[u8; 32] = ct.last_chunk().ok_or(Error::Key)?;
    if !canonical_x25519(ct_x) || is_low_order_x25519(ct_x) {
        return Err(Error::Key);
    }
    let expanded = shake256_expand_seed(seed)?;
    let mlkem_seed: &[u8; 64] = expanded[..64].try_into().map_err(|_| Error::Bounds)?;
    let sk_x: &[u8; 32] = expanded[64..96].try_into().map_err(|_| Error::Bounds)?;
    let ss_x = x25519_agree(sk_x, ct_x)?;
    let pk_x = wrap_public(sk_x);
    let mut ss_m = Zeroizing::new([0u8; 32]);
    mlkem_decaps_from_seed(ct_m, mlkem_seed, &mut ss_m, scratch)?;
    combiner(&ss_m, &ss_x, ct_x, &pk_x)
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
pub fn zeroize_scratch(buf: &mut [u8]) {
    super::sdk::pq_zeroize(buf);
}

#[cfg(not(all(target_os = "none", feature = "sdk-crypto")))]
pub fn zeroize_scratch(buf: &mut [u8]) {
    buf.zeroize();
}
