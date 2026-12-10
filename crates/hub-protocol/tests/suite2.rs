#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

mod support;

use support::entropy;

use newt_hub_protocol::{
    Encoder, Error as CborError,
    backup::{Backup, ENTRY_LEN, RECOVERY_XWING_V2_INFO},
    canonical_mlkem768_ek, canonical_xwing_pk,
    crypto::{
        Error as CryptoError, hkdf_sha256, open_wrap_v2, seal_wrap_v2, sha256, wrap_pk_hash_v2,
        wrap_public, xwing,
    },
    device::{
        credentials::{CollectionKeys, DeviceCredentials, DeviceSecrets, Trust},
        pairing::{
            Endpoint, EnrollmentWrap, EpochKeys, Peer, Possession, PossessionKey, Role,
            ShareSecret, enrollment_matches_agile, join_start_agile, write_attestation,
            write_start_agile,
        },
    },
    ecdsa,
    roster::{
        Error as RosterError, MAX_ROTATION_WRAP_V2, P256, UpgradePlan, VerifiedRoster,
        encode_device, encode_genesis, encode_recovery, signed_successor,
    },
    verify::{HostPort, p256_point},
    wire::{
        Codec, Fault, Form, MAX_WRAP_V2, Suite, SupportedSuites, V1Bounds, XWING_CT_LEN,
        XWING_PK_LEN,
    },
};
use zeroize::Zeroizing;

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|byte| u8::from_str_radix(std::str::from_utf8(byte).unwrap(), 16).unwrap())
        .collect()
}

fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

fn p256_pub(secret: &[u8; 32]) -> [u8; 65] {
    use p256::{SecretKey, elliptic_curve::sec1::ToSec1Point};
    let sk = SecretKey::from_slice(secret).unwrap();
    sk.public_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

fn sign_hash(secret: &[u8; 32], digest: &[u8; 32]) -> [u8; 64] {
    let mut rng = stream_entropy(0x5a);
    ecdsa::sign::<HostPort>(secret, digest, &mut rng).unwrap()
}

struct StreamEntropy {
    seed: u8,
    counter: u64,
}

impl newt_hub_protocol::crypto::TryRng for StreamEntropy {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(32) {
            let mut input = [0u8; 9];
            input[0] = self.seed;
            input[1..].copy_from_slice(&self.counter.to_le_bytes());
            self.counter = self.counter.wrapping_add(1);
            let block = sha256(&input);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

impl newt_hub_protocol::crypto::TryCryptoRng for StreamEntropy {}

fn stream_entropy(seed: u8) -> newt_hub_protocol::crypto::NetworkEntropy<StreamEntropy> {
    newt_hub_protocol::crypto::NetworkEntropy::from_ready_source(StreamEntropy { seed, counter: 0 })
}

fn empty_manifest() -> Vec<u8> {
    let mut buf = [0u8; 8];
    let mut enc = Encoder::new(&mut buf);
    enc.array(2).unwrap();
    enc.uint(Form::RotationManifest as u64).unwrap();
    enc.array(0).unwrap();
    enc.finish().to_vec()
}

struct Identity {
    id: [u8; 16],
    signing_sk: [u8; 32],
    service_sk: [u8; 32],
    wrap_sk: [u8; 32],
    signing_pk: [u8; 65],
    service_pk: [u8; 65],
    wrap_pk_v1: [u8; 32],
    wrap_pk_v2: [u8; XWING_PK_LEN],
}

impl Identity {
    fn new(seed_byte: u8) -> Self {
        let mut id = [0u8; 16];
        id[0] = seed_byte;
        let signing_sk = sha256(&[seed_byte, 1]);
        let service_sk = sha256(&[seed_byte, 2]);
        let wrap_sk = sha256(&[seed_byte, 3]);
        let mut scratch = [0u8; xwing::SCRATCH_MIN_RAW];
        let wrap_pk_v2 = xwing::public_key(&wrap_sk, &mut scratch).unwrap();
        Self {
            id,
            signing_sk,
            service_sk,
            wrap_sk,
            signing_pk: p256_pub(&signing_sk),
            service_pk: p256_pub(&service_sk),
            wrap_pk_v1: wrap_public(&wrap_sk),
            wrap_pk_v2,
        }
    }

    fn descriptor(&self, suite: Suite, role: u8) -> Vec<u8> {
        let codec = Codec::new(&V1Bounds, p256_point);
        let mut buf = [0u8; 1500];
        let wrap_pk: &[u8] = match suite {
            Suite::V1 => &self.wrap_pk_v1,
            Suite::V2 => &self.wrap_pk_v2,
        };
        encode_device(
            &codec,
            &self.id,
            role,
            &self.signing_pk,
            &self.service_pk,
            wrap_pk,
            &mut buf,
        )
        .unwrap()
        .to_vec()
    }

    fn recovery_descriptor(&self, suite: Suite) -> Vec<u8> {
        let codec = Codec::new(&V1Bounds, p256_point);
        let mut buf = [0u8; 1500];
        let wrap_pk: &[u8] = match suite {
            Suite::V1 => &self.wrap_pk_v1,
            Suite::V2 => &self.wrap_pk_v2,
        };
        encode_recovery(
            &codec,
            &self.id,
            &self.signing_pk,
            &self.service_pk,
            wrap_pk,
            &mut buf,
        )
        .unwrap()
        .to_vec()
    }
}

fn make_genesis(authority: &Identity, suite: Suite, min_suite: Suite) -> Vec<u8> {
    let codec = Codec::new(&V1Bounds, p256_point);
    let dev = authority.descriptor(suite, 1);
    let mut buf = [0u8; 1600];
    encode_genesis(&codec, suite, min_suite, &dev, &mut buf)
        .unwrap()
        .to_vec()
}

/// Build a canonical `SignedSuccessor` + wraps for an arbitrary transition core
/// (used to test all transition kinds `1..=8` and negative controls).
struct TransitionSpec<'a> {
    signer_sk: &'a [u8; 32],
    suite: Suite,
    min_suite: Suite,
    parent: &'a VerifiedRoster,
    kind: u64,
    next_epoch: u64,
    devices: &'a [(&'a Identity, u8)],
    recovery: Option<&'a Identity>,
    manifest: Option<&'a [u8]>,
    issued_for: &'a [(&'a Identity, u8)],
    carried: &'a [([u8; 16], u64, [u8; 32])],
    wrap_suite_override: Option<Suite>,
}

fn build_transition(spec: TransitionSpec<'_>) -> (Vec<u8>, Vec<Vec<u8>>) {
    let TransitionSpec {
        signer_sk,
        suite,
        min_suite,
        parent,
        kind,
        next_epoch,
        devices,
        recovery,
        manifest,
        issued_for,
        carried,
        wrap_suite_override,
    } = spec;
    let at = parent.checkpoint();
    let version = at.version + 1;
    let mut core_buf = vec![0u8; 16_384];
    let core_len = {
        let mut enc = Encoder::new(&mut core_buf);
        enc.array(if suite == Suite::V1 { 10 } else { 11 }).unwrap();
        enc.uint(Form::Core as u64).unwrap();
        enc.uint(1).unwrap();
        enc.uint(suite.as_u64()).unwrap();
        enc.bytes(&at.collection).unwrap();
        enc.bytes(&at.head).unwrap();
        enc.uint(kind).unwrap();
        enc.uint(version).unwrap();
        enc.uint(next_epoch).unwrap();
        let mut sorted_devs = devices.to_vec();
        sorted_devs.sort_by_key(|(ident, _)| ident.id);
        enc.array(sorted_devs.len()).unwrap();
        for (ident, role) in sorted_devs {
            enc.raw(&ident.descriptor(suite, role)).unwrap();
        }
        match recovery {
            Some(rec) => enc.raw(&rec.recovery_descriptor(suite)).unwrap(),
            None => enc.null().unwrap(),
        }
        if suite != Suite::V1 {
            enc.uint(min_suite.as_u64()).unwrap();
        }
        enc.finish().len()
    };
    let core = &core_buf[..core_len];
    let core_hash = sha256(core);

    let wsuite = wrap_suite_override.unwrap_or(suite);
    let mut sorted_issued = issued_for.to_vec();
    sorted_issued.sort_by_key(|(ident, _)| ident.id);
    let mut wraps = Vec::new();
    let mut commitments: Vec<([u8; 16], u64, [u8; 32])> = carried.to_vec();
    let mut scratch = [0u8; xwing::SCRATCH_MIN_RAW];
    let mut rng = stream_entropy(0x77);

    for (ident, role) in sorted_issued {
        let mut wrap_buf = [0u8; MAX_WRAP_V2];
        let mut payload = Zeroizing::new([0u8; 86]);
        {
            let mut p = Encoder::new(&mut payload[..70]);
            p.array(3).unwrap();
            p.uint(Form::WrapPayload as u64).unwrap();
            p.bytes(&[0x11; 32]).unwrap();
            p.bytes(&[0x22 + (next_epoch as u8); 32]).unwrap();
        }
        let wrap_id = match suite {
            Suite::V1 => ident.wrap_pk_v1,
            Suite::V2 => wrap_pk_hash_v2(&ident.wrap_pk_v2),
        };
        let mut hdr_buf = [0u8; 160];
        let hdr_len = {
            let mut h = Encoder::new(&mut hdr_buf);
            h.array(9).unwrap();
            h.uint(Form::WrapHeader as u64).unwrap();
            h.bytes(&core_hash).unwrap();
            h.uint(version).unwrap();
            h.uint(next_epoch).unwrap();
            h.bytes(&at.collection).unwrap();
            h.uint(wsuite.as_u64()).unwrap();
            h.bytes(&ident.id).unwrap();
            h.uint(u64::from(role)).unwrap();
            h.bytes(&wrap_id).unwrap();
            h.finish().len()
        };
        let hdr = &hdr_buf[..hdr_len];
        let mut info = [0u8; 160];
        info[..hdr_len].copy_from_slice(hdr);
        info[1] = Form::WrapInfo as u8;
        let wrap_len = {
            let mut w = Encoder::new(&mut wrap_buf);
            w.array(4).unwrap();
            w.uint(Form::Wrap as u64).unwrap();
            w.raw(hdr).unwrap();
            match wsuite {
                Suite::V1 => {
                    let s = newt_hub_protocol::crypto::seal_wrap(
                        &mut rng,
                        &ident.wrap_pk_v1,
                        &info[..hdr_len],
                        hdr,
                        &mut payload[..70],
                    )
                    .unwrap();
                    payload[70..].copy_from_slice(&s.tag);
                    w.bytes(&s.encapsulation).unwrap();
                }
                Suite::V2 => {
                    let s = seal_wrap_v2(
                        &mut rng,
                        &ident.wrap_pk_v2,
                        &info[..hdr_len],
                        hdr,
                        &mut payload[..70],
                        &mut scratch,
                    )
                    .unwrap();
                    payload[70..].copy_from_slice(&s.tag);
                    w.bytes(&s.encapsulation).unwrap();
                }
            }
            w.bytes(&payload[..]).unwrap();
            w.finish().len()
        };
        let wrap_bytes = wrap_buf[..wrap_len].to_vec();
        commitments.push((ident.id, version, sha256(&wrap_bytes)));
        wraps.push(wrap_bytes);
    }
    commitments.sort_by_key(|(id, _, _)| *id);

    let mut body_buf = vec![0u8; 20_000];
    let body_len = {
        let mut b = Encoder::new(&mut body_buf);
        b.array(4).unwrap();
        b.uint(Form::SignedBody as u64).unwrap();
        b.raw(core).unwrap();
        b.array(commitments.len()).unwrap();
        for (id, ver, dig) in &commitments {
            b.array(3).unwrap();
            b.bytes(id).unwrap();
            b.uint(*ver).unwrap();
            b.bytes(dig).unwrap();
        }
        match manifest {
            Some(m) => b.raw(m).unwrap(),
            None => b.null().unwrap(),
        }
        b.finish().len()
    };
    let body = &body_buf[..body_len];
    let sig = sign_hash(signer_sk, &sha256(body));
    let mut succ_buf = vec![0u8; 20_200];
    let succ = signed_successor(body, &sig, &mut succ_buf)
        .unwrap()
        .to_vec();
    (succ, wraps)
}

#[test]
fn official_ietf_xwing_kats_and_negative_controls() {
    // Official IETF draft-connolly-cfrg-xwing-kem (0x647a) test vectors V0..V2.
    let vectors = [
        (
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
            "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
            "2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb",
            "17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33",
            "859edb06eff389b27dce59844570216223593d4ba32d9abac8cd049040ef6534",
            "e56f17576740ce2a32fc5145030145cfb97e63e0e41d354274a079d3e6fb2e15",
        ),
        (
            "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
            "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdefaee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
            "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
            "c42ba5f8430d7d2c83739338203819f090e8303ce9c8b02107c272bfa5376916",
            "1661ea86d608a1924ba30840cb0a65f13ae051e3aec9cf0f064efc0bc92f2154",
            "9f7ed34bcbb48fd4c562a576549f85b528c953926d96ea8a160b8843f1c89c62",
            "c91bdf6e0e03200693c9651e469aee6f91c98bea4127ae66312f4ae3ea155b67",
        ),
        (
            "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
            "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
            "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
            "6b080d6b84f095342092fa7a22423e58bd681397ad0ef00eac92bd254db4fa95",
            "d3ca5578500344b5896cffc4fd740c9311946b82951df155e6fd86a7966b43c6",
            "d31ae3cbc1c013747dfee80fb35b5299f555dcc2b787ea4f6f16ffdf66952461",
            "fa64de6b6e1c3c8e03db5971a445992227c825590688d203523f527161137334",
        ),
    ];

    let mut scratch = [0u8; xwing::SCRATCH_MIN_RAW];
    let mut v0_seed = [0u8; 32];
    let mut v0_pk = [0u8; XWING_PK_LEN];
    let mut v0_ct = [0u8; XWING_CT_LEN];
    let mut v0_eseed = [0u8; 64];
    let mut v0_ss = [0u8; 32];

    for (idx, (seed_h, eseed_h, ss_h, pk_sha_h, ct_sha_h, pkx_h, ctx_h)) in
        vectors.iter().enumerate()
    {
        let seed = hex_arr::<32>(seed_h);
        let eseed = hex_arr::<64>(eseed_h);
        let exp_ss = hex_arr::<32>(ss_h);
        let pk = xwing::public_key(&seed, &mut scratch).unwrap();
        let mut caller_pk = [0xa5; XWING_PK_LEN];
        xwing::public_key_into(&seed, &mut caller_pk, &mut scratch).unwrap();
        assert_eq!(caller_pk, pk, "V{idx} caller output");
        assert!(canonical_xwing_pk(&pk));
        assert!(xwing::check_public_key(&pk, &mut scratch).is_ok());
        assert_eq!(sha256(&pk), hex_arr::<32>(pk_sha_h), "V{idx} pk");
        assert_eq!(&pk[1184..], &hex_arr::<32>(pkx_h), "V{idx} pk_X");

        let (ct, ss) = xwing::encaps_derand(&pk, &eseed, &mut scratch).unwrap();
        assert_eq!(sha256(&ct), hex_arr::<32>(ct_sha_h), "V{idx} ct");
        assert_eq!(&ct[1088..], &hex_arr::<32>(ctx_h), "V{idx} ct_X");
        assert_eq!(*ss, exp_ss, "V{idx} encaps ss");

        let dec_ss = xwing::decaps(&seed, &ct, &mut scratch).unwrap();
        assert_eq!(*dec_ss, exp_ss, "V{idx} decaps ss");

        if idx == 0 {
            v0_seed = seed;
            v0_pk = pk;
            v0_ct = ct;
            v0_eseed = eseed;
            v0_ss = exp_ss;
        }
    }

    // Negative control 1: corrupted ct_M -> ML-KEM-768 implicit rejection
    // cleanly produces the exact independent mlkem-native combiner secret.
    let mut ct_bad_m = v0_ct;
    ct_bad_m[0] ^= 0x01;
    let rej_ss = xwing::decaps(&v0_seed, &ct_bad_m, &mut scratch).unwrap();
    assert_ne!(*rej_ss, v0_ss);
    assert_eq!(
        *rej_ss,
        hex_arr::<32>("0a403cbc6fe416a9d0582a3328819905fb512902a6a52ce32819cf80aaf2a9e8")
    );

    // Negative control 2: corrupted ct_X -> distinct secret (not v0_ss).
    let mut ct_bad_x = v0_ct;
    ct_bad_x[1088] ^= 0x01;
    let bad_x_ss = xwing::decaps(&v0_seed, &ct_bad_x, &mut scratch).unwrap();
    assert_ne!(*bad_x_ss, v0_ss);

    // Negative control 3: small-order / all-zero pk_X on Encaps & ct_X on Decaps (fail closed).
    let low_order_pts = [
        [0u8; 32],
        hex_arr::<32>("0100000000000000000000000000000000000000000000000000000000000000"),
        hex_arr::<32>("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        hex_arr::<32>("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        hex_arr::<32>("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    ];
    for pt in &low_order_pts {
        let mut bad_pk = v0_pk;
        bad_pk[1184..].copy_from_slice(pt);
        assert!(!canonical_xwing_pk(&bad_pk));
        assert_eq!(
            xwing::check_public_key(&bad_pk, &mut scratch),
            Err(CryptoError::Key)
        );
        assert_eq!(
            xwing::encaps_derand(&bad_pk, &v0_eseed, &mut scratch).err(),
            Some(CryptoError::Key)
        );

        let mut bad_ct = v0_ct;
        bad_ct[1088..].copy_from_slice(pt);
        assert_eq!(
            xwing::decaps(&v0_seed, &bad_ct, &mut scratch).err(),
            Some(CryptoError::Key)
        );
    }

    // Negative control 4: malformed ek_M (12-bit coefficient == 3329 and 4095) rejected.
    for bad_coeff in [3329u16, 4095u16] {
        let mut bad_pk = v0_pk;
        bad_pk[0] = (bad_coeff & 0xff) as u8;
        bad_pk[1] = (bad_pk[1] & 0xf0) | ((bad_coeff >> 8) as u8 & 0x0f);
        assert!(!canonical_xwing_pk(&bad_pk));
        assert_eq!(
            xwing::check_public_key(&bad_pk, &mut scratch),
            Err(CryptoError::Key)
        );
        assert_eq!(
            xwing::encaps_derand(&bad_pk, &v0_eseed, &mut scratch).err(),
            Some(CryptoError::Key)
        );
    }
    // Boundary: 3328 is valid (< 3329).
    let mut max_valid_ek = [0u8; 1184];
    max_valid_ek[0] = (3328u16 & 0xff) as u8;
    max_valid_ek[1] = (3328u16 >> 8) as u8;
    assert!(canonical_mlkem768_ek(&max_valid_ek));
}

#[test]
fn official_nist_acvp_fips203_mlkem768_kats() {
    use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768, Seed};

    // NIST ACVP FIPS 203 ML-KEM-768 KeyGen tcId 26 and tcId 27.
    for (d_h, z_h, ek_sha_h) in [
        (
            "662F991D44C84D2580DD89393968EC2DDD33B905195C3596EC5293CD714F78CB",
            "C843F5583D31B7593C28859DA3A127764D124352B6A7CC5B87D74FFC22894E05",
            "1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165",
        ),
        (
            "114F6E375C8201CC037E3CE2D216CF42F6A7735C4658375FE5AC3C697D487073",
            "2C8BF6441A8488118B48FE0C8EC4BD4CD0D10F69642D41089488BBE5948D1402",
            "eed5e021198e42d9377bdea151e5058aa6bde31175434d011405f915e6d2015e",
        ),
    ] {
        let mut seed_bytes = [0u8; 64];
        seed_bytes[..32].copy_from_slice(&hex_arr::<32>(d_h));
        seed_bytes[32..].copy_from_slice(&hex_arr::<32>(z_h));
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(seed_bytes));
        let ek_bytes: [u8; 1184] = dk
            .encapsulation_key()
            .to_bytes()
            .as_slice()
            .try_into()
            .unwrap();
        assert!(canonical_mlkem768_ek(&ek_bytes));
        assert_eq!(sha256(&ek_bytes), hex_arr::<32>(ek_sha_h));

        // Round-trip encaps/decaps + implicit rejection check.
        let ek = EncapsulationKey::<MlKem768>::new(&dk.encapsulation_key().to_bytes()).unwrap();
        let m = ml_kem::B32::from(hex_arr::<32>(
            "E6FDBF2BFA64BEEAC0FC8B546BDF79004A222E0AA372258F1F403246603258DE",
        ));
        let (ct, ss) = ek.encapsulate_deterministic(&m);
        assert_eq!(dk.decapsulate(&ct), ss);
        let mut bad_ct = ct;
        bad_ct[0] ^= 1;
        assert_ne!(dk.decapsulate(&bad_ct), ss);
    }
}

#[test]
fn suite2_hpke_base_kat_and_key_substitution_controls() {
    let seed = hex_arr::<32>("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    let eseed = hex_arr::<64>(
        "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
    );
    let mut scratch = [0u8; xwing::SCRATCH_MIN_RAW];
    let pk = xwing::public_key(&seed, &mut scratch).unwrap();
    let info = b"newt-hub-suite2-hpke-kat";
    let aad = b"newt-hub-suite2-aad";
    let plain = *b"Beauty is truth, truth beauty";

    let mut buf = plain;
    let sealed =
        seal_wrap_v2(&mut entropy(&eseed), &pk, info, aad, &mut buf, &mut scratch).unwrap();
    assert_eq!(
        buf,
        hex_arr::<29>("ef7e34ba99a668190079d22f1223bb718b09b2f27f315777bd97f3438e")
    );
    assert_eq!(
        sealed.tag,
        hex_arr::<16>("9ddb261f17fc2363664caefdd27a2289")
    );

    // Valid open recovers exact plaintext.
    let mut opened = buf;
    open_wrap_v2(
        &seed,
        &sealed.encapsulation,
        info,
        aad,
        &sealed.tag,
        &mut opened,
        &mut scratch,
    )
    .unwrap();
    assert_eq!(opened, plain);

    // Negative controls: wrong info, wrong AAD, wrong tag, wrong seed, corrupted ct_M -> fail closed & wipe!
    let mut bad = buf;
    assert_eq!(
        open_wrap_v2(
            &seed,
            &sealed.encapsulation,
            b"wrong-info",
            aad,
            &sealed.tag,
            &mut bad,
            &mut scratch,
        ),
        Err(CryptoError::Authentication)
    );
    assert_eq!(bad, [0; 29]);

    let mut bad = buf;
    assert_eq!(
        open_wrap_v2(
            &seed,
            &sealed.encapsulation,
            info,
            b"wrong-aad",
            &sealed.tag,
            &mut bad,
            &mut scratch,
        ),
        Err(CryptoError::Authentication)
    );
    assert_eq!(bad, [0; 29]);

    let mut wrong_seed = seed;
    wrong_seed[0] ^= 1;
    let mut bad = buf;
    assert_eq!(
        open_wrap_v2(
            &wrong_seed,
            &sealed.encapsulation,
            info,
            aad,
            &sealed.tag,
            &mut bad,
            &mut scratch,
        ),
        Err(CryptoError::Authentication)
    );
    assert_eq!(bad, [0; 29]);

    let mut bad_ct = sealed.encapsulation;
    bad_ct[0] ^= 1;
    let mut bad = buf;
    assert_eq!(
        open_wrap_v2(
            &seed,
            &bad_ct,
            info,
            aad,
            &sealed.tag,
            &mut bad,
            &mut scratch,
        ),
        Err(CryptoError::Authentication)
    );
    assert_eq!(bad, [0; 29]);
}

#[test]
fn paper_recovery_backup_suite2_derivation_preserves_110_char_code() {
    let secret = [0x42u8; 32];
    let anchor = [0x99u8; 16];
    let backup = Backup::new(&secret, &anchor);
    let encoded = backup.encode();
    assert_eq!(encoded.len(), 110);
    assert_eq!(ENTRY_LEN, 110);

    let seed = backup.xwing_wrap_seed().unwrap();
    let mut expected_seed = [0u8; 32];
    hkdf_sha256(None, &secret, RECOVERY_XWING_V2_INFO, &mut expected_seed).unwrap();
    assert_eq!(*seed, expected_seed);

    let mut scratch = [0u8; xwing::SCRATCH_MIN_RAW];
    let pk1 = backup.xwing_wrap_public(&mut scratch).unwrap();
    let decoded = Backup::decode(&*encoded).unwrap();
    let pk2 = decoded.xwing_wrap_public(&mut scratch).unwrap();
    assert_eq!(pk1, pk2);
    assert!(canonical_xwing_pk(&pk1));
}

#[test]
fn wire_suite_agility_rejects_unknown_suites_and_mismatches() {
    let codec = Codec::new(&V1Bounds, p256_point);
    let codec_v1 = Codec::with_max_suite(&V1Bounds, p256_point, Suite::V1);
    let auth = Identity::new(1);

    // Unknown suites 0 and 3 rejected.
    assert_eq!(Suite::from_u64(0), Err(CborError::Schema));
    assert_eq!(Suite::from_u64(3), Err(CborError::Schema));

    // Suite 2 Genesis valid under default codec, rejected under V1-only codec.
    let g2 = make_genesis(&auth, Suite::V2, Suite::V2);
    assert!(codec.validate(Form::Genesis, &g2).is_ok());
    assert_eq!(
        codec_v1.validate(Form::Genesis, &g2),
        Err(Fault::Form(CborError::Schema))
    );

    // Genesis with unknown suite 0 or 3, or bad min_suite 0 or 3, or wrong arity -> rejected.
    let mut bad_g = g2.clone();
    bad_g[3] = 3; // suite = 3
    assert!(codec.validate(Form::Genesis, &bad_g).is_err());
    let mut bad_g = g2.clone();
    bad_g[3] = 0; // suite = 0
    assert!(codec.validate(Form::Genesis, &bad_g).is_err());
    let mut bad_g = g2.clone();
    *bad_g.last_mut().unwrap() = 3; // min_suite = 3
    assert!(codec.validate(Form::Genesis, &bad_g).is_err());
    let mut bad_g = g2.clone();
    *bad_g.last_mut().unwrap() = 0; // min_suite = 0
    assert!(codec.validate(Form::Genesis, &bad_g).is_err());

    // Suite 2 Genesis missing trailing min_suite (4 items) -> rejected.
    let mut short_g2 = [0u8; 1600];
    let short_len = {
        let mut enc = Encoder::new(&mut short_g2);
        enc.array(4).unwrap();
        enc.uint(Form::Genesis as u64).unwrap();
        enc.uint(1).unwrap();
        enc.uint(2).unwrap();
        enc.raw(&auth.descriptor(Suite::V2, 1)).unwrap();
        enc.finish().len()
    };
    assert!(
        codec
            .validate(Form::Genesis, &short_g2[..short_len])
            .is_err()
    );

    // Suite 1 Genesis with extra trailing min_suite (5 items) -> rejected.
    let mut long_g1 = [0u8; 512];
    let long_len = {
        let mut enc = Encoder::new(&mut long_g1);
        enc.array(5).unwrap();
        enc.uint(Form::Genesis as u64).unwrap();
        enc.uint(1).unwrap();
        enc.uint(1).unwrap();
        enc.raw(&auth.descriptor(Suite::V1, 1)).unwrap();
        enc.uint(1).unwrap();
        enc.finish().len()
    };
    assert!(codec.validate(Form::Genesis, &long_g1[..long_len]).is_err());

    // Worst-case Suite 2 Wrap size with max u64 counters fits exact 1,354 B bound.
    let mut hdr_buf = [0u8; 160];
    let hdr_len = {
        let mut h = Encoder::new(&mut hdr_buf);
        h.array(9).unwrap();
        h.uint(Form::WrapHeader as u64).unwrap();
        h.bytes(&[0xaa; 32]).unwrap();
        h.uint(u64::MAX).unwrap();
        h.uint(u64::MAX).unwrap();
        h.bytes(&[0xbb; 32]).unwrap();
        h.uint(2).unwrap();
        h.bytes(&auth.id).unwrap();
        h.uint(1).unwrap();
        h.bytes(&wrap_pk_hash_v2(&auth.wrap_pk_v2)).unwrap();
        h.finish().len()
    };
    let mut scratch = [0u8; xwing::SCRATCH_MIN_RAW];
    let mut payload = [0u8; 86];
    let seal = seal_wrap_v2(
        &mut stream_entropy(0x33),
        &auth.wrap_pk_v2,
        &hdr_buf[..hdr_len],
        &hdr_buf[..hdr_len],
        &mut payload[..70],
        &mut scratch,
    )
    .unwrap();
    payload[70..].copy_from_slice(&seal.tag);
    let mut wrap_buf = [0u8; 1500];
    let wrap_len = {
        let mut w = Encoder::new(&mut wrap_buf);
        w.array(4).unwrap();
        w.uint(Form::Wrap as u64).unwrap();
        w.raw(&hdr_buf[..hdr_len]).unwrap();
        w.bytes(&seal.encapsulation).unwrap();
        w.bytes(&payload).unwrap();
        w.finish().len()
    };
    assert_eq!(wrap_len, MAX_WRAP_V2);
    assert_eq!(wrap_len, 1354);
    assert!(codec.validate(Form::Wrap, &wrap_buf[..wrap_len]).is_ok());

    // Mismatched wrap: Suite 2 WrapHeader with 32-byte Suite 1 enc -> rejected.
    let mut bad_wrap = [0u8; 400];
    let bad_len = {
        let mut w = Encoder::new(&mut bad_wrap);
        w.array(4).unwrap();
        w.uint(Form::Wrap as u64).unwrap();
        w.raw(&hdr_buf[..hdr_len]).unwrap();
        w.bytes(&auth.wrap_pk_v1).unwrap();
        w.bytes(&payload).unwrap();
        w.finish().len()
    };
    assert!(codec.validate(Form::Wrap, &bad_wrap[..bad_len]).is_err());
}

#[test]
fn verified_roster_stays_compact_and_extracts_keys_from_parent_cbor() {
    assert!(core::mem::size_of::<VerifiedRoster>() <= 2560);

    let auth = Identity::new(10);
    let joiner = Identity::new(20);
    let genesis = make_genesis(&auth, Suite::V2, Suite::V2);
    let collection = sha256(&genesis);
    let mut roster = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).unwrap();
    assert_eq!(roster.suite(), Suite::V2);
    assert_eq!(roster.min_suite(), Suite::V2);

    // Extract from Genesis.
    assert_eq!(
        roster.extract_wrap_key(&genesis, &auth.id).unwrap(),
        &auth.wrap_pk_v2
    );
    // Tampered parent CBOR fails closed.
    let mut tampered = genesis.clone();
    let idx = tampered.len() - 5;
    tampered[idx] ^= 1;
    assert_eq!(
        roster.extract_wrap_key(&tampered, &auth.id),
        Err(RosterError::Parent)
    );

    // Add joiner using zero-alloc parent CBOR extraction.
    let joiner_desc = joiner.descriptor(Suite::V2, 2);
    let mut body = vec![0u8; 4096];
    let mut wrap = [0u8; MAX_WRAP_V2];
    let mut scratch = [0u8; xwing::SCRATCH_MIN_RAW];
    let added = roster
        .add_device_with_parent(
            &genesis,
            &joiner_desc,
            &mut stream_entropy(0x44),
            (&[0x11; 32], &[0x22; 32]),
            &mut scratch,
            (&mut body, &mut wrap),
        )
        .unwrap();
    let mut succ_buf = vec![0u8; 4200];
    let sig = sign_hash(&auth.signing_sk, &sha256(added.body));
    let succ = signed_successor(added.body, &sig, &mut succ_buf)
        .unwrap()
        .to_vec();
    let wrap_bytes = added.wrap.to_vec();
    let body_bytes = added.body.to_vec();

    roster.advance_in_place(&succ).unwrap();
    roster.verify_issued([wrap_bytes.as_slice()]).unwrap();

    // Extract from both SignedSuccessor and SignedBody.
    assert_eq!(
        roster.extract_wrap_key(&succ, &joiner.id).unwrap(),
        &joiner.wrap_pk_v2
    );
    assert_eq!(
        roster.extract_wrap_key(&body_bytes, &auth.id).unwrap(),
        &auth.wrap_pk_v2
    );
    // Stale parent CBOR (genesis) rejected against v1 roster!
    assert_eq!(
        roster.extract_wrap_key(&genesis, &auth.id),
        Err(RosterError::Parent)
    );

    // Joiner opens its Suite 2 wrap; Suite 1 `open` fails closed!
    let verified_wrap = EnrollmentWrap::verify(&roster, &roster, &joiner.id, &wrap_bytes).unwrap();
    assert_eq!(verified_wrap.suite().unwrap(), Suite::V2);
    assert!(verified_wrap.open(&joiner.wrap_sk).is_err());

    let verified_wrap = EnrollmentWrap::verify(&roster, &roster, &joiner.id, &wrap_bytes).unwrap();
    let keys = verified_wrap
        .open_with_scratch(&joiner.wrap_sk, &mut scratch)
        .unwrap();
    assert_eq!(*keys.id, [0x11; 32]);
    assert_eq!(*keys.content, [0x22; 32]);

    // Key-substitution control 1: wrong recipient seed rejected!
    let verified_wrap = EnrollmentWrap::verify(&roster, &roster, &joiner.id, &wrap_bytes).unwrap();
    assert!(
        verified_wrap
            .open_with_scratch(&auth.wrap_sk, &mut scratch)
            .is_err()
    );

    // Key-substitution control 2: rogue issuer lists `other`'s wrap_pk in
    // `joiner`'s descriptor (so WrapHeader commits to `wrap_pk_hash_v2(other)`)
    // while sealing the HPKE ciphertext to `joiner.wrap_pk_v2`. Only the
    // opener's explicit `actual_pk_hash == header_pk_hash` check catches this!
    let other = Identity::new(93);
    let mut rogue_joiner = Identity::new(92);
    rogue_joiner.id = joiner.id;
    rogue_joiner.wrap_pk_v2 = other.wrap_pk_v2;
    let rogue_genesis = make_genesis(&auth, Suite::V2, Suite::V2);
    let rogue_collection = sha256(&rogue_genesis);
    let rogue_r0 = VerifiedRoster::genesis(P256::HOST, &rogue_collection, &rogue_genesis).unwrap();
    let rogue_desc = rogue_joiner.descriptor(Suite::V2, 2);
    let mut core_buf = vec![0u8; 4096];
    let rogue_core = rogue_r0
        .add_core_with_parent(&rogue_genesis, &rogue_desc, &mut core_buf)
        .unwrap()
        .to_vec();
    let rogue_core_hash = sha256(&rogue_core);
    let mut hdr_buf = [0u8; 160];
    let hdr_len = {
        let mut h = Encoder::new(&mut hdr_buf);
        h.array(9).unwrap();
        h.uint(Form::WrapHeader as u64).unwrap();
        h.bytes(&rogue_core_hash).unwrap();
        h.uint(1).unwrap();
        h.uint(0).unwrap();
        h.bytes(&rogue_collection).unwrap();
        h.uint(2).unwrap();
        h.bytes(&joiner.id).unwrap();
        h.uint(2).unwrap();
        h.bytes(&wrap_pk_hash_v2(&other.wrap_pk_v2)).unwrap();
        h.finish().len()
    };
    let hdr = &hdr_buf[..hdr_len];
    let mut info = [0u8; 160];
    info[..hdr_len].copy_from_slice(hdr);
    info[1] = Form::WrapInfo as u8;
    let mut payload = Zeroizing::new([0u8; 86]);
    {
        let mut p = Encoder::new(&mut payload[..70]);
        p.array(3).unwrap();
        p.uint(Form::WrapPayload as u64).unwrap();
        p.bytes(&[0x11; 32]).unwrap();
        p.bytes(&[0x22; 32]).unwrap();
    }
    let sealed = seal_wrap_v2(
        &mut stream_entropy(0x99),
        &joiner.wrap_pk_v2,
        &info[..hdr_len],
        hdr,
        &mut payload[..70],
        &mut scratch,
    )
    .unwrap();
    payload[70..].copy_from_slice(&sealed.tag);
    let mut rogue_wrap_buf = [0u8; MAX_WRAP_V2];
    let rogue_wrap = {
        let mut w = Encoder::new(&mut rogue_wrap_buf);
        w.array(4).unwrap();
        w.uint(Form::Wrap as u64).unwrap();
        w.raw(hdr).unwrap();
        w.bytes(&sealed.encapsulation).unwrap();
        w.bytes(&payload[..]).unwrap();
        w.finish().to_vec()
    };
    let mut rogue_body_buf = vec![0u8; 4200];
    let rogue_body = {
        let mut b = Encoder::new(&mut rogue_body_buf);
        b.array(4).unwrap();
        b.uint(Form::SignedBody as u64).unwrap();
        b.raw(&rogue_core).unwrap();
        b.array(1).unwrap();
        b.array(3).unwrap();
        b.bytes(&joiner.id).unwrap();
        b.uint(1).unwrap();
        b.bytes(&sha256(&rogue_wrap)).unwrap();
        b.null().unwrap();
        b.finish().to_vec()
    };
    let mut rogue_succ_buf = vec![0u8; 4400];
    let rogue_sig = sign_hash(&auth.signing_sk, &sha256(&rogue_body));
    let rogue_succ = signed_successor(&rogue_body, &rogue_sig, &mut rogue_succ_buf)
        .unwrap()
        .to_vec();
    let rogue_r1 = rogue_r0.advance(&rogue_succ).unwrap();
    let verified_rogue =
        EnrollmentWrap::verify(&rogue_r1, &rogue_r1, &joiner.id, &rogue_wrap).unwrap();
    assert!(
        verified_rogue
            .open_with_scratch(&joiner.wrap_sk, &mut scratch)
            .is_err()
    );
}

#[test]
fn suite2_lifecycle_and_monotonic_min_suite_across_all_kinds_1_to_8() {
    let auth = Identity::new(1);
    let dev2 = (2u8..=20)
        .map(Identity::new)
        .find(|id| newt_hub_protocol::canonical_x25519(&wrap_pk_hash_v2(&id.wrap_pk_v2)))
        .unwrap();
    let dev3 = Identity::new(30);
    let rec1 = Identity::new(40);
    let rec2 = Identity::new(50);
    let new_auth = Identity::new(60);
    let manifest = empty_manifest();

    // Start Suite 2, min_suite = 2.
    let genesis = make_genesis(&auth, Suite::V2, Suite::V2);
    let collection = sha256(&genesis);
    let r0 = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).unwrap();

    // Kind 1: Add dev2.
    let (s1, w1) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r0,
        kind: 1,
        next_epoch: 0,
        devices: &[(&auth, 1), (&dev2, 2)],
        recovery: None,
        manifest: None,
        issued_for: &[(&dev2, 2)],
        carried: &[],
        wrap_suite_override: None,
    });
    let r1 = r0.advance(&s1).unwrap();
    r1.verify_issued(w1.iter().map(Vec::as_slice)).unwrap();
    let c_dev2 = (dev2.id, 1, sha256(&w1[0]));

    // Negative control: kind 1 downgrade min_suite 2 -> 1 rejected!
    let (bad_k1, _) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V1,
        parent: &r0,
        kind: 1,
        next_epoch: 0,
        devices: &[(&auth, 1), (&dev2, 2)],
        recovery: None,
        manifest: None,
        issued_for: &[(&dev2, 2)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(r0.advance(&bad_k1).err(), Some(RosterError::Transition));

    // Negative control: kind 1 silent wrap-key swap of retained member rejected!
    let mut auth_swapped = Identity::new(1);
    auth_swapped.wrap_pk_v2 = Identity::new(99).wrap_pk_v2;
    let (bad_swap, _) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r0,
        kind: 1,
        next_epoch: 0,
        devices: &[(&auth_swapped, 1), (&dev2, 2)],
        recovery: None,
        manifest: None,
        issued_for: &[(&auth_swapped, 1), (&dev2, 2)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(r0.advance(&bad_swap).err(), Some(RosterError::Transition));

    // Negative control: wrap.suite (1) < core.min_suite (2) rejected by verify_wrap!
    let (s1_bad_wrap, w1_bad_wrap) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r0,
        kind: 1,
        next_epoch: 0,
        devices: &[(&auth, 1), (&dev2, 2)],
        recovery: None,
        manifest: None,
        issued_for: &[(&dev2, 2)],
        carried: &[],
        wrap_suite_override: Some(Suite::V1),
    });
    let r1_bad_wrap = r0.advance(&s1_bad_wrap).unwrap();
    assert_eq!(
        r1_bad_wrap.verify_issued(w1_bad_wrap.iter().map(Vec::as_slice)),
        Err(RosterError::Wrap)
    );

    // Kind 4: Provision recovery rec1.
    let (s2, w2) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r1,
        kind: 4,
        next_epoch: 0,
        devices: &[(&auth, 1), (&dev2, 2)],
        recovery: Some(&rec1),
        manifest: None,
        issued_for: &[(&rec1, 3)],
        carried: &[c_dev2],
        wrap_suite_override: None,
    });
    let r2 = r1.advance(&s2).unwrap();
    r2.verify_issued(w2.iter().map(Vec::as_slice)).unwrap();
    let c_rec1 = (rec1.id, 2, sha256(&w2[0]));

    // Kind 3: Transfer authority auth -> dev2 (and negative control for min_suite 2 -> 1).
    let (bad_k3, _) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V1,
        parent: &r2,
        kind: 3,
        next_epoch: 0,
        devices: &[(&auth, 2), (&dev2, 1)],
        recovery: Some(&rec1),
        manifest: None,
        issued_for: &[(&auth, 2), (&dev2, 1)],
        carried: &[c_rec1],
        wrap_suite_override: None,
    });
    assert_eq!(r2.advance(&bad_k3).err(), Some(RosterError::Transition));

    let (s3, w3) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r2,
        kind: 3,
        next_epoch: 0,
        devices: &[(&auth, 2), (&dev2, 1)],
        recovery: Some(&rec1),
        manifest: None,
        issued_for: &[(&auth, 2), (&dev2, 1)],
        carried: &[c_rec1],
        wrap_suite_override: None,
    });
    let r3 = r2.advance(&s3).unwrap();
    r3.verify_issued(w3.iter().map(Vec::as_slice)).unwrap();

    // Kind 5: Replace recovery rec1 -> rec2 (epoch 0 -> 1).
    let (bad_k5, _) = build_transition(TransitionSpec {
        signer_sk: &dev2.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V1,
        parent: &r3,
        kind: 5,
        next_epoch: 1,
        devices: &[(&auth, 2), (&dev2, 1)],
        recovery: Some(&rec2),
        manifest: Some(&manifest),
        issued_for: &[(&auth, 2), (&dev2, 1), (&rec2, 3)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(r3.advance(&bad_k5).err(), Some(RosterError::Transition));

    let (s4, w4) = build_transition(TransitionSpec {
        signer_sk: &dev2.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r3,
        kind: 5,
        next_epoch: 1,
        devices: &[(&auth, 2), (&dev2, 1)],
        recovery: Some(&rec2),
        manifest: Some(&manifest),
        issued_for: &[(&auth, 2), (&dev2, 1), (&rec2, 3)],
        carried: &[],
        wrap_suite_override: None,
    });
    let r4 = r3.advance(&s4).unwrap();
    r4.verify_issued(w4.iter().map(Vec::as_slice)).unwrap();

    // Kind 6: Turn off recovery (epoch 1 -> 2), with negative control.
    let (bad_k6, _) = build_transition(TransitionSpec {
        signer_sk: &dev2.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V1,
        parent: &r4,
        kind: 6,
        next_epoch: 2,
        devices: &[(&auth, 2), (&dev2, 1)],
        recovery: None,
        manifest: Some(&manifest),
        issued_for: &[(&auth, 2), (&dev2, 1)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(r4.advance(&bad_k6).err(), Some(RosterError::Transition));

    // Kind 2: Remove ordinary device `auth` using `remove_device_with_parent` (epoch 1 -> 2).
    let mut cap_work = vec![0u8; 8192];
    let (_cap_core_hash, cap_rows) = r4
        .removal_capacity_with_parent(&s4, &auth.id, 16_384, &mut cap_work)
        .unwrap();
    assert!(cap_rows > 0);
    let mut rm_body = vec![0u8; 8192];
    let mut rm_wraps = [[0u8; MAX_ROTATION_WRAP_V2]; 3];
    let mut scratch = [0u8; xwing::SCRATCH_MIN_RAW];
    let removed = r4
        .remove_device_with_parent(
            &s4,
            (&auth.id, &manifest),
            &mut stream_entropy(0x55),
            (&[0x11; 32], &[0x33; 32]),
            &mut scratch,
            (&mut rm_body, &mut rm_wraps),
        )
        .unwrap();
    let mut s5_buf = vec![0u8; 8400];
    let sig5 = sign_hash(&dev2.signing_sk, &sha256(removed.body));
    let s5 = signed_successor(removed.body, &sig5, &mut s5_buf)
        .unwrap()
        .to_vec();
    let r5 = r4.advance(&s5).unwrap();
    r5.verify_issued(removed.issued()).unwrap();

    // Negative control: kind 2 downgrade min_suite 2 -> 1 rejected!
    let (bad_k2, _) = build_transition(TransitionSpec {
        signer_sk: &dev2.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V1,
        parent: &r4,
        kind: 2,
        next_epoch: 2,
        devices: &[(&dev2, 1)],
        recovery: Some(&rec2),
        manifest: Some(&manifest),
        issued_for: &[(&dev2, 1), (&rec2, 3)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(r4.advance(&bad_k2).err(), Some(RosterError::Transition));

    // Kind 7 (Recovery Takeover): EXPLICIT downgrade resistance test!
    // (a) Attempting kind = 7 downgrade to min_suite = 1 MUST FAIL!
    let (bad_k7_min, _) = build_transition(TransitionSpec {
        signer_sk: &rec2.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V1,
        parent: &r5,
        kind: 7,
        next_epoch: 3,
        devices: &[(&new_auth, 1)],
        recovery: Some(&rec2),
        manifest: Some(&manifest),
        issued_for: &[(&new_auth, 1), (&rec2, 3)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(r5.advance(&bad_k7_min).err(), Some(RosterError::Transition));

    // (b) Attempting kind = 7 downgrade to Suite 1 MUST FAIL!
    let (bad_k7_s1, _) = build_transition(TransitionSpec {
        signer_sk: &rec2.signing_sk,
        suite: Suite::V1,
        min_suite: Suite::V1,
        parent: &r5,
        kind: 7,
        next_epoch: 3,
        devices: &[(&new_auth, 1)],
        recovery: Some(&rec2),
        manifest: Some(&manifest),
        issued_for: &[(&new_auth, 1), (&rec2, 3)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(r5.advance(&bad_k7_s1).err(), Some(RosterError::Transition));

    // (c) Legitimate Suite 2 kind = 7 Recovery Takeover SUCCEEDS and keeps min_suite = 2!
    let (s6, w6) = build_transition(TransitionSpec {
        signer_sk: &rec2.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r5,
        kind: 7,
        next_epoch: 3,
        devices: &[(&new_auth, 1)],
        recovery: Some(&rec2),
        manifest: Some(&manifest),
        issued_for: &[(&new_auth, 1), (&rec2, 3)],
        carried: &[],
        wrap_suite_override: None,
    });
    let r6 = r5.advance(&s6).unwrap();
    r6.verify_issued(w6.iter().map(Vec::as_slice)).unwrap();
    assert_eq!(r6.suite(), Suite::V2);
    assert_eq!(r6.min_suite(), Suite::V2);

    // Silence unused dev3 warning by verifying a Suite 2 kind 1 add after recovery.
    let (s7, w7) = build_transition(TransitionSpec {
        signer_sk: &new_auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r6,
        kind: 1,
        next_epoch: 3,
        devices: &[(&new_auth, 1), (&dev3, 2)],
        recovery: Some(&rec2),
        manifest: None,
        issued_for: &[(&dev3, 2)],
        carried: &[
            (rec2.id, 6, sha256(&w6[0])),
            (new_auth.id, 6, sha256(&w6[1])),
        ],
        wrap_suite_override: None,
    });
    let r7 = r6.advance(&s7).unwrap();
    r7.verify_issued(w7.iter().map(Vec::as_slice)).unwrap();
}

#[test]
fn kind_8_suite_upgrade_rotation_from_v1_to_v2_and_negative_controls() {
    let auth = Identity::new(11);
    let member = Identity::new(22);
    let mut rec = Identity::new(33);
    // Derive Recovery's Suite 2 key from the unchanged 110-char paper code!
    let backup = Backup::new(&[0xab; 32], &[0xcd; 16]);
    let paper = backup.encode();
    let reentered = Backup::decode(&*paper).unwrap();
    let mut scratch = [0u8; xwing::SCRATCH_MIN_RAW];
    let rec_seed_v2 = reentered.xwing_wrap_seed().unwrap();
    rec.wrap_pk_v2 = reentered.xwing_wrap_public(&mut scratch).unwrap();

    // 1. Start a classical Suite 1 collection with 2 devices + Recovery Backup.
    let g1 = make_genesis(&auth, Suite::V1, Suite::V1);
    let collection = sha256(&g1);
    let r0 = VerifiedRoster::genesis(P256::HOST, &collection, &g1).unwrap();
    assert_eq!(r0.suite(), Suite::V1);
    assert_eq!(r0.min_suite(), Suite::V1);

    let (s1, w1) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V1,
        min_suite: Suite::V1,
        parent: &r0,
        kind: 1,
        next_epoch: 0,
        devices: &[(&auth, 1), (&member, 2)],
        recovery: None,
        manifest: None,
        issued_for: &[(&member, 2)],
        carried: &[],
        wrap_suite_override: None,
    });
    let r1 = r0.advance(&s1).unwrap();
    let c_member = (member.id, 1, sha256(&w1[0]));
    let (s2, _w2) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V1,
        min_suite: Suite::V1,
        parent: &r1,
        kind: 4,
        next_epoch: 0,
        devices: &[(&auth, 1), (&member, 2)],
        recovery: Some(&rec),
        manifest: None,
        issued_for: &[(&rec, 3)],
        carried: &[c_member],
        wrap_suite_override: None,
    });
    let r2 = r1.advance(&s2).unwrap();

    // 2. Atomically upgrade Suite 1 -> Suite 2 + ratchet min_suite = 2 via kind = 8!
    let manifest = empty_manifest();
    let plan = UpgradePlan {
        new_suite: Suite::V2,
        new_min_suite: Suite::V2,
        devices: &[
            (&auth.id, &auth.wrap_pk_v2),
            (&member.id, &member.wrap_pk_v2),
        ],
        recovery: Some(&rec.wrap_pk_v2),
    };
    let mut body_buf = vec![0u8; 8192];
    let mut wraps_buf = [[0u8; MAX_ROTATION_WRAP_V2]; 3];
    let id_key = [0x11; 32];
    let new_content_key = [0x99; 32];
    let upgraded = r2
        .upgrade_suite(
            &plan,
            &manifest,
            &mut stream_entropy(0x66),
            (&id_key, &new_content_key),
            &mut scratch,
            (&mut body_buf, &mut wraps_buf),
        )
        .unwrap();
    let mut s3_buf = vec![0u8; 8400];
    let sig3 = sign_hash(&auth.signing_sk, &sha256(upgraded.body));
    let s3 = signed_successor(upgraded.body, &sig3, &mut s3_buf)
        .unwrap()
        .to_vec();
    let r3 = r2.advance(&s3).unwrap();
    assert_eq!(r3.suite(), Suite::V2);
    assert_eq!(r3.min_suite(), Suite::V2);
    assert_eq!(r3.checkpoint().epoch, 1);
    r3.verify_issued(upgraded.issued()).unwrap();

    // All 3 recipients (auth, member, and paper-code Recovery) open their Suite 2 wraps!
    let issued_wraps: Vec<Vec<u8>> = upgraded.issued().map(|w| w.to_vec()).collect();
    for ((recipient_id, recipient_seed), wrap) in [
        (&auth.id, &auth.wrap_sk),
        (&member.id, &member.wrap_sk),
        (&rec.id, &*rec_seed_v2),
    ]
    .into_iter()
    .zip(&issued_wraps)
    {
        let opened = EnrollmentWrap::verify(&r3, &r3, recipient_id, wrap)
            .unwrap()
            .open_with_scratch(recipient_seed, &mut scratch)
            .unwrap();
        assert_eq!(*opened.id, id_key);
        assert_eq!(*opened.content, new_content_key);
    }

    // Also verify EpochKeys::verify_with_scratch on surviving member!
    let mut creds = DeviceCredentials::new(
        "https://hub.example.com",
        Trust::Ca,
        member.id,
        [0x77; 16],
        DeviceSecrets {
            signing: Zeroizing::new(member.signing_sk),
            service: Zeroizing::new(member.service_sk),
            wrap: Zeroizing::new(member.wrap_sk),
        },
        r2.checkpoint(),
    )
    .unwrap();
    creds.keys = Some(CollectionKeys {
        id: Zeroizing::new(id_key),
        content: Zeroizing::new([0x22; 32]),
    });
    let epoch_keys =
        EpochKeys::verify_with_scratch(&r3, &creds, &issued_wraps[1], &mut scratch).unwrap();
    assert_eq!(epoch_keys.checkpoint(), r3.checkpoint());

    // Negative controls on kind = 8:
    // (a) Cannot silently drop a device on kind = 8.
    let (bad_drop, _) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r2,
        kind: 8,
        next_epoch: 1,
        devices: &[(&auth, 1)],
        recovery: Some(&rec),
        manifest: Some(&manifest),
        issued_for: &[(&auth, 1), (&rec, 3)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(r2.advance(&bad_drop).err(), Some(RosterError::Transition));

    // (b) Cannot silently swap signing key on kind = 8.
    let mut bad_member = Identity::new(22);
    bad_member.signing_pk = Identity::new(88).signing_pk;
    let (bad_sign_swap, _) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r2,
        kind: 8,
        next_epoch: 1,
        devices: &[(&auth, 1), (&bad_member, 2)],
        recovery: Some(&rec),
        manifest: Some(&manifest),
        issued_for: &[(&auth, 1), (&bad_member, 2), (&rec, 3)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(
        r2.advance(&bad_sign_swap).err(),
        Some(RosterError::Transition)
    );

    // (c) Cannot silently drop Recovery on kind = 8.
    let (bad_rec_drop, _) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r2,
        kind: 8,
        next_epoch: 1,
        devices: &[(&auth, 1), (&member, 2)],
        recovery: None,
        manifest: Some(&manifest),
        issued_for: &[(&auth, 1), (&member, 2)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(
        r2.advance(&bad_rec_drop).err(),
        Some(RosterError::Transition)
    );

    // (d) Cannot omit manifest or keep same epoch on kind = 8.
    let (bad_no_manifest, _) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r2,
        kind: 8,
        next_epoch: 1,
        devices: &[(&auth, 1), (&member, 2)],
        recovery: Some(&rec),
        manifest: None,
        issued_for: &[(&auth, 1), (&member, 2), (&rec, 3)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(
        r2.advance(&bad_no_manifest).err(),
        Some(RosterError::Manifest)
    );

    let (bad_same_epoch, _) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r2,
        kind: 8,
        next_epoch: 0,
        devices: &[(&auth, 1), (&member, 2)],
        recovery: Some(&rec),
        manifest: Some(&manifest),
        issued_for: &[(&auth, 1), (&member, 2), (&rec, 3)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(
        r2.advance(&bad_same_epoch).err(),
        Some(RosterError::Counter)
    );

    // (e) After kind = 8 ratcheted min_suite = 2, cannot downgrade min_suite back to 1!
    let (bad_downgrade, _) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V1,
        parent: &r3,
        kind: 8,
        next_epoch: 2,
        devices: &[(&auth, 1), (&member, 2)],
        recovery: Some(&rec),
        manifest: Some(&manifest),
        issued_for: &[(&auth, 1), (&member, 2), (&rec, 3)],
        carried: &[],
        wrap_suite_override: None,
    });
    assert_eq!(
        r3.advance(&bad_downgrade).err(),
        Some(RosterError::Transition)
    );

    // (f) Silent wrap-key swap on non-upgrade transition (kind = 3) MUST fail!
    let mut swapped_member = Identity::new(22);
    swapped_member.wrap_pk_v2 = Identity::new(89).wrap_pk_v2;
    let (bad_wrap_swap, _) = build_transition(TransitionSpec {
        signer_sk: &auth.signing_sk,
        suite: Suite::V2,
        min_suite: Suite::V2,
        parent: &r3,
        kind: 3,
        next_epoch: 1,
        devices: &[(&auth, 2), (&swapped_member, 1)],
        recovery: Some(&rec),
        manifest: None,
        issued_for: &[(&auth, 2), (&swapped_member, 1)],
        carried: &[(rec.id, 3, sha256(&issued_wraps[2]))],
        wrap_suite_override: None,
    });
    assert_eq!(
        r3.advance(&bad_wrap_swap).err(),
        Some(RosterError::Transition)
    );
}

#[test]
fn agile_pair_start_and_joiner_bootstrap_downgrade_resistance() {
    let codec = Codec::new(&V1Bounds, p256_point);
    let auth = Identity::new(41);
    let joiner = Identity::new(42);
    let genesis = make_genesis(&auth, Suite::V2, Suite::V2);
    let collection = sha256(&genesis);
    let r0 = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).unwrap();

    let mut trust_buf = [0u8; 64];
    let trust = {
        let mut e = Encoder::new(&mut trust_buf);
        e.array(2).unwrap();
        e.uint(Form::CaTrust as u64).unwrap();
        e.text("hub.example.com").unwrap();
        e.finish()
    };
    let endpoint = Endpoint {
        origin: "https://hub.example.com",
        trust,
    };
    let desc_a = auth.descriptor(Suite::V2, 1);
    let desc_b = joiner.descriptor(Suite::V2, 2);
    let chal_a = [0xa1; 32];
    let chal_b = [0xb2; 32];
    let peer_a = Peer {
        challenge: &chal_a,
        descriptor: &desc_a,
    };
    let peer_b = Peer {
        challenge: &chal_b,
        descriptor: &desc_b,
    };

    // 1. Both peers support [1, 2] -> selected_suite = Suite::V2 committed in PairStart!
    let mut start_buf = [0u8; 4096];
    let start = write_start_agile(
        &codec,
        peer_a,
        peer_b,
        &endpoint,
        &r0.checkpoint(),
        (SupportedSuites::V1_AND_V2, SupportedSuites::V1_AND_V2),
        &mut start_buf,
    )
    .unwrap();
    let joined = join_start_agile(
        &codec,
        start,
        peer_a,
        peer_b,
        &endpoint,
        SupportedSuites::V1_AND_V2,
    )
    .unwrap();
    assert_eq!(joined.selected_suite, Suite::V2);
    assert_eq!(joined.peer_supported, SupportedSuites::V1_AND_V2);

    // 2. Full commitment, SAS, confirmations, and EnrollmentAttestation cover agile PairStart!
    let mut scratch = [0u8; xwing::SCRATCH_MIN_RAW];
    let share_a = ShareSecret::generate(&mut entropy(&[0x12; 32])).unwrap();
    let share_b = ShareSecret::generate(&mut entropy(&[0x34; 32])).unwrap();
    let (comm_b, commit_digest) = share_b.commit(start, &mut scratch).unwrap();
    let (comm_a, pub_a) = share_a.answer(start, commit_digest);
    let mut t_b = [0u8; 4500];
    let (cmp_b, transcript_b, pub_b) = comm_b.compare(&codec, start, &pub_a, &mut t_b).unwrap();
    let mut t_a = [0u8; 4500];
    let (cmp_a, transcript_a, _) = comm_a.compare(&codec, start, &pub_b, &mut t_a).unwrap();
    assert_eq!(transcript_a, transcript_b);
    assert_eq!(cmp_a.digits(), cmp_b.digits());

    let mac_a = cmp_a
        .confirm(Role::Inviter, transcript_a, &mut scratch)
        .unwrap();
    let mac_b = cmp_b
        .confirm(Role::Joiner, transcript_b, &mut scratch)
        .unwrap();
    assert!(
        cmp_b
            .matches(Role::Inviter, transcript_b, &mac_a, &mut scratch)
            .unwrap()
    );
    assert!(
        cmp_a
            .matches(Role::Joiner, transcript_a, &mac_b, &mut scratch)
            .unwrap()
    );
    let poss_a = Possession {
        signing: sign_hash(
            &auth.signing_sk,
            &PossessionKey::Signing
                .prehash(Role::Inviter, transcript_a, &mut scratch)
                .unwrap(),
        ),
        service: sign_hash(
            &auth.service_sk,
            &PossessionKey::Service
                .prehash(Role::Inviter, transcript_a, &mut scratch)
                .unwrap(),
        ),
    };
    let poss_b = Possession {
        signing: sign_hash(
            &joiner.signing_sk,
            &PossessionKey::Signing
                .prehash(Role::Joiner, transcript_b, &mut scratch)
                .unwrap(),
        ),
        service: sign_hash(
            &joiner.service_sk,
            &PossessionKey::Service
                .prehash(Role::Joiner, transcript_b, &mut scratch)
                .unwrap(),
        ),
    };
    let mut att_buf = [0u8; 5000];
    let _att = write_attestation(
        &codec,
        transcript_a,
        [&mac_a, &mac_b],
        [&poss_a, &poss_b],
        &mut att_buf,
    )
    .unwrap();

    // 3. Negative control A: MITM forces selected_suite = 1 when both support [1, 2] -> REJECTED!
    let desc_a_v1 = auth.descriptor(Suite::V1, 1);
    let desc_b_v1 = joiner.descriptor(Suite::V1, 2);
    let mut forced_downgrade = [0u8; 1024];
    let forced_len = {
        let mut out = Encoder::new(&mut forced_downgrade);
        out.array(17).unwrap();
        out.uint(Form::PairStart as u64).unwrap();
        out.uint(1).unwrap();
        out.uint(1).unwrap(); // DOWNGRADE: should be 2!
        out.bytes(&chal_a).unwrap();
        out.bytes(&chal_b).unwrap();
        out.uint(1).unwrap();
        out.uint(2).unwrap();
        out.text(endpoint.origin).unwrap();
        out.raw(endpoint.trust).unwrap();
        out.bytes(&collection).unwrap();
        out.bytes(&collection).unwrap();
        out.uint(0).unwrap();
        out.uint(0).unwrap();
        out.raw(&desc_a_v1).unwrap();
        out.raw(&desc_b_v1).unwrap();
        SupportedSuites::V1_AND_V2.encode(&mut out).unwrap();
        SupportedSuites::V1_AND_V2.encode(&mut out).unwrap();
        out.finish().len()
    };
    assert!(
        codec
            .validate(Form::PairStart, &forced_downgrade[..forced_len])
            .is_err()
    );

    // 4. Negative control B: MITM strips supported_suites from PairStart (15-element legacy) -> REJECTED by join_start_agile!
    let g1 = make_genesis(&auth, Suite::V1, Suite::V1);
    let c1 = sha256(&g1);
    let r0_v1 = VerifiedRoster::genesis(P256::HOST, &c1, &g1).unwrap();
    let peer_a_v1 = Peer {
        challenge: &chal_a,
        descriptor: &desc_a_v1,
    };
    let peer_b_v1 = Peer {
        challenge: &chal_b,
        descriptor: &desc_b_v1,
    };
    let mut legacy_buf = [0u8; 1024];
    let legacy_start = newt_hub_protocol::device::pairing::write_start(
        &codec,
        peer_a_v1,
        peer_b_v1,
        &endpoint,
        &r0_v1.checkpoint(),
        &mut legacy_buf,
    )
    .unwrap();
    assert!(
        join_start_agile(
            &codec,
            legacy_start,
            peer_a_v1,
            peer_b_v1,
            &endpoint,
            SupportedSuites::V1_AND_V2,
        )
        .is_err()
    );

    // 5. Negative control C: MITM edits supported_b from [1, 2] -> [1] -> REJECTED by join_start_agile!
    let mut stripped_b = [0u8; 1024];
    let stripped_start = write_start_agile(
        &codec,
        peer_a_v1,
        peer_b_v1,
        &endpoint,
        &r0_v1.checkpoint(),
        (SupportedSuites::V1_AND_V2, SupportedSuites::V1_ONLY),
        &mut stripped_b,
    )
    .unwrap();
    assert!(
        join_start_agile(
            &codec,
            stripped_start,
            peer_a_v1,
            peer_b_v1,
            &endpoint,
            SupportedSuites::V1_AND_V2,
        )
        .is_err()
    );

    // 6. Negative control D: Joiner bootstrap verifies fetched_roster.min_suite >= PairStart.selected_suite!
    // Build a legitimate Suite 2 enrollment AND a downgraded Suite 2 (min_suite=1) enrollment.
    let mut add_body = vec![0u8; 4096];
    let mut add_wrap = [0u8; MAX_WRAP_V2];
    let added = r0
        .add_device_with_parent(
            &genesis,
            &desc_b,
            &mut stream_entropy(0x88),
            (&[0x11; 32], &[0x22; 32]),
            &mut scratch,
            (&mut add_body, &mut add_wrap),
        )
        .unwrap();
    let mut succ_buf = vec![0u8; 4200];
    let sig = sign_hash(&auth.signing_sk, &sha256(added.body));
    let succ = signed_successor(added.body, &sig, &mut succ_buf).unwrap();
    let enrolled = r0.advance(succ).unwrap();

    // Matching min_suite = 2 >= selected_suite = 2 succeeds!
    assert!(
        enrollment_matches_agile(
            &r0,
            &genesis,
            &enrolled,
            (&desc_a, &desc_b),
            Suite::V2,
            None,
            &mut scratch,
        )
        .unwrap()
    );

    // Downgraded fetched roster (min_suite = 1 < PairStart.selected_suite = 2) REJECTED!
    let g2_weak = make_genesis(&auth, Suite::V2, Suite::V1);
    let r0_weak = VerifiedRoster::genesis(P256::HOST, &sha256(&g2_weak), &g2_weak).unwrap();
    let mut weak_body = vec![0u8; 4096];
    let mut weak_wrap = [0u8; MAX_WRAP_V2];
    let weak_added = r0_weak
        .add_device_with_parent(
            &g2_weak,
            &desc_b,
            &mut stream_entropy(0x88),
            (&[0x11; 32], &[0x22; 32]),
            &mut scratch,
            (&mut weak_body, &mut weak_wrap),
        )
        .unwrap();
    let mut weak_succ_buf = vec![0u8; 4200];
    let weak_sig = sign_hash(&auth.signing_sk, &sha256(weak_added.body));
    let weak_succ = signed_successor(weak_added.body, &weak_sig, &mut weak_succ_buf).unwrap();
    let weak_enrolled = r0_weak.advance(weak_succ).unwrap();
    assert!(
        !enrollment_matches_agile(
            &r0_weak,
            &g2_weak,
            &weak_enrolled,
            (&desc_a, &desc_b),
            Suite::V2,
            None,
            &mut scratch,
        )
        .unwrap()
    );

    // Cross-suite boundary controls:
    // (a) Valid cross-suite `Device` descriptors return Ok(false) (never Err)
    //     on `lists` / `lists_keys`, while malformed descriptors still error.
    assert!(!r0_v1.lists(&desc_a).unwrap());
    assert!(!r0_v1.lists_keys(&desc_a).unwrap());
    assert!(!r0.lists(&desc_a_v1).unwrap());
    assert!(!r0.lists_keys(&desc_a_v1).unwrap());
    assert!(r0.lists(&[0x85, 0x00]).is_err());
    assert!(r0.lists_keys(&[0x85, 0x00]).is_err());

    // (b) `enrollment_matches_agile` returns Ok(false) on suite mismatch
    //     rather than an error when selected_suite == V1 against a V2 pin.
    assert!(
        !enrollment_matches_agile(
            &r0,
            &genesis,
            &enrolled,
            (&desc_a_v1, &desc_b_v1),
            Suite::V1,
            None,
            &mut scratch,
        )
        .unwrap()
    );

    // (c) Hub admits both Suite 1 and Suite 2 Genesis (Phase 2b-2) and refuses
    //     unknown suites (0 / >= 3).
    let mut hub = newt_hub_protocol::hub::Hub::new(
        "https://hub.example.com",
        newt_hub_protocol::hub::storage::MemoryStorage::default(),
        support::hub::Draws::default(),
    )
    .unwrap();
    assert!(hub.install_collection(&genesis).is_ok());
    assert!(hub.install_collection(&g1).is_ok());
    let mut bad_suite_genesis = genesis.clone();
    bad_suite_genesis[3] = 3;
    assert!(hub.install_collection(&bad_suite_genesis).is_err());

    // (d) V1-capped Codec accepts a valid Suite 1 agile PairStart where peer A
    //     advertises [1, 2] and peer B advertises [1] (selected = 1).
    let codec_v1 = Codec::with_max_suite(&V1Bounds, p256_point, Suite::V1);
    let mut v1_agile_buf = [0u8; 1024];
    let v1_agile = write_start_agile(
        &codec,
        peer_a_v1,
        peer_b_v1,
        &endpoint,
        &r0_v1.checkpoint(),
        (SupportedSuites::V1_AND_V2, SupportedSuites::V1_ONLY),
        &mut v1_agile_buf,
    )
    .unwrap();
    let joined_v1 = join_start_agile(
        &codec_v1,
        v1_agile,
        peer_a_v1,
        peer_b_v1,
        &endpoint,
        SupportedSuites::V1_ONLY,
    )
    .unwrap();
    assert_eq!(joined_v1.selected_suite, Suite::V1);
    assert_eq!(joined_v1.peer_supported, SupportedSuites::V1_AND_V2);

    // (e) Legacy 15-element `join_start` refuses 17-element agile PairStart
    //     (both Suite 1 agile and Suite 2 agile).
    assert!(
        newt_hub_protocol::device::pairing::join_start(
            &codec_v1, v1_agile, peer_a_v1, peer_b_v1, &endpoint,
        )
        .is_err()
    );
    assert!(
        newt_hub_protocol::device::pairing::join_start(&codec, start, peer_a, peer_b, &endpoint,)
            .is_err()
    );

    // (f) `hub::client::manifest_entry` decodes Suite 2 successors cleanly.
    assert!(
        newt_hub_protocol::hub::client::manifest_entry(succ, &[0x42; 16])
            .unwrap()
            .is_none()
    );
}
