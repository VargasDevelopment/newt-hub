//! Known-answer tests shared by the host suite and the private Virtual X3 build.
use core::convert::Infallible;

use super::{
    Error, NetworkEntropy, TryCryptoRng, TryRng, hkdf_sha256, hmac_sha256, hpke_base::gcm,
    open_wrap, seal_wrap, sha256, wrap_public, x25519_agree,
};

struct Fixture {
    seed: [u8; 32],
}

impl TryRng for Fixture {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("vector uses byte draws")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("vector uses byte draws")
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in output.chunks_mut(self.seed.len()) {
            chunk.copy_from_slice(&self.seed[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for Fixture {}

fn fixture(seed: [u8; 32]) -> NetworkEntropy<Fixture> {
    NetworkEntropy::from_ready_source(Fixture { seed })
}

const fn hex<const N: usize>(s: &str) -> [u8; N] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("invalid vector hex"),
        }
    }

    let bytes = s.as_bytes();
    assert!(bytes.len() == 2 * N);
    let mut output = [0; N];
    let mut index = 0;
    while index < N {
        output[index] = (nibble(bytes[2 * index]) << 4) | nibble(bytes[2 * index + 1]);
        index += 1;
    }
    output
}

fn matches<const N: usize>(mut actual: [u8; N], expected: [u8; N], corrupt: bool) -> bool {
    actual[0] ^= u8::from(corrupt);
    actual == expected
}

const SHA: u8 = 1;
const HMAC: u8 = 2;
const HKDF: u8 = 4;
const X25519: u8 = 8;
const GCM: u8 = 16;
const HPKE: u8 = 32;

fn hashes(corrupt: u8) -> u8 {
    let sha = matches(
        sha256(b"abc"),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        corrupt == SHA,
    );
    let hmac = matches(
        hmac_sha256(&[0x0b; 20], b"Hi There"),
        hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        corrupt == HMAC,
    ) && hmac_sha256(
        &[0xaa; 131],
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    ) == hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    // RFC 5869 A.1
    let mut material = [0; 42];
    let hkdf = hkdf_sha256(
        Some(&hex::<13>("000102030405060708090a0b0c")),
        &[0x0b; 22],
        &hex::<10>("f0f1f2f3f4f5f6f7f8f9"),
        &mut material,
    )
    .is_ok()
        && matches(
            material,
            hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            ),
            corrupt == HKDF,
        );
    (u8::from(!sha) * SHA) | (u8::from(!hmac) * HMAC) | (u8::from(!hkdf) * HKDF)
}

fn agreement(corrupt: bool) -> bool {
    // RFC 7748 §6.1
    const ALICE: [u8; 32] = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const BOB: [u8; 32] = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    const ALICE_PUBLIC: [u8; 32] =
        hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    const BOB_PUBLIC: [u8; 32] =
        hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    const SHARED: [u8; 32] =
        hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    let mut one = [0; 32];
    one[0] = 1;
    wrap_public(&ALICE) == ALICE_PUBLIC
        && wrap_public(&BOB) == BOB_PUBLIC
        && x25519_agree(&ALICE, &BOB_PUBLIC).is_ok_and(|value| matches(*value, SHARED, corrupt))
        && x25519_agree(&BOB, &ALICE_PUBLIC).is_ok_and(|value| *value == SHARED)
        && [&[0; 32], &one]
            .into_iter()
            .all(|peer| x25519_agree(&ALICE, peer).err() == Some(Error::Key))
}

fn aes_gcm(corrupt: bool) -> bool {
    // NIST GCM example with a zero AES-128 key, IV and one plaintext block.
    let mut buffer = [0; 16];
    let mut tag = [0; 16];
    let key = [0; 16];
    let nonce = [0; 12];
    if !gcm(true, &key, &nonce, b"", &mut buffer, &mut tag)
        || !matches(buffer, hex("0388dace60b6a392f328c2b971b2fe78"), corrupt)
        || tag != hex("ab6e47d42cec13bdf53a67b21257bddf")
    {
        return false;
    }
    let mut invalid = tag;
    invalid[0] ^= 1;
    !gcm(false, &key, &nonce, b"", &mut buffer.clone(), &mut invalid)
        && gcm(false, &key, &nonce, b"", &mut buffer, &mut tag)
        && buffer == [0; 16]
}

fn hpke(corrupt: bool) -> bool {
    // RFC 9180 A.1.1, sequence number 0.
    let seed = hex("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234");
    let public = hex("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
    let private = hex("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8");
    let info = b"Ode on a Grecian Urn";
    let aad = b"Count-0";
    let plain = *b"Beauty is truth, truth beauty";
    let mut text = plain;
    let Ok(wrap) = seal_wrap(&mut fixture(seed), &public, info, aad, &mut text) else {
        return false;
    };
    if !matches(
        text,
        hex("f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218"),
        corrupt,
    ) || wrap.encapsulation
        != hex("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
        || wrap.tag != hex("a355a96d8770ac83d07bea87e13c512a")
    {
        return false;
    }
    let mut rejected = text;
    let mut tag = wrap.tag;
    tag[0] ^= 1;
    for (body, tag, valid) in [(&mut rejected, &tag, false), (&mut text, &wrap.tag, true)] {
        let result = open_wrap(&private, &wrap.encapsulation, info, aad, tag, body);
        if result.is_ok() != valid || *body != if valid { plain } else { [0; 29] } {
            return false;
        }
    }
    true
}

fn failures(corrupt: u8) -> u8 {
    hashes(corrupt)
        | (u8::from(!agreement(corrupt == X25519)) * X25519)
        | (u8::from(!aes_gcm(corrupt == GCM)) * GCM)
        | (u8::from(!hpke(corrupt == HPKE)) * HPKE)
}

/// The first byte reports known-answer failures. The second reports any
/// control that failed to detect a one-byte change to a wrapper's output.
pub fn run() -> [u8; 2] {
    let mut missed = 0;
    for control in [SHA, HMAC, HKDF, X25519, GCM, HPKE] {
        if failures(control) & control == 0 {
            missed |= control;
        }
    }
    [failures(0), missed]
}

/// RFC 6979 A.2.5, including the live port's signing and verification.
/// The seed is public fixture data used only by the known-answer image.
pub fn p256<P: crate::ecdsa::P256Port>() -> [u8; 2] {
    use crate::ecdsa::{sign, verify};

    let secret = hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    let digest = sha256(b"test");
    let public = hex(concat!(
        "04",
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
    ));
    let expected = hex(concat!(
        "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
        "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"
    ));
    let mut entropy = fixture([0x31; 32]);
    let matches = (|| {
        let actual = sign::<P>(&secret, &digest, &mut entropy).ok()?;
        let valid = actual == expected && verify::<P>(&public, &digest, &actual) == Ok(true);
        let mut corrupt = actual;
        corrupt[0] ^= 1;
        Some([
            u8::from(!valid),
            u8::from(verify::<P>(&public, &digest, &corrupt) != Ok(false)),
        ])
    })();
    matches.unwrap_or([1, 1])
}

#[test]
fn known_answers_and_negative_controls() {
    assert_eq!(run(), [0, 0]);
    #[cfg(feature = "host-verify")]
    assert_eq!(p256::<crate::verify::HostPort>(), [0, 0]);
}

#[test]
fn rfc9180_matches_independent_hpke_library() {
    use hpke::{
        Deserializable, Kem, OpModeS, Serializable, aead::AesGcm128, kdf::HkdfSha256,
        kem::X25519HkdfSha256, single_shot_seal_inout_detached_with_rng,
    };

    let seed = hex("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234");
    let public = hex("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
    let info = b"Ode on a Grecian Urn";
    let aad = b"Count-0";
    let mut actual = *b"Beauty is truth, truth beauty";
    let mut expected = actual;
    let seal = seal_wrap(&mut fixture(seed), &public, info, aad, &mut actual).unwrap();
    type KemSuite = X25519HkdfSha256;
    let key = <KemSuite as Kem>::PublicKey::from_bytes(&public).unwrap();
    let (enc, tag) = single_shot_seal_inout_detached_with_rng::<AesGcm128, HkdfSha256, KemSuite>(
        &OpModeS::Base,
        &key,
        info,
        expected.as_mut_slice().into(),
        aad,
        &mut Fixture { seed },
    )
    .unwrap();
    assert_eq!(seal.encapsulation, enc.to_bytes()[..]);
    assert_eq!(seal.tag, tag.to_bytes()[..]);
    assert_eq!(actual, expected);
}
