#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

mod support;

use support::{FixtureEntropy, entropy};

use newt_hub_protocol::{
    crypto::{
        Error, NetworkEntropy, PairingSecret, hkdf_sha256, hmac_sha256, open_record, open_wrap,
        seal_record, seal_wrap, sha256, verify_hmac_sha256,
    },
    verify::p256_prehash,
};

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|byte| u8::from_str_radix(std::str::from_utf8(byte).unwrap(), 16).unwrap())
        .collect()
}

fn wire(name: &str) -> Vec<u8> {
    include_str!("fixtures/wire.txt")
        .lines()
        .find_map(|line| {
            let mut parts = line.split_ascii_whitespace();
            (parts.next()? == name).then(|| hex(parts.next().unwrap()))
        })
        .unwrap()
}

fn array<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

#[test]
fn sha_hmac_and_rfc5869_known_answers() {
    assert_eq!(
        sha256(b"abc"),
        array("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    let mac = array("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    assert_eq!(hmac_sha256(&[0x0b; 20], b"Hi There"), mac);
    assert!(verify_hmac_sha256(&[0x0b; 20], b"Hi There", &mac));
    assert!(!verify_hmac_sha256(&[0x0b; 20], b"Hi there", &mac));
    let mut output = [0; 42];
    hkdf_sha256(
        Some(&hex("000102030405060708090a0b0c")),
        &[0x0b; 22],
        &hex("f0f1f2f3f4f5f6f7f8f9"),
        &mut output,
    )
    .unwrap();
    assert_eq!(
        output,
        array(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );
}

#[test]
fn rfc7748_both_roles_and_zero_dh() {
    let alice: [u8; 32] = array("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let bob: [u8; 32] = array("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let a = PairingSecret::generate(&mut entropy(&alice)).unwrap();
    let b = PairingSecret::generate(&mut entropy(&bob)).unwrap();
    let a_public = a.public_key();
    let b_public = b.public_key();
    assert_eq!(
        a_public,
        array("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        b_public,
        array("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );
    let expected: [u8; 32] =
        array("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(*a.agree(&b_public).unwrap(), expected);
    assert_eq!(*b.agree(&a_public).unwrap(), expected);
    let a = PairingSecret::generate(&mut entropy(&alice)).unwrap();
    assert_eq!(a.agree(&[0; 32]).err(), Some(Error::Key));
}

#[test]
fn rfc6979_prehash_and_high_s() {
    let public = array(concat!(
        "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    ));
    let high = array(concat!(
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
    ));
    let low = array(concat!(
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
        "0834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9",
    ));
    let digest = sha256(b"sample");
    assert!(p256_prehash(&public, &digest, &low));
    assert!(!p256_prehash(&public, &digest, &high));
    assert!(!p256_prehash(&public, &sha256(b"changed"), &low));
    assert!(!p256_prehash(&public, &digest, &[0; 64]));
}

#[test]
fn rfc8452_aes256_and_repeated_nonce() {
    let mut key = [0; 32];
    key[0] = 1;
    let mut nonce = [0; 12];
    nonce[0] = 3;
    let empty = seal_record(&mut entropy(&nonce), &key, b"", &mut []).unwrap();
    assert_eq!(empty.tag, array("07f5f4169bbf55a8400cd47ea6fd400f"));
    let plain = array::<8>("0100000000000000");
    let mut first = plain;
    let sealed = seal_record(&mut entropy(&nonce), &key, b"", &mut first).unwrap();
    assert_eq!(first, array("c2ef328e5c71c83b"));
    assert_eq!(sealed.tag, array("843122130f7364b761e0b97427e3df28"));
    let mut same = plain;
    let repeated = seal_record(&mut entropy(&nonce), &key, b"", &mut same).unwrap();
    assert_eq!((first, sealed.tag), (same, repeated.tag));
    let mut changed = plain;
    changed[1] ^= 1;
    let different = seal_record(&mut entropy(&nonce), &key, b"", &mut changed).unwrap();
    assert_ne!((first, sealed.tag), (changed, different.tag));
    open_record(&key, &nonce, b"", &sealed.tag, &mut first).unwrap();
    assert_eq!(first, plain);
}

#[test]
fn record_rejects_changed_authenticated_inputs() {
    let key = [4; 32];
    let aad = wire("RecordHeader");
    let mut saved = [2; 512];
    let sealed = seal_record(&mut entropy(&[1; 12]), &key, &aad, &mut saved).unwrap();
    for changed in 0..5 {
        let (mut key, mut nonce, mut aad, mut body, mut tag) =
            (key, sealed.nonce, aad.clone(), saved, sealed.tag);
        let field: &mut [u8] = match changed {
            0 => &mut key,
            1 => &mut nonce,
            2 => &mut aad,
            3 => &mut body,
            _ => &mut tag,
        };
        field[0] ^= 1;
        assert_eq!(
            open_record(&key, &nonce, &aad, &tag, &mut body),
            Err(Error::Authentication)
        );
        assert_eq!(body, [0; 512]);
    }
    // Every field and encoding byte is bound by the record header as AAD.
    for position in 0..aad.len() {
        let mut altered = aad.clone();
        altered[position] ^= 1;
        let mut body = saved;
        assert_eq!(
            open_record(&key, &sealed.nonce, &altered, &sealed.tag, &mut body),
            Err(Error::Authentication)
        );
    }
    let mut opened = saved;
    open_record(&key, &sealed.nonce, &aad, &sealed.tag, &mut opened).unwrap();
    assert_eq!(opened, [2; 512]);
}

#[test]
fn entropy_failure_and_clone_suspend_fresh_operations() {
    let mut body = [5; 32];
    let mut fault = NetworkEntropy::from_ready_source(FixtureEntropy(None));
    assert_eq!(
        seal_record(&mut fault, &[2; 32], b"aad", &mut body).err(),
        Some(Error::Entropy)
    );
    assert_eq!(body, [5; 32]);
    assert_eq!(fault.key().err(), Some(Error::Entropy));
    let recipient = [9; 32];
    assert_eq!(
        seal_wrap(&mut fault, &recipient, b"info", b"aad", &mut body).err(),
        Some(Error::Entropy)
    );

    let mut cloned = entropy(&[1; 12]);
    cloned.suspend_for_clone();
    assert_eq!(
        seal_record(&mut cloned, &[2; 32], b"aad", &mut body).err(),
        Some(Error::ClonedState)
    );
    let mut known_failure = entropy(&[1; 12]);
    known_failure.suspend_for_entropy_failure();
    assert_eq!(
        seal_record(&mut known_failure, &[2; 32], b"aad", &mut body).err(),
        Some(Error::Entropy)
    );
}

#[test]
fn rfc9180_base_seal_open_and_context_binding() {
    let ikm: [u8; 32] = array("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234");
    let public = array("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
    let private = array("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8");
    let info = b"Ode on a Grecian Urn";
    let aad = b"Count-0";
    let plain = hex("4265617574792069732074727574682c20747275746820626561757479");
    let mut ciphertext = plain.clone();
    let sealed = seal_wrap(&mut entropy(&ikm), &public, info, aad, &mut ciphertext).unwrap();
    assert_eq!(
        sealed.encapsulation,
        array("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
    );
    assert_eq!(
        [ciphertext.as_slice(), &sealed.tag].concat(),
        hex(
            "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"
        )
    );
    for changed in 0..6 {
        let (mut recipient, mut info, mut aad, mut enc, mut buffer, mut tag) = (
            private,
            *info,
            *aad,
            sealed.encapsulation,
            ciphertext.clone(),
            sealed.tag,
        );
        let field: &mut [u8] = match changed {
            0 => &mut recipient[16..],
            1 => &mut info,
            2 => &mut aad,
            3 => &mut enc,
            4 => &mut buffer,
            _ => &mut tag,
        };
        field[0] ^= 1;
        assert_eq!(
            open_wrap(&recipient, &enc, &info, &aad, &tag, &mut buffer),
            Err(Error::Authentication)
        );
        assert!(buffer.iter().all(|&byte| byte == 0));
    }
    open_wrap(
        &private,
        &sealed.encapsulation,
        info,
        aad,
        &sealed.tag,
        &mut ciphertext,
    )
    .unwrap();
    assert_eq!(ciphertext, plain);
}

fn opened_wrap(args: &[Vec<u8>]) -> Option<Vec<u8>> {
    let [recipient, enc, info, aad, combined, _] = args else {
        unreachable!();
    };
    let split = combined.len().checked_sub(16)?;
    let (body, tag) = combined.split_at(split);
    let mut body = body.to_vec();
    open_wrap(
        recipient.as_slice().try_into().ok()?,
        enc.as_slice().try_into().ok()?,
        info,
        aad,
        tag.try_into().ok()?,
        &mut body,
    )
    .ok()?;
    Some(body)
}

fn sealed_wrap(args: &[Vec<u8>]) -> Option<([u8; 32], Vec<u8>)> {
    let [recipient, seed, info, aad, plain, _, _] = args else {
        unreachable!();
    };
    let mut body = plain.clone();
    let sealed = seal_wrap(
        &mut entropy(seed),
        recipient.as_slice().try_into().ok()?,
        info,
        aad,
        &mut body,
    )
    .ok()?;
    body.extend_from_slice(&sealed.tag);
    Some((sealed.encapsulation, body))
}

#[test]
#[ignore = "requires the pinned local Wycheproof inputs"]
fn wycheproof_protocol_profiles() {
    let path = std::env::var_os("WYCHEPROOF_VECTORS").expect("set WYCHEPROOF_VECTORS");
    let data = std::fs::read_to_string(path).expect("read generated Wycheproof vectors");
    let mut count = 0;
    for line in data.lines() {
        let mut parts = line.split_ascii_whitespace();
        let suite = parts.next().unwrap();
        let id = parts.next().unwrap();
        let accepted = parts.next().unwrap() == "1";
        let fields: Vec<_> = parts.map(hex).collect();
        let actual = match suite {
            "aes_gcm_siv" => {
                let [key, nonce, aad, plain, ciphertext, tag] = fields.as_slice() else {
                    unreachable!();
                };
                let key = key.as_slice().try_into().unwrap();
                let mut opened = ciphertext.clone();
                let accepted_by_open = open_record(
                    key,
                    nonce.as_slice().try_into().unwrap(),
                    aad,
                    tag.as_slice().try_into().unwrap(),
                    &mut opened,
                )
                .is_ok();
                if accepted_by_open {
                    assert_eq!(&opened, plain, "{suite} {id}");
                    let sealed = seal_record(&mut entropy(nonce), key, aad, &mut opened).unwrap();
                    assert_eq!(&opened, ciphertext, "{suite} {id}");
                    assert_eq!(sealed.tag.as_slice(), tag, "{suite} {id}");
                }
                accepted_by_open
            }
            "ecdsa_secp256r1_sha256_p1363" => {
                match (
                    fields[0].as_slice().try_into(),
                    fields[2].as_slice().try_into(),
                ) {
                    (Ok(key), Ok(sig)) => p256_prehash(key, &sha256(&fields[1]), sig),
                    _ => false,
                }
            }
            "x25519" => {
                let secret = PairingSecret::generate(&mut entropy(&fields[0])).unwrap();
                let result = secret.agree(fields[1].as_slice().try_into().unwrap());
                if let Ok(shared) = &result {
                    assert_eq!(shared.as_slice(), fields[2], "{suite} {id}");
                }
                result.is_ok()
            }
            "hpke_x25519_decrypt" => {
                let result = opened_wrap(&fields);
                if let Some(plain) = &result {
                    assert_eq!(plain, &fields[5], "{suite} {id}");
                }
                result.is_some()
            }
            "hpke_x25519_encap" => {
                let result = sealed_wrap(&fields);
                if let Some((enc, ciphertext)) = &result {
                    assert_eq!(enc.as_slice(), fields[5], "{suite} {id}");
                    assert_eq!(ciphertext, &fields[6], "{suite} {id}");
                }
                result.is_some()
            }
            other => panic!("unknown vector suite: {other}"),
        };
        assert_eq!(actual, accepted, "{suite} {id}");
        count += 1;
    }
    assert_eq!(count, 949);
}

#[test]
#[ignore = "requires the local OpenSSL vector executable"]
fn openssl_seals_and_opens_protocol_contexts() {
    fn check(name: &str, fields: &[&[u8]]) {
        let tool = std::env::var_os("OPENSSL_VECTORS").expect("set OPENSSL_VECTORS");
        let mut cmd = std::process::Command::new(tool);
        cmd.arg(name);
        for field in fields {
            let text: String = field.iter().map(|byte| format!("{byte:02x}")).collect();
            cmd.arg(text);
        }
        assert!(cmd.status().unwrap().success());
    }

    let key = [7; 32];
    let nonce = [8; 12];
    let aad = wire("RecordHeader");
    let plain = [9; 512];
    let mut body = plain;
    let seal = seal_record(&mut entropy(&nonce), &key, &aad, &mut body).unwrap();
    let combined = [body.as_slice(), &seal.tag].concat();
    check("record", &[&key, &nonce, &aad, &plain, &combined]);

    let recipient = [11; 32];
    let public = PairingSecret::generate(&mut entropy(&recipient))
        .unwrap()
        .public_key();
    let mut info = wire("WrapInfo");
    let mut aad = wire("WrapHeader");
    for value in [&mut info, &mut aad] {
        let offset = value.len() - public.len();
        value[offset..].copy_from_slice(&public);
    }
    let plain = wire("WrapPayload");
    let mut body = plain.clone();
    let seed = [12; 32];
    let seal = seal_wrap(&mut entropy(&seed), &public, &info, &aad, &mut body).unwrap();
    let combined = [body.as_slice(), &seal.tag].concat();
    check(
        "wrap",
        &[
            &recipient,
            &seed,
            &info,
            &aad,
            &plain,
            &seal.encapsulation,
            &combined,
        ],
    );
}

#[test]
fn x25519_operations_reject_noncanonical_public_keys() {
    let mut prime = [0xff; 32];
    prime[0] = 0xed;
    prime[31] = 0x7f;
    let mut high_bit = [9; 32];
    high_bit[31] |= 0x80;
    for invalid in [prime, high_bit] {
        let secret = PairingSecret::generate(&mut entropy(&[7; 32])).unwrap();
        assert_eq!(secret.agree(&invalid).err(), Some(Error::Key));
        assert_eq!(
            seal_wrap(
                &mut entropy(&[8; 32]),
                &invalid,
                b"info",
                b"aad",
                &mut [0; 16]
            )
            .err(),
            Some(Error::Key)
        );
        assert_eq!(
            open_wrap(&[7; 32], &invalid, b"info", b"aad", &[0; 16], &mut [0; 16]),
            Err(Error::Key)
        );
    }
}

#[test]
fn record_aad_accepts_exact_limit_and_rejects_one_more() {
    let aad = [1; 1025];
    let mut body = [5; 32];
    let key = [2; 32];
    let mut entropy = entropy(&[3; 12]);
    assert_eq!(
        seal_record(&mut entropy, &key, &aad, &mut body).err(),
        Some(Error::Bounds)
    );
    let sealed = seal_record(&mut entropy, &key, &aad[..1024], &mut body).unwrap();
    assert_eq!(
        open_record(&key, &sealed.nonce, &aad, &sealed.tag, &mut body),
        Err(Error::Bounds)
    );
    open_record(&key, &sealed.nonce, &aad[..1024], &sealed.tag, &mut body).unwrap();
    assert_eq!(body, [5; 32]);
}
