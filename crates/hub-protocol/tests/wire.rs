#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

mod support;

use support::entropy;

use newt_hub_protocol::{
    Encoder, Error,
    crypto::{hkdf_sha256, hmac_sha256, open_wrap, seal_wrap, sha256, verify_hmac_sha256},
    verify::p256_point,
    wire::{Bounds, Codec, Form, Name, encode, next_revision},
};

use Form::*;

struct Limits;

static WRAP_PAYLOAD_SIZE: std::sync::LazyLock<usize> =
    std::sync::LazyLock::new(|| vector("WrapPayload", 0).len() + 16);

impl Bounds for Limits {
    fn maximum(&self, form: Form, field: usize) -> Option<usize> {
        let (name, max) = match form {
            Core => (Name::Devices, 8),
            SignedBody => (Name::Commitments, 9),
            RotationManifest | Inventory => (Name::Rows, 200),
            LocalSealedRecord => (Name::Sealed, 512),
            Wrap => (Name::Sealed, *WRAP_PAYLOAD_SIZE),
            Locator if form.position(Name::Href) == Some(field) => (Name::Href, 128),
            Locator => (Name::Quote, 128),
            Drop => (Name::Reason, 128),
            CaTrust => (Name::Host, 96),
            PairStart | BackupAnchor | DeviceCredentials | PinTrust | ServiceProof | Receipt => {
                (Name::Origin, 96)
            }
            _ => return None,
        };
        (form.position(name) == Some(field)).then_some(max)
    }

    fn record_bucket(&self) -> usize {
        512
    }
}

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|byte| u8::from_str_radix(std::str::from_utf8(byte).unwrap(), 16).unwrap())
        .collect()
}

fn vectors() -> impl Iterator<Item = (&'static str, Vec<u8>, Vec<u8>)> {
    include_str!("fixtures/wire.txt").lines().map(|line| {
        let mut parts = line.split_ascii_whitespace();
        (
            parts.next().unwrap(),
            hex(parts.next().unwrap()),
            hex(parts.next().unwrap()),
        )
    })
}

fn vector(name: &str, index: usize) -> Vec<u8> {
    vectors()
        .filter(|(form, _, _)| *form == name)
        .nth(index)
        .unwrap()
        .1
}

fn form(name: &str) -> Form {
    [
        Genesis,
        Core,
        SignedBody,
        SignedSuccessor,
        WrapHeader,
        WrapInfo,
        Wrap,
        WrapPayload,
        PairStart,
        PairCommitment,
        SasInfo,
        ConfirmationInfo,
        ConfirmationInput,
        SigningPossession,
        ServicePossession,
        EnrollmentAttestation,
        ContentDerivationInfo,
        IdDerivationInfo,
        BookId,
        RecordHeader,
        OrdinaryBinding,
        MigrationBinding,
        Locator,
        RotationManifest,
        Drop,
        CaTrust,
        PinTrust,
        BackupAnchor,
        RosterCheckpoint,
        CutoverIntent,
        ServiceProof,
        Receipt,
        LocalSealingInfo,
        LocalSealingHeader,
        LocalSealedRecord,
        DeviceCredentials,
        CutoverKey,
        PairingHello,
        EnrollApproval,
        SuppressionEntry,
        Device,
        Recovery,
        Commitment,
        Transcript,
        Envelope,
        InventoryRow,
        ManifestRow,
        Inventory,
    ]
    .into_iter()
    .find(|form| format!("{form:?}") == name)
    .unwrap()
}

// Independent decoding of trusted oracle data exercises the production writer
// without sharing any logic with its strict reader.
fn reencode(mut input: &[u8], out: &mut Encoder<'_>) -> Result<(), Error> {
    while let Some((&head, remaining)) = input.split_first() {
        input = remaining;
        let mut value = u64::from(head & 31);
        if value >= 24 {
            let count = 1 << (value - 24);
            let (bytes, remaining) = input.split_at(count);
            input = remaining;
            value = bytes
                .iter()
                .fold(0, |acc, &byte| acc * 256 + u64::from(byte));
        }
        match head >> 5 {
            0 => out.uint(value)?,
            4 => out.array(value as usize)?,
            2 | 3 => {
                let (body, remaining) = input.split_at(value as usize);
                input = remaining;
                if head >> 5 == 2 {
                    out.bytes(body)?;
                } else {
                    out.text(std::str::from_utf8(body).unwrap())?;
                }
            }
            7 => out.null()?,
            _ => panic!("unexpected oracle item"),
        }
    }
    Ok(())
}

#[test]
fn independent_cbor_and_sha256_vectors() {
    let codec = Codec::new(&Limits, p256_point);
    let mut out = [0; 2048];
    for (name, expected, digest) in vectors() {
        let result = encode(&codec, form(name), &mut out, |out| reencode(&expected, out));
        assert_eq!(
            result.unwrap_or_else(|error| panic!("{name}: {error:?}")),
            expected,
            "{name}"
        );
        assert_eq!(sha256(&expected).as_slice(), digest);
    }
}

#[test]
fn independent_book_id_sas_and_confirmation_domains() {
    let expected: Vec<_> = include_str!("fixtures/derivations.txt")
        .lines()
        .map(|line| hex(line.split_once(' ').unwrap().1))
        .collect();
    assert_eq!(
        &hmac_sha256(&[18; 32], &vector("BookId", 0))[..16],
        expected[0]
    );
    let mut sas = [0; 5];
    hkdf_sha256(None, &expected[1], &vector("SasInfo", 0), &mut sas).unwrap();
    assert_eq!(sas.as_slice(), expected[2]);
    for role in 0..2 {
        let mut key = [0; 32];
        hkdf_sha256(
            None,
            &expected[1],
            &vector("ConfirmationInfo", role),
            &mut key,
        )
        .unwrap();
        assert_eq!(key.as_slice(), expected[3 + role]);
        let input = vector("ConfirmationInput", role);
        let tag: &[u8; 32] = expected[5 + role].as_slice().try_into().unwrap();
        assert!(verify_hmac_sha256(&key, &input, tag));
        assert!(!verify_hmac_sha256(
            &key,
            &vector("ConfirmationInput", 1 - role),
            tag
        ));
    }
}

#[test]
fn rejects_noncanonical_types_fields_and_lengths() {
    let codec = Codec::new(&Limits, p256_point);
    for nonminimal in [&[0x83, 0x18, 17, 1, 1][..], &[0x98, 3, 17, 1, 1]] {
        assert_eq!(
            codec.validate(ContentDerivationInfo, nonminimal),
            Err(Error::NonCanonical)
        );
    }
    for invalid in [
        &[0x84, 17, 1, 1, 0][..],
        &[0x82, 17, 1],
        &[0x83, 17, 2, 1],
        &[0x83, 17, 1, 2],
        &[0x83, 17, 1, 1, 0],
        &[0x9f, 17, 1, 1, 0xff],
        &[0xa0],
        &[0x83, 17, 0x20, 1],
        &[0x83, 17, 0xc0, 1],
        &[0x83, 17, 0xf9, 0, 0],
    ] {
        assert!(
            codec.validate(ContentDerivationInfo, invalid).is_err(),
            "{invalid:?}"
        );
    }
    let mut locator = vector("Locator", 0);
    *locator.last_mut().unwrap() = 0xff;
    assert_eq!(codec.validate(Locator, &locator), Err(Error::Utf8));
    let mut info = vector("SasInfo", 0);
    info[3] = 31;
    assert_eq!(codec.validate(SasInfo, &info), Err(Error::Schema));
    let start = vector("PairStart", 0);
    for end in 0..start.len() {
        assert!(codec.validate(PairStart, &start[..end]).is_err());
    }
}

#[test]
fn limits_are_applied_before_consuming_each_variable_kind() {
    let codec = Codec::new(&Limits, p256_point);
    // The over-bound declarations are deliberately followed by no payload.
    assert_eq!(
        codec.validate(CaTrust, &[0x82, 0x18, 26, 0x78, 97]),
        Err(Error::Bound)
    );
    assert_eq!(
        codec.validate(RotationManifest, &[0x82, 0x18, 24, 0x98, 201]),
        Err(Error::Bound)
    );
    let mut wrap = vector("Wrap", 0);
    let max = Limits
        .maximum(Wrap, Wrap.position(Name::Sealed).unwrap())
        .unwrap();
    let header = wrap.len() - max - 2;
    wrap[header + 1] = (max + 1).try_into().unwrap();
    wrap.truncate(header + 2);
    assert_eq!(codec.validate(Wrap, &wrap), Err(Error::Bound));
}

#[test]
fn preserves_unicode_and_checks_padding_and_revision_overflow() {
    let codec = Codec::new(&Limits, p256_point);
    let composed = vector("Locator", 0);
    let decomposed = vector("Locator", 1);
    let mut out = [0; 512];
    assert_eq!(
        encode(&codec, Locator, &mut out, |out| reencode(&composed, out)),
        Ok(composed.as_slice())
    );
    assert_eq!(
        encode(&codec, Locator, &mut out, |out| reencode(&decomposed, out)),
        Ok(decomposed.as_slice())
    );
    assert_ne!(sha256(&composed), sha256(&decomposed));
    let decoded = codec.decode(Locator, &decomposed).unwrap();
    assert_eq!(
        decoded.named(Name::Href).unwrap().text().unwrap(),
        "chapter.xhtml"
    );
    assert_eq!(
        decoded.named(Name::Quote).unwrap().text().unwrap(),
        "cafe\u{301}"
    );
    codec.pad_locator(&composed, &mut out).unwrap();
    assert_eq!(codec.unpad_locator(&out), Ok(composed.as_slice()));
    out[511] = 1;
    assert_eq!(codec.unpad_locator(&out), Err(Error::NonCanonical));
    out[0] = 255;
    assert_eq!(codec.unpad_locator(&out), Err(Error::Bound));
    assert_eq!(next_revision(u32::MAX - 1), Ok(u32::MAX));
    assert_eq!(next_revision(u32::MAX), Err(Error::Bound));
}

fn find(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|part| part == needle)
        .unwrap()
}

#[test]
fn rejects_invalid_points_and_noncanonical_x25519_encodings() {
    let codec = Codec::new(&Limits, p256_point);
    let device = vector("Device", 0);
    let offset = find(&device, &[0x58, 65]) + 2;
    let mut off_curve = device.clone();
    off_curve[offset + 1..offset + 65].fill(0);
    assert_eq!(codec.validate(Device, &off_curve), Err(Error::Key));
    let mut wrong_prefix = device.clone();
    wrong_prefix[offset] = 0;
    assert_eq!(codec.validate(Device, &wrong_prefix), Err(Error::Key));
    let mut top_bit = device.clone();
    *top_bit.last_mut().unwrap() |= 0x80;
    assert_eq!(codec.validate(Device, &top_bit), Err(Error::Key));
    let mut prime = [0xff; 32];
    prime[0] = 0xed;
    prime[31] = 0x7f;
    let mut large = device;
    let len = large.len();
    large[len - 32..].copy_from_slice(&prime);
    assert_eq!(codec.validate(Device, &large), Err(Error::Key));
    large[len - 32] -= 1;
    assert!(codec.validate(Device, &large).is_ok());
}

#[test]
fn rejects_duplicate_ids_and_keys_across_roles_and_slots() {
    let codec = Codec::new(&Limits, p256_point);
    let a = vector("Device", 0);
    let core = vector("Core", 0);
    let first = find(&core, &a);
    let second = first + a.len();
    let mut duplicate_id = core.clone();
    duplicate_id[second + 2..second + 18].copy_from_slice(&a[2..18]);
    assert_eq!(codec.validate(Core, &duplicate_id), Err(Error::Duplicate));
    let mut decreasing_id = core.clone();
    decreasing_id[second + 2..second + 18].fill(0);
    assert_eq!(codec.validate(Core, &decreasing_id), Err(Error::Order));
    let offset = find(&a, &[0x58, 65]) + 2;
    let mut cross_slot = core.clone();
    cross_slot[second + offset + 67..second + offset + 132]
        .copy_from_slice(&a[offset..offset + 65]);
    assert_eq!(codec.validate(Core, &cross_slot), Err(Error::Duplicate));
    let mut same_member = a.clone();
    same_member[offset + 67..offset + 132].copy_from_slice(&a[offset..offset + 65]);
    assert_eq!(codec.validate(Device, &same_member), Err(Error::Duplicate));
    for shared in [2..18, a.len() - 32..a.len()] {
        let mut colliding = vector("Recovery", 0);
        let len = colliding.len();
        if shared.start == 2 {
            colliding[shared.clone()].copy_from_slice(&a[shared]);
        } else {
            colliding[len - 32..].copy_from_slice(&a[shared]);
        }
        let mut with_recovery = core[..core.len() - 1].to_vec();
        with_recovery.extend_from_slice(&colliding);
        assert_eq!(codec.validate(Core, &with_recovery), Err(Error::Duplicate));
    }
    let mut start = vector("PairStart", 0);
    let second = find(&start, &a) + a.len();
    start[second..].copy_from_slice(&a);
    assert_eq!(codec.validate(PairStart, &start), Err(Error::Duplicate));
}

#[test]
fn rejects_reordered_or_duplicate_commitments_manifests_and_inventory() {
    let codec = Codec::new(&Limits, p256_point);
    for (form, fixture, list) in [
        (SignedBody, "Commitment", vector("SignedBody", 0)),
        (
            RotationManifest,
            "ManifestRow",
            vector("RotationManifest", 0),
        ),
        (Inventory, "InventoryRow", vector("Inventory", 0)),
    ] {
        let row = vector(fixture, 0);
        let position = find(&list, &row);
        let mut invalid = list[..position].to_vec();
        *invalid.last_mut().unwrap() = 0x82;
        invalid.extend_from_slice(&row);
        invalid.extend_from_slice(&row);
        invalid.extend_from_slice(&list[position + row.len()..]);
        assert_eq!(codec.validate(form, &invalid), Err(Error::Duplicate));

        let id_offset = find(&row, &[0x50]) + 1;
        let second_id = position + row.len() + id_offset;
        invalid[second_id..second_id + 16].fill(0);
        if form == RotationManifest {
            let drop_start = position + row.len() + find(&row, &[0x85, 0x18, 25]);
            invalid[drop_start + 4..drop_start + 20].fill(0);
        }
        assert_eq!(codec.validate(form, &invalid), Err(Error::Order));
    }
}

#[test]
fn origin_and_trust_bytes_must_match() {
    let codec = Codec::new(&Limits, p256_point);
    let mut out = [0; 128];
    let origin = "https://example.com";
    for invalid in [
        "https://EXAMPLE.COM",
        "https://example.com:443",
        "https://example.com/",
        "https://example.com:0444",
        "https://example.com:0",
        "http://example.com",
    ] {
        assert_eq!(
            encode(&codec, PinTrust, &mut out, |out| {
                out.array(3)?;
                out.uint(27)?;
                out.text(invalid)?;
                out.bytes(&[3; 32])
            }),
            Err(Error::Schema)
        );
    }
    for pin in [origin, "https://example.com:444"] {
        let result = encode(&codec, BackupAnchor, &mut out, |out| {
            out.array(4)?;
            out.uint(28)?;
            out.bytes(&[4; 32])?;
            out.text(origin)?;
            out.array(3)?;
            out.uint(27)?;
            out.text(pin)?;
            out.bytes(&[3; 32])
        });
        assert_eq!(result.is_ok(), origin == pin);
    }
}

#[test]
fn rejects_invalid_wire_relationships() {
    let codec = Codec::new(&Limits, p256_point);
    for line in include_str!("fixtures/wire-invalid.txt").lines() {
        let mut parts = line.split_ascii_whitespace();
        let label = parts.next().unwrap();
        let form = form(parts.next().unwrap());
        let bytes = hex(parts.next().unwrap());
        assert_eq!(codec.validate(form, &bytes), Err(Error::Schema), "{label}");
    }
}

#[test]
fn rejects_noncanonical_ipv6_and_ip_ca_trust() {
    let codec = Codec::new(&Limits, p256_point);
    let mut out = [0; 128];
    let address = std::net::Ipv6Addr::LOCALHOST;
    let canonical = format!("https://[{address}]");
    let expanded = address
        .segments()
        .map(|segment| format!("{segment:04x}"))
        .join(":");
    for (origin, valid) in [(canonical, true), (format!("https://[{expanded}]"), false)] {
        assert_eq!(
            encode(&codec, PinTrust, &mut out, |out| {
                out.array(3)?;
                out.uint(27)?;
                out.text(&origin)?;
                out.bytes(&[3; 32])
            })
            .is_ok(),
            valid
        );
    }
    let ip = std::net::Ipv4Addr::LOCALHOST.to_string();
    assert_eq!(
        encode(&codec, CaTrust, &mut out, |out| {
            out.array(2)?;
            out.uint(26)?;
            out.text(&ip)
        }),
        Err(Error::Schema)
    );
}

#[test]
fn real_wrap_seals_at_codec_limit_and_opens_from_validated_fields() {
    let codec = Codec::new(&Limits, p256_point);
    let header = vector("WrapHeader", 0);
    let info = vector("WrapInfo", 0);
    let payload = vector("WrapPayload", 0);
    let secret = hex("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8");
    let public = hex("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
    let mut body = payload.clone();
    let seal = seal_wrap(
        &mut entropy(&[12; 32]),
        public.as_slice().try_into().unwrap(),
        &info,
        &header,
        &mut body,
    )
    .unwrap();
    body.extend_from_slice(&seal.tag);
    assert_eq!(body.len(), *WRAP_PAYLOAD_SIZE);
    let mut encoded = [0; 512];
    let wrapped = encode(&codec, Wrap, &mut encoded, |out| {
        out.array(4)?;
        out.uint(Wrap.tag().unwrap())?;
        reencode(&header, out)?;
        out.bytes(&seal.encapsulation)?;
        out.bytes(&body)
    })
    .unwrap();
    assert_eq!(wrapped, vector("Wrap", 0));
    let wrap = codec.decode(Wrap, wrapped).unwrap();
    let wire_body = wrap.named(Name::Sealed).unwrap().bytes().unwrap();
    let (ciphertext, tag) = wire_body.split_at(payload.len());
    let mut ciphertext = ciphertext.to_vec();
    open_wrap(
        secret.as_slice().try_into().unwrap(),
        wrap.field(1).unwrap().bytes().unwrap().try_into().unwrap(),
        &info,
        wrap.field(0).unwrap().encoded(),
        tag.try_into().unwrap(),
        &mut ciphertext,
    )
    .unwrap();
    assert_eq!(codec.validate(WrapPayload, &ciphertext).unwrap(), payload);
}

#[test]
fn every_provisional_bound_fits_its_encoded_payload() {
    struct Exact(Form, usize, usize);
    impl Bounds for Exact {
        fn maximum(&self, form: Form, index: usize) -> Option<usize> {
            if form == self.0 && index == self.1 {
                Some(self.2)
            } else {
                Limits.maximum(form, index)
            }
        }
        fn record_bucket(&self) -> usize {
            Limits.record_bucket()
        }
    }

    let codec = Codec::new(&Limits, p256_point);
    for (form, field) in [
        (Core, Name::Devices),
        (SignedBody, Name::Commitments),
        (RotationManifest, Name::Rows),
        (Inventory, Name::Rows),
        (LocalSealedRecord, Name::Sealed),
        (Wrap, Name::Sealed),
        (Locator, Name::Href),
        (Locator, Name::Quote),
        (Drop, Name::Reason),
        (CaTrust, Name::Host),
        (PairStart, Name::Origin),
        (BackupAnchor, Name::Origin),
        (DeviceCredentials, Name::Origin),
        (PinTrust, Name::Origin),
        (ServiceProof, Name::Origin),
        (Receipt, Name::Origin),
    ] {
        let bytes = vector(&format!("{form:?}"), 0);
        let index = form.position(field).unwrap();
        let view = codec.decode(form, &bytes).unwrap();
        let value = view.named(field).unwrap();
        let length = match field {
            Name::Rows | Name::Devices | Name::Commitments => value.items().unwrap().count(),
            Name::Sealed => value.bytes().unwrap().len(),
            _ => value.text().unwrap().len(),
        };
        assert!(Limits.maximum(form, index).unwrap() >= length);
        assert!(
            Codec::new(&Exact(form, index, length), p256_point)
                .validate(form, &bytes)
                .is_ok()
        );
        assert_eq!(
            Codec::new(&Exact(form, index, length - 1), p256_point).validate(form, &bytes),
            Err(Error::Bound),
            "{form:?} {field:?}"
        );
    }
}

#[test]
fn dns_label_and_name_size_boundaries() {
    struct DnsLimits;
    impl Bounds for DnsLimits {
        fn maximum(&self, form: Form, field: usize) -> Option<usize> {
            (form == CaTrust && form.position(Name::Host) == Some(field)).then_some(256)
        }
        fn record_bucket(&self) -> usize {
            Limits.record_bucket()
        }
    }
    let codec = Codec::new(&DnsLimits, p256_point);
    let mut bytes = [0; 300];
    let label = "a".repeat(63);
    let full = [label.clone(), label.clone(), label.clone(), "a".repeat(61)].join(".");
    assert_eq!(full.len(), 253);
    for (host, accepted) in [
        (label, true),
        ("a".repeat(64), false),
        (full.clone(), true),
        (full + "a", false),
        (format!("example.{}", 123), false),
    ] {
        assert_eq!(
            encode(&codec, CaTrust, &mut bytes, |out| {
                out.array(2)?;
                out.uint(CaTrust.tag().unwrap())?;
                out.text(&host)
            })
            .is_ok(),
            accepted
        );
    }
}

#[test]
fn origins_reject_numeric_and_hexadecimal_final_labels() {
    let codec = Codec::new(&Limits, p256_point);
    let mut bytes = [0; 128];
    for (label, accepted) in [
        ("123", false),
        ("0x1f", false),
        ("0x", false),
        ("0xg", true),
    ] {
        let origin = format!("https://example.{label}");
        assert_eq!(
            encode(&codec, PinTrust, &mut bytes, |out| {
                out.array(3)?;
                out.uint(PinTrust.tag().unwrap())?;
                out.text(&origin)?;
                out.bytes(&[3; 32])
            })
            .is_ok(),
            accepted,
            "{label}"
        );
    }
}
