#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

mod support;

use support::entropy;

use newt_hub_protocol::{
    Encoder, Error,
    crypto::{
        hkdf_sha256, hmac_sha256, open_record, open_wrap, seal_wrap, sha256, verify_hmac_sha256,
    },
    verify::{p256_point, p256_prehash},
    wire::{Bounds, Codec, Form, Name, V1Bounds, encode, next_revision},
};

use Form::*;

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
    let codec = Codec::new(&V1Bounds, p256_point);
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

// TEST-S6-01. The record API derives the independent initial keys and book
// ID. Identical file bytes match under any name; another collection or file
// does not.
#[test]
fn record_keys_and_book_id_match_the_independent_vectors() {
    use newt_hub_protocol::record::{FileDigest, book_id, initial_keys};

    let named = |label: &str| {
        include_str!("fixtures/derivations.txt")
            .lines()
            .find_map(|line| line.strip_prefix(label)?.strip_prefix(' '))
            .map(hex)
            .unwrap()
    };
    let collection = sha256(&vector("Genesis", 0));
    let keys = initial_keys(&[23; 32], &collection).unwrap();
    assert_eq!(keys.content.as_slice(), named("initial-content-key"));
    assert_eq!(keys.id.as_slice(), named("id-key"));

    let id = book_id(&[18; 32], &collection, &[17; 32]);
    assert_eq!(id.as_slice(), named("book-id"));
    assert_ne!(book_id(&[18; 32], &[0; 32], &[17; 32]), id);
    assert_ne!(book_id(&[18; 32], &collection, &[16; 32]), id);

    // The streamed digest depends on the bytes alone, however they arrive.
    let file = b"the same book under two names";
    let mut whole = FileDigest::default();
    whole.update(file);
    let mut chunked = FileDigest::default();
    file.chunks(4).for_each(|chunk| chunked.update(chunk));
    assert_eq!(whole.finish(), chunked.finish());
}

// SPEC-RECORD-2. Sealing reproduces the independent ordinary and migrated
// envelopes byte for byte, so both bindings encode in the specified order.
#[test]
fn sealing_reproduces_the_independent_envelopes() {
    use newt_hub_protocol::{
        hub::client::{Binding, Position, seal_position},
        roster::Checkpoint,
    };

    let collection = sha256(&vector("Genesis", 0));
    let book: [u8; 16] = hmac_sha256(&[18; 32], &vector("BookId", 0))[..16]
        .try_into()
        .unwrap();
    let at = |head, version, epoch| Checkpoint {
        collection,
        head,
        version,
        epoch,
    };
    let writer = at(sha256(&vector("SignedBody", 0)), 1, 0);
    let ordinary = seal_position(
        &mut entropy(&[8; 12]),
        &[7; 32],
        &Position {
            book,
            revision: 1,
            predecessor: None,
            binding: Binding::Writer(writer),
            locator: &vector("Locator", 0),
        },
    )
    .unwrap();
    assert_eq!(ordinary, vector("Envelope", 0));

    let migration = vector("MigrationBinding", 0);
    let core: [u8; 32] = Codec::new(&V1Bounds, p256_point)
        .decode(MigrationBinding, &migration)
        .unwrap()
        .field(3)
        .unwrap()
        .bytes()
        .unwrap()
        .try_into()
        .unwrap();
    let migrated = |binding, predecessor| {
        seal_position(
            &mut entropy(&[11; 12]),
            &[21; 32],
            &Position {
                book,
                revision: 2,
                predecessor,
                binding,
                locator: &vector("Locator", 0),
            },
        )
    };
    let binding = Binding::Migration {
        parent: writer,
        target: at([0; 32], 2, 1),
        core,
    };
    let source = Some(sha256(&ordinary));
    assert_eq!(migrated(binding, source).unwrap(), vector("Envelope", 1));
    // A migration needs its source as the predecessor.
    assert!(migrated(binding, None).is_err());
    // Another adopting core gives other bytes.
    let other = Binding::Migration {
        parent: writer,
        target: at([0; 32], 2, 1),
        core: [0; 32],
    };
    assert_ne!(migrated(other, source).unwrap(), vector("Envelope", 1));
}

#[test]
fn independent_low_s_signatures_cover_the_validated_preimages() {
    let codec = Codec::new(&V1Bounds, p256_point);
    let mut out = [0; 2048];
    for line in include_str!("fixtures/signatures.txt").lines() {
        let mut parts = line.split_ascii_whitespace();
        let form = form(parts.next().unwrap());
        let expected = hex(parts.next().unwrap());
        let public = hex(parts.next().unwrap()).try_into().unwrap();
        let signature = hex(parts.next().unwrap()).try_into().unwrap();
        let bytes = encode(&codec, form, &mut out, |out| reencode(&expected, out)).unwrap();
        assert_eq!(bytes, expected);
        let digest = sha256(bytes);
        assert!(p256_prehash(&public, &digest, &signature), "{form:?}");
        let mut changed = digest;
        changed[0] ^= 1;
        assert!(!p256_prehash(&public, &changed, &signature), "{form:?}");
    }
}

#[test]
fn independent_record_and_local_sealing_vectors() {
    let codec = Codec::new(&V1Bounds, p256_point);
    let collection = sha256(&vector("Genesis", 0));
    let expected: Vec<_> = include_str!("fixtures/derivations.txt")
        .lines()
        .map(|line| hex(line.split_once(' ').unwrap().1))
        .collect();

    for (index, form) in ["ContentDerivationInfo", "IdDerivationInfo"]
        .into_iter()
        .enumerate()
    {
        let mut key = [0; 32];
        hkdf_sha256(Some(&collection), &[23; 32], &vector(form, 0), &mut key).unwrap();
        assert_eq!(key.as_slice(), expected[7 + index]);
    }
    let mut bucket = [0; 512];
    codec
        .pad_locator(&vector("Locator", 0), &mut bucket)
        .unwrap();
    for (index, key) in [[7; 32], [21; 32]].iter().enumerate() {
        check_seal(Envelope, index, key, &bucket);
    }
    for (index, plain) in ["DeviceCredentials", "CutoverKey"].into_iter().enumerate() {
        let mut key = [0; 32];
        hkdf_sha256(
            None,
            &[22; 32],
            &vector("LocalSealingInfo", index),
            &mut key,
        )
        .unwrap();
        assert_eq!(key.as_slice(), expected[9 + index]);
        check_seal(LocalSealedRecord, index, &key, &vector(plain, 0));
    }
}

#[test]
fn joining_is_a_valid_purpose_in_both_sealing_forms() {
    use newt_hub_protocol::device::seal::Purpose;

    let codec = Codec::new(&V1Bounds, p256_point);
    let mut info = vector("LocalSealingInfo", 0);
    let mut header = vector("LocalSealingHeader", 0);
    for (purpose, accepted) in [(Purpose::Joining as u8, true), (5, false)] {
        *info.last_mut().unwrap() = purpose;
        *header.last_mut().unwrap() = purpose;
        assert_eq!(codec.validate(LocalSealingInfo, &info).is_ok(), accepted);
        assert_eq!(
            codec.validate(LocalSealingHeader, &header).is_ok(),
            accepted
        );
    }
}

fn check_seal(form: Form, index: usize, key: &[u8; 32], plain: &[u8]) {
    let codec = Codec::new(&V1Bounds, p256_point);
    let bytes = vector(&format!("{form:?}"), index);
    let view = codec.decode(form, &bytes).unwrap();
    let aad = view.field(0).unwrap().encoded();
    let nonce = view.field(1).unwrap().bytes().unwrap().try_into().unwrap();
    let mut ciphertext = view.field(2).unwrap().bytes().unwrap().to_vec();
    let mut bad_aad_ciphertext = ciphertext.clone();
    let tag = view.field(3).unwrap().bytes().unwrap().try_into().unwrap();
    open_record(key, nonce, aad, tag, &mut ciphertext).unwrap();
    assert_eq!(ciphertext, plain);
    let mut changed = aad.to_vec();
    changed[0] ^= 1;
    assert!(open_record(key, nonce, &changed, tag, &mut bad_aad_ciphertext).is_err());
}

#[test]
fn recovery_backup_matches_the_independent_entry_and_authenticates_the_anchor() {
    use newt_hub_protocol::backup::{Backup, Error};

    let codec = Codec::new(&V1Bounds, p256_point);
    let anchor = vector("BackupAnchor", 0);
    let digest = sha256(&anchor);
    let expected = include_str!("fixtures/derivations.txt")
        .lines()
        .find_map(|line| line.strip_prefix("backup-entry "))
        .map(hex)
        .unwrap();
    let backup = Backup::new(&[24; 32], digest.first_chunk().unwrap());
    assert_eq!(backup.encode().as_slice(), expected);
    let decoded = Backup::decode(&expected).unwrap();
    assert_eq!(decoded.secret(), &[24; 32]);
    assert!(decoded.matches_anchor(&codec, &anchor));
    let mut substitution = anchor.clone();
    *substitution.last_mut().unwrap() ^= 1;
    assert!(!decoded.matches_anchor(&codec, &substitution));

    let mut entered: Vec<_> = expected
        .iter()
        .map(|&byte| {
            if byte == b'-' {
                b' '
            } else {
                byte.to_ascii_lowercase()
            }
        })
        .collect();
    assert_eq!(
        Backup::decode(&entered).unwrap().anchor_digest(),
        decoded.anchor_digest()
    );
    // Separators are optional per boundary, but never doubled or at the ends.
    let compact: Vec<_> = entered.iter().copied().filter(|&b| b != b' ').collect();
    let mixed: Vec<_> = expected
        .iter()
        .enumerate()
        .filter(|&(index, &byte)| byte != b'-' || index % 4 == 0)
        .map(|(_, &byte)| byte)
        .collect();
    assert!(mixed.len() > compact.len() && mixed.len() < expected.len());
    for accepted in [&compact, &mixed] {
        assert_eq!(
            Backup::decode(accepted).unwrap().anchor_digest(),
            decoded.anchor_digest()
        );
    }
    let doubled = [&expected[..6], b"-", &expected[6..]].concat();
    let leading = [b"-", &expected[..]].concat();
    let trailing = [&expected[..], b" "].concat();
    for rejected in [&doubled, &leading, &trailing] {
        assert_eq!(Backup::decode(rejected).err(), Some(Error::Format));
    }
    entered[5] = if entered[5] == b'a' { b'b' } else { b'a' };
    assert_eq!(Backup::decode(&entered).err(), Some(Error::Check));
    let mut spare = expected;
    let index = spare.len() - 2;
    // A valid last data symbol has an alphabet index divisible by 8.
    spare[index] += 1;
    assert_eq!(Backup::decode(&spare).err(), Some(Error::Format));
}

#[test]
fn rejects_noncanonical_types_fields_and_lengths() {
    let codec = Codec::new(&V1Bounds, p256_point);
    for nonminimal in [&[0x83, 0x18, 17, 1, 1][..], &[0x98, 3, 17, 1, 1]] {
        assert_eq!(
            codec.validate(ContentDerivationInfo, nonminimal),
            Err(Error::NonCanonical.into())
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
    assert_eq!(codec.validate(Locator, &locator), Err(Error::Utf8.into()));
    let mut info = vector("SasInfo", 0);
    info[3] = 31;
    assert_eq!(codec.validate(SasInfo, &info), Err(Error::Schema.into()));
    let start = vector("PairStart", 0);
    for end in 0..start.len() {
        assert!(codec.validate(PairStart, &start[..end]).is_err());
    }
}

#[test]
fn limits_are_applied_before_consuming_each_variable_kind() {
    let codec = Codec::new(&V1Bounds, p256_point);
    // The over-bound declarations are deliberately followed by no payload.
    assert_eq!(
        codec.validate(CaTrust, &[0x82, 0x18, 26, 0x78, 254]),
        Err(Error::Bound.into())
    );
    assert_eq!(
        codec.validate(RotationManifest, &[0x82, 0x18, 24, 0x98, 201]),
        Err(Error::Bound.into())
    );
    // The encoded local record ends with the ciphertext length and tag.
    let sealed = vector("LocalSealedRecord", 0);
    let view = codec.decode(LocalSealedRecord, &sealed).unwrap();
    let start = find(&sealed, view.named(Name::Sealed).unwrap().encoded());
    let mut oversized = sealed[..start].to_vec();
    oversized.extend_from_slice(&[0x59, 0x03, 0x6b]); // 875, without payload
    assert_eq!(
        codec.validate(LocalSealedRecord, &oversized),
        Err(Error::Bound.into())
    );
}

#[test]
fn preserves_unicode_and_checks_padding_and_revision_overflow() {
    let codec = Codec::new(&V1Bounds, p256_point);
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
    assert_eq!(codec.unpad_locator(&out), Err(Error::NonCanonical.into()));
    out[0] = 255;
    assert_eq!(codec.unpad_locator(&out), Err(Error::Bound.into()));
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
    let codec = Codec::new(&V1Bounds, p256_point);
    let device = vector("Device", 0);
    let offset = find(&device, &[0x58, 65]) + 2;
    let mut off_curve = device.clone();
    off_curve[offset + 1..offset + 65].fill(0);
    assert_eq!(codec.validate(Device, &off_curve), Err(Error::Key.into()));
    let mut wrong_prefix = device.clone();
    wrong_prefix[offset] = 0;
    assert_eq!(
        codec.validate(Device, &wrong_prefix),
        Err(Error::Key.into())
    );
    let mut top_bit = device.clone();
    *top_bit.last_mut().unwrap() |= 0x80;
    assert_eq!(codec.validate(Device, &top_bit), Err(Error::Key.into()));
    let mut prime = [0xff; 32];
    prime[0] = 0xed;
    prime[31] = 0x7f;
    let mut large = device;
    let len = large.len();
    large[len - 32..].copy_from_slice(&prime);
    assert_eq!(codec.validate(Device, &large), Err(Error::Key.into()));
    large[len - 32] -= 1;
    assert!(codec.validate(Device, &large).is_ok());
}

#[test]
fn rejects_duplicate_ids_and_keys_across_roles_and_slots() {
    let codec = Codec::new(&V1Bounds, p256_point);
    let a = vector("Device", 0);
    let core = vector("Core", 0);
    let first = find(&core, &a);
    let second = first + a.len();
    let mut duplicate_id = core.clone();
    duplicate_id[second + 2..second + 18].copy_from_slice(&a[2..18]);
    assert_eq!(
        codec.validate(Core, &duplicate_id),
        Err(Error::Duplicate.into())
    );
    let mut decreasing_id = core.clone();
    decreasing_id[second + 2..second + 18].fill(0);
    assert_eq!(
        codec.validate(Core, &decreasing_id),
        Err(Error::Order.into())
    );
    let offset = find(&a, &[0x58, 65]) + 2;
    let mut cross_slot = core.clone();
    cross_slot[second + offset + 67..second + offset + 132]
        .copy_from_slice(&a[offset..offset + 65]);
    assert_eq!(
        codec.validate(Core, &cross_slot),
        Err(Error::Duplicate.into())
    );
    let mut same_member = a.clone();
    same_member[offset + 67..offset + 132].copy_from_slice(&a[offset..offset + 65]);
    assert_eq!(
        codec.validate(Device, &same_member),
        Err(Error::Duplicate.into())
    );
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
        assert_eq!(
            codec.validate(Core, &with_recovery),
            Err(Error::Duplicate.into())
        );
    }
    let mut start = vector("PairStart", 0);
    let second = find(&start, &a) + a.len();
    start[second..].copy_from_slice(&a);
    assert_eq!(
        codec.validate(PairStart, &start),
        Err(Error::Duplicate.into())
    );
}

#[test]
fn rejects_reordered_or_duplicate_commitments_manifests_and_inventory() {
    let codec = Codec::new(&V1Bounds, p256_point);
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
        assert_eq!(codec.validate(form, &invalid), Err(Error::Duplicate.into()));

        let id_offset = find(&row, &[0x50]) + 1;
        let second_id = position + row.len() + id_offset;
        invalid[second_id..second_id + 16].fill(0);
        assert_eq!(codec.validate(form, &invalid), Err(Error::Order.into()));
    }
}

#[test]
fn origin_and_trust_bytes_must_match() {
    let codec = Codec::new(&V1Bounds, p256_point);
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
            Err(Error::Schema.into())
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
    let codec = Codec::new(&V1Bounds, p256_point);
    for line in include_str!("fixtures/wire-invalid.txt").lines() {
        let mut parts = line.split_ascii_whitespace();
        let label = parts.next().unwrap();
        let form = form(parts.next().unwrap());
        let bytes = hex(parts.next().unwrap());
        assert_eq!(
            codec.validate(form, &bytes),
            Err(Error::Schema.into()),
            "{label}"
        );
    }
}

#[test]
fn rejects_noncanonical_ipv6_and_ip_ca_trust() {
    let codec = Codec::new(&V1Bounds, p256_point);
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
        Err(Error::Schema.into())
    );
}

#[test]
fn real_wrap_seals_at_codec_limit_and_opens_from_validated_fields() {
    let codec = Codec::new(&V1Bounds, p256_point);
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
    assert_eq!(body.len(), 86);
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
fn every_variable_bound_is_applied_by_the_codec() {
    struct Exact(Form, usize, usize);
    impl Bounds for Exact {
        fn maximum(&self, form: Form, index: usize) -> Option<usize> {
            if form == self.0 && index == self.1 {
                Some(self.2)
            } else {
                V1Bounds.maximum(form, index)
            }
        }
        fn record_bucket(&self) -> usize {
            V1Bounds.record_bucket()
        }
    }

    let codec = Codec::new(&V1Bounds, p256_point);
    for (form, field) in [
        (Core, Name::Devices),
        (SignedBody, Name::Commitments),
        (RotationManifest, Name::Rows),
        (Inventory, Name::Rows),
        (LocalSealedRecord, Name::Sealed),
        (Locator, Name::Href),
        (Locator, Name::Quote),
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
        assert!(V1Bounds.maximum(form, index).unwrap() >= length);
        assert!(
            Codec::new(&Exact(form, index, length), p256_point)
                .validate(form, &bytes)
                .is_ok()
        );
        assert_eq!(
            Codec::new(&Exact(form, index, length - 1), p256_point).validate(form, &bytes),
            Err(Error::Bound.into()),
            "{form:?} {field:?}"
        );
    }
}

// Each row pins a published v1 limit. The independent fixtures carry the field
// at that exact size and one unit past it, with every other field valid.
#[test]
fn every_frozen_v1_bound_accepts_its_limit_and_refuses_one_more() {
    let codec = Codec::new(&V1Bounds, p256_point);
    let fixtures = include_str!("fixtures/bounds.txt");
    let fixture = |label: &str| {
        let mut parts = fixtures
            .lines()
            .find_map(|line| line.strip_prefix(label)?.strip_prefix(' '))
            .unwrap()
            .split(' ');
        (hex(parts.next().unwrap()), parts.next().unwrap())
    };
    let origin = 267;
    // Fixed widths have no caller bound.
    for (form, index, limit, variable) in [
        (Core, 7, 8, true),
        (SignedBody, 1, 9, true),
        (RotationManifest, 0, 200, true),
        (Inventory, 0, 200, true),
        (LocalSealedRecord, 2, 874, true),
        (Locator, 3, 384, true),
        (Locator, 6, 82, true),
        (CaTrust, 0, 253, true),
        (PairStart, 6, origin, true),
        (BackupAnchor, 1, origin, true),
        (DeviceCredentials, 1, origin, true),
        (PinTrust, 0, origin, true),
        (ServiceProof, 2, origin, true),
        (Receipt, 2, origin, true),
        (Wrap, 2, 86, false),
        (Envelope, 2, 512, false),
    ] {
        let label = format!("{form:?}.{index}");
        let (at, over) = fixture(&label);
        let field = codec.decode(form, &at).unwrap().field(index).unwrap();
        let length = match form {
            Core | SignedBody | RotationManifest | Inventory => field.items().unwrap().count(),
            Locator | CaTrust | PairStart | BackupAnchor | DeviceCredentials | PinTrust
            | ServiceProof | Receipt => field.text().unwrap().len(),
            _ => field.bytes().unwrap().len(),
        };
        assert_eq!(length, limit, "{label}");
        assert_eq!(
            V1Bounds.maximum(form, index),
            variable.then_some(limit),
            "{label}"
        );
        assert_eq!(
            codec.validate(form, &hex(over)),
            Err(Error::Bound.into()),
            "{label}"
        );
    }
}

// A drop row carries only its reason code. Rebuilding its drop from the source
// row must give the independent bytes and digest for each code.
#[test]
fn drop_rows_rebuild_the_independent_drop_for_each_reason() {
    let codec = Codec::new(&V1Bounds, p256_point);
    let drops: Vec<_> = vectors().filter(|(form, ..)| *form == "Drop").collect();
    let rows: Vec<_> = vectors()
        .filter(|(form, ..)| *form == "ManifestRow")
        .map(|(_, bytes, _)| bytes)
        .collect();
    let mut out = [0; 64];
    for (row, (_, drop, digest)) in rows.iter().zip(&drops) {
        let rebuilt = codec.rebuild_drop(row, &mut out).unwrap().unwrap();
        assert_eq!(rebuilt, drop.as_slice());
        assert_eq!(sha256(rebuilt).as_slice(), digest.as_slice());
    }
    assert_eq!(drops.len(), 2);
    assert_ne!(drops[0].1, drops[1].1);
    assert_eq!(codec.rebuild_drop(&rows[2], &mut out), Ok(None));
}

#[test]
fn dns_label_and_name_size_boundaries() {
    struct DnsLimits;
    impl Bounds for DnsLimits {
        fn maximum(&self, form: Form, field: usize) -> Option<usize> {
            (form == CaTrust && form.position(Name::Host) == Some(field)).then_some(256)
        }
        fn record_bucket(&self) -> usize {
            V1Bounds.record_bucket()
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
fn v1_accepts_the_longest_dns_origin_and_matching_ca_descriptor() {
    let codec = Codec::new(&V1Bounds, p256_point);
    let label = "a".repeat(63);
    let host = [
        label.as_str(),
        &label,
        &label,
        &"a".repeat(49),
        "example",
        "com",
    ]
    .join(".");
    let origin = format!("https://{host}:65535");
    assert_eq!(host.len(), 253);
    assert_eq!(origin.len(), 267);
    let mut out = [0; 600];
    let encoded = encode(&codec, BackupAnchor, &mut out, |out| {
        out.array(4)?;
        out.uint(BackupAnchor.tag().unwrap())?;
        out.bytes(&[1; 32])?;
        out.text(&origin)?;
        out.array(2)?;
        out.uint(CaTrust.tag().unwrap())?;
        out.text(&host)
    })
    .unwrap();
    assert_eq!(
        codec
            .decode(BackupAnchor, encoded)
            .unwrap()
            .named(Name::Origin)
            .unwrap()
            .text(),
        Ok(origin.as_str())
    );
}

#[test]
fn origins_reject_numeric_and_hexadecimal_final_labels() {
    let codec = Codec::new(&V1Bounds, p256_point);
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
