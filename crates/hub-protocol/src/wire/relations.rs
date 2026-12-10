//! Cross-field wire relations checked after structural CBOR decoding.

use crate::{Error, canonical_x25519};

use super::{Form, Name, Suite, Value, View, origin, suite};

/// What a form's fields require of each other. Out of line: `Codec::form`
/// recurses, and every level would carry this frame.
#[inline(never)]
pub(super) fn check(
    form: Form,
    view: View<'_>,
    count: usize,
    max_suite: Suite,
) -> Result<(), Error> {
    match form {
        Form::Device | Form::Recovery => same_member(&member(view)?),
        Form::Genesis => {
            let s = Suite::from_u64(view.field(1)?.uint()?)?;
            let expected_count = if s == Suite::V1 { 4 } else { 5 };
            if count != expected_count {
                return Err(Error::Schema);
            }
            let _ = suite::genesis_suites(view)?;
            let initial = view.named(Name::Initial)?.view(Form::Device);
            if initial.named(Name::Role)?.uint()? != 1
                || initial.named(Name::WrapKey)?.bytes()?.len() != s.wrap_key_len()
            {
                return Err(Error::Schema);
            }
            Ok(())
        }
        Form::Core => {
            let s = Suite::from_u64(view.field(1)?.uint()?)?;
            let expected_count = if s == Suite::V1 { 10 } else { 11 };
            let kind = view.field(4)?.uint()?;
            if count != expected_count || (s == Suite::V1 && kind == 8) {
                return Err(Error::Schema);
            }
            let _ = suite::core_suites(view)?;
            roster(view.named(Name::Devices)?, view.named(Name::Recovery)?, s)
        }
        Form::WrapHeader | Form::WrapInfo => {
            let s = Suite::from_u64(view.field(4)?.uint()?)?;
            if s == Suite::V1 {
                let key: &[u8; 32] = view
                    .field(7)?
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::Schema)?;
                if !canonical_x25519(key) {
                    return Err(Error::Key);
                }
            }
            Ok(())
        }
        Form::Wrap => {
            let s = Suite::from_u64(view.field(0)?.view(Form::WrapHeader).field(4)?.uint()?)?;
            if view.field(1)?.bytes()?.len() != s.encapsulation_len() {
                return Err(Error::Schema);
            }
            Ok(())
        }
        Form::PairStart => {
            let (selected, _agile) = suite::pair_start_suites(view)?;
            if selected > max_suite {
                return Err(Error::Schema);
            }
            let peer_a = member(view.named(Name::PeerA)?.view(Form::Device))?;
            let peer_b = member(view.named(Name::PeerB)?.view(Form::Device))?;
            if peer_a.keys[2].len() != selected.wrap_key_len()
                || peer_b.keys[2].len() != selected.wrap_key_len()
            {
                return Err(Error::Schema);
            }
            distinguish(&peer_a, &peer_b)?;
            match_trust(view)
        }
        Form::BackupAnchor | Form::DeviceCredentials => match_trust(view),
        Form::LocalSealedRecord => {
            let purpose = view
                .field(0)?
                .view(Form::LocalSealingHeader)
                .field(3)?
                .uint()?;
            if purpose == 2 && view.named(Name::Sealed)?.bytes()?.len() != 106 {
                return Err(Error::Schema);
            }
            Ok(())
        }
        Form::ManifestRow => check_manifest_row(view),
        Form::ManifestRoot if view.field(1)?.uint()? == 0 => {
            if view.field(2)?.bytes()? != [0; 32] {
                return Err(Error::Schema);
            }
            Ok(())
        }
        Form::RecordHeader => match_migration_source(view),
        _ => Ok(()),
    }
}

struct Member<'a> {
    id: &'a [u8],
    keys: [&'a [u8]; 3],
}

fn member(view: View<'_>) -> Result<Member<'_>, Error> {
    Ok(Member {
        id: view.named(Name::Id)?.bytes()?,
        keys: [
            view.named(Name::Signing)?.bytes()?,
            view.named(Name::Service)?.bytes()?,
            view.named(Name::WrapKey)?.bytes()?,
        ],
    })
}

fn same_member(member: &Member<'_>) -> Result<(), Error> {
    if member.keys[0] == member.keys[1] {
        return Err(Error::Duplicate);
    }
    Ok(())
}

fn distinguish(a: &Member<'_>, b: &Member<'_>) -> Result<(), Error> {
    if a.id == b.id || a.keys.iter().any(|key| b.keys.contains(key)) {
        return Err(Error::Duplicate);
    }
    Ok(())
}

fn roster(devices: Value<'_>, recovery: Value<'_>, suite: Suite) -> Result<(), Error> {
    let wrap_len = suite.wrap_key_len();
    let recovery = if recovery.is_null() {
        None
    } else {
        let rec = member(recovery.view(Form::Recovery))?;
        if rec.keys[2].len() != wrap_len {
            return Err(Error::Schema);
        }
        Some(rec)
    };
    // Revisit validated rows to check cross-slot collisions without a key table.
    let mut authority_count = 0;
    for (index, row) in devices.items()?.enumerate() {
        let row = row?.view(Form::Device);
        let current = member(row)?;
        if current.keys[2].len() != wrap_len {
            return Err(Error::Schema);
        }
        authority_count += usize::from(row.named(Name::Role)?.uint()? == 1);
        if let Some(recovery) = &recovery {
            distinguish(&current, recovery)?;
        }
        for earlier in devices.items()?.take(index) {
            distinguish(&current, &member(earlier?.view(Form::Device))?)?;
        }
    }
    if authority_count != 1 {
        return Err(Error::Schema);
    }
    Ok(())
}

fn match_trust(view: View<'_>) -> Result<(), Error> {
    let origin = view.named(Name::Origin)?.text()?;
    let trust = view.named(Name::Trust)?;
    let matched = if Some(trust.tag()?) == Form::CaTrust.tag() {
        let value = trust.view(Form::CaTrust).named(Name::Host)?.text()?;
        origin::host(origin) == Some(value)
    } else {
        origin == trust.view(Form::PinTrust).named(Name::Origin)?.text()?
    };
    if !matched {
        return Err(Error::Schema);
    }
    Ok(())
}

// Both outcomes are the source's next revision, so the source needs one.
fn check_manifest_row(view: View<'_>) -> Result<(), Error> {
    let replacement = view.named(Name::Replacement)?;
    let reason = view.named(Name::Reason)?;
    let revision = view
        .named(Name::Source)?
        .view(Form::InventoryRow)
        .named(Name::Revision)?
        .uint()?;
    if replacement.is_null() == reason.is_null() || revision >= u64::from(u32::MAX) {
        return Err(Error::Schema);
    }
    Ok(())
}

fn match_migration_source(view: View<'_>) -> Result<(), Error> {
    let binding = view.named(Name::Binding)?;
    if Some(binding.tag()?) == Form::MigrationBinding.tag() {
        let source = binding.view(Form::MigrationBinding).named(Name::Digest)?;
        if source.encoded() != view.named(Name::Predecessor)?.encoded() {
            return Err(Error::Schema);
        }
    }
    Ok(())
}
