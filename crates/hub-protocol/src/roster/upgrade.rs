//! Suite 2 (`kind = 8`) upgrade rotation, parent CBOR key extraction, and
//! suite-aware descriptor/genesis builders.

use zeroize::Zeroizing;

use super::{
    Checkpoint, Error, Hash, Id, MAX_ROTATION_WRAP_V2, Member, Removal, Result, VerifiedRoster,
    add::{BODY_HEAD, SPACE, WrapKeys, WrapTarget, next_version},
    wrap_key_id,
};
use crate::{
    Encoder,
    crypto::{NetworkEntropy, TryCryptoRng, sha256},
    wire::{Codec, Fault, Form, MAX_DEVICES, Name, Suite, View, core_suites, genesis_suites},
};

/// Borrowed descriptor row extracted directly from a verified parent CBOR
/// object (`Genesis`, `SignedBody`, or `SignedSuccessor`).
#[derive(Clone, Copy)]
pub(super) struct RawMember<'a> {
    pub id: &'a Id,
    pub role: u8,
    pub signing: &'a [u8; 65],
    pub service: &'a [u8; 65],
    pub wrap_pk: &'a [u8],
}

impl RawMember<'_> {
    pub(super) fn encode(&self, out: &mut Encoder<'_>) -> core::result::Result<(), crate::Error> {
        let recovery = self.role == 3;
        out.array(if recovery { 4 } else { 5 })?;
        out.bytes(self.id)?;
        if !recovery {
            out.uint(self.role.into())?;
        }
        out.bytes(self.signing)?;
        out.bytes(self.service)?;
        out.bytes(self.wrap_pk)
    }
}

/// Validated parent roster CBOR matching a `VerifiedRoster`'s exact checkpoint.
pub(super) enum ParentCbor<'a> {
    Genesis(View<'a>),
    Core(View<'a>),
}

impl<'a> ParentCbor<'a> {
    pub(super) fn verify(roster: &VerifiedRoster, bytes: &'a [u8]) -> Result<Self> {
        let codec = roster.p256.codec();
        let at = roster.checkpoint;
        let map_parent_err = |err: Fault| match err {
            Fault::Unavailable => Error::Unavailable,
            Fault::Form(_) => Error::Parent,
        };
        if at.version == 0 {
            let genesis = codec.decode(Form::Genesis, bytes).map_err(map_parent_err)?;
            if sha256(genesis.encoded()) != at.collection || at.head != at.collection {
                return Err(Error::Parent);
            }
            let (suite, min_suite) = genesis_suites(genesis)?;
            if suite != roster.suite || min_suite != roster.min_suite {
                return Err(Error::Parent);
            }
            return Ok(Self::Genesis(genesis));
        }
        let body = match codec.decode(Form::SignedSuccessor, bytes) {
            Ok(signed) => signed.field(0)?.view(Form::SignedBody),
            Err(Fault::Unavailable) => return Err(Error::Unavailable),
            Err(Fault::Form(_)) => codec
                .decode(Form::SignedBody, bytes)
                .map_err(map_parent_err)?,
        };
        if sha256(body.encoded()) != at.head {
            return Err(Error::Parent);
        }
        let core = body.field(0)?.view(Form::Core);
        let (suite, min_suite) = core_suites(core)?;
        if suite != roster.suite
            || min_suite != roster.min_suite
            || core.field(2)?.bytes()? != at.collection
            || core.field(5)?.uint()? != at.version
            || core.field(6)?.uint()? != at.epoch
        {
            return Err(Error::Parent);
        }
        Ok(Self::Core(core))
    }

    pub(super) fn wrap_key(&self, suite: Suite, wanted: &Id) -> Result<&'a [u8]> {
        match *self {
            Self::Genesis(genesis) => {
                let dev = genesis.named(Name::Initial)?.view(Form::Device);
                if dev.named(Name::Id)?.bytes()? == wanted {
                    let key = dev.named(Name::WrapKey)?.bytes()?;
                    if key.len() == suite.wrap_key_len() {
                        return Ok(key);
                    }
                }
                Err(Error::Parent)
            }
            Self::Core(core) => {
                for row in core.named(Name::Devices)?.items()? {
                    let dev = row?.view(Form::Device);
                    if dev.named(Name::Id)?.bytes()? == wanted {
                        let key = dev.named(Name::WrapKey)?.bytes()?;
                        if key.len() == suite.wrap_key_len() {
                            return Ok(key);
                        }
                    }
                }
                let rec = core.named(Name::Recovery)?;
                if !rec.is_null() {
                    let rec = rec.view(Form::Recovery);
                    if rec.named(Name::Id)?.bytes()? == wanted {
                        let key = rec.named(Name::WrapKey)?.bytes()?;
                        if key.len() == suite.wrap_key_len() {
                            return Ok(key);
                        }
                    }
                }
                Err(Error::Parent)
            }
        }
    }
}

/// Target suite, minimum suite floor, and upgraded recipient wrap keys for a
/// `kind = 8` suite / key-upgrade rotation.
pub struct UpgradePlan<'a> {
    pub new_suite: Suite,
    pub new_min_suite: Suite,
    pub devices: &'a [(&'a Id, &'a [u8])],
    pub recovery: Option<&'a [u8]>,
}

impl VerifiedRoster {
    /// Extract a current recipient's raw wrap public key (`32 B` for Suite 1,
    /// `1,216 B` for Suite 2) on demand from the parent CBOR slice (`Genesis`,
    /// `SignedBody`, or `SignedSuccessor`) without allocating or storing raw
    /// Suite 2 keys inside `VerifiedRoster`.
    pub fn extract_wrap_key<'a>(&self, parent_cbor: &'a [u8], recipient: &Id) -> Result<&'a [u8]> {
        let member = self.recipient(recipient).ok_or(Error::Transition)?;
        let parent = ParentCbor::verify(self, parent_cbor)?;
        let raw = parent.wrap_key(self.suite, recipient)?;
        if wrap_key_id(self.suite, raw)? != member.wrap {
            return Err(Error::Parent);
        }
        Ok(raw)
    }

    pub(super) fn raw_member<'a>(
        &'a self,
        parent: &ParentCbor<'a>,
        member: &'a Member,
    ) -> Result<RawMember<'a>> {
        let wrap_pk = parent.wrap_key(self.suite, &member.id)?;
        if wrap_key_id(self.suite, wrap_pk)? != member.wrap {
            return Err(Error::Parent);
        }
        Ok(RawMember {
            id: &member.id,
            role: member.role,
            signing: &member.signing,
            service: &member.service,
            wrap_pk,
        })
    }

    /// Build the canonical `kind = 8` (suite / key-upgrade rotation) `Core`
    /// upgrading all retained devices (and Recovery, when present) to
    /// `plan.new_suite` wrap public keys and ratcheting `min_suite` to
    /// `plan.new_min_suite`.
    pub fn upgrade_suite_core<'a>(
        &self,
        plan: &UpgradePlan<'_>,
        out: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        if plan.new_suite != Suite::V2
            || plan.new_suite < self.suite
            || plan.new_min_suite < self.min_suite
            || plan.new_min_suite > plan.new_suite
            || plan.devices.len() != self.device_count
            || plan.recovery.is_some() != self.recovery.is_some()
        {
            return Err(Error::Transition);
        }
        let at = self.checkpoint;
        let next_epoch = at.epoch.checked_add(1).ok_or(Error::Counter)?;
        let next_ver = next_version(at.version)?;
        let mut encoder = Encoder::new(out);
        encoder.array(11)?;
        for value in [Form::Core as u64, 1, plan.new_suite.as_u64()] {
            encoder.uint(value)?;
        }
        encoder.bytes(&at.collection)?;
        encoder.bytes(&at.head)?;
        for value in [8, next_ver, next_epoch] {
            encoder.uint(value)?;
        }
        encoder.array(self.device_count)?;
        let mut any_changed = plan.new_suite > self.suite || plan.new_min_suite > self.min_suite;
        for member in self.devices() {
            let wrap_pk = find_upgraded(plan.devices, &member.id)?;
            if wrap_pk.len() != plan.new_suite.wrap_key_len() {
                return Err(Error::Transition);
            }
            if plan.new_suite == self.suite && wrap_key_id(plan.new_suite, wrap_pk)? != member.wrap
            {
                any_changed = true;
            }
            RawMember {
                id: &member.id,
                role: member.role,
                signing: &member.signing,
                service: &member.service,
                wrap_pk,
            }
            .encode(&mut encoder)?;
        }
        match (&self.recovery, plan.recovery) {
            (Some(recovery), Some(wrap_pk)) => {
                if wrap_pk.len() != plan.new_suite.wrap_key_len() {
                    return Err(Error::Transition);
                }
                if plan.new_suite == self.suite
                    && wrap_key_id(plan.new_suite, wrap_pk)? != recovery.wrap
                {
                    any_changed = true;
                }
                RawMember {
                    id: &recovery.id,
                    role: 3,
                    signing: &recovery.signing,
                    service: &recovery.service,
                    wrap_pk,
                }
                .encode(&mut encoder)?;
            }
            (None, None) => encoder.null()?,
            _ => return Err(Error::Transition),
        }
        if !any_changed {
            return Err(Error::Transition);
        }
        encoder.uint(plan.new_min_suite.as_u64())?;
        Ok(self.p256.codec().validate(Form::Core, encoder.finish())?)
    }

    /// Build the canonical `kind = 8` `SignedBody` and fresh Suite 2 wraps for
    /// every surviving member (and Recovery, when present).
    pub fn upgrade_suite<'a>(
        &self,
        plan: &UpgradePlan<'_>,
        manifest: &[u8],
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        keys: (&[u8; 32], &[u8; 32]),
        scratch: &mut [u8],
        outputs: (&'a mut [u8], &'a mut [[u8; MAX_ROTATION_WRAP_V2]]),
    ) -> Result<Removal<'a, MAX_ROTATION_WRAP_V2>> {
        let (body, wraps) = outputs;
        validate_manifest(&self.p256.codec(), manifest)?;
        let (head, rest) = body.split_at_mut_checked(2).ok_or(SPACE)?;
        head.copy_from_slice(&BODY_HEAD);
        let core_len = self.upgrade_suite_core(plan, rest)?.len();
        let core = sha256(&rest[..core_len]);
        let at = Checkpoint {
            epoch: self.checkpoint.epoch.checked_add(1).ok_or(Error::Counter)?,
            version: next_version(self.checkpoint.version)?,
            ..self.checkpoint
        };
        let mut lengths = [0; MAX_DEVICES + 1];
        let size = self.device_count + usize::from(self.recovery.is_some());
        let wraps = wraps.get_mut(..size).ok_or(SPACE)?;
        let mut out = Encoder::new(&mut rest[core_len..]);
        out.array(size)?;

        let mut devices = self.devices().iter().peekable();
        let mut recovery = self.recovery.iter().peekable();
        for (wrap, length) in wraps.iter_mut().zip(&mut lengths) {
            let (member, wrap_pk) = match (devices.peek(), recovery.peek()) {
                (Some(dev), Some(rec)) if rec.id < dev.id => {
                    let rec = recovery.next().ok_or(Error::Transition)?;
                    (rec, plan.recovery.ok_or(Error::Transition)?)
                }
                (Some(_), _) => {
                    let dev = devices.next().ok_or(Error::Transition)?;
                    (dev, find_upgraded(plan.devices, &dev.id)?)
                }
                _ => {
                    let rec = recovery.next().ok_or(Error::Transition)?;
                    (rec, plan.recovery.ok_or(Error::Transition)?)
                }
            };
            let bytes = self.seal_issued_wrap_for_suite(
                WrapTarget {
                    suite: plan.new_suite,
                    id: &member.id,
                    role: member.role,
                    wrap_pk,
                    at,
                    core_hash: &core,
                },
                entropy,
                WrapKeys {
                    id: keys.0,
                    content: keys.1,
                },
                scratch,
                wrap,
            )?;
            *length = bytes.len();
            out.array(3)?;
            out.bytes(&member.id)?;
            out.uint(at.version)?;
            out.bytes(&sha256(bytes))?;
        }
        out.raw(manifest)?;
        let len = 2 + core_len + out.finish().len();
        let body = self.p256.codec().validate(Form::SignedBody, &body[..len])?;
        Ok(Removal {
            body,
            wraps,
            lengths,
        })
    }
}

fn find_upgraded<'a>(list: &[(&Id, &'a [u8])], wanted: &Id) -> Result<&'a [u8]> {
    list.iter()
        .find_map(|&(id, pk)| (id == wanted).then_some(pk))
        .ok_or(Error::Transition)
}

pub(super) fn validate_manifest(codec: &Codec<'_>, manifest: &[u8]) -> Result<()> {
    let mut input = crate::Decoder::new(manifest);
    input.array(4)?;
    let form = match input.uint()? {
        tag if Some(tag) == Form::RotationManifest.tag() => Form::RotationManifest,
        tag if Some(tag) == Form::ManifestRoot.tag() => Form::ManifestRoot,
        _ => return Err(Error::Manifest),
    };
    codec.validate(form, manifest)?;
    Ok(())
}

/// Encode a canonical `Device` descriptor (Suite 1 `32 B` or Suite 2 `1,216 B`
/// wrap key) and validate it with `codec`.
pub fn encode_device<'a>(
    codec: &Codec<'_>,
    id: &Id,
    role: u8,
    signing: &[u8; 65],
    service: &[u8; 65],
    wrap_pk: &[u8],
    out: &'a mut [u8],
) -> Result<&'a [u8]> {
    Ok(crate::wire::encode(codec, Form::Device, out, |enc| {
        enc.array(5)?;
        enc.bytes(id)?;
        enc.uint(role.into())?;
        enc.bytes(signing)?;
        enc.bytes(service)?;
        enc.bytes(wrap_pk)
    })?)
}

/// Encode a canonical `Recovery` descriptor (Suite 1 `32 B` or Suite 2
/// `1,216 B` wrap key) and validate it with `codec`.
pub fn encode_recovery<'a>(
    codec: &Codec<'_>,
    id: &Id,
    signing: &[u8; 65],
    service: &[u8; 65],
    wrap_pk: &[u8],
    out: &'a mut [u8],
) -> Result<&'a [u8]> {
    Ok(crate::wire::encode(codec, Form::Recovery, out, |enc| {
        enc.array(4)?;
        enc.bytes(id)?;
        enc.bytes(signing)?;
        enc.bytes(service)?;
        enc.bytes(wrap_pk)
    })?)
}

/// Encode a canonical `Genesis` form for Suite 1 (4 items, implicit
/// `min_suite = 1`) or Suite 2 (5 items, explicit `min_suite`).
pub fn encode_genesis<'a>(
    codec: &Codec<'_>,
    suite: Suite,
    min_suite: Suite,
    initial_device: &[u8],
    out: &'a mut [u8],
) -> Result<&'a [u8]> {
    if min_suite > suite {
        return Err(Error::Transition);
    }
    Ok(crate::wire::encode(
        codec,
        Form::Genesis,
        out,
        |enc| match suite {
            Suite::V1 => {
                enc.array(4)?;
                enc.uint(Form::Genesis as u64)?;
                enc.uint(1)?;
                enc.uint(1)?;
                enc.raw(initial_device)
            }
            Suite::V2 => {
                enc.array(5)?;
                enc.uint(Form::Genesis as u64)?;
                enc.uint(1)?;
                enc.uint(2)?;
                enc.raw(initial_device)?;
                enc.uint(min_suite.as_u64())
            }
        },
    )?)
}

/// Helper to build a canonical wrap header and info for Suite 1 or Suite 2.
pub(super) fn write_wrap_header(
    out: &mut Encoder<'_>,
    suite: Suite,
    core_hash: &Hash,
    at: Checkpoint,
    recipient: &Id,
    role: u8,
    wrap_id: &[u8; 32],
) -> core::result::Result<(), crate::Error> {
    out.array(9)?;
    out.uint(Form::WrapHeader as u64)?;
    out.bytes(core_hash)?;
    out.uint(at.version)?;
    out.uint(at.epoch)?;
    out.bytes(&at.collection)?;
    out.uint(suite.as_u64())?;
    out.bytes(recipient)?;
    out.uint(role.into())?;
    out.bytes(wrap_id)
}

/// Encode `[WrapPayload, id_key, content_key]` into a `Zeroizing<[u8; 86]>`
/// (70-byte plaintext plus 16-byte tag room) wiped automatically on `Drop`.
pub(super) fn encode_wrap_payload(
    id_key: &[u8; 32],
    content_key: &[u8; 32],
) -> Result<Zeroizing<[u8; 86]>> {
    let mut payload = Zeroizing::new([0u8; 86]);
    let mut out = Encoder::new(&mut payload[..70]);
    out.array(3)?;
    out.uint(Form::WrapPayload as u64)?;
    out.bytes(id_key)?;
    out.bytes(content_key)?;
    Ok(payload)
}
