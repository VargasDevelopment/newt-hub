//! SPEC-ROSTER-2 kind 1: the authority's add-device body for one
//! authenticated joiner, and the joiner's wrap under SPEC-WRAP-1 / SPEC-WRAP-2.

use super::{
    Checkpoint, Commitment, Error, Id, Member, Result, Row, VerifiedRoster,
    upgrade::{ParentCbor, RawMember, encode_wrap_payload, write_wrap_header},
    wrap_key_id,
};
use crate::{
    Encoder,
    crypto::{self, NetworkEntropy, TryCryptoRng, seal_wrap, seal_wrap_v2, sha256},
    wire::{Form, MAX_SUCCESSORS, Name, Suite, XWING_PK_LEN},
};

// The CBOR heads of a four-field tagged array: [tag, ...3 fields].
pub(super) const BODY_HEAD: [u8; 2] = [0x84, 3];
const WRAP_HEAD: [u8; 2] = [0x84, 7];
const PAYLOAD_LEN: usize = 70;
const MAX_WRAP_HEADER: usize = 160;
pub(super) const SPACE: Error = Error::Wire(crate::Error::Space);

pub struct Add<'a> {
    /// The signed body; the authority signs SHA-256 of these bytes.
    pub body: &'a [u8],
    pub wrap: &'a [u8],
}

impl Row<'_> {
    pub(super) fn encode_v1(
        &self,
        out: &mut Encoder<'_>,
    ) -> core::result::Result<(), crate::Error> {
        let recovery = self.role == 3;
        out.array(if recovery { 4 } else { 5 })?;
        out.bytes(self.id)?;
        if !recovery {
            out.uint(self.role.into())?;
        }
        out.bytes(self.signing)?;
        out.bytes(self.service)?;
        out.bytes(&self.wrap)
    }
}

impl VerifiedRoster {
    /// Whether `descriptor` is a current device with exactly these keys and role.
    ///
    /// A syntactically valid `Device` descriptor belonging to another suite
    /// returns `Ok(false)` rather than an error, so cross-suite pairing lookups
    /// never abort unrelated roster operations.
    pub fn lists(&self, descriptor: &[u8]) -> Result<bool> {
        let Some(member) = self.same_suite_device(descriptor)? else {
            return Ok(false);
        };
        Ok(self.devices().iter().any(|device| device.row() == member))
    }

    /// Whether a current device has `descriptor`'s ID and keys in any role,
    /// as it may after a transfer of authority.
    pub fn lists_keys(&self, descriptor: &[u8]) -> Result<bool> {
        let Some(member) = self.same_suite_device(descriptor)? else {
            return Ok(false);
        };
        Ok(self
            .devices()
            .iter()
            .map(Member::row)
            .any(|device| device.id == member.id && device.keys() == member.keys()))
    }

    fn same_suite_device<'a>(&self, bytes: &'a [u8]) -> Result<Option<Row<'a>>> {
        let view = self.p256.codec().decode(Form::Device, bytes)?;
        if view.named(Name::WrapKey)?.bytes()?.len() != self.suite.wrap_key_len() {
            return Ok(None);
        }
        Ok(Some(Row::decode(view, self.suite)?))
    }

    /// The Suite 1 kind 1 core that adds `joiner` (a canonical device
    /// descriptor) as an ordinary member of this state. For Suite 2 rosters,
    /// use [`Self::add_core_with_parent`] so raw `1,216 B` recipient wrap keys
    /// are extracted on demand from the parent CBOR without storing them in
    /// `VerifiedRoster`.
    pub fn add_core<'a>(&self, joiner: &[u8], out: &'a mut [u8]) -> Result<&'a [u8]> {
        if self.suite != Suite::V1 {
            return Err(Error::Transition);
        }
        let joiner = self.joiner(joiner)?;
        let at = self.checkpoint;
        let mut encoder = Encoder::new(out);
        encoder.array(10)?;
        for value in [Form::Core as u64, 1, 1] {
            encoder.uint(value)?;
        }
        encoder.bytes(&at.collection)?;
        encoder.bytes(&at.head)?;
        for value in [1, next_version(at.version)?, at.epoch] {
            encoder.uint(value)?;
        }
        encoder.array(self.device_count + 1)?;
        let split = self
            .devices()
            .partition_point(|member| member.id < *joiner.id);
        let (before, after) = self.devices().split_at(split);
        let before = before.iter().map(Member::row);
        for member in before.chain([joiner]).chain(after.iter().map(Member::row)) {
            member.encode_v1(&mut encoder)?;
        }
        match &self.recovery {
            Some(recovery) => recovery.row().encode_v1(&mut encoder)?,
            None => encoder.null()?,
        }
        Ok(self.p256.codec().validate(Form::Core, encoder.finish())?)
    }

    /// The suite-aware kind 1 core for Suite 1 or Suite 2, extracting existing
    /// members' raw wrap public keys on demand from `parent_cbor`.
    pub fn add_core_with_parent<'a>(
        &self,
        parent_cbor: &[u8],
        joiner: &[u8],
        out: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        let parent = ParentCbor::verify(self, parent_cbor)?;
        let (joiner_row, joiner_wrap_pk) = self.joiner_with_raw_wrap(joiner)?;
        let at = self.checkpoint;
        let mut encoder = Encoder::new(out);
        encoder.array(if self.suite == Suite::V1 { 10 } else { 11 })?;
        for value in [Form::Core as u64, 1, self.suite.as_u64()] {
            encoder.uint(value)?;
        }
        encoder.bytes(&at.collection)?;
        encoder.bytes(&at.head)?;
        for value in [1, next_version(at.version)?, at.epoch] {
            encoder.uint(value)?;
        }
        encoder.array(self.device_count + 1)?;
        let split = self
            .devices()
            .partition_point(|member| member.id < *joiner_row.id);
        let (before, after) = self.devices().split_at(split);
        for member in before {
            self.raw_member(&parent, member)?.encode(&mut encoder)?;
        }
        RawMember {
            id: joiner_row.id,
            role: joiner_row.role,
            signing: joiner_row.signing,
            service: joiner_row.service,
            wrap_pk: joiner_wrap_pk,
        }
        .encode(&mut encoder)?;
        for member in after {
            self.raw_member(&parent, member)?.encode(&mut encoder)?;
        }
        match &self.recovery {
            Some(recovery) => self.raw_member(&parent, recovery)?.encode(&mut encoder)?,
            None => encoder.null()?,
        }
        if self.suite != Suite::V1 {
            encoder.uint(self.min_suite.as_u64())?;
        }
        Ok(self.p256.codec().validate(Form::Core, encoder.finish())?)
    }

    /// Build the Suite 1 kind 1 body for `add_core`, carrying every current
    /// commitment and committing a fresh wrap of `id_key` and `content_key`
    /// to the joiner. Verify the signed result with `advance` before saving it.
    pub fn add_device<'a>(
        &self,
        joiner: &[u8],
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        id_key: &[u8; 32],
        content_key: &[u8; 32],
        body: &'a mut [u8],
        wrap: &'a mut [u8],
    ) -> Result<Add<'a>> {
        if self.suite != Suite::V1 {
            return Err(Error::Transition);
        }
        let (head, rest) = body.split_at_mut_checked(2).ok_or(SPACE)?;
        head.copy_from_slice(&BODY_HEAD);
        let core_len = self.add_core(joiner, rest)?.len();
        let core_hash = sha256(&rest[..core_len]);
        let joiner = self.joiner(joiner)?;
        let version = next_version(self.checkpoint.version)?;
        let wrap = self.seal_issued_wrap(
            &joiner,
            Checkpoint {
                version,
                ..self.checkpoint
            },
            &core_hash,
            entropy,
            WrapKeys {
                id: id_key,
                content: content_key,
            },
            wrap,
        )?;
        self.finish_add_body(*joiner.id, version, core_len, body, wrap)
    }

    /// Build the suite-aware kind 1 body and wrap for Suite 1 or Suite 2,
    /// extracting existing members' raw wrap keys from `parent_cbor` and
    /// passing `scratch` for Suite 2 X-Wing encapsulation.
    pub fn add_device_with_parent<'a>(
        &self,
        parent_cbor: &[u8],
        joiner: &[u8],
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        keys: (&[u8; 32], &[u8; 32]),
        scratch: &mut [u8],
        outputs: (&'a mut [u8], &'a mut [u8]),
    ) -> Result<Add<'a>> {
        let (body, wrap) = outputs;
        let (head, rest) = body.split_at_mut_checked(2).ok_or(SPACE)?;
        head.copy_from_slice(&BODY_HEAD);
        let core_len = self.add_core_with_parent(parent_cbor, joiner, rest)?.len();
        let core_hash = sha256(&rest[..core_len]);
        let (joiner_row, joiner_wrap_pk) = self.joiner_with_raw_wrap(joiner)?;
        let version = next_version(self.checkpoint.version)?;
        let wrap = self.seal_issued_wrap_for_suite(
            WrapTarget {
                suite: self.suite,
                id: joiner_row.id,
                role: joiner_row.role,
                wrap_pk: joiner_wrap_pk,
                at: Checkpoint {
                    version,
                    ..self.checkpoint
                },
                core_hash: &core_hash,
            },
            entropy,
            WrapKeys {
                id: keys.0,
                content: keys.1,
            },
            scratch,
            wrap,
        )?;
        self.finish_add_body(*joiner_row.id, version, core_len, body, wrap)
    }

    fn finish_add_body<'a>(
        &self,
        joiner_id: Id,
        version: u64,
        core_len: usize,
        body: &'a mut [u8],
        wrap: &'a [u8],
    ) -> Result<Add<'a>> {
        let issued = Commitment {
            id: joiner_id,
            version,
            digest: sha256(wrap),
        };
        let carried = &self.commitments[..self.commitment_count];
        let split = carried.partition_point(|row| row.id < joiner_id);
        let (before, after) = carried.split_at(split);
        let rest = &mut body[2..];
        let mut out = Encoder::new(&mut rest[core_len..]);
        out.array(carried.len() + 1)?;
        for row in before.iter().chain([&issued]).chain(after) {
            out.array(3)?;
            out.bytes(&row.id)?;
            out.uint(row.version)?;
            out.bytes(&row.digest)?;
        }
        out.null()?;
        let len = 2 + core_len + out.finish().len();
        let body = self.p256.codec().validate(Form::SignedBody, &body[..len])?;
        Ok(Add { body, wrap })
    }

    fn device<'a>(&self, descriptor: &'a [u8]) -> Result<Row<'a>> {
        Row::decode(
            self.p256.codec().decode(Form::Device, descriptor)?,
            self.suite,
        )
    }

    fn joiner<'a>(&self, descriptor: &'a [u8]) -> Result<Row<'a>> {
        let joiner = self.device(descriptor)?;
        if joiner.role != 2 || !self.is_fresh(&joiner) {
            return Err(Error::Transition);
        }
        Ok(joiner)
    }

    fn joiner_with_raw_wrap<'a>(&self, descriptor: &'a [u8]) -> Result<(Row<'a>, &'a [u8])> {
        let view = self.p256.codec().decode(Form::Device, descriptor)?;
        let raw_wrap = view.named(Name::WrapKey)?.bytes()?;
        if raw_wrap.len() != self.suite.wrap_key_len() {
            return Err(Error::Transition);
        }
        let row = Row::decode(view, self.suite)?;
        if row.role != 2 || !self.is_fresh(&row) {
            return Err(Error::Transition);
        }
        Ok((row, raw_wrap))
    }

    pub(super) fn seal_issued_wrap<'a>(
        &self,
        recipient: &Row<'_>,
        at: Checkpoint,
        core_hash: &[u8; 32],
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        keys: WrapKeys<'_>,
        wrap: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        self.seal_issued_wrap_for_suite(
            WrapTarget {
                suite: Suite::V1,
                id: recipient.id,
                role: recipient.role,
                wrap_pk: &recipient.wrap,
                at,
                core_hash,
            },
            entropy,
            keys,
            &mut [],
            wrap,
        )
    }

    pub(super) fn seal_issued_wrap_for_suite<'a>(
        &self,
        target: WrapTarget<'_>,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        keys: WrapKeys<'_>,
        scratch: &mut [u8],
        wrap: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        let wrap_id = wrap_key_id(target.suite, target.wrap_pk)?;
        let (head, rest) = wrap.split_at_mut_checked(2).ok_or(SPACE)?;
        head.copy_from_slice(&WRAP_HEAD);
        let mut out = Encoder::new(rest);
        write_wrap_header(
            &mut out,
            target.suite,
            target.core_hash,
            target.at,
            target.id,
            target.role,
            &wrap_id,
        )?;
        let header_len = out.finish().len();
        let (header, tail) = rest.split_at_mut(header_len);
        // Wrap info is the header under its own tag, the second byte.
        let mut info = [0; MAX_WRAP_HEADER];
        let info = info.get_mut(..header_len).ok_or(SPACE)?;
        info.copy_from_slice(header);
        info[1] = Form::WrapInfo as u8;

        let mut payload = encode_wrap_payload(keys.id, keys.content)?;
        let map_err = |error| match error {
            crypto::Error::Entropy | crypto::Error::ClonedState => Error::Entropy,
            _ => Error::Wrap,
        };
        let mut out = Encoder::new(tail);
        match target.suite {
            Suite::V1 => {
                let pk: &[u8; 32] = target.wrap_pk.try_into().map_err(|_| Error::Wrap)?;
                let sealed = seal_wrap(entropy, pk, info, header, &mut payload[..PAYLOAD_LEN])
                    .map_err(map_err)?;
                payload[PAYLOAD_LEN..].copy_from_slice(&sealed.tag);
                out.bytes(&sealed.encapsulation)?;
            }
            Suite::V2 => {
                let pk: &[u8; XWING_PK_LEN] = target.wrap_pk.try_into().map_err(|_| Error::Wrap)?;
                let sealed = seal_wrap_v2(
                    entropy,
                    pk,
                    info,
                    header,
                    &mut payload[..PAYLOAD_LEN],
                    scratch,
                )
                .map_err(map_err)?;
                payload[PAYLOAD_LEN..].copy_from_slice(&sealed.tag);
                out.bytes(&sealed.encapsulation)?;
            }
        }
        out.bytes(&payload[..])?;
        let len = 2 + header_len + out.finish().len();
        Ok(self.p256.codec().validate(Form::Wrap, &wrap[..len])?)
    }
}

pub(super) struct WrapTarget<'a> {
    pub(super) suite: Suite,
    pub(super) id: &'a Id,
    pub(super) role: u8,
    pub(super) wrap_pk: &'a [u8],
    pub(super) at: Checkpoint,
    pub(super) core_hash: &'a [u8; 32],
}

pub(super) struct WrapKeys<'a> {
    pub(super) id: &'a [u8; 32],
    pub(super) content: &'a [u8; 32],
}

pub(super) fn next_version(version: u64) -> Result<u64> {
    version
        .checked_add(1)
        .filter(|&next| next <= MAX_SUCCESSORS)
        .ok_or(Error::Counter)
}

/// Encode [signed body, signature] as a signed successor.
pub fn signed_successor<'a>(
    body: &[u8],
    signature: &[u8; 64],
    out: &'a mut [u8],
) -> core::result::Result<&'a [u8], crate::Error> {
    let mut encoder = Encoder::new(out);
    encoder.array(3)?;
    encoder.uint(Form::SignedSuccessor as u64)?;
    encoder.raw(body)?;
    encoder.bytes(signature)?;
    Ok(encoder.finish())
}
