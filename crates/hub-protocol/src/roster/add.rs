//! SPEC-ROSTER-2 kind 1: the authority's add-device body for one
//! authenticated joiner, and the joiner's wrap under SPEC-WRAP-1.

use zeroize::Zeroizing;

use super::{Checkpoint, Commitment, Error, Member, Result, Row, VerifiedRoster};
use crate::{
    Encoder,
    crypto::{self, NetworkEntropy, TryCryptoRng, seal_wrap, sha256},
    wire::{Form, MAX_SUCCESSORS},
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
    pub(super) fn encode(&self, out: &mut Encoder<'_>) -> core::result::Result<(), crate::Error> {
        let recovery = self.role == 3;
        out.array(if recovery { 4 } else { 5 })?;
        out.bytes(self.id)?;
        if !recovery {
            out.uint(self.role.into())?;
        }
        out.bytes(self.signing)?;
        out.bytes(self.service)?;
        out.bytes(self.wrap)
    }
}

impl VerifiedRoster {
    /// Whether `descriptor` is a current device with exactly these keys and role.
    pub fn lists(&self, descriptor: &[u8]) -> Result<bool> {
        let member = self.device(descriptor)?;
        Ok(self.devices().iter().any(|device| device.row() == member))
    }

    /// Whether a current device has `descriptor`'s ID and keys in any role,
    /// as it may after a transfer of authority.
    pub fn lists_keys(&self, descriptor: &[u8]) -> Result<bool> {
        let member = self.device(descriptor)?;
        Ok(self
            .devices()
            .iter()
            .map(Member::row)
            .any(|device| device.id == member.id && device.keys() == member.keys()))
    }

    /// The kind 1 core that adds `joiner` (a canonical device descriptor) as
    /// an ordinary member of this state.
    pub fn add_core<'a>(&self, joiner: &[u8], out: &'a mut [u8]) -> Result<&'a [u8]> {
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
            member.encode(&mut encoder)?;
        }
        match &self.recovery {
            Some(recovery) => recovery.row().encode(&mut encoder)?,
            None => encoder.null()?,
        }
        Ok(self.p256.codec().validate(Form::Core, encoder.finish())?)
    }

    /// Build the kind 1 body for `add_core`, carrying every current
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
        let (head, rest) = body.split_at_mut_checked(2).ok_or(SPACE)?;
        head.copy_from_slice(&BODY_HEAD);
        let core_len = self.add_core(joiner, rest)?.len();
        let core_hash = sha256(&rest[..core_len]);
        let joiner = self.joiner(joiner)?;
        let version = next_version(self.checkpoint.version)?;
        let wrap = self.seal_issued_wrap(
            &joiner,
            Checkpoint {
                version: next_version(self.checkpoint.version)?,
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
        let issued = Commitment {
            id: *joiner.id,
            version,
            digest: sha256(wrap),
        };

        let carried = &self.commitments[..self.commitment_count];
        let split = carried.partition_point(|row| row.id < *joiner.id);
        let (before, after) = carried.split_at(split);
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
        Row::decode(self.p256.codec().decode(Form::Device, descriptor)?)
    }

    fn joiner<'a>(&self, descriptor: &'a [u8]) -> Result<Row<'a>> {
        let joiner = self.device(descriptor)?;
        if joiner.role != 2 || !self.is_fresh(&joiner) {
            return Err(Error::Transition);
        }
        Ok(joiner)
    }

    pub(super) fn seal_issued_wrap<'a>(
        &self,
        joiner: &Row<'_>,
        at: Checkpoint,
        core_hash: &[u8; 32],
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        keys: WrapKeys<'_>,
        wrap: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        let (head, rest) = wrap.split_at_mut_checked(2).ok_or(SPACE)?;
        head.copy_from_slice(&WRAP_HEAD);
        let mut out = Encoder::new(rest);
        out.array(9)?;
        out.uint(Form::WrapHeader as u64)?;
        out.bytes(core_hash)?;
        out.uint(at.version)?;
        out.uint(at.epoch)?;
        out.bytes(&at.collection)?;
        out.uint(1)?;
        out.bytes(joiner.id)?;
        out.uint(joiner.role.into())?;
        out.bytes(joiner.wrap)?;
        let header_len = out.finish().len();
        let header = &rest[..header_len];
        // Wrap info is the header under its own tag, the second byte.
        let mut info = [0; MAX_WRAP_HEADER];
        let info = info.get_mut(..header_len).ok_or(SPACE)?;
        info.copy_from_slice(header);
        info[1] = Form::WrapInfo as u8;

        let mut payload = Zeroizing::new([0; PAYLOAD_LEN + 16]);
        let mut out = Encoder::new(&mut payload[..PAYLOAD_LEN]);
        out.array(3)?;
        out.uint(Form::WrapPayload as u64)?;
        out.bytes(keys.id)?;
        out.bytes(keys.content)?;
        let sealed = seal_wrap(
            entropy,
            joiner.wrap,
            info,
            header,
            &mut payload[..PAYLOAD_LEN],
        )
        .map_err(|error| match error {
            crypto::Error::Entropy | crypto::Error::ClonedState => Error::Entropy,
            _ => Error::Wrap,
        })?;
        payload[PAYLOAD_LEN..].copy_from_slice(&sealed.tag);

        let mut out = Encoder::new(&mut rest[header_len..]);
        out.bytes(&sealed.encapsulation)?;
        out.bytes(&payload[..])?;
        let len = 2 + header_len + out.finish().len();
        Ok(self.p256.codec().validate(Form::Wrap, &wrap[..len])?)
    }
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
