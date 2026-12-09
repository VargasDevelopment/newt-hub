//! SPEC-ROSTER-2 removal of one ordinary device by the main Newt.
use super::{
    Checkpoint, Error, Id, Result, VerifiedRoster,
    add::{BODY_HEAD, SPACE, WrapKeys, next_version},
};
use crate::{
    Encoder,
    crypto::{NetworkEntropy, TryCryptoRng, sha256},
    wire::{Form, MAX_DEVICES},
};

pub const MAX_ROTATION_WRAP: usize = 265;

pub struct Removal<'a> {
    pub body: &'a [u8],
    pub wraps: &'a [[u8; MAX_ROTATION_WRAP]],
    lengths: [usize; MAX_DEVICES + 1],
}

impl Removal<'_> {
    pub fn issued(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.wraps
            .iter()
            .zip(&self.lengths[..self.wraps.len()])
            .map(|(wrap, size)| &wrap[..*size])
    }
}

impl VerifiedRoster {
    /// The exact kind 2 core for removal of one named ordinary device.
    pub fn remove_core<'a>(&self, removed: &Id, out: &'a mut [u8]) -> Result<&'a [u8]> {
        if !self
            .devices()
            .iter()
            .any(|member| member.role == 2 && &member.id == removed)
        {
            return Err(Error::Transition);
        }
        let at = self.checkpoint;
        let mut out = Encoder::new(out);
        out.array(10)?;
        for value in [Form::Core as u64, 1, 1] {
            out.uint(value)?;
        }
        out.bytes(&at.collection)?;
        out.bytes(&at.head)?;
        for value in [
            2,
            next_version(at.version)?,
            at.epoch.checked_add(1).ok_or(Error::Counter)?,
        ] {
            out.uint(value)?;
        }
        out.array(self.device_count - 1)?;
        for member in self.devices().iter().filter(|member| &member.id != removed) {
            member.row().encode(&mut out)?;
        }
        match &self.recovery {
            Some(recovery) => recovery.row().encode(&mut out)?,
            None => out.null()?,
        }
        Ok(out.finish())
    }

    /// Return the exact core digest and a conservative admission bound for
    /// the device's body buffer. Each row reserves its widest v1 revision.
    pub fn removal_capacity(
        &self,
        removed: &Id,
        max_body: usize,
        work: &mut [u8],
    ) -> Result<([u8; 32], u8)> {
        let core = self.remove_core(removed, work)?;
        let recipients = self.device_count - 1 + usize::from(self.recovery.is_some());
        // One commitment array head and at most 54 bytes per commitment.
        // The bounded successor version uses at most two CBOR bytes.
        let commitments = 1 + recipients * (1 + 17 + 2 + 34);
        // The manifest tag, outer array and widest permitted list head.
        let fixed = BODY_HEAD.len() + core.len() + commitments + 5;
        let room = max_body.checked_sub(fixed).ok_or(SPACE)?;
        let row = 1 + (1 + 17 + 5 + 34) + 34 + 1;
        let max = (room / row).min(crate::wire::MAX_ROTATION_ROWS) as u8;
        Ok((sha256(core), max))
    }

    /// Build the body and wraps for the successor. The caller must verify
    /// the sealed staged records against the manifest before signing.
    #[expect(
        clippy::too_many_arguments,
        reason = "public no_std protocol API takes explicit caller-owned output buffers and key slices"
    )]
    pub fn remove_device<'a>(
        &self,
        removed: &Id,
        manifest: &[u8],
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        id_key: &[u8; 32],
        content_key: &[u8; 32],
        body: &'a mut [u8],
        wraps: &'a mut [[u8; MAX_ROTATION_WRAP]],
    ) -> Result<Removal<'a>> {
        let mut input = crate::Decoder::new(manifest);
        input.array(4)?;
        let form = match input.uint()? {
            tag if Some(tag) == Form::RotationManifest.tag() => Form::RotationManifest,
            tag if Some(tag) == Form::ManifestRoot.tag() => Form::ManifestRoot,
            _ => return Err(Error::Manifest),
        };
        self.p256.codec().validate(form, manifest)?;
        let (head, rest) = body.split_at_mut_checked(2).ok_or(SPACE)?;
        head.copy_from_slice(&BODY_HEAD);
        let core_len = self.remove_core(removed, rest)?.len();
        let core = sha256(&rest[..core_len]);
        let at = Checkpoint {
            epoch: self.checkpoint.epoch.checked_add(1).ok_or(Error::Counter)?,
            version: next_version(self.checkpoint.version)?,
            ..self.checkpoint
        };
        let mut lengths = [0; MAX_DEVICES + 1];
        let size = self.device_count - 1 + usize::from(self.recovery.is_some());
        let wraps = wraps.get_mut(..size).ok_or(SPACE)?;
        let mut out = Encoder::new(&mut rest[core_len..]);
        out.array(size)?;
        // The core has at least one ordinary target. Sort recovery among the
        // remaining descriptors in the same order used for commitments.
        let recipients = self.devices().iter().filter(|member| &member.id != removed);
        let mut recovery = self.recovery.iter().peekable();
        let mut recipients = recipients.peekable();
        for (wrap, length) in wraps.iter_mut().zip(&mut lengths) {
            let next = match (recipients.peek(), recovery.peek()) {
                (Some(device), Some(backup)) if backup.id < device.id => recovery.next(),
                (Some(_), _) => recipients.next(),
                _ => recovery.next(),
            }
            .ok_or(Error::Transition)?;
            let bytes = self.seal_issued_wrap(
                &next.row(),
                at,
                &core,
                entropy,
                WrapKeys {
                    id: id_key,
                    content: content_key,
                },
                wrap,
            )?;
            *length = bytes.len();
            out.array(3)?;
            out.bytes(&next.id)?;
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

    /// Resolve the commitment in a signed cutover intent without trusting a
    /// reader- or Hub-supplied target ID. All candidates derive from this
    /// verified parent; the service can deny the target when the fence lands.
    #[cfg(all(
        feature = "client-crypto",
        feature = "host-verify",
        not(target_os = "none")
    ))]
    pub(crate) fn removal_target(&self, core: &[u8; 32], work: &mut [u8]) -> Option<Id> {
        self.devices()
            .iter()
            .filter(|member| member.role == 2)
            .map(|member| member.id)
            .find(|id| {
                self.remove_core(id, work)
                    .is_ok_and(|body| crate::crypto::sha256(body) == *core)
            })
    }

    /// Authority signature for a canonical intent bound to this parent.
    #[cfg(all(
        feature = "client-crypto",
        feature = "host-verify",
        not(target_os = "none")
    ))]
    pub(crate) fn permits_cutover(&self, intent: &[u8; 32], signature: &[u8; 64]) -> Result<bool> {
        Ok((self.p256.verify)(
            &self.authority()?.signing,
            intent,
            signature,
        )?)
    }
}
