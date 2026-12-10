//! SPEC-ROSTER-2 removal of one ordinary device by the main Newt.
use super::{
    Checkpoint, Error, Id, Result, VerifiedRoster,
    add::{BODY_HEAD, SPACE, WrapKeys, WrapTarget, next_version},
    upgrade::{ParentCbor, RawMember, validate_manifest},
};
use crate::{
    Encoder,
    crypto::{NetworkEntropy, TryCryptoRng, sha256},
    wire::{Form, MAX_DEVICES, MAX_WRAP_V1, MAX_WRAP_V2, Suite},
};

pub const MAX_ROTATION_WRAP: usize = MAX_WRAP_V1;
pub const MAX_ROTATION_WRAP_V2: usize = MAX_WRAP_V2;

pub struct Removal<'a, const W: usize = MAX_ROTATION_WRAP> {
    pub body: &'a [u8],
    pub wraps: &'a [[u8; W]],
    pub(super) lengths: [usize; MAX_DEVICES + 1],
}

impl<const W: usize> Removal<'_, W> {
    pub fn issued(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.wraps
            .iter()
            .zip(&self.lengths[..self.wraps.len()])
            .map(|(wrap, size)| &wrap[..*size])
    }
}

impl VerifiedRoster {
    /// The exact Suite 1 kind 2 core for removal of one named ordinary device.
    /// For Suite 2 rosters, use [`Self::remove_core_with_parent`].
    pub fn remove_core<'a>(&self, removed: &Id, out: &'a mut [u8]) -> Result<&'a [u8]> {
        if self.suite != Suite::V1 {
            return Err(Error::Transition);
        }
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
            member.row().encode_v1(&mut out)?;
        }
        match &self.recovery {
            Some(recovery) => recovery.row().encode_v1(&mut out)?,
            None => out.null()?,
        }
        Ok(out.finish())
    }

    /// Suite-aware kind 2 core for Suite 1 or Suite 2, extracting surviving
    /// members' raw wrap keys on demand from `parent_cbor`.
    pub fn remove_core_with_parent<'a>(
        &self,
        parent_cbor: &[u8],
        removed: &Id,
        out: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        if !self.is_removable(removed) {
            return Err(Error::Transition);
        }
        let parent = ParentCbor::verify(self, parent_cbor)?;
        self.remove_core_from_parent(&parent, removed, out)
    }

    fn is_removable(&self, removed: &Id) -> bool {
        self.devices()
            .iter()
            .any(|member| member.role == 2 && &member.id == removed)
    }

    fn remove_core_from_parent<'a>(
        &self,
        parent: &ParentCbor<'_>,
        removed: &Id,
        out: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        if !self.is_removable(removed) {
            return Err(Error::Transition);
        }
        let mut kept = [None; MAX_DEVICES];
        let mut count = 0usize;
        for member in self.devices().iter().filter(|member| &member.id != removed) {
            kept[count] = Some(self.raw_member(parent, member)?);
            count += 1;
        }
        let recovery = match &self.recovery {
            Some(recovery) => Some(self.raw_member(parent, recovery)?),
            None => None,
        };
        let body =
            self.encode_remove_core_raw(&kept[..count], recovery.as_ref(), self.min_suite, out)?;
        Ok(self.p256.codec().validate(Form::Core, body)?)
    }

    fn encode_remove_core_raw<'a>(
        &self,
        kept: &[Option<RawMember<'_>>],
        recovery: Option<&RawMember<'_>>,
        min_suite: Suite,
        out: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        let count = kept.iter().filter(|m| m.is_some()).count();
        if count == 0 || count >= self.device_count {
            return Err(Error::Transition);
        }
        let at = self.checkpoint;
        let mut out = Encoder::new(out);
        out.array(if self.suite == Suite::V1 { 10 } else { 11 })?;
        for value in [Form::Core as u64, 1, self.suite.as_u64()] {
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
        out.array(count)?;
        for member in kept.iter().flatten() {
            member.encode(&mut out)?;
        }
        match recovery {
            Some(recovery) => recovery.encode(&mut out)?,
            None => out.null()?,
        }
        if self.suite != Suite::V1 {
            out.uint(min_suite.as_u64())?;
        }
        Ok(out.finish())
    }

    /// Return whether `core` matches a v6/Suite-1 single-device `kind = 2`
    /// removal of one ordinary member from this Suite 1 roster.
    pub fn matches_v1_single_removal(&self, core: &[u8; 32], work: &mut [u8]) -> Result<bool> {
        if self.suite != Suite::V1 {
            return Ok(false);
        }
        for member in self.devices().iter().filter(|member| member.role == 2) {
            let body = self.remove_core(&member.id, work)?;
            if sha256(body) == *core {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn capacity_from_core(&self, core: &[u8], max_body: usize) -> Result<([u8; 32], u8)> {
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

    /// Return the exact core digest and a conservative admission bound for
    /// the device's body buffer. Each row reserves its widest v1 revision.
    pub fn removal_capacity(
        &self,
        removed: &Id,
        max_body: usize,
        work: &mut [u8],
    ) -> Result<([u8; 32], u8)> {
        let core = self.remove_core(removed, work)?;
        self.capacity_from_core(core, max_body)
    }

    /// Suite-aware removal capacity for Suite 1 or Suite 2, extracting
    /// surviving members' raw wrap keys from `parent_cbor`.
    pub fn removal_capacity_with_parent(
        &self,
        parent_cbor: &[u8],
        removed: &Id,
        max_body: usize,
        work: &mut [u8],
    ) -> Result<([u8; 32], u8)> {
        let core = self.remove_core_with_parent(parent_cbor, removed, work)?;
        self.capacity_from_core(core, max_body)
    }

    /// Build the Suite 1 body and wraps for the successor. The caller must
    /// verify the sealed staged records against the manifest before signing.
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
        if self.suite != Suite::V1 {
            return Err(Error::Transition);
        }
        validate_manifest(&self.p256.codec(), manifest)?;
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

    /// Build the suite-aware kind 2 body and wraps for Suite 1 or Suite 2,
    /// extracting surviving recipients' raw wrap keys from `parent_cbor`.
    pub fn remove_device_with_parent<'a, const W: usize>(
        &self,
        parent_cbor: &[u8],
        removal: (&Id, &[u8]),
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        keys: (&[u8; 32], &[u8; 32]),
        scratch: &mut [u8],
        outputs: (&'a mut [u8], &'a mut [[u8; W]]),
    ) -> Result<Removal<'a, W>> {
        let (removed, manifest) = removal;
        let (body, wraps) = outputs;
        validate_manifest(&self.p256.codec(), manifest)?;
        let parent = ParentCbor::verify(self, parent_cbor)?;
        let (head, rest) = body.split_at_mut_checked(2).ok_or(SPACE)?;
        head.copy_from_slice(&BODY_HEAD);
        let core_len = self.remove_core_from_parent(&parent, removed, rest)?.len();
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
            let raw = self.raw_member(&parent, next)?;
            let bytes = self.seal_issued_wrap_for_suite(
                WrapTarget {
                    suite: self.suite,
                    id: raw.id,
                    role: raw.role,
                    wrap_pk: raw.wrap_pk,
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

    /// Resolve the ordinary device ID(s) targeted by a `kind = 2` removal
    /// cutover intent without trusting a reader- or Hub-supplied target ID.
    /// Checks single-device and multi-device ordinary subsets (at most 7
    /// ordinary devices => 127 subsets) and both current and ratcheted
    /// `min_suite` values on Suite 2 rosters so every valid `kind = 2` target
    /// is retired immediately when the fence lands.
    #[cfg(all(
        feature = "client-crypto",
        feature = "host-verify",
        not(target_os = "none")
    ))]
    pub(crate) fn removal_targets(
        &self,
        parent_cbor: &[u8],
        core: &[u8; 32],
        work: &mut [u8],
    ) -> Result<std::vec::Vec<Id>> {
        let mut ordinary_pos = [0usize; MAX_DEVICES];
        let mut count = 0usize;
        for (idx, member) in self.devices().iter().enumerate() {
            if member.role == 2 {
                ordinary_pos[count] = idx;
                count += 1;
            }
        }
        if count == 0 {
            return Ok(std::vec::Vec::new());
        }
        // Extract and verify all parent raw members ONCE (at most 9 wrap_key_id
        // hashes, zero redundant P-256 / ML-KEM re-validation inside the loop).
        let parent = ParentCbor::verify(self, parent_cbor)?;
        let mut all_members = [None; MAX_DEVICES];
        for (slot, member) in all_members.iter_mut().zip(self.devices()) {
            *slot = Some(self.raw_member(&parent, member)?);
        }
        let recovery = match &self.recovery {
            Some(recovery) => Some(self.raw_member(&parent, recovery)?),
            None => None,
        };
        let can_ratchet = self.suite == Suite::V2 && self.min_suite == Suite::V1;
        let total = 1usize << count;
        // Probe single-device removals first (common path), then multi-device subsets.
        for single_only in [true, false] {
            for mask in 1..total {
                if (mask.count_ones() == 1) != single_only {
                    continue;
                }
                let mut kept = all_members;
                for (bit, &dev_idx) in ordinary_pos[..count].iter().enumerate() {
                    if ((mask >> bit) & 1) != 0 {
                        kept[dev_idx] = None;
                    }
                }
                let len = self
                    .encode_remove_core_raw(
                        &kept[..self.device_count],
                        recovery.as_ref(),
                        self.min_suite,
                        work,
                    )?
                    .len();
                let mut matched = sha256(&work[..len]) == *core;
                if !matched && can_ratchet {
                    // Canonical Suite 2 Core ends with the single-byte uint min_suite (1 -> 2).
                    work[len - 1] = Suite::V2.as_u64() as u8;
                    matched = sha256(&work[..len]) == *core;
                }
                if matched {
                    return Ok(ordinary_pos[..count]
                        .iter()
                        .enumerate()
                        .filter_map(|(bit, &dev_idx)| {
                            (((mask >> bit) & 1) != 0).then_some(self.devices()[dev_idx].id)
                        })
                        .collect());
                }
            }
        }
        Ok(std::vec::Vec::new())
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
