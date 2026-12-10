//! Roster transition validation, commitment verification, and wrap binding.

use crate::{
    crypto::sha256,
    record::Id,
    wire::{Form, Suite},
};

use super::{Error, Member, Result, Successor, VerifiedRoster, fixed};

impl VerifiedRoster {
    pub(super) fn check_transition(&self, next: &Successor<'_>, kind: u64) -> Result<()> {
        let old_count = self.device_count;
        let old_authority = self.authority()?.row();
        let recovery = next.recovery()?;
        let same_recovery = self.recovery.as_ref().map(Member::row) == recovery;
        let mut new_authority = None;
        let mut new_count = 0;
        let mut unchanged = 0;
        let mut same_keys = 0;
        let mut same_identity_and_auth = 0;
        let mut any_wrap_changed = false;
        let mut keeps_authority = recovery.is_some_and(|member| member.id == old_authority.id);
        for device in next.devices()? {
            let device = device?;
            new_count += 1;
            keeps_authority |= device.id == old_authority.id;
            if let Some(old) = self
                .devices()
                .iter()
                .map(Member::row)
                .find(|old| old.id == device.id)
            {
                if old.role == device.role
                    && old.signing == device.signing
                    && old.service == device.service
                {
                    same_identity_and_auth += 1;
                    any_wrap_changed |= old.wrap != device.wrap;
                }
                if old.keys() == device.keys() {
                    same_keys += 1;
                    unchanged += usize::from(old == device);
                }
            }
            if device.role == 1 {
                new_authority.get_or_insert(device);
            }
        }
        let same_recovery_auth = match (self.recovery.as_ref().map(Member::row), recovery) {
            (None, None) => true,
            (Some(old), Some(new)) => {
                any_wrap_changed |= old.wrap != new.wrap;
                old.id == new.id && old.signing == new.signing && old.service == new.service
            }
            _ => false,
        };
        let new_authority = new_authority.ok_or(Error::Transition)?;
        let same_authority = old_authority.id == new_authority.id;
        let same_devices = unchanged == old_count && unchanged == new_count;
        let valid = match kind {
            1 => same_recovery && unchanged == old_count && new_count == old_count + 1,
            2 => same_recovery && same_authority && unchanged == new_count && new_count < old_count,
            3 => {
                same_recovery && !same_authority && same_keys == old_count && same_keys == new_count
            }
            4 => same_devices && self.recovery.is_none() && recovery.is_some(),
            5 => {
                same_devices
                    && self.recovery.is_some()
                    && recovery.is_some_and(|member| self.is_fresh(&member))
            }
            6 => same_devices && self.recovery.is_some() && recovery.is_none(),
            7 => {
                same_recovery
                    && unchanged + 1 == new_count
                    && !keeps_authority
                    && self.is_fresh(&new_authority)
            }
            8 => {
                next.suite == Suite::V2
                    && next.suite >= self.suite
                    && same_recovery_auth
                    && same_identity_and_auth == old_count
                    && same_identity_and_auth == new_count
                    && (next.suite > self.suite
                        || next.min_suite > self.min_suite
                        || any_wrap_changed)
            }
            _ => false,
        };
        if !valid {
            return Err(Error::Transition);
        }
        Ok(())
    }

    pub(super) fn check_commitments(
        &self,
        next: &Successor<'_>,
        version: u64,
        rotates: bool,
    ) -> Result<()> {
        let mut checked = 0;
        for member in next.devices()?.chain(next.recovery().transpose()) {
            let member = member?;
            let new = next.commitment(member.id)?;
            let fresh = rotates || self.recipient(member.id).map(Member::row) != Some(member);
            if fresh {
                if new.as_ref().ok_or(Error::Commitment)?.version != version {
                    return Err(Error::Commitment);
                }
            } else if new.as_ref() != self.commitment(member.id) {
                return Err(Error::Commitment);
            }
            checked += usize::from(new.is_some());
        }
        if next.commitments()?.count() != checked {
            return Err(Error::Commitment);
        }
        Ok(())
    }

    /// Check the wraps published with this successor state: exactly one for
    /// each commitment it issues, in recipient order, each bound to this
    /// state. Carried wraps were published with their issuing state.
    pub fn verify_issued<'a>(&self, wraps: impl IntoIterator<Item = &'a [u8]>) -> Result<()> {
        let version = self.checkpoint.version;
        let mut issued = self.commitments[..self.commitment_count]
            .iter()
            .filter(|row| row.version == version);
        for wrap in wraps {
            let row = issued.next().ok_or(Error::Wrap)?;
            self.verify_wrap(self, &row.id, wrap)?;
        }
        match issued.next() {
            Some(_) => Err(Error::Wrap),
            None => Ok(()),
        }
    }

    /// Validate a wrap against this head and its separately verified issuing
    /// state. The caller supplies the issuing state from this head's ancestry.
    pub fn verify_wrap(&self, issuing: &Self, recipient: &Id, bytes: &[u8]) -> Result<()> {
        let wrap = self.p256.codec().decode(Form::Wrap, bytes)?;
        let row = self.commitment(recipient).ok_or(Error::Commitment)?;
        let context = issuing.checkpoint;
        if row.version != context.version
            || context.epoch != self.checkpoint.epoch
            || context.collection != self.checkpoint.collection
            || sha256(bytes) != row.digest
        {
            return Err(Error::Wrap);
        }
        let member = issuing.recipient(recipient).ok_or(Error::Wrap)?.row();
        if self.recipient(recipient).map(Member::row) != Some(member)
            || issuing.commitment(recipient) != Some(row)
        {
            return Err(Error::Wrap);
        }
        let header = wrap.field(0)?.view(Form::WrapHeader);
        let wrap_suite = Suite::from_u64(header.field(4)?.uint()?)?;
        if wrap_suite != issuing.suite
            || wrap_suite < self.min_suite
            || wrap_suite < issuing.min_suite
            || Some(fixed(header.field(0)?)?) != issuing.core_hash.as_ref()
            || header.field(1)?.uint()? != context.version
            || header.field(2)?.uint()? != context.epoch
            || fixed(header.field(3)?)? != &context.collection
            || fixed(header.field(5)?)? != recipient
            || header.field(6)?.uint()? != u64::from(member.role)
            || header.field(7)?.bytes()? != member.wrap.as_slice()
        {
            return Err(Error::Wrap);
        }
        Ok(())
    }
}
