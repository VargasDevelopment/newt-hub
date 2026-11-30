mod add;
#[cfg(all(feature = "host-verify", not(target_os = "none")))]
pub mod durable;

pub use add::{Add, signed_successor};

use crate::{
    crypto::sha256,
    ecdsa::{P256Port, in_profile},
    wire::{
        Codec, Form, MAX_DEVICES, MAX_SUCCESSORS, Name, P256PointCheck, P256PrehashVerify,
        V1Bounds, Value, View,
    },
};

type Hash = [u8; 32];
type Id = [u8; 16];
type Result<T> = core::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Wire(crate::Error),
    Anchor,
    Parent,
    Counter,
    Transition,
    Signature,
    Commitment,
    Manifest,
    Wrap,
}

impl From<crate::Error> for Error {
    fn from(error: crate::Error) -> Self {
        Self::Wire(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub collection: Hash,
    pub head: Hash,
    pub version: u64,
    pub epoch: u64,
}

/// Platform P-256 operations, so the host and the device run the same verifier.
/// The firmware supplies its SDK point check and prehash verifier.
#[derive(Clone, Copy)]
pub struct P256 {
    pub point: P256PointCheck,
    pub prehash: P256PrehashVerify,
}

impl P256 {
    /// The operations of a port. One the port could not run reads as invalid,
    /// so a refusal is never evidence of a forgery.
    pub const fn of<P: P256Port>() -> Self {
        Self {
            point: |encoded| P::point(encoded) == Ok(true),
            prehash: |public, digest, signature| P::verify(public, digest, signature) == Ok(true),
        }
    }
}

#[cfg(all(feature = "host-verify", not(target_os = "none")))]
impl P256 {
    pub const HOST: Self = Self {
        point: crate::verify::p256_point,
        prehash: crate::verify::p256_prehash,
    };
}

/// A roster recipient. Recovery has role 3.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Member {
    id: Id,
    role: u8,
    signing: [u8; 65],
    service: [u8; 65],
    wrap: [u8; 32],
}

impl Member {
    const EMPTY: Self = Self {
        id: [0; 16],
        role: 0,
        signing: [0; 65],
        service: [0; 65],
        wrap: [0; 32],
    };

    fn decode(view: View<'_>) -> Result<Self> {
        let role = match view.form() {
            Form::Recovery => 3,
            _ => u8::try_from(view.named(Name::Role)?.uint()?)
                .map_err(|_| Error::Wire(crate::Error::Schema))?,
        };
        Ok(Self {
            id: fixed(&view.named(Name::Id)?)?,
            role,
            signing: fixed(&view.named(Name::Signing)?)?,
            service: fixed(&view.named(Name::Service)?)?,
            wrap: fixed(&view.named(Name::WrapKey)?)?,
        })
    }

    fn keys(&self) -> [&[u8]; 3] {
        [&self.signing, &self.service, &self.wrap]
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Commitment {
    id: Id,
    version: u64,
    digest: Hash,
}

impl Commitment {
    const EMPTY: Self = Self {
        id: [0; 16],
        version: 0,
        digest: [0; 32],
    };
}

/// A validated signed body, read one row at a time, so that judging a
/// successor holds no second roster.
struct Successor<'a> {
    body: View<'a>,
    core: View<'a>,
}

impl<'a> Successor<'a> {
    fn new(body: View<'a>) -> Result<Self> {
        let core = body.field(0)?.view(Form::Core);
        Ok(Self { body, core })
    }

    fn devices(&self) -> Result<impl Iterator<Item = Result<Member>> + use<'a>> {
        let rows = self.core.named(Name::Devices)?.items()?;
        Ok(rows.map(|row| Member::decode(row?.view(Form::Device))))
    }

    fn recovery(&self) -> Result<Option<Member>> {
        let recovery = self.core.named(Name::Recovery)?;
        if recovery.is_null() {
            return Ok(None);
        }
        Member::decode(recovery.view(Form::Recovery)).map(Some)
    }

    fn commitments(&self) -> Result<impl Iterator<Item = Result<Commitment>> + use<'a>> {
        let rows = self.body.named(Name::Commitments)?.items()?;
        Ok(rows.map(|row| {
            let row = row?.view(Form::Commitment);
            Ok(Commitment {
                id: fixed(&row.named(Name::Id)?)?,
                version: row.field(1)?.uint()?,
                digest: fixed(&row.field(2)?)?,
            })
        }))
    }

    fn commitment(&self, recipient: &Id) -> Result<Option<Commitment>> {
        for row in self.commitments()? {
            let row = row?;
            if row.id == *recipient {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }
}

/// Public roster state verified from an authenticated genesis. It owns a
/// fixed-capacity copy of the verified roster, so the caller can reuse one
/// input buffer for each successor. The caller owns durable checkpoints and
/// must persist a verified successor before key use.
#[derive(Clone)]
pub struct VerifiedRoster {
    p256: P256,
    checkpoint: Checkpoint,
    core_hash: Option<Hash>,
    devices: [Member; MAX_DEVICES],
    device_count: usize,
    recovery: Option<Member>,
    commitments: [Commitment; MAX_DEVICES + 1],
    commitment_count: usize,
}

impl VerifiedRoster {
    pub fn genesis(p256: P256, expected_collection: &Hash, bytes: &[u8]) -> Result<Self> {
        let mut slot = None;
        Self::genesis_into(&mut slot, p256, expected_collection, bytes)?;
        slot.ok_or(Error::Anchor)
    }

    /// `genesis` built in the caller's storage, so no roster is on the stack.
    /// The slot is empty after an error.
    pub fn genesis_into(
        slot: &mut Option<Self>,
        p256: P256,
        expected_collection: &Hash,
        bytes: &[u8],
    ) -> Result<()> {
        *slot = None;
        let genesis = codec(p256).decode(Form::Genesis, bytes)?;
        let collection = sha256(genesis.encoded());
        if &collection != expected_collection {
            return Err(Error::Anchor);
        }
        let initial = Member::decode(genesis.named(Name::Initial)?.view(Form::Device))?;
        let checkpoint = Checkpoint {
            collection,
            head: collection,
            version: 0,
            epoch: 0,
        };
        let state = Self::empty_into(slot, p256, checkpoint);
        state.devices[0] = initial;
        state.device_count = 1;
        Ok(())
    }

    /// The state at `checkpoint`, from the signed body this reader verified
    /// and adopted there, built in the caller's storage. Its hash is the
    /// checkpoint's head, so the bytes may come from anywhere; the checkpoint
    /// must be this reader's own. Genesis has no body. The slot is empty after
    /// an error.
    pub fn from_body_into(
        slot: &mut Option<Self>,
        p256: P256,
        checkpoint: &Checkpoint,
        body: &[u8],
    ) -> Result<()> {
        *slot = None;
        let body = codec(p256).decode(Form::SignedBody, body)?;
        let next = Successor::new(body)?;
        if sha256(body.encoded()) != checkpoint.head
            || next.core.field(2)?.bytes()? != checkpoint.collection
            || next.core.field(5)?.uint()? != checkpoint.version
            || next.core.field(6)?.uint()? != checkpoint.epoch
        {
            return Err(Error::Anchor);
        }
        Self::empty_into(slot, p256, *checkpoint)
            .adopt(&next)
            .inspect_err(|_| *slot = None)
    }

    /// Holds nothing and refuses every key and signature.
    const EMPTY: Self = Self {
        p256: P256 {
            point: |_| false,
            prehash: |_, _, _| false,
        },
        checkpoint: Checkpoint {
            collection: [0; 32],
            head: [0; 32],
            version: 0,
            epoch: 0,
        },
        core_hash: None,
        devices: [Member::EMPTY; MAX_DEVICES],
        device_count: 0,
        recovery: None,
        commitments: [Commitment::EMPTY; MAX_DEVICES + 1],
        commitment_count: 0,
    };

    /// Copied from a constant: a literal with run-time fields is first built
    /// on the stack.
    fn empty_into(slot: &mut Option<Self>, p256: P256, checkpoint: Checkpoint) -> &mut Self {
        let state = slot.insert(Self::EMPTY);
        state.p256 = p256;
        state.checkpoint = checkpoint;
        state
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint
    }

    /// SHA-256 of the canonical core that produced this state; None at genesis.
    pub fn core_hash(&self) -> Option<Hash> {
        self.core_hash
    }

    /// Verify a signed successor of this state. The result does not borrow
    /// `bytes`.
    pub fn advance(&self, bytes: &[u8]) -> Result<Self> {
        let mut next = self.clone();
        next.advance_in_place(bytes)?;
        Ok(next)
    }

    /// Verify a signed successor and become its state. Nothing changes unless
    /// every check passes, and no second roster is held.
    pub fn advance_in_place(&mut self, bytes: &[u8]) -> Result<()> {
        let successor = codec(self.p256).decode(Form::SignedSuccessor, bytes)?;
        let body = successor.field(0)?.view(Form::SignedBody);
        let next = Successor::new(body)?;
        let core = next.core;
        let parent = self.checkpoint;
        if core.field(2)?.bytes()? != parent.collection || core.field(3)?.bytes()? != parent.head {
            return Err(Error::Parent);
        }
        let kind = core.field(4)?.uint()?;
        let version = core.field(5)?.uint()?;
        let epoch = core.field(6)?.uint()?;
        let rotates = matches!(kind, 2 | 5 | 6 | 7);
        if version > MAX_SUCCESSORS
            || parent.version.checked_add(1) != Some(version)
            || parent.epoch.checked_add(u64::from(rotates)) != Some(epoch)
        {
            return Err(Error::Counter);
        }
        let head = sha256(body.encoded());
        let signer = if kind == 7 {
            self.recovery.as_ref().ok_or(Error::Transition)?
        } else {
            self.authority()?
        };
        let signature = fixed(&successor.field(1)?)?;
        if !in_profile(&signature) || !(self.p256.prehash)(&signer.signing, &head, &signature) {
            return Err(Error::Signature);
        }
        self.check_transition(&next, kind)?;
        if rotates == body.field(2)?.is_null() {
            return Err(Error::Manifest);
        }
        self.check_commitments(&next, version, rotates)?;
        self.adopt(&next)?;
        self.checkpoint = Checkpoint {
            collection: parent.collection,
            head,
            version,
            epoch,
        };
        Ok(())
    }

    /// Copy the rows of a checked body. They all read, since the codec has
    /// read them; one that did not would leave no devices, and nothing can
    /// follow or use such a state.
    fn adopt(&mut self, next: &Successor<'_>) -> Result<()> {
        self.device_count = 0;
        self.recovery = None;
        self.commitment_count = 0;
        // The codec has already bounded both lists to these capacities.
        let mut devices = 0;
        for (slot, member) in self.devices.iter_mut().zip(next.devices()?) {
            *slot = member?;
            devices += 1;
        }
        let mut commitments = 0;
        for (slot, row) in self.commitments.iter_mut().zip(next.commitments()?) {
            *slot = row?;
            commitments += 1;
        }
        self.recovery = next.recovery()?;
        self.core_hash = Some(sha256(next.core.encoded()));
        self.device_count = devices;
        self.commitment_count = commitments;
        Ok(())
    }

    #[cfg(all(
        feature = "client-crypto",
        feature = "host-verify",
        not(target_os = "none")
    ))]
    pub(crate) fn device_service(&self, device: &Id) -> Option<([u8; 65], bool)> {
        self.devices()
            .iter()
            .find(|member| &member.id == device)
            .map(|member| (member.service, member.role == 1))
    }

    /// The roster_version that issued `recipient`'s committed wrap.
    #[cfg(all(
        feature = "client-crypto",
        feature = "host-verify",
        not(target_os = "none")
    ))]
    pub(crate) fn wrap_version(&self, recipient: &Id) -> Option<u64> {
        self.commitment(recipient).map(|row| row.version)
    }

    /// This state's commitments that `next` does not carry, as (recipient,
    /// issuing roster_version): their wraps are superseded.
    #[cfg(all(
        feature = "client-crypto",
        feature = "host-verify",
        not(target_os = "none")
    ))]
    pub(crate) fn superseded<'a>(&'a self, next: &'a Self) -> impl Iterator<Item = (Id, u64)> + 'a {
        self.commitments[..self.commitment_count]
            .iter()
            .filter(|row| next.commitment(&row.id) != Some(row))
            .map(|row| (row.id, row.version))
    }

    fn devices(&self) -> &[Member] {
        &self.devices[..self.device_count]
    }

    fn recipients(&self) -> impl Iterator<Item = &Member> {
        self.devices().iter().chain(&self.recovery)
    }

    fn recipient(&self, wanted: &Id) -> Option<&Member> {
        self.recipients().find(|member| &member.id == wanted)
    }

    fn commitment(&self, recipient: &Id) -> Option<&Commitment> {
        self.commitments[..self.commitment_count]
            .iter()
            .find(|row| &row.id == recipient)
    }

    fn authority(&self) -> Result<&Member> {
        self.devices()
            .iter()
            .find(|member| member.role == 1)
            .ok_or(Error::Transition)
    }

    fn is_fresh(&self, member: &Member) -> bool {
        !self.recipients().any(|old| {
            old.id == member.id || old.keys().iter().any(|key| member.keys().contains(key))
        })
    }

    fn check_transition(&self, next: &Successor<'_>, kind: u64) -> Result<()> {
        let old_count = self.device_count;
        let old_authority = self.authority()?;
        let recovery = next.recovery()?;
        let same_recovery = self.recovery == recovery;
        let mut new_authority = None;
        let mut new_count = 0;
        let mut unchanged = 0;
        let mut same_keys = 0;
        let mut keeps_authority = recovery.is_some_and(|member| member.id == old_authority.id);
        for device in next.devices()? {
            let device = device?;
            new_count += 1;
            keeps_authority |= device.id == old_authority.id;
            if let Some(old) = self.devices().iter().find(|old| old.id == device.id)
                && old.keys() == device.keys()
            {
                same_keys += 1;
                unchanged += usize::from(*old == device);
            }
            if device.role == 1 {
                new_authority.get_or_insert(device);
            }
        }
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
            _ => false,
        };
        if !valid {
            return Err(Error::Transition);
        }
        Ok(())
    }

    fn check_commitments(&self, next: &Successor<'_>, version: u64, rotates: bool) -> Result<()> {
        let mut checked = 0;
        for member in next.devices()?.chain(next.recovery().transpose()) {
            let member = member?;
            let new = next.commitment(&member.id)?;
            let fresh = rotates || self.recipient(&member.id) != Some(&member);
            if fresh {
                if new.as_ref().ok_or(Error::Commitment)?.version != version {
                    return Err(Error::Commitment);
                }
            } else if new.as_ref() != self.commitment(&member.id) {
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
        let wrap = codec(self.p256).decode(Form::Wrap, bytes)?;
        let row = self.commitment(recipient).ok_or(Error::Commitment)?;
        let context = issuing.checkpoint;
        if row.version != context.version
            || context.epoch != self.checkpoint.epoch
            || context.collection != self.checkpoint.collection
            || sha256(bytes) != row.digest
        {
            return Err(Error::Wrap);
        }
        let member = issuing.recipient(recipient).ok_or(Error::Wrap)?;
        if self.recipient(recipient) != Some(member) || issuing.commitment(recipient) != Some(row) {
            return Err(Error::Wrap);
        }
        let header = wrap.field(0)?.view(Form::WrapHeader);
        if Some(fixed(&header.field(0)?)?) != issuing.core_hash
            || header.field(1)?.uint()? != context.version
            || header.field(2)?.uint()? != context.epoch
            || fixed(&header.field(3)?)? != context.collection
            || &fixed(&header.field(5)?)? != recipient
            || header.field(6)?.uint()? != u64::from(member.role)
            || header.field(7)?.bytes()? != member.wrap
        {
            return Err(Error::Wrap);
        }
        Ok(())
    }
}

fn codec(p256: P256) -> Codec<'static> {
    Codec::new(&V1Bounds, p256.point)
}

fn fixed<const N: usize>(value: &Value<'_>) -> Result<[u8; N]> {
    value
        .bytes()?
        .try_into()
        .map_err(|_| Error::Wire(crate::Error::Schema))
}
