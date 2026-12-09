mod add;
#[cfg(all(feature = "host-verify", not(target_os = "none")))]
pub mod durable;
mod remove;

pub use add::{Add, signed_successor};
pub use remove::{MAX_ROTATION_WRAP, Removal};

use crate::{
    Decoder,
    crypto::sha256,
    ecdsa::{self, P256Port},
    wire::{
        Codec, Fault, Form, MAX_DEVICES, MAX_SUCCESSORS, Name, P256PointCheck, Unavailable,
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
    /// The entropy source failed. Nothing was sealed.
    Entropy,
    /// A platform operation could not run. Nothing was judged and nothing
    /// changed; try again.
    Unavailable,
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

impl From<Fault> for Error {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::Form(error) => Self::Wire(error),
            Fault::Unavailable => Self::Unavailable,
        }
    }
}

impl From<Unavailable> for Error {
    fn from(_: Unavailable) -> Self {
        Self::Unavailable
    }
}

type Verify = fn(&[u8; 65], &Hash, &[u8; 64]) -> core::result::Result<bool, Unavailable>;

/// A port's P-256 operations, so the host and the device run the same
/// verifier. Only a port makes one, and `ecdsa::verify` holds every signature
/// to the profile before the port sees it.
#[derive(Clone, Copy)]
pub struct P256 {
    point: P256PointCheck,
    verify: Verify,
}

impl P256 {
    pub const fn of<P: P256Port>() -> Self {
        Self {
            point: P::point,
            verify: ecdsa::verify::<P>,
        }
    }

    #[cfg(all(feature = "host-verify", not(target_os = "none")))]
    pub const HOST: Self = Self::of::<crate::verify::HostPort>();

    pub(crate) fn codec(self) -> Codec<'static> {
        Codec::new(&V1Bounds, self.point)
    }
}

/// A signed successor whose form and points have been checked, so that no
/// caller checks them again. Nothing in it is authenticated yet.
#[derive(Clone, Copy)]
pub struct SignedSuccessor<'a>(View<'a>);

impl<'a> SignedSuccessor<'a> {
    pub fn decode(p256: P256, bytes: &'a [u8]) -> core::result::Result<Self, Fault> {
        p256.codec().decode(Form::SignedSuccessor, bytes).map(Self)
    }

    pub(crate) fn take(p256: P256, input: &mut Decoder<'a>) -> core::result::Result<Self, Fault> {
        p256.codec().take(Form::SignedSuccessor, input).map(Self)
    }

    pub fn encoded(&self) -> &'a [u8] {
        self.0.encoded()
    }

    /// The head of the state it adopts: the hash of its signed body.
    pub fn head(&self) -> core::result::Result<Hash, crate::Error> {
        Ok(sha256(self.body()?.encoded()))
    }

    pub(crate) fn collection(&self) -> core::result::Result<&'a [u8], crate::Error> {
        self.body()?.field(0)?.view(Form::Core).field(2)?.bytes()
    }

    pub(crate) fn body(&self) -> core::result::Result<View<'a>, crate::Error> {
        Ok(self.0.field(0)?.view(Form::SignedBody))
    }
}

/// A roster recipient, read where it lies. Recovery has role 3.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Row<'a> {
    id: &'a Id,
    role: u8,
    signing: &'a [u8; 65],
    service: &'a [u8; 65],
    wrap: &'a [u8; 32],
}

impl<'a> Row<'a> {
    fn decode(view: View<'a>) -> Result<Self> {
        let role = match view.form() {
            Form::Recovery => 3,
            _ => u8::try_from(view.named(Name::Role)?.uint()?)
                .map_err(|_| Error::Wire(crate::Error::Schema))?,
        };
        Ok(Self {
            id: fixed(view.named(Name::Id)?)?,
            role,
            signing: fixed(view.named(Name::Signing)?)?,
            service: fixed(view.named(Name::Service)?)?,
            wrap: fixed(view.named(Name::WrapKey)?)?,
        })
    }

    fn keys(&self) -> [&'a [u8]; 3] {
        [self.signing, self.service, self.wrap]
    }
}

/// A recipient the roster keeps.
#[derive(Clone)]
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

    fn fill(&mut self, row: &Row<'_>) {
        self.id = *row.id;
        self.role = row.role;
        self.signing = *row.signing;
        self.service = *row.service;
        self.wrap = *row.wrap;
    }

    fn row(&self) -> Row<'_> {
        Row {
            id: &self.id,
            role: self.role,
            signing: &self.signing,
            service: &self.service,
            wrap: &self.wrap,
        }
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

    fn devices(&self) -> Result<impl Iterator<Item = Result<Row<'a>>> + use<'a>> {
        let rows = self.core.named(Name::Devices)?.items()?;
        Ok(rows.map(|row| Row::decode(row?.view(Form::Device))))
    }

    fn recovery(&self) -> Result<Option<Row<'a>>> {
        let recovery = self.core.named(Name::Recovery)?;
        if recovery.is_null() {
            return Ok(None);
        }
        Row::decode(recovery.view(Form::Recovery)).map(Some)
    }

    fn commitments(&self) -> Result<impl Iterator<Item = Result<Commitment>> + use<'a>> {
        let rows = self.body.named(Name::Commitments)?.items()?;
        Ok(rows.map(|row| {
            let row = row?.view(Form::Commitment);
            Ok(Commitment {
                id: *fixed(row.named(Name::Id)?)?,
                version: row.field(1)?.uint()?,
                digest: *fixed(row.field(2)?)?,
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
        let genesis = p256.codec().decode(Form::Genesis, bytes)?;
        let collection = sha256(genesis.encoded());
        if &collection != expected_collection {
            return Err(Error::Anchor);
        }
        let initial = Row::decode(genesis.named(Name::Initial)?.view(Form::Device))?;
        let checkpoint = Checkpoint {
            collection,
            head: collection,
            version: 0,
            epoch: 0,
        };
        let state = Self::empty_into(slot, p256, checkpoint);
        state.devices[0].fill(&initial);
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
        let body = p256.codec().decode(Form::SignedBody, body)?;
        let next = Successor::new(body)?;
        if !(1..=MAX_SUCCESSORS).contains(&checkpoint.version)
            || sha256(body.encoded()) != checkpoint.head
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

    /// Holds nothing and can check nothing.
    const EMPTY: Self = Self {
        p256: P256 {
            point: |_| Err(Unavailable),
            verify: |_, _, _| Err(Unavailable),
        },
        checkpoint: Checkpoint {
            collection: [0; 32],
            head: [0; 32],
            version: 0,
            epoch: 0,
        },
        core_hash: None,
        devices: [const { Member::EMPTY }; MAX_DEVICES],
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
        let signed = SignedSuccessor::decode(self.p256, bytes)?;
        self.advance_signed(&signed)
    }

    /// `advance_in_place` with the successor already decoded, by this state's
    /// own port.
    pub fn advance_signed(&mut self, signed: &SignedSuccessor<'_>) -> Result<()> {
        let body = signed.body()?;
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
        if !(self.p256.verify)(&signer.signing, &head, fixed(signed.0.field(1)?)?)? {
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
            slot.fill(&member?);
            devices += 1;
        }
        let mut commitments = 0;
        for (slot, row) in self.commitments.iter_mut().zip(next.commitments()?) {
            *slot = row?;
            commitments += 1;
        }
        if let Some(recovery) = next.recovery()? {
            self.recovery.insert(Member::EMPTY).fill(&recovery);
        }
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

    #[cfg(all(
        feature = "client-crypto",
        feature = "host-verify",
        not(target_os = "none")
    ))]
    pub(crate) fn device_ids(&self) -> impl Iterator<Item = &Id> {
        self.devices().iter().map(|member| &member.id)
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

    fn is_fresh(&self, member: &Row<'_>) -> bool {
        !self.recipients().any(|old| {
            let old = old.row();
            old.id == member.id || old.keys().iter().any(|key| member.keys().contains(key))
        })
    }

    fn check_transition(&self, next: &Successor<'_>, kind: u64) -> Result<()> {
        let old_count = self.device_count;
        let old_authority = self.authority()?.row();
        let recovery = next.recovery()?;
        let same_recovery = self.recovery.as_ref().map(Member::row) == recovery;
        let mut new_authority = None;
        let mut new_count = 0;
        let mut unchanged = 0;
        let mut same_keys = 0;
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
                && old.keys() == device.keys()
            {
                same_keys += 1;
                unchanged += usize::from(old == device);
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
        if Some(fixed(header.field(0)?)?) != issuing.core_hash.as_ref()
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

fn fixed<'a, const N: usize>(value: Value<'a>) -> Result<&'a [u8; N]> {
    value
        .bytes()?
        .try_into()
        .map_err(|_| Error::Wire(crate::Error::Schema))
}
