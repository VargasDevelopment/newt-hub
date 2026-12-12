mod add;
#[cfg(all(feature = "host-verify", not(target_os = "none")))]
pub mod durable;
mod remove;
mod transition;
mod upgrade;

pub use add::{Add, signed_successor};
pub use remove::{MAX_ROTATION_WRAP, MAX_ROTATION_WRAP_V2, Removal};
pub use upgrade::{UpgradePlan, encode_device, encode_genesis, encode_recovery};

use crate::{
    Decoder,
    crypto::{sha256, wrap_pk_hash_v2},
    ecdsa::{self, P256Port},
    wire::{
        Codec, Fault, Form, MAX_DEVICES, MAX_SUCCESSORS, Name, P256PointCheck, Suite, Unavailable,
        V1Bounds, Value, View, XWING_PK_LEN, core_suites, genesis_suites,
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

/// Hash-indexed 32-byte wrap-key identifier: raw 32-byte X25519 key for Suite 1,
/// or `SHA-256("newt-hub-wrap-pk-v2" || wrap_pk)` for Suite 2.
pub(crate) fn wrap_key_id(suite: Suite, raw: &[u8]) -> Result<[u8; 32]> {
    match suite {
        Suite::V1 => raw
            .try_into()
            .map_err(|_| Error::Wire(crate::Error::Schema)),
        Suite::V2 => {
            let pk: &[u8; XWING_PK_LEN] = raw
                .try_into()
                .map_err(|_| Error::Wire(crate::Error::Schema))?;
            Ok(wrap_pk_hash_v2(pk))
        }
    }
}

/// A roster recipient, read where it lies. Recovery has role 3.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Row<'a> {
    id: &'a Id,
    role: u8,
    signing: &'a [u8; 65],
    service: &'a [u8; 65],
    wrap: [u8; 32],
}

impl<'a> Row<'a> {
    fn decode(view: View<'a>, suite: Suite) -> Result<Self> {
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
            wrap: wrap_key_id(suite, view.named(Name::WrapKey)?.bytes()?)?,
        })
    }

    fn keys(&self) -> [&[u8]; 3] {
        [self.signing, self.service, &self.wrap]
    }
}

/// A recipient the roster keeps (compact 32-byte wrap-key identifier so
/// `VerifiedRoster` stays `<= 2.5 KiB` on RV32IMC even for Suite 2).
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
        self.wrap = row.wrap;
    }

    fn row(&self) -> Row<'_> {
        Row {
            id: &self.id,
            role: self.role,
            signing: &self.signing,
            service: &self.service,
            wrap: self.wrap,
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
    suite: Suite,
    min_suite: Suite,
}

impl<'a> Successor<'a> {
    fn new(body: View<'a>) -> Result<Self> {
        let core = body.field(0)?.view(Form::Core);
        let (suite, min_suite) = core_suites(core)?;
        Ok(Self {
            body,
            core,
            suite,
            min_suite,
        })
    }

    fn devices(&self) -> Result<impl Iterator<Item = Result<Row<'a>>> + use<'a>> {
        let suite = self.suite;
        let rows = self.core.named(Name::Devices)?.items()?;
        Ok(rows.map(move |row| Row::decode(row?.view(Form::Device), suite)))
    }

    fn recovery(&self) -> Result<Option<Row<'a>>> {
        let recovery = self.core.named(Name::Recovery)?;
        if recovery.is_null() {
            return Ok(None);
        }
        Row::decode(recovery.view(Form::Recovery), self.suite).map(Some)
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
    suite: Suite,
    min_suite: Suite,
    core_hash: Option<Hash>,
    devices: [Member; MAX_DEVICES],
    device_count: usize,
    recovery: Option<Member>,
    commitments: [Commitment; MAX_DEVICES + 1],
    commitment_count: usize,
}

const _: () = {
    assert!(core::mem::size_of::<VerifiedRoster>() <= 2560);
};

/// Transition kinds that advance `key_epoch` and rotate content/wrap keys
/// (SPEC-ROSTER-2: removal, recovery replace/disable, recovery takeover, and
/// Suite 2 upgrade / wrap-key rotation).
pub const fn is_rotation_kind(kind: u64) -> bool {
    matches!(kind, 2 | 5 | 6 | 7 | 8)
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
        let (suite, min_suite) = genesis_suites(genesis)?;
        let initial = Row::decode(genesis.named(Name::Initial)?.view(Form::Device), suite)?;
        let checkpoint = Checkpoint {
            collection,
            head: collection,
            version: 0,
            epoch: 0,
        };
        let state = Self::empty_into(slot, p256, checkpoint);
        state.suite = suite;
        state.min_suite = min_suite;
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
        suite: Suite::V1,
        min_suite: Suite::V1,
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

    /// Cryptographic suite of this verified roster state.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Monotonic minimum cryptographic suite floor of this verified roster.
    pub fn min_suite(&self) -> Suite {
        self.min_suite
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
        let rotates = is_rotation_kind(kind);
        if version > MAX_SUCCESSORS
            || parent.version.checked_add(1) != Some(version)
            || parent.epoch.checked_add(u64::from(rotates)) != Some(epoch)
        {
            return Err(Error::Counter);
        }
        // Monotonic min_suite floor across ALL transition kinds 1..=8,
        // explicitly including kind = 7 (Recovery Takeover).
        if next.min_suite < self.min_suite || next.suite < next.min_suite {
            return Err(Error::Transition);
        }
        if kind != 8 && next.suite != self.suite {
            return Err(Error::Transition);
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
        self.suite = next.suite;
        self.min_suite = next.min_suite;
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

    /// Every wrap this state commits to, as (recipient, issuing
    /// roster_version).
    #[cfg(all(
        feature = "client-crypto",
        feature = "host-verify",
        not(target_os = "none")
    ))]
    pub(crate) fn committed(&self) -> impl Iterator<Item = (Id, u64)> + '_ {
        self.commitments[..self.commitment_count]
            .iter()
            .map(|row| (row.id, row.version))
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
}

pub(super) fn fixed<'a, const N: usize>(value: Value<'a>) -> Result<&'a [u8; N]> {
    value
        .bytes()?
        .try_into()
        .map_err(|_| Error::Wire(crate::Error::Schema))
}
