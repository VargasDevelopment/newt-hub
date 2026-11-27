#[cfg(all(feature = "host-verify", not(target_os = "none")))]
pub mod durable;

use crate::{
    crypto::sha256,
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

#[cfg(all(feature = "host-verify", not(target_os = "none")))]
impl P256 {
    pub const HOST: Self = Self {
        point: crate::verify::p256_point,
        prehash: crate::verify::p256_prehash,
    };
}

// Half the P-256 group order, rounded down. Checking low-s here keeps the
// profile intact when a platform verifier accepts either s.
const HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// Public roster state verified from an authenticated genesis. The caller owns
/// durable checkpoints and must persist a verified successor before key use.
pub struct VerifiedRoster<'a> {
    p256: P256,
    checkpoint: Checkpoint,
    core_hash: Option<Hash>,
    devices: Devices<'a>,
    recovery: Option<View<'a>>,
    commitments: Option<Value<'a>>,
}

type Devices<'a> = [Option<View<'a>>; MAX_DEVICES];

impl<'a> VerifiedRoster<'a> {
    pub fn genesis(p256: P256, expected_collection: &Hash, bytes: &'a [u8]) -> Result<Self> {
        let genesis = codec(p256).decode(Form::Genesis, bytes)?;
        let collection = sha256(genesis.encoded());
        if &collection != expected_collection {
            return Err(Error::Anchor);
        }
        let mut devices = [None; MAX_DEVICES];
        devices[0] = Some(genesis.named(Name::Initial)?.view(Form::Device));
        Ok(Self {
            p256,
            checkpoint: Checkpoint {
                collection,
                head: collection,
                version: 0,
                epoch: 0,
            },
            core_hash: None,
            devices,
            recovery: None,
            commitments: None,
        })
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint
    }

    pub fn advance<'b>(&self, bytes: &'b [u8]) -> Result<VerifiedRoster<'b>> {
        let successor = codec(self.p256).decode(Form::SignedSuccessor, bytes)?;
        let body = successor.field(0)?.view(Form::SignedBody);
        let core = body.field(0)?.view(Form::Core);
        let parent = self.checkpoint;
        if fixed(&core.field(2)?)? != parent.collection || fixed(&core.field(3)?)? != parent.head {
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
            self.recovery.ok_or(Error::Transition)?
        } else {
            authority(&self.devices)?
        };
        let signature = fixed(&successor.field(1)?)?;
        if signature[32..] > HALF_ORDER[..]
            || !(self.p256.prehash)(&fixed(&signer.named(Name::Signing)?)?, &head, &signature)
        {
            return Err(Error::Signature);
        }
        let mut devices = [None; MAX_DEVICES];
        for (slot, row) in devices.iter_mut().zip(core.named(Name::Devices)?.items()?) {
            *slot = Some(row?.view(Form::Device));
        }
        let recovery = core.named(Name::Recovery)?;
        let next = VerifiedRoster {
            p256: self.p256,
            checkpoint: Checkpoint {
                collection: parent.collection,
                head,
                version,
                epoch,
            },
            core_hash: Some(sha256(core.encoded())),
            devices,
            recovery: (!recovery.is_null()).then(|| recovery.view(Form::Recovery)),
            commitments: Some(body.named(Name::Commitments)?),
        };
        self.check_transition(&next, kind)?;
        if rotates == body.field(2)?.is_null() {
            return Err(Error::Manifest);
        }
        self.check_commitments(&next, rotates)?;
        Ok(next)
    }

    fn check_transition(&self, next: &VerifiedRoster<'_>, kind: u64) -> Result<()> {
        let old_count = self.devices.iter().flatten().count();
        let new_count = next.devices.iter().flatten().count();
        let old_authority = authority(&self.devices)?;
        let new_authority = authority(&next.devices)?;
        let same_authority = id(old_authority)? == id(new_authority)?;
        let same_recovery = self.recovery.map(View::encoded) == next.recovery.map(View::encoded);
        let mut unchanged = 0;
        let mut same_keys = 0;
        for &device in next.devices.iter().flatten() {
            if let Some(old) = find_member(self.devices.iter().flatten().copied(), &id(device)?)?
                && keys(old)? == keys(device)?
            {
                same_keys += 1;
                unchanged += usize::from(old.encoded() == device.encoded());
            }
        }
        let same_devices = unchanged == old_count && unchanged == new_count;
        let valid = match kind {
            1 => same_recovery && unchanged == old_count && new_count == old_count + 1,
            2 => same_recovery && same_authority && unchanged == new_count && new_count < old_count,
            3 => {
                same_recovery && !same_authority && same_keys == old_count && same_keys == new_count
            }
            4 => same_devices && self.recovery.is_none() && next.recovery.is_some(),
            5 => {
                same_devices
                    && self.recovery.is_some()
                    && next
                        .recovery
                        .map(|member| self.is_fresh(member))
                        .transpose()?
                        == Some(true)
            }
            6 => same_devices && self.recovery.is_some() && next.recovery.is_none(),
            7 => {
                same_recovery
                    && unchanged + 1 == new_count
                    && next.recipient(&id(old_authority)?)?.is_none()
                    && self.is_fresh(new_authority)?
            }
            _ => false,
        };
        if !valid {
            return Err(Error::Transition);
        }
        Ok(())
    }

    fn recipients(&self) -> impl Iterator<Item = View<'a>> {
        self.devices.iter().flatten().copied().chain(self.recovery)
    }

    fn recipient(&self, wanted: &Id) -> Result<Option<View<'a>>> {
        find_member(self.recipients(), wanted)
    }

    fn is_fresh(&self, member: View<'_>) -> Result<bool> {
        let new_id = id(member)?;
        let new_keys = keys(member)?;
        for old in self.recipients() {
            if id(old)? == new_id || keys(old)?.iter().any(|key| new_keys.contains(key)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn commitment(&self, recipient: &Id) -> Result<Option<View<'a>>> {
        if let Some(rows) = self.commitments {
            for row in rows.items()? {
                let row = row?.view(Form::Commitment);
                if &id(row)? == recipient {
                    return Ok(Some(row));
                }
            }
        }
        Ok(None)
    }

    fn check_commitments(&self, next: &VerifiedRoster<'_>, rotates: bool) -> Result<()> {
        let mut checked = 0;
        for member in next.recipients() {
            let id = id(member)?;
            let new = next.commitment(&id)?;
            let previous = self.recipient(&id)?;
            let fresh = rotates || previous.map(View::encoded) != Some(member.encoded());
            if fresh {
                let row = new.ok_or(Error::Commitment)?;
                if row.field(1)?.uint()? != next.checkpoint.version {
                    return Err(Error::Commitment);
                }
            } else if new.map(View::encoded) != self.commitment(&id)?.map(View::encoded) {
                return Err(Error::Commitment);
            }
            checked += usize::from(new.is_some());
        }
        if next.commitments.ok_or(Error::Commitment)?.items()?.count() != checked {
            return Err(Error::Commitment);
        }
        Ok(())
    }

    /// Validate a wrap against this head and its separately verified issuing
    /// state. The caller supplies the issuing state from this head's ancestry.
    pub fn verify_wrap(
        &self,
        issuing: &VerifiedRoster<'_>,
        recipient: &Id,
        bytes: &[u8],
    ) -> Result<()> {
        let wrap = codec(self.p256).decode(Form::Wrap, bytes)?;
        let row = self.commitment(recipient)?.ok_or(Error::Commitment)?;
        let expected: Hash = fixed(&row.field(2)?)?;
        let context = issuing.checkpoint;
        if row.field(1)?.uint()? != context.version
            || context.epoch != self.checkpoint.epoch
            || context.collection != self.checkpoint.collection
            || sha256(bytes) != expected
        {
            return Err(Error::Wrap);
        }
        let member = issuing.recipient(recipient)?.ok_or(Error::Wrap)?;
        if self.recipient(recipient)?.map(View::encoded) != Some(member.encoded())
            || issuing.commitment(recipient)?.map(View::encoded) != Some(row.encoded())
        {
            return Err(Error::Wrap);
        }
        let header = wrap.field(0)?.view(Form::WrapHeader);
        if Some(fixed(&header.field(0)?)?) != issuing.core_hash
            || header.field(1)?.uint()? != context.version
            || header.field(2)?.uint()? != context.epoch
            || fixed(&header.field(3)?)? != context.collection
            || &fixed(&header.field(5)?)? != recipient
            || header.field(6)?.uint()? != role(member)?
            || header.field(7)?.bytes()? != member.named(Name::WrapKey)?.bytes()?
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

fn id(member: View<'_>) -> Result<Id> {
    fixed(&member.named(Name::Id)?)
}

fn keys(member: View<'_>) -> Result<[&[u8]; 3]> {
    Ok([
        member.named(Name::Signing)?.bytes()?,
        member.named(Name::Service)?.bytes()?,
        member.named(Name::WrapKey)?.bytes()?,
    ])
}

fn role(member: View<'_>) -> Result<u64> {
    Ok(if member.form() == Form::Recovery {
        3
    } else {
        member.named(Name::Role)?.uint()?
    })
}

fn find_member<'a>(
    members: impl Iterator<Item = View<'a>>,
    wanted: &Id,
) -> Result<Option<View<'a>>> {
    for member in members {
        if &id(member)? == wanted {
            return Ok(Some(member));
        }
    }
    Ok(None)
}

fn authority<'a>(devices: &Devices<'a>) -> Result<View<'a>> {
    for &member in devices.iter().flatten() {
        if role(member)? == 1 {
            return Ok(member);
        }
    }
    Err(Error::Transition)
}
