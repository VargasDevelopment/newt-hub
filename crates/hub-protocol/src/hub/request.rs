use crate::client::merkle::{BATCH, Fence, PAGE};
use crate::client::roster::MAX_PAGE as MAX_ROSTER_PAGE;
use crate::wire::MAX_ROTATION_ROWS;
use core::num::NonZeroUsize;
use std::vec::Vec;

use crate::{
    Decoder,
    wire::{Form, MAX_DEVICES, View},
};

use super::{Error, Hash, Id, MAX_RELAY_MESSAGE, Operation, RELAY_STEPS, Result, codec};

pub(super) struct Signed<'a> {
    pub grant: Id,
    pub challenge: Hash,
    pub signature: [u8; 64],
    pub request_bytes: &'a [u8],
    pub request: Request<'a>,
}

pub(super) enum Request<'a> {
    PairingOpen,
    PairingPending,
    SetupReconcile,
    PairingCancel(Id),
    Relay {
        attempt: Id,
        step: usize,
        message: Option<&'a [u8]>,
    },
    RosterRead {
        after: Option<Hash>,
        limit: Option<NonZeroUsize>,
    },
    /// A signed successor and the wraps it issues.
    RosterCommit(&'a [u8], Vec<&'a [u8]>),
    WrapRead(Hash, Id),
    RosterList,
    RecordRead(Id),
    RecordCas(Option<u32>, View<'a>),
    CutoverBegin(View<'a>, [u8; 64], usize),
    CutoverBeginMerkle(View<'a>, [u8; 64]),
    CutoverReadBatch(Fence, u32, usize),
    CutoverStageBatch(Fence, Vec<View<'a>>),
    ManifestPage(Hash, u32, usize),
    ManifestProof(Hash, Id),
    CutoverStage(Hash, View<'a>),
    CutoverCommit(Hash, &'a [u8], Vec<&'a [u8]>),
    CutoverAbort(Hash, Hash, [u8; 64]),
    MutationStatus(u64, Hash),
}

impl<'a> Signed<'a> {
    pub fn decode(operation: Operation, bytes: &'a [u8]) -> Result<Self> {
        let mut input = Decoder::new(bytes);
        array(&mut input, 4)?;
        let grant = *input.fixed()?;
        let challenge = *input.fixed()?;
        let start = input.remaining();
        let request = Request::decode(operation, &mut input)?;
        let request_bytes = &start[..start.len() - input.remaining().len()];
        let signature = *input.fixed()?;
        end(&input)?;
        Ok(Self {
            grant,
            challenge,
            signature,
            request_bytes,
            request,
        })
    }
}

impl<'a> Request<'a> {
    fn decode(operation: Operation, input: &mut Decoder<'a>) -> Result<Self> {
        use Operation::*;
        if operation == CutoverBegin {
            let count = input.array(3)?;
            if !matches!(count, 2 | 3) {
                return Err(Error::Invalid);
            }
            let intent = codec().take(Form::CutoverIntent, input)?;
            let signature = *input.fixed()?;
            let max_sources = if count == 3 {
                usize::try_from(input.uint()?).map_err(|_| Error::Invalid)?
            } else {
                MAX_ROTATION_ROWS
            };
            if max_sources > MAX_ROTATION_ROWS {
                return Err(Error::Invalid);
            }
            return Ok(Self::CutoverBegin(intent, signature, max_sources));
        }
        if operation == RosterRead {
            let items = input.array(2)?;
            if !matches!(items, 1 | 2) {
                return Err(Error::Invalid);
            }
            let after = optional(input, |input| Ok(*input.fixed()?))?;
            let limit = if items == 2 {
                Some(NonZeroUsize::new(count(input, MAX_ROSTER_PAGE)?).ok_or(Error::Invalid)?)
            } else {
                None
            };
            return Ok(Self::RosterRead { after, limit });
        }
        let fields = match operation {
            RosterList | PairingOpen | PairingPending | SetupReconcile => 0,
            RosterCommit | WrapRead | RecordCas | CutoverStage | MutationStatus
            | CutoverBeginMerkle | ManifestProof => 2,
            Relay | CutoverCommit | CutoverAbort | CutoverStageBatch | ManifestPage => 3,
            CutoverReadBatch => 4,
            Challenge | SetupFirst | SetupJoin | SetupPublicFirst | PairingRedeem
            | CutoverBegin | RosterRead => return Err(Error::Invalid),
            _ => 1,
        };
        array(input, fields)?;
        Ok(match operation {
            RosterList => Self::RosterList,
            PairingOpen => Self::PairingOpen,
            PairingPending => Self::PairingPending,
            SetupReconcile => Self::SetupReconcile,
            PairingCancel => Self::PairingCancel(*input.fixed()?),
            Relay => Self::Relay {
                attempt: *input.fixed()?,
                step: match input.uint()? {
                    step @ 1..=RELAY_STEPS => step as usize,
                    _ => return Err(Error::Invalid),
                },
                message: optional(input, |input| Ok(input.bytes(MAX_RELAY_MESSAGE)?))?,
            },
            RosterCommit => {
                let (successor, wraps) = package(input)?;
                Self::RosterCommit(successor, wraps)
            }
            CutoverBeginMerkle => {
                Self::CutoverBeginMerkle(codec().take(Form::CutoverIntent, input)?, *input.fixed()?)
            }
            CutoverReadBatch => {
                Self::CutoverReadBatch(fence(input)?, read_index(input)?, count(input, BATCH)?)
            }
            CutoverStageBatch => {
                let fence = fence(input)?;
                let size = input.array(BATCH)?;
                if size == 0 {
                    return Err(Error::Invalid);
                }
                let envelopes = (0..size)
                    .map(|_| codec().take(Form::Envelope, input).map_err(Error::from))
                    .collect::<Result<_>>()?;
                Self::CutoverStageBatch(fence, envelopes)
            }
            ManifestPage => {
                Self::ManifestPage(*input.fixed()?, read_index(input)?, count(input, PAGE)?)
            }
            ManifestProof => Self::ManifestProof(*input.fixed()?, *input.fixed()?),
            CutoverStage => {
                Self::CutoverStage(*input.fixed()?, codec().take(Form::Envelope, input)?)
            }
            CutoverAbort => Self::CutoverAbort(*input.fixed()?, *input.fixed()?, *input.fixed()?),
            CutoverCommit => {
                let intent = *input.fixed()?;
                let (successor, wraps) = package(input)?;
                Self::CutoverCommit(intent, successor, wraps)
            }
            WrapRead => Self::WrapRead(*input.fixed()?, *input.fixed()?),
            RecordRead => Self::RecordRead(*input.fixed()?),
            RecordCas => Self::RecordCas(
                optional(input, |input| match u32::try_from(input.uint()?) {
                    Ok(value) if value != 0 => Ok(value),
                    _ => Err(Error::Invalid),
                })?,
                codec().take(Form::Envelope, input)?,
            ),
            MutationStatus => {
                let original = input.uint()?;
                if ![
                    RosterCommit,
                    RecordCas,
                    CutoverBegin,
                    CutoverStage,
                    CutoverCommit,
                    CutoverAbort,
                    CutoverBeginMerkle,
                    CutoverStageBatch,
                ]
                .iter()
                .any(|op| *op as u64 == original)
                {
                    return Err(Error::Invalid);
                }
                Self::MutationStatus(original, *input.fixed()?)
            }
            Challenge | SetupFirst | SetupJoin | SetupPublicFirst | PairingRedeem
            | CutoverBegin | RosterRead => return Err(Error::Invalid),
        })
    }
}

fn fence(input: &mut Decoder<'_>) -> Result<Fence> {
    Ok(Fence {
        intent: *input.fixed()?,
        fence: *input.fixed()?,
    })
}

fn read_index(input: &mut Decoder<'_>) -> Result<u32> {
    u32::try_from(input.uint()?).map_err(|_| Error::Invalid)
}

fn count(input: &mut Decoder<'_>, max: usize) -> Result<usize> {
    let value = read_index(input)? as usize;
    (1..=max)
        .contains(&value)
        .then_some(value)
        .ok_or(Error::Invalid)
}

fn package<'a>(input: &mut Decoder<'a>) -> Result<(&'a [u8], Vec<&'a [u8]>)> {
    let successor = codec().take(Form::SignedSuccessor, input)?.encoded();
    let count = input.array(MAX_DEVICES + 1)?;
    let wraps = (0..count)
        .map(|_| Ok(codec().take(Form::Wrap, input)?.encoded()))
        .collect::<Result<_>>()?;
    Ok((successor, wraps))
}

pub(super) fn challenge(bytes: &[u8]) -> Result<Id> {
    let mut input = Decoder::new(bytes);
    array(&mut input, 1)?;
    let id = *input.fixed()?;
    end(&input)?;
    Ok(id)
}

fn array(input: &mut Decoder<'_>, count: usize) -> Result<()> {
    if input.array(count)? != count {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn end(input: &Decoder<'_>) -> Result<()> {
    if !input.remaining().is_empty() {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn optional<'a, T>(
    input: &mut Decoder<'a>,
    read: impl FnOnce(&mut Decoder<'a>) -> Result<T>,
) -> Result<Option<T>> {
    if input.next()? == 0xf6 {
        input.null()?;
        Ok(None)
    } else {
        read(input).map(Some)
    }
}
