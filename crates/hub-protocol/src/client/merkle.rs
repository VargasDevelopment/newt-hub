//! Requests and borrowed replies for the Merkle cutover routes.
use super::{
    Body, Error, Hash, Id, Operation, Outcome, Result, Service, array, codec,
    cutover::{Source, write_begin},
    end, fixed,
};
use crate::{
    Decoder, Encoder,
    crypto::sha256,
    merkle::{self, Root, Row},
    wire::{Form, View},
};

pub const BATCH: usize = 16;
pub const PAGE: usize = 128;
pub const MAX_BATCH_REPLY: usize = 24_576;

// A migration envelope can carry three full-width u64 counters.
pub const MAX_MIGRATION_ENVELOPE: usize = super::MAX_ORDINARY_ENVELOPE + 9 + 34 + 34;
pub const MAX_MANIFEST_ROW: usize = 93;

/// Conservative reply-safe batch limit even above the initial server policy.
/// A range needs at most two disjoint siblings per tree level.
pub fn read_capacity(inventory: Root, prior: Option<Root>) -> usize {
    let depth = |count: u32| (u32::BITS - count.saturating_sub(1).leading_zeros()) as usize;
    let outer = 4 + 2 * depth(inventory.count) * 34;
    let witness = prior.map_or(1, |root| {
        1 + MAX_MANIFEST_ROW + 5 + 2 + depth(root.count) * 34
    });
    BATCH.min((MAX_BATCH_REPLY - outer) / (1 + MAX_MIGRATION_ENVELOPE + witness))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fence {
    pub intent: Hash,
    pub fence: Hash,
}

pub fn begin<'a>(intent: &[u8], signature: &[u8; 64], output: &'a mut [u8]) -> Result<Body<'a>> {
    codec().validate(Form::CutoverIntent, intent)?;
    Body::write(Operation::CutoverBeginMerkle, output, |out| {
        write_begin(out, intent, signature)
    })
}

pub fn began(
    service: &Service<'_>,
    request: &Hash,
    intent: &[u8],
    reply: &[u8],
) -> Result<(Fence, Root)> {
    let intent = sha256(intent);
    let mut input = Decoder::new(reply);
    array(&mut input, 4)?;
    let receipt = codec().take(Form::Receipt, &mut input)?;
    if service.outcome(receipt.encoded(), Operation::CutoverBeginMerkle, request)?
        != Outcome::Committed(intent)
    {
        return Err(Error::Invalid);
    }
    let fence = *input.fixed()?;
    let count = read_index(&mut input)?;
    let hash = *input.fixed()?;
    end(&input)?;
    if count == 0 && hash != merkle::EMPTY {
        return Err(Error::Invalid);
    }
    Ok((Fence { intent, fence }, Root { count, hash }))
}

pub(super) fn check_count(count: usize, limit: usize) -> Result<()> {
    if !(1..=limit).contains(&count) {
        return Err(crate::Error::Bound.into());
    }
    Ok(())
}

pub fn read_batch(fence: Fence, start: u32, count: usize, output: &mut [u8]) -> Result<Body<'_>> {
    check_count(count, BATCH)?;
    Body::write(Operation::CutoverReadBatch, output, |out| {
        out.array(4)?;
        out.bytes(&fence.intent)?;
        out.bytes(&fence.fence)?;
        out.uint(start.into())?;
        out.uint(count as u64)
    })
}

pub fn stage_batch<'a>(
    fence: Fence,
    envelopes: impl ExactSizeIterator<Item = &'a [u8]> + Clone,
    output: &'a mut [u8],
) -> Result<Body<'a>> {
    check_count(envelopes.len(), BATCH)?;
    for envelope in envelopes.clone() {
        codec().validate(Form::Envelope, envelope)?;
    }
    Body::write(Operation::CutoverStageBatch, output, |out| {
        out.array(3)?;
        out.bytes(&fence.intent)?;
        out.bytes(&fence.fence)?;
        out.array(envelopes.len())?;
        for envelope in envelopes {
            out.raw(envelope)?;
        }
        Ok(())
    })
}

pub fn page<'a>(head: &Hash, start: u32, count: usize, output: &'a mut [u8]) -> Result<Body<'a>> {
    check_count(count, PAGE)?;
    Body::write(Operation::ManifestPage, output, |out| {
        out.array(3)?;
        out.bytes(head)?;
        out.uint(start.into())?;
        out.uint(count as u64)
    })
}

pub fn proof<'a>(head: &Hash, book: &Id, output: &'a mut [u8]) -> Result<Body<'a>> {
    Body::write(Operation::ManifestProof, output, |out| {
        out.array(2)?;
        out.bytes(head)?;
        out.bytes(book)
    })
}

pub(crate) fn read_index(input: &mut Decoder<'_>) -> Result<u32> {
    u32::try_from(input.uint()?).map_err(|_| Error::Invalid)
}

#[derive(Clone, Copy)]
struct Siblings<'a> {
    bytes: &'a [u8],
    count: usize,
}

impl<'a> Siblings<'a> {
    fn read(input: &mut Decoder<'a>, limit: usize) -> Result<Self> {
        let count = input.array(limit)?;
        let bytes = input.remaining();
        for _ in 0..count {
            input.fixed::<32>()?;
        }
        Ok(Self { bytes, count })
    }

    fn hashes(self) -> impl Iterator<Item = Hash> + 'a {
        let mut input = Decoder::new(self.bytes);
        (0..self.count).map_while(move |_| input.fixed().ok().copied())
    }
}

#[derive(Clone, Copy)]
pub struct Witness<'a> {
    pub row: Row<'a>,
    pub index: u32,
    siblings: Siblings<'a>,
}

impl<'a> Witness<'a> {
    fn read(input: &mut Decoder<'a>) -> Result<Self> {
        array(input, 3)?;
        Ok(Self {
            row: Row::manifest(codec().take(Form::ManifestRow, input)?.encoded())?,
            index: read_index(input)?,
            siblings: Siblings::read(input, merkle::DEPTH)?,
        })
    }

    fn optional(input: &mut Decoder<'a>) -> Result<Option<Self>> {
        if input.next()? == 0xf6 {
            input.null()?;
            Ok(None)
        } else {
            Self::read(input).map(Some)
        }
    }

    pub fn verify(self, root: Root) -> bool {
        root.verify_range(
            self.index,
            1,
            core::iter::once(self.row.hash()),
            self.siblings.hashes(),
        )
    }
}

/// Returns an authenticated row, or authenticated absence. The caller must
/// get the root from the exact independently adopted roster successor.
pub fn proved<'a>(root: Root, book: &Id, reply: &'a [u8]) -> Result<Option<Row<'a>>> {
    let mut input = Decoder::new(reply);
    let len = input.array(3)?;
    let result = match (len, input.uint()?) {
        (2, 1) => {
            let witness = Witness::read(&mut input)?;
            if witness.row.book() != book || !witness.verify(root) {
                return Err(Error::Refused);
            }
            Some(witness.row)
        }
        (3, 0) => {
            let left = Witness::optional(&mut input)?;
            let right = Witness::optional(&mut input)?;
            if !merkle::adjacent(
                root.count,
                book,
                left.map(|w| (w.index, w.row.book())),
                right.map(|w| (w.index, w.row.book())),
            ) || (root.count == 0 && root.hash != merkle::EMPTY)
                || left.is_some_and(|w| !w.verify(root))
                || right.is_some_and(|w| !w.verify(root))
            {
                return Err(Error::Refused);
            }
            None
        }
        _ => return Err(Error::Invalid),
    };
    end(&input)?;
    Ok(result)
}

fn verified_rows<'a, T>(
    mut input: Decoder<'a>,
    root: Root,
    start: u32,
    count: usize,
    form: fn(&mut Decoder<'a>) -> Result<T>,
    hash: fn(&T) -> Result<Hash>,
) -> Result<impl Iterator<Item = Result<T>> + 'a>
where
    T: 'a,
{
    array(&mut input, 2)?;
    array(&mut input, count)?;
    let rows = input;
    let mut hashing = rows;
    for _ in 0..count {
        form(&mut input)?;
    }
    let siblings = Siblings::read(&mut input, merkle::MAX_RANGE_PROOF)?;
    end(&input)?;
    let hashes = (0..count).map_while(|_| form(&mut hashing).and_then(|row| hash(&row)).ok());
    if !root.verify_range(start, count as u32, hashes, siblings.hashes()) {
        return Err(Error::Refused);
    }
    // Rewind to the authenticated sequence, keeping only a borrowed cursor.
    let mut rows = rows;
    Ok((0..count).map(move |_| form(&mut rows)))
}

pub fn paged(
    root: Root,
    start: u32,
    count: usize,
    reply: &[u8],
) -> Result<impl Iterator<Item = Result<Row<'_>>>> {
    check_count(count, PAGE)?;
    verified_rows(
        Decoder::new(reply),
        root,
        start,
        count,
        |input| {
            Ok(Row::manifest(
                codec().take(Form::ManifestRow, input)?.encoded(),
            )?)
        },
        |row| Ok(row.hash()),
    )
}

pub struct Frozen<'a> {
    pub envelope: View<'a>,
    /// Verify against the independently adopted migration successor, then
    /// match its replacement digest to this envelope before opening it.
    pub migration: Option<Witness<'a>>,
}

impl Frozen<'_> {
    pub fn source(&self) -> Result<Source> {
        let header = self.envelope.field(0)?.view(Form::RecordHeader);
        Ok(Source {
            book: fixed(header.field(3)?)?,
            revision: u32::try_from(header.field(4)?.uint()?).map_err(|_| Error::Invalid)?,
            digest: sha256(self.envelope.encoded()),
        })
    }
}

pub fn read(
    root: Root,
    start: u32,
    count: usize,
    reply: &[u8],
) -> Result<impl Iterator<Item = Result<Frozen<'_>>>> {
    check_count(count, BATCH)?;
    verified_rows(
        Decoder::new(reply),
        root,
        start,
        count,
        |input| {
            array(input, 2)?;
            Ok(Frozen {
                envelope: codec().take(Form::Envelope, input)?,
                migration: Witness::optional(input)?,
            })
        },
        |row| {
            let mut buf = [0; 57];
            let mut out = Encoder::new(&mut buf);
            row.source()?.write(&mut out)?;
            Ok(Row::inventory(out.finish())?.hash())
        },
    )
}
