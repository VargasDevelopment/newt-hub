//! RFC 6962 tree shape and domain separation over canonical CBOR rows.
//! The Newt profile uses zero as its empty root. All indices are zero-based.
use crate::{
    Encoder, Error,
    crypto::FileHash,
    wire::{Codec, Fault, Form, Name, V1Bounds, View},
};

pub type Hash = [u8; 32];
pub type Book = [u8; 16];

pub const DEPTH: usize = u32::BITS as usize;
pub const MAX_RANGE_PROOF: usize = 2 * DEPTH;
pub const EMPTY: Hash = [0; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Root {
    pub count: u32,
    pub hash: Hash,
}

impl Root {
    pub fn encode(self, out: &mut Encoder<'_>) -> Result<(), Error> {
        if self.count == 0 && self.hash != EMPTY {
            return Err(Error::Schema);
        }
        out.array(4)?;
        out.uint(Form::ManifestRoot as u64)?;
        out.uint(1)?;
        out.uint(self.count.into())?;
        out.bytes(&self.hash)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Fault> {
        let view = codec().decode(Form::ManifestRoot, bytes)?;
        Ok(Self {
            count: u32::try_from(view.field(1)?.uint()?).map_err(|_| Error::Bound)?,
            hash: view
                .field(2)?
                .bytes()?
                .try_into()
                .map_err(|_| Error::Schema)?,
        })
    }

    /// Verify exactly the given contiguous range. Siblings are the hashes of
    /// the maximal disjoint subtrees, in left-to-right order.
    pub fn verify_range(
        self,
        start: u32,
        count: u32,
        mut leaves: impl Iterator<Item = Hash>,
        mut siblings: impl Iterator<Item = Hash>,
    ) -> bool {
        let Some(end) = start.checked_add(count).filter(|end| *end <= self.count) else {
            return false;
        };
        let actual = if count == 0 {
            if self.count != 0 {
                return false;
            }
            Some(EMPTY)
        } else {
            reconstruct(0, self.count, start, end, &mut leaves, &mut siblings)
        };
        actual == Some(self.hash) && leaves.next().is_none() && siblings.next().is_none()
    }

    /// With a root whose publisher enforced strict book order, adjacent
    /// leaves (or a proven endpoint) authenticate a missing book.
    pub fn verify_absence(
        self,
        book: &Book,
        left: Option<Inclusion<'_>>,
        right: Option<Inclusion<'_>>,
    ) -> bool {
        adjacent(
            self.count,
            book,
            left.as_ref().map(|w| (w.index, w.row.book())),
            right.as_ref().map(|w| (w.index, w.row.book())),
        ) && (self.count != 0 || self.hash == EMPTY)
            && left.is_none_or(|w| w.verify(self))
            && right.is_none_or(|w| w.verify(self))
    }
}

pub(crate) fn adjacent(
    count: u32,
    book: &Book,
    left: Option<(u32, &Book)>,
    right: Option<(u32, &Book)>,
) -> bool {
    match (left, right) {
        (None, None) => count == 0,
        (Some((index, last)), None) => index.checked_add(1) == Some(count) && last < book,
        (None, Some((index, first))) => index == 0 && book < first,
        (Some((l, before)), Some((r, after))) => {
            l.checked_add(1) == Some(r) && before < book && book < after
        }
    }
}

#[derive(Clone, Copy)]
pub struct Row<'a> {
    view: View<'a>,
    book: &'a Book,
}

impl<'a> Row<'a> {
    pub fn inventory(bytes: &'a [u8]) -> Result<Self, Fault> {
        let view = codec().decode(Form::InventoryRow, bytes)?;
        Self::new(view, view)
    }

    pub fn manifest(bytes: &'a [u8]) -> Result<Self, Fault> {
        let view = codec().decode(Form::ManifestRow, bytes)?;
        Self::new(view, view.named(Name::Source)?.view(Form::InventoryRow))
    }

    fn new(view: View<'a>, inventory: View<'a>) -> Result<Self, Fault> {
        let book = inventory
            .named(Name::Id)?
            .bytes()?
            .try_into()
            .map_err(|_| Error::Schema)?;
        Ok(Self { view, book })
    }

    pub fn book(self) -> &'a Book {
        self.book
    }

    pub fn encoded(self) -> &'a [u8] {
        self.view.encoded()
    }

    pub fn hash(self) -> Hash {
        hash_parts([&[0], self.encoded()])
    }
}

fn codec() -> Codec<'static> {
    Codec::without_points(&V1Bounds)
}

pub struct Inclusion<'a> {
    pub row: Row<'a>,
    pub index: u32,
    pub siblings: &'a [Hash],
}

impl Inclusion<'_> {
    pub fn verify(&self, root: Root) -> bool {
        root.verify_range(
            self.index,
            1,
            core::iter::once(self.row.hash()),
            self.siblings.iter().copied(),
        )
    }
}

/// Incremental root with a checked, strictly increasing book order.
pub struct Frontier {
    peaks: [Hash; DEPTH],
    count: u32,
    last: Book,
}

impl Default for Frontier {
    fn default() -> Self {
        Self::new()
    }
}

impl Frontier {
    pub const fn new() -> Self {
        Self {
            peaks: [EMPTY; DEPTH],
            count: 0,
            last: [0; 16],
        }
    }

    pub fn push(&mut self, row: Row<'_>) -> Result<(), Error> {
        if self.count != 0 && self.last >= *row.book() {
            return Err(Error::Order);
        }
        let next = self.count.checked_add(1).ok_or(Error::Bound)?;
        let mut hash = row.hash();
        let height = self.count.trailing_ones() as usize;
        for peak in &self.peaks[..height] {
            hash = node(peak, &hash);
        }
        self.peaks[height] = hash;
        self.count = next;
        self.last = *row.book();
        Ok(())
    }

    pub fn root(&self) -> Root {
        let mut root = None;
        for (height, peak) in self.peaks.iter().enumerate() {
            if self.count & (1 << height) != 0 {
                root = Some(root.map_or(*peak, |right| node(peak, &right)));
            }
        }
        Root {
            count: self.count,
            hash: root.unwrap_or(EMPTY),
        }
    }
}

/// Largest power of two strictly below a non-leaf's size.
pub(crate) fn split(count: u32) -> u32 {
    1 << (u32::BITS - 1 - (count - 1).leading_zeros())
}

pub(crate) fn node(left: &Hash, right: &Hash) -> Hash {
    hash_parts([&[1], left, right])
}

fn hash_parts<const N: usize>(parts: [&[u8]; N]) -> Hash {
    let mut hash = FileHash::default();
    for part in parts {
        hash.update(part);
    }
    hash.finish()
}

fn reconstruct(
    offset: u32,
    size: u32,
    start: u32,
    end: u32,
    leaves: &mut impl Iterator<Item = Hash>,
    siblings: &mut impl Iterator<Item = Hash>,
) -> Option<Hash> {
    if offset >= end || offset + size <= start {
        return siblings.next();
    }
    if size == 1 {
        return leaves.next();
    }
    let left = split(size);
    let l = reconstruct(offset, left, start, end, leaves, siblings)?;
    let r = reconstruct(offset + left, size - left, start, end, leaves, siblings)?;
    Some(node(&l, &r))
}
