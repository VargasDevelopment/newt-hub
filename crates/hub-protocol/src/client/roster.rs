//! Paginated `roster/read` requests and borrowed replies (`no_std`, `no_alloc`)
//! so constrained readers can walk arbitrary Suite 2 successor chains inside a
//! bounded 24 KiB reply buffer.

use super::{Body, Error, Hash, Operation, Result, array, end};
use crate::{
    Decoder, Encoder,
    roster::{P256, SignedSuccessor},
    wire::{Form, MAX_SUCCESSORS},
};

/// Maximum successors a single paginated `roster/read` page may request.
pub const MAX_PAGE: usize = MAX_SUCCESSORS as usize;

/// Encode a paginated `roster/read` request body `[after, limit]`.
/// Rejects `limit == 0` and `limit > MAX_PAGE`.
pub fn read_page<'a>(after: Option<&Hash>, limit: usize, output: &'a mut [u8]) -> Result<Body<'a>> {
    Body::write(Operation::RosterRead, output, |out| {
        write_read_page(out, after, limit)
    })
}

pub(crate) fn write_read_page(
    out: &mut Encoder<'_>,
    after: Option<&Hash>,
    limit: usize,
) -> core::result::Result<(), crate::Error> {
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(crate::Error::Bound);
    }
    out.array(2)?;
    match after {
        Some(head) => out.bytes(head)?,
        None => out.null()?,
    }
    out.uint(limit as u64)
}

/// A paginated `roster/read` reply: `[genesis_or_null, list<signed_successor>, has_more]`.
/// Each successor still requires cryptographic verification against the durable
/// roster checkpoint.
pub struct ChainPage<'a> {
    pub genesis: Option<&'a [u8]>,
    pub has_more: bool,
    p256: P256,
    input: Decoder<'a>,
    left: usize,
    trailer: &'a [u8],
}

impl ChainPage<'_> {
    /// Number of unread successors remaining in this page.
    pub fn remaining(&self) -> usize {
        self.left
    }
}

/// Decode a paginated `roster/read` reply without allocating. Validates the
/// structural trailer (`has_more` in `{0, 1}`, no trailing bytes) and refuses
/// an empty page claiming `has_more = 1` (preventing infinite polling loops).
pub fn chain_page(p256: P256, reply: &[u8]) -> Result<ChainPage<'_>> {
    let mut input = Decoder::new(reply);
    array(&mut input, 3)?;
    let genesis = if input.next()? == 0xf6 {
        input.null()?;
        None
    } else {
        Some(p256.codec().take(Form::Genesis, &mut input)?.encoded())
    };
    let left = input.array(MAX_PAGE)?;
    let mut scan = input;
    for _ in 0..left {
        scan.item()?;
    }
    let trailer = scan.remaining();
    let has_more = match scan.uint()? {
        0 => false,
        1 => true,
        _ => return Err(Error::Invalid),
    };
    end(&scan)?;
    if has_more && left == 0 {
        return Err(Error::Invalid);
    }
    Ok(ChainPage {
        genesis,
        has_more,
        p256,
        input,
        left,
        trailer,
    })
}

impl<'a> Iterator for ChainPage<'a> {
    type Item = Result<SignedSuccessor<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.left = self.left.checked_sub(1)?;
        let next = SignedSuccessor::take(self.p256, &mut self.input)
            .map_err(Error::from)
            .and_then(|signed| {
                if self.left == 0 && self.input.remaining() != self.trailer {
                    return Err(Error::Wire(crate::Error::NonCanonical));
                }
                Ok(signed)
            });
        if next.is_err() {
            self.left = 0;
        }
        Some(next)
    }
}
