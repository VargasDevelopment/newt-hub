//! Host-side owned helpers for `roster/read` (unpaginated and paginated).

use std::vec::Vec;

use crate::{
    client,
    hub::{Hash, encode},
    roster::P256,
};

use super::Result;

/// A `roster/read` reply: genesis (null for a suffix) and signed successors.
/// Each object still needs verification against the durable head.
pub struct Chain<'a> {
    pub genesis: Option<&'a [u8]>,
    pub successors: Vec<&'a [u8]>,
}

pub fn chain(reply: &[u8]) -> Result<Chain<'_>> {
    let chain = client::chain(P256::HOST, reply)?;
    Ok(Chain {
        genesis: chain.genesis,
        successors: chain
            .map(|signed| signed.map(|signed| signed.encoded()))
            .collect::<client::Result<_>>()?,
    })
}

/// A paginated `roster/read` request `[after, limit]` (`1 <= limit <= 64`).
pub fn roster_read_page(after: Option<&Hash>, limit: usize) -> Result<Vec<u8>> {
    Ok(encode(40, |out| {
        client::roster::write_read_page(out, after, limit)
    })?)
}

/// A decoded paginated `roster/read` reply with borrowed successor slices and
/// continuation flag (`has_more`).
pub struct ChainPage<'a> {
    pub genesis: Option<&'a [u8]>,
    pub successors: Vec<&'a [u8]>,
    pub has_more: bool,
}

/// Decode a paginated `roster/read` reply into borrowed slices.
pub fn chain_page(reply: &[u8]) -> Result<ChainPage<'_>> {
    let page = client::roster::chain_page(P256::HOST, reply)?;
    let genesis = page.genesis;
    let has_more = page.has_more;
    let successors = page
        .map(|signed| signed.map(|signed| signed.encoded()))
        .collect::<client::Result<_>>()?;
    Ok(ChainPage {
        genesis,
        successors,
        has_more,
    })
}
