//! Server-side paginated `roster/read` framing.

use core::num::NonZeroUsize;
use std::{vec, vec::Vec};

use super::{
    Collection, Error, Form, Hash, Name, Result, Transaction, VerifiedRoster, codec, encode,
};
use crate::wire::{Suite, View};

/// Refuse join descriptors whose wrap key length does not match the target
/// collection's current head suite (e.g. a Suite 2 descriptor on a Suite 1
/// collection). Called before consuming invites or recording `setup_joins` so
/// a mismatched joiner cannot poison a Suite 1 collection's downgrade state.
pub(super) fn check_join_suite(
    tx: &mut impl Transaction,
    collection: &Hash,
    descriptor: View<'_>,
) -> Result<()> {
    let stored = tx.collection(collection)?.ok_or(Error::Refused)?;
    let suite_val = match stored.successors.last() {
        Some(signed) => {
            let signed = codec()
                .decode(Form::SignedSuccessor, signed)
                .map_err(|_| Error::Storage)?;
            signed
                .field(0)
                .and_then(|b| b.view(Form::SignedBody).field(0))
                .and_then(|c| c.view(Form::Core).field(1))
                .and_then(|v| v.uint())
                .map_err(|_| Error::Storage)?
        }
        None => {
            let genesis = codec()
                .decode(Form::Genesis, &stored.genesis)
                .map_err(|_| Error::Storage)?;
            genesis
                .field(1)
                .and_then(|v| v.uint())
                .map_err(|_| Error::Storage)?
        }
    };
    let suite = Suite::from_u64(suite_val).map_err(|_| Error::Storage)?;
    let wrap_key = descriptor
        .named(Name::WrapKey)
        .and_then(|v| v.bytes())
        .map_err(|_| Error::Invalid)?;
    if wrap_key.len() != suite.wrap_key_len() {
        return Err(Error::Refused);
    }
    Ok(())
}

/// Encode a `roster/read` reply: legacy `[genesis_or_null, successors]` when
/// `limit` is `None`, or paginated `[genesis_or_null, page, has_more]` when
/// `limit` is `Some(max)`.
pub(super) fn read_reply(
    collection: &Collection,
    chain: &[VerifiedRoster],
    after: Option<Hash>,
    limit: Option<NonZeroUsize>,
) -> Result<Vec<u8>> {
    let from = match after {
        None => 0,
        Some(hash) => chain
            .iter()
            .position(|state| state.checkpoint().head == hash)
            .ok_or(Error::Refused)?,
    };
    let remaining = &collection.successors[from..];
    let (page, has_more) = match limit {
        Some(max) => {
            let take = remaining.len().min(max.get());
            (&remaining[..take], Some(remaining.len() > take))
        }
        None => (remaining, None),
    };
    let mut out = vec![if has_more.is_some() { 0x83 } else { 0x82 }];
    out.extend_from_slice(if after.is_none() {
        &collection.genesis
    } else {
        &[0xf6]
    });
    out.extend_from_slice(&encode(3, |out| out.array(page.len()))?);
    for successor in page {
        out.extend_from_slice(successor);
    }
    if let Some(more) = has_more {
        out.push(u8::from(more));
    }
    Ok(out)
}
