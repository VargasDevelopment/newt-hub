//! File-free routing into the existing pairing relay. The code is spent in
//! the same transaction that creates the attempt-scoped grant.

use std::vec::Vec;

use crate::client::pairing::CODE_SPACE;

use super::{
    Decoder, Entropy, Error, Form, Hash, Hub, RELAY_TTL, Relay, Result, Scope, Storage,
    Transaction, codec, encode, save_grant,
    setup::{self, ActivePairing},
    storage::{Rendezvous, RendezvousJoiner},
    unfenced,
};

pub(super) fn open(
    tx: &mut impl Transaction,
    entropy: &mut impl Entropy,
    collection: Hash,
    now: u64,
) -> Result<Vec<u8>> {
    unfenced(tx, &collection)?;
    let previous = match setup::active_pairing(tx, &collection, now)? {
        Some(ActivePairing::File(_)) => return Err(Error::Refused),
        Some(ActivePairing::Code(row)) => Some(row),
        None => None,
    };
    tx.prune_rendezvous(now)?;
    // Pick before replacing the old row so the new attempt cannot get the
    // code it just invalidated.
    let code = draw_code(tx, entropy)?;
    let expires = now.checked_add(RELAY_TTL).ok_or(Error::Invalid)?;
    let mut attempt = [0; 16];
    entropy.fill(&mut attempt)?;
    if attempt == [0; 16] || previous.as_ref().is_some_and(|row| row.attempt == attempt) {
        return Err(Error::Entropy);
    }
    if previous.is_some() {
        super::setup::end_pairing(tx, collection, now, None)?;
    }
    tx.save_relay(
        collection,
        Relay {
            attempt,
            expires,
            messages: Vec::new(),
        },
    )?;
    tx.save_rendezvous(Rendezvous {
        collection,
        attempt,
        expires,
        code,
        joiner: None,
    })?;
    encode(32, |out| {
        out.array(3)?;
        out.bytes(&attempt)?;
        out.uint(u64::from(code))?;
        out.uint(expires)
    })
}

fn draw_code(tx: &mut impl Transaction, entropy: &mut impl Entropy) -> Result<u32> {
    // Reject the uneven tail of the RNG range to keep all codes equiprobable.
    const LIMIT: u32 = (u32::MAX / CODE_SPACE) * CODE_SPACE;
    for _ in 0..32 {
        let mut bytes = [0; 4];
        entropy.fill(&mut bytes)?;
        let draw = u32::from_be_bytes(bytes);
        if draw < LIMIT {
            let code = draw % CODE_SPACE;
            if tx.rendezvous_by_code(code)?.is_none() {
                return Ok(code);
            }
        }
    }
    Err(Error::Entropy)
}

impl<S: Storage, E: Entropy> Hub<S, E> {
    pub(super) fn redeem_code(&mut self, bytes: &[u8], now: u64) -> Result<Vec<u8>> {
        let mut input = Decoder::new(bytes);
        if input.array(2)? != 2 {
            return Err(Error::Invalid);
        }
        let code = input.uint()?;
        if code >= u64::from(CODE_SPACE) {
            return Err(Error::Invalid);
        }
        let descriptor = codec().take(Form::Device, &mut input)?;
        if !input.remaining().is_empty() {
            return Err(Error::Invalid);
        }
        let (device, service_key) = setup::ordinary_device(descriptor)?;
        let entropy = &mut self.entropy;
        self.storage.transaction(|tx| {
            let mut row = tx
                .rendezvous_by_code(code as u32)?
                .filter(|row| row.expires > now && row.joiner.is_none())
                .ok_or(Error::Refused)?;
            let Rendezvous {
                collection,
                attempt,
                expires,
                ..
            } = row;
            unfenced(tx, &collection)?;
            super::roster::check_join_suite(tx, &collection, descriptor)?;
            if tx.retired(&collection, &device)? {
                return Err(Error::Refused);
            }
            let grant = save_grant(
                tx,
                entropy,
                collection,
                service_key,
                Scope::Pairing { attempt, expires },
            )?;
            // Match setup-file recovery: an authority may already have
            // staged an immutable add when pairing expires or is cancelled.
            // The history allows that add to land without reviving the grant.
            if tx.setup_managed(&collection)? {
                tx.record_setup_join(collection, descriptor.encoded().into())?;
            }
            row.joiner = Some(RendezvousJoiner {
                grant,
                descriptor: descriptor.encoded().into(),
            });
            tx.save_rendezvous(row)?;
            encode(70, |out| {
                out.array(3)?;
                out.bytes(&collection)?;
                out.bytes(&attempt)?;
                out.bytes(&grant)
            })
        })
    }
}
