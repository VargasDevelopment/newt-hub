//! Private single-collection onboarding. Invite redemption and its effects
//! share the same transaction, including when two clients race the file.

use std::{vec, vec::Vec};

use crate::device::pairing::Evidence;

use super::{
    Decoder, Entropy, Error, Form, Grant, Hash, Hub, Id, MAX_RELAY_MESSAGE, Name, P256, RELAY_TTL,
    Relay, Result, Scope, Storage, Transaction, VerifiedRoster, codec, encode, fixed, sha256,
    storage::{Collection, Invite, PendingJoin},
    unfenced,
};

impl<S: Storage, E: Entropy> Hub<S, E> {
    /// Local operator only. Reissuing replaces the outstanding file.
    pub fn new_invite(&mut self, token: &mut Hash, now: u64) -> Result<bool> {
        self.entropy.fill(token)?;
        if *token == [0; 32] {
            return Err(Error::Entropy);
        }
        self.storage.transaction(|tx| {
            let collection = tx.setup_collection()?;
            if let Some(id) = &collection {
                unfenced(tx, id)?;
                if tx.pending_join()?.is_some_and(|join| now < join.expires) {
                    return Err(Error::Refused);
                }
            }
            tx.set_invite(Some(Invite {
                digest: sha256(token),
                collection,
                expires: expiry(now)?,
            }))?;
            Ok(collection.is_none())
        })
    }

    pub(super) fn redeem(&mut self, first: bool, bytes: &[u8], now: u64) -> Result<Vec<u8>> {
        let mut input = Decoder::new(bytes);
        if input.array(3)? != 3 {
            return Err(Error::Invalid);
        }
        let digest = sha256(input.fixed::<32>()?);
        // The reader chooses this random ID before its local durability fence.
        // It can recover the collection with a signed request after a lost reply.
        let grant = *input.fixed::<16>()?;
        let form = if first { Form::Genesis } else { Form::Device };
        let payload = codec().take(form, &mut input)?;
        if grant == [0; 16] || !input.remaining().is_empty() {
            return Err(Error::Invalid);
        }

        self.storage.transaction(|tx| {
            let invite = tx.invite()?.ok_or(Error::Refused)?;
            if invite.digest != digest
                || now >= invite.expires
                || invite.collection.is_none() != first
                || invite.collection != tx.setup_collection()?
            {
                return Err(Error::Refused);
            }
            let collection = match invite.collection {
                None => bootstrap(tx, grant, payload.encoded())?,
                Some(id) => join(tx, id, grant, payload.encoded(), now)?,
            };
            tx.manage_setup(collection)?;
            tx.set_invite(None)?;
            encode(34, |out| out.bytes(&collection))
        })
    }
}

fn expiry(now: u64) -> Result<u64> {
    now.checked_add(RELAY_TTL).ok_or(Error::Invalid)
}

fn bootstrap(tx: &mut impl Transaction, grant: Id, genesis: &[u8]) -> Result<Hash> {
    let collection = sha256(genesis);
    let initial = codec()
        .decode(Form::Genesis, genesis)?
        .named(Name::Initial)?
        .view(Form::Device);
    let device = fixed(initial.named(Name::Id)?)?;
    let roster =
        VerifiedRoster::genesis(P256::HOST, &collection, genesis).map_err(|_| Error::Invalid)?;
    let (service_key, true) = roster.device_service(&device).ok_or(Error::Invalid)? else {
        return Err(Error::Invalid);
    };
    tx.save_collection(
        collection,
        Collection {
            genesis: genesis.into(),
            successors: Vec::new(),
            fenced: false,
        },
    )?;
    tx.save_grant(
        grant,
        Grant {
            collection,
            service_key,
            scope: Scope::Device(device),
        },
    )?;
    Ok(collection)
}

fn join(
    tx: &mut impl Transaction,
    collection: Hash,
    grant: Id,
    descriptor: &[u8],
    now: u64,
) -> Result<Hash> {
    unfenced(tx, &collection)?;
    if tx
        .pending_join()?
        .is_some_and(|pending| now < pending.expires)
    {
        return Err(Error::Refused);
    }
    let device = codec().decode(Form::Device, descriptor)?;
    if device.named(Name::Role)?.uint()? != 2 {
        return Err(Error::Invalid);
    }
    if tx.retired(&collection, &fixed(device.named(Name::Id)?)?)? {
        return Err(Error::Refused);
    }
    let expires = expiry(now)?;
    tx.save_grant(
        grant,
        Grant {
            collection,
            service_key: fixed(device.named(Name::Service)?)?,
            scope: Scope::Pairing {
                attempt: grant,
                expires,
            },
        },
    )?;
    tx.save_relay(
        collection,
        Relay {
            attempt: grant,
            expires,
            messages: Vec::new(),
        },
    )?;
    tx.set_pending_join(Some(PendingJoin {
        collection,
        grant,
        expires,
        descriptor: descriptor.into(),
    }))?;
    tx.record_setup_join(collection, descriptor.into())?;
    Ok(collection)
}

/// Find the one device descriptor added by a `kind == 1` successor core.
pub(super) fn added_device<'a>(
    previous: &VerifiedRoster,
    core: &crate::wire::View<'a>,
) -> Result<&'a [u8]> {
    let mut found = None;
    for item in core.named(Name::Devices)?.items()? {
        let descriptor = item?.encoded();
        if !previous.lists(descriptor).map_err(|_| Error::Storage)?
            && found.replace(descriptor).is_some()
        {
            return Err(Error::Refused);
        }
    }
    found.ok_or(Error::Refused)
}

pub(super) fn pending(tx: &mut impl Transaction, collection: Hash, now: u64) -> Result<Vec<u8>> {
    unfenced(tx, &collection)?;
    match tx.pending_join()? {
        Some(join) if join.collection == collection && now < join.expires => {
            encode(17, |out| out.bytes(&join.grant))
        }
        _ => Ok(vec![0xf6]),
    }
}

pub(super) fn cancel(
    tx: &mut impl Transaction,
    collection: Hash,
    attempt: Id,
    now: u64,
) -> Result<Vec<u8>> {
    unfenced(tx, &collection)?;
    let pending = tx.pending_join()?.ok_or(Error::Refused)?;
    if pending.collection != collection || pending.grant != attempt {
        return Err(Error::Refused);
    }
    let mut relay = super::live_relay(tx, &collection, &attempt, now)?;
    relay.expires = now;
    relay.messages.clear();
    tx.save_relay(collection, relay)?;
    tx.set_pending_join(None)?;
    Ok(vec![0xf6])
}

/// Step 2 must name the exact descriptor bound to the join grant.
pub(super) fn check_hello(join: &PendingJoin, message: &[u8]) -> Result<()> {
    let hello = codec().decode(Form::PairingHello, message)?;
    if hello.field(0)?.uint()? != 2 || hello.field(2)?.encoded() != join.descriptor {
        return Err(Error::Refused);
    }
    Ok(())
}

/// The main Newt verifies both physical approvals and possession proofs.
/// The relay ties its signed enrollment evidence to the exact promoted
/// member and approved core. A relay alone never creates a device grant.
pub(super) fn promotion(
    tx: &mut impl Transaction,
    previous: &VerifiedRoster,
    next: &VerifiedRoster,
    now: u64,
) -> Result<Option<(Id, Id)>> {
    let at = next.checkpoint();
    let Some(join) = tx
        .pending_join()?
        .filter(|join| join.collection == at.collection)
    else {
        return Ok(None);
    };
    let lists =
        |roster: &VerifiedRoster| roster.lists(&join.descriptor).map_err(|_| Error::Storage);
    if !lists(next)? || lists(previous)? {
        return Ok(None);
    }
    if now >= join.expires {
        // Once the pending join expires, let the authority's staged add land
        // without activating the expired pairing grant.
        return Ok(None);
    }
    let relay = super::live_relay(tx, &at.collection, &join.grant, now)?;
    let evidence = relay.messages.get(10).ok_or(Error::Refused)?;
    if evidence.len() > MAX_RELAY_MESSAGE {
        return Err(Error::Refused);
    }
    let Evidence {
        approval,
        signature,
    } = Evidence::decode(&codec(), evidence).map_err(|error| match error {
        crate::device::Error::Codec(fault) => fault.into(),
        _ => Error::Refused,
    })?;
    let transcript = approval
        .field(0)?
        .view(Form::EnrollmentAttestation)
        .field(0)?
        .view(Form::Transcript);
    let start = transcript.field(0)?.view(Form::PairStart);
    let main = start.named(Name::PeerA)?.view(Form::Device);
    let main_id = fixed(main.named(Name::Id)?)?;
    let before = previous.checkpoint();
    let core: Hash = fixed(approval.field(1)?)?;
    if transcript.field(0)?.encoded() != relay.messages[2]
        || transcript.field(1)?.encoded() != relay.messages[3]
        || transcript.field(2)?.encoded() != relay.messages[4]
        || transcript.field(3)?.encoded() != relay.messages[5]
        || approval
            .field(0)?
            .view(Form::EnrollmentAttestation)
            .field(1)?
            .encoded()
            != relay.messages[6]
        || approval
            .field(0)?
            .view(Form::EnrollmentAttestation)
            .field(2)?
            .encoded()
            != relay.messages[7]
        || start.named(Name::PeerB)?.encoded() != join.descriptor
        || fixed::<32>(start.field(8)?)? != before.collection
        || fixed::<32>(start.field(9)?)? != before.head
        || start.field(10)?.uint()? != before.version
        || start.field(11)?.uint()? != before.epoch
        || previous.device_service(&main_id) != Some((fixed(main.named(Name::Service)?)?, true))
        || !super::p256_prehash(
            &fixed(main.named(Name::Signing)?)?,
            &sha256(approval.encoded()),
            signature,
        )
        || !previous.lists(main.encoded()).map_err(|_| Error::Storage)?
        || next.core_hash() != Some(core)
    {
        return Err(Error::Refused);
    }
    let device = codec().decode(Form::Device, &join.descriptor)?;
    Ok(Some((join.grant, fixed(device.named(Name::Id)?)?)))
}
