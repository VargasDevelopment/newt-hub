//! First-reader enrollment and private single-collection setup files.
//! Enrollment policy and effects share one transaction, including retries.

use std::{vec, vec::Vec};

use crate::device::pairing::Evidence;

use super::{
    Decoder, Entropy, Error, Form, Grant, Hash, Hub, Id, MAX_RELAY_MESSAGE, Name, P256, RELAY_TTL,
    Relay, Result, Scope, Storage, Transaction, VerifiedRoster, codec, encode, fixed, sha256,
    storage::{Collection, Invite, PendingJoin, Purged, Rendezvous},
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
                if active_pairing(tx, id, now)?.is_some() {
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
                None => save_bootstrap(
                    tx,
                    grant,
                    payload.encoded(),
                    initial_grant(payload.encoded())?,
                )?,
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

fn initial_grant(genesis: &[u8]) -> Result<Grant> {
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
    Ok(Grant {
        collection,
        service_key,
        scope: Scope::Device(device),
    })
}

fn save_bootstrap(tx: &mut impl Transaction, id: Id, genesis: &[u8], grant: Grant) -> Result<Hash> {
    tx.save_collection(
        grant.collection,
        Collection {
            genesis: genesis.into(),
            successors: Vec::new(),
            fenced: false,
        },
    )?;
    tx.save_grant(id, grant)?;
    Ok(grant.collection)
}

fn join(
    tx: &mut impl Transaction,
    collection: Hash,
    grant: Id,
    descriptor: &[u8],
    now: u64,
) -> Result<Hash> {
    unfenced(tx, &collection)?;
    if active_pairing(tx, &collection, now)?.is_some() {
        return Err(Error::Refused);
    }
    let decoded = codec().decode(Form::Device, descriptor)?;
    super::roster::check_join_suite(tx, &collection, decoded)?;
    let (id, service_key) = ordinary_device(decoded)?;
    if tx.retired(&collection, &id)? {
        return Err(Error::Refused);
    }
    let expires = expiry(now)?;
    tx.save_grant(
        grant,
        Grant {
            collection,
            service_key,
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
    match live_file_join(tx, &collection, now)? {
        Some(join) => encode(17, |out| out.bytes(&join.grant)),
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
    let active = active_pairing(tx, &collection, now)?.map(|pairing| pairing.attempt());
    if active != Some(attempt) {
        return Err(Error::Refused);
    }
    super::live_relay(tx, &collection, &attempt, now)?;
    end_pairing(tx, collection, now, None)?;
    Ok(vec![0xf6])
}

/// Step 2 must name the exact descriptor bound to the join grant.
pub(super) fn check_hello(descriptor: &[u8], message: &[u8]) -> Result<()> {
    let hello = codec().decode(Form::PairingHello, message)?;
    if hello.field(0)?.uint()? != 2 || hello.field(2)?.encoded() != descriptor {
        return Err(Error::Refused);
    }
    Ok(())
}

pub(super) struct Join {
    pub attempt: Id,
    pub descriptor: Vec<u8>,
    grant: Id,
}

fn live_file_join(
    tx: &mut impl Transaction,
    collection: &Hash,
    now: u64,
) -> Result<Option<PendingJoin>> {
    Ok(tx
        .pending_join()?
        .filter(|join| &join.collection == collection && join.expires > now))
}

pub(super) enum ActivePairing {
    File(PendingJoin),
    Code(Rendezvous),
}

impl ActivePairing {
    fn attempt(&self) -> Id {
        match self {
            Self::File(join) => join.grant,
            Self::Code(row) => row.attempt,
        }
    }

    fn into_join(self) -> Option<Join> {
        let attempt = self.attempt();
        match self {
            Self::File(join) => Some(Join {
                attempt,
                grant: join.grant,
                descriptor: join.descriptor,
            }),
            Self::Code(row) => row.joiner.map(|joiner| Join {
                attempt,
                grant: joiner.grant,
                descriptor: joiner.descriptor,
            }),
        }
    }
}

pub(super) fn active_pairing(
    tx: &mut impl Transaction,
    collection: &Hash,
    now: u64,
) -> Result<Option<ActivePairing>> {
    match tx.rendezvous(collection)?.filter(|row| row.expires > now) {
        Some(row) => Ok(Some(ActivePairing::Code(row))),
        None => Ok(live_file_join(tx, collection, now)?.map(ActivePairing::File)),
    }
}

pub(super) fn join_for(
    tx: &mut impl Transaction,
    collection: &Hash,
    now: u64,
) -> Result<Option<Join>> {
    Ok(active_pairing(tx, collection, now)?.and_then(ActivePairing::into_join))
}

pub(super) fn ordinary_device(device: crate::wire::View<'_>) -> Result<(Id, [u8; 65])> {
    if device.named(Name::Role)?.uint()? != 2 {
        return Err(Error::Invalid);
    }
    Ok((
        fixed(device.named(Name::Id)?)?,
        fixed(device.named(Name::Service)?)?,
    ))
}

pub(super) struct Promotion {
    grant: Id,
    device: Id,
}

/// All terminal paths close routing, the relay and unpromoted grants together.
/// A promoted grant keeps any challenge the joining Newt already obtained.
pub(super) fn end_pairing(
    tx: &mut impl Transaction,
    collection: Hash,
    now: u64,
    promotion: Option<Promotion>,
) -> Result<()> {
    let promoted = if let Some(promotion) = promotion {
        tx.activate_join_grant(&promotion.grant, promotion.device)?;
        Some(promotion.grant)
    } else {
        None
    };
    let rendezvous = tx.rendezvous(&collection)?;
    let pending = tx
        .pending_join()?
        .filter(|join| join.collection == collection);
    let code_grant = rendezvous
        .as_ref()
        .and_then(|row| row.joiner.as_ref())
        .map(|join| join.grant);
    let file_grant = pending.as_ref().map(|join| join.grant);
    for grant in [code_grant, file_grant].into_iter().flatten() {
        if Some(grant) != promoted {
            tx.expire_pairing_grant(&grant)?;
            tx.save_challenge(grant, None)?;
        }
    }
    if rendezvous.is_some() {
        tx.delete_rendezvous(&collection)?;
    }
    if pending.is_some() {
        tx.set_pending_join(None)?;
    }
    if let Some(mut relay) = tx.relay(&collection)? {
        relay.expires = now;
        relay.messages.clear();
        tx.save_relay(collection, relay)?;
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
) -> Result<Option<Promotion>> {
    let at = next.checkpoint();
    let Some(join) = join_for(tx, &at.collection, now)? else {
        return Ok(None);
    };
    let lists =
        |roster: &VerifiedRoster| roster.lists(&join.descriptor).map_err(|_| Error::Storage);
    if !lists(next)? || lists(previous)? {
        return Ok(None);
    }
    let relay = super::live_relay(tx, &at.collection, &join.attempt, now)?;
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
    let (selected_suite, _) = crate::wire::pair_start_suites(start)?;
    let before = previous.checkpoint();
    let core: Hash = fixed(approval.field(1)?)?;
    if previous.suite() != selected_suite
        || next.suite() != selected_suite
        || previous.min_suite() < selected_suite
        || next.min_suite() < selected_suite
        || transcript.field(0)?.encoded() != relay.messages[2]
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
    Ok(Some(Promotion {
        grant: join.grant,
        device: fixed(device.named(Name::Id)?)?,
    }))
}

impl<S: Storage, E: Entropy> Hub<S, E> {
    /// Startup policy. None keeps public enrollment off. Capacity counts every
    /// retained collection, including fenced collections; it is not a quota
    /// on existing readers' signed requests.
    pub fn set_enrollment_capacity(&mut self, capacity: Option<usize>) {
        self.enrollment_capacity = capacity;
    }

    pub(super) fn enroll_first(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        let capacity = self.enrollment_capacity.ok_or(Error::EnrollmentPaused)?;
        let mut input = Decoder::new(bytes);
        if input.array(2)? != 2 {
            return Err(Error::Invalid);
        }
        let start = input.remaining();
        if input.array(2)? != 2 {
            return Err(Error::Invalid);
        }
        let grant = *input.fixed::<16>()?;
        let genesis = codec().take(Form::Genesis, &mut input)?;
        let request = &start[..start.len() - input.remaining().len()];
        let signature = *input.fixed::<64>()?;
        if grant == [0; 16] || !input.remaining().is_empty() {
            return Err(Error::Invalid);
        }
        let initial = initial_grant(genesis.encoded())?;
        let collection = initial.collection;
        // No grant exists yet to hold a challenge. A deterministic possession
        // proof binds the entire immutable enrollment to this origin and route.
        // Replays can only recover this exact grant, never add another device.
        let proof = super::service_proof(
            &self.origin,
            &grant,
            &collection,
            super::Operation::SetupPublicFirst,
            &[0; 32],
            &sha256(request),
        )?;
        if !super::p256_prehash(&initial.service_key, &sha256(&proof), &signature) {
            return Err(Error::Refused);
        }
        self.storage.transaction(|tx| {
            // Before capacity, so a purged identity gets the same refusal
            // on a full Hub as on any other.
            if tx.purged(Purged::collection(&collection))? || tx.purged(Purged::grant(&grant))? {
                return Err(Error::Refused);
            }
            if let Some(existing) = tx.grant(&grant)? {
                if existing != initial {
                    return Err(Error::Refused);
                }
                // Exact retries do not consume capacity, but cannot revive a
                // retired device or bypass an operational collection fence.
                super::check_not_retired(tx, &existing)?;
                unfenced(tx, &collection)?;
                let stored = tx.collection(&collection)?.ok_or(Error::Refused)?;
                if stored.genesis != genesis.encoded() {
                    return Err(Error::Refused);
                }
            } else {
                if tx.collection(&collection)?.is_some() {
                    return Err(Error::Refused);
                }
                if tx.collection_count()? >= capacity {
                    return Err(Error::EnrollmentCapacity);
                }
                save_bootstrap(tx, grant, genesis.encoded(), initial)?;
                tx.manage_setup(collection)?;
            }
            encode(34, |out| out.bytes(&collection))
        })
    }
}
