//! Transport-independent Hub core: routes POST bodies with origin, time, storage, and entropy.

pub mod client;
mod cutover;
mod merkle;
pub mod pairing;
mod rendezvous;
mod request;
mod roster_cache;
mod setup;
pub mod storage;
pub mod sync;

use std::{string::String, vec, vec::Vec};

use crate::{
    Decoder, Encoder,
    crypto::sha256,
    roster::{P256, VerifiedRoster},
    verify::{p256_point, p256_prehash},
    wire::{Codec, Fault, Form, MAX_ORIGIN, Name, Suite, V1Bounds, next_revision, origin_host},
};

pub use crate::client::{Hash, Id, Operation};
pub use cutover::RetireError;
use request::{Request, Signed};
use roster_cache::RosterCache;
use storage::{
    Challenge, Collection, Grant, Receipt, ReceiptKey, Record, Relay, Scope, Storage, Transaction,
};

pub type Result<T> = core::result::Result<T, Error>;

pub const MAX_BODY: usize = 64 * 1024;
pub const CHALLENGE_TTL: u64 = 60;
pub const RELAY_TTL: u64 = 10 * 60;
const RECEIPT_TTL: u64 = 24 * 60 * 60;
pub const MAX_RECORDS: u32 = 4_096;
use crate::client::pairing::LAST_STEP as RELAY_STEPS;
pub use crate::client::pairing::MAX_MESSAGE as MAX_RELAY_MESSAGE;

/// Refused covers unknown, forbidden, expired and replayed requests alike, so
/// a caller learns nothing about scopes it does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Refused,
    Overloaded,
    EnrollmentCapacity,
    EnrollmentPaused,
    Entropy,
    Storage,
}

/// Outcome of an authorized record operation. This is local to the server.
/// It is neither encoded on the wire nor derived from the reply bytes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum RecordOutcome {
    Found,
    Absent,
    Committed,
    Conflict,
    ReceiptReplayed,
}

/// Request-local facts for the server adapter. Raw routing IDs are sensitive
/// and deliberately have no formatter.
#[derive(Default)]
pub struct RequestReport {
    pub authenticated_device: Option<(Hash, Id)>,
    pub record_outcome: Option<RecordOutcome>,
    pub proof_rejected: bool,
}

impl From<crate::Error> for Error {
    fn from(_: crate::Error) -> Self {
        Self::Invalid
    }
}

impl From<Fault> for Error {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::Form(_) => Self::Invalid,
            Fault::Unavailable => Self::Storage,
        }
    }
}

pub trait Entropy {
    /// Fill the whole buffer from a cryptographic RNG or fail.
    fn fill(&mut self, output: &mut [u8]) -> Result<()>;
}

/// Whether a Hub can serve `origin`: a canonical `https://host[:port]`.
pub fn valid_origin(origin: &str) -> bool {
    origin.len() <= MAX_ORIGIN && origin_host(origin).is_some()
}

pub struct Hub<S, E> {
    origin: String,
    storage: S,
    entropy: E,
    rosters: RosterCache,
    enrollment_capacity: Option<usize>,
    max_records: u32,
}

impl<S: Storage, E: Entropy> Hub<S, E> {
    pub fn new(origin: &str, storage: S, entropy: E) -> Result<Self> {
        if !valid_origin(origin) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            origin: origin.into(),
            storage,
            entropy,
            rosters: RosterCache::default(),
            enrollment_capacity: None,
            max_records: MAX_RECORDS,
        })
    }

    pub fn with_max_records(mut self, max_records: core::num::NonZeroU32) -> Self {
        self.max_records = max_records.get();
        self
    }

    /// Trusted provisioning boundary until setup lands. Never route it.
    pub fn install_collection(&mut self, genesis: &[u8]) -> Result<Hash> {
        let collection = sha256(genesis);
        codec().validate(Form::Genesis, genesis)?;
        VerifiedRoster::genesis(P256::HOST, &collection, genesis).map_err(|_| Error::Invalid)?;
        self.storage.transaction(|tx| {
            if tx.collection(&collection)?.is_some() {
                return Err(Error::Refused);
            }
            let record = Collection {
                genesis: genesis.into(),
                successors: Vec::new(),
                fenced: false,
            };
            tx.save_collection(collection, record)?;
            Ok(collection)
        })
    }

    /// Trusted provisioning boundary until pairing lands. Service key comes from head.
    pub fn issue_grant(&mut self, collection: Hash, device: Id) -> Result<Id> {
        let entropy = &mut self.entropy;
        self.storage.transaction(|tx| {
            let scope = tx.collection(&collection)?.ok_or(Error::Refused)?;
            let head = verify_chain(&collection, &scope)?
                .pop()
                .ok_or(Error::Storage)?;
            let (service_key, _) = head.device_service(&device).ok_or(Error::Refused)?;
            save_grant(tx, entropy, collection, service_key, Scope::Device(device))
        })
    }

    /// Trusted provisioning boundary until pairing lands: a temporary grant
    /// for the joiner's proposed service key, limited to one live attempt.
    pub fn issue_pairing_grant(
        &mut self,
        collection: Hash,
        attempt: Id,
        service_key: [u8; 65],
        now: u64,
    ) -> Result<Id> {
        if p256_point(&service_key) != Ok(true) {
            return Err(Error::Invalid);
        }
        let entropy = &mut self.entropy;
        self.storage.transaction(|tx| {
            unfenced(tx, &collection)?;
            let relay = live_relay(tx, &collection, &attempt, now)?;
            let scope = Scope::Pairing {
                attempt,
                expires: relay.expires,
            };
            save_grant(tx, entropy, collection, service_key, scope)
        })
    }

    /// Serve one routed POST body at trusted server time `now` (seconds).
    pub fn handle(&mut self, operation: Operation, body: &[u8], now: u64) -> Result<Vec<u8>> {
        self.handle_with_failed_proof(operation, body, now, |_| {})
    }

    /// Report an invalid proof against a live challenge so the transport can
    /// charge its in-memory grant budget without writing to storage.
    pub fn handle_with_failed_proof(
        &mut self,
        operation: Operation,
        body: &[u8],
        now: u64,
        failed_proof: impl FnOnce(Id),
    ) -> Result<Vec<u8>> {
        self.handle_reported(
            operation,
            body,
            now,
            failed_proof,
            &mut RequestReport::default(),
        )
    }

    /// Report authorization and record outcomes to the server adapter after
    /// storage has committed. A failed proof can still be counted locally.
    pub fn handle_reported(
        &mut self,
        operation: Operation,
        body: &[u8],
        now: u64,
        failed_proof: impl FnOnce(Id),
        report: &mut RequestReport,
    ) -> Result<Vec<u8>> {
        *report = RequestReport::default();
        if body.len() > MAX_BODY {
            return Err(Error::Invalid);
        }
        if operation == Operation::SetupPublicFirst {
            return self.enroll_first(body);
        }
        if matches!(operation, Operation::SetupFirst | Operation::SetupJoin) {
            return self.redeem(operation == Operation::SetupFirst, body, now);
        }
        if operation == Operation::PairingRedeem {
            return self.redeem_code(body, now);
        }
        if operation == Operation::Challenge {
            return self.handle_challenge(body, now, |_| true);
        }
        let signed = Signed::decode(operation, body)?;
        let origin = self.origin.as_str();
        let rosters = &mut self.rosters;
        let max_records = self.max_records;
        let entropy = &mut self.entropy;
        let mut observed = RequestReport::default();
        let result = self.storage.transaction(|tx| {
            let grant = tx.grant(&signed.grant)?.ok_or(Error::Refused)?;
            let challenge = tx.challenge(&signed.grant)?.ok_or(Error::Refused)?;
            if challenge.expires <= now || challenge.nonce != signed.challenge {
                return Err(Error::Refused);
            }
            let request = sha256(signed.request_bytes);
            let proof = service_proof(
                origin,
                &signed.grant,
                &grant.collection,
                operation,
                &signed.challenge,
                &request,
            )?;
            if !p256_prehash(&grant.service_key, &sha256(&proof), &signed.signature) {
                observed.proof_rejected = true;
                failed_proof(signed.grant);
                return Err(Error::Refused);
            }
            tx.save_challenge(signed.grant, None)?;
            let key = ReceiptKey {
                grant: signed.grant,
                operation: operation as u64,
                request,
            };
            // A refusal after a valid proof still commits the consumed challenge.
            match serve(
                tx,
                rosters,
                ServeRequest {
                    origin,
                    now,
                    key,
                    grant: &grant,
                    signed,
                    max_records,
                },
                &mut observed,
                entropy,
            ) {
                Err(Error::Refused) => Ok(Err(Error::Refused)),
                result => result.map(Ok),
            }
        });
        if result.is_ok() {
            *report = observed;
        } else {
            report.proof_rejected = observed.proof_rejected;
        }
        result?
    }

    /// Issue a nonce, calling the transport's admission check only for a
    /// known grant eligible for a challenge, before touching the nonce row.
    pub fn handle_challenge(
        &mut self,
        body: &[u8],
        now: u64,
        admit: impl FnOnce(Id) -> bool,
    ) -> Result<Vec<u8>> {
        let id = request::challenge(body)?;
        let entropy = &mut self.entropy;
        self.storage.transaction(|tx| {
            let grant = tx.grant(&id)?.ok_or(Error::Refused)?;
            check_not_retired(tx, &grant)?;
            if matches!(grant.scope, Scope::Pairing { expires, .. } if expires <= now) {
                return Err(Error::Refused);
            }
            if matches!(grant.scope, Scope::Pairing { .. }) {
                unfenced(tx, &grant.collection)?;
            }
            if !admit(id) {
                return Err(Error::Overloaded);
            }
            let mut nonce = [0; 32];
            entropy.fill(&mut nonce)?;
            let expires = now.checked_add(CHALLENGE_TTL).ok_or(Error::Invalid)?;
            tx.save_challenge(id, Some(Challenge { nonce, expires }))?;
            encode(35, |out| {
                out.array(1)?;
                out.bytes(&nonce)
            })
        })
    }
}

fn save_grant<E: Entropy>(
    tx: &mut impl Transaction,
    entropy: &mut E,
    collection: Hash,
    service_key: [u8; 65],
    scope: Scope,
) -> Result<Id> {
    let mut id = [0; 16];
    entropy.fill(&mut id)?;
    if id == [0; 16] || matches!(scope, Scope::Pairing { attempt, .. } if id == attempt) {
        return Err(Error::Entropy);
    }
    tx.save_grant(
        id,
        Grant {
            collection,
            service_key,
            scope,
        },
    )?;
    Ok(id)
}

/// What an active grant may reach right now.
enum Access<'a> {
    Device {
        device: Id,
        authority: bool,
        collection: Collection,
        chain: &'a [VerifiedRoster],
    },
    Pairing(Id),
}

fn check_not_retired(tx: &mut impl Transaction, grant: &Grant) -> Result<()> {
    if let Scope::Device(device) = grant.scope
        && tx.retired(&grant.collection, &device)?
    {
        return Err(Error::Refused);
    }
    Ok(())
}

fn access<'a>(
    tx: &mut impl Transaction,
    rosters: &'a mut RosterCache,
    grant: &Grant,
    now: u64,
) -> Result<Access<'a>> {
    check_not_retired(tx, grant)?;
    match grant.scope {
        Scope::Device(device) => {
            let collection = tx.collection(&grant.collection)?.ok_or(Error::Refused)?;
            let chain = rosters.verified(grant.collection, &collection)?;
            let head = chain.last().ok_or(Error::Storage)?;
            let authority = match head.device_service(&device) {
                Some((key, authority)) if key == grant.service_key => authority,
                _ => return Err(Error::Refused),
            };
            Ok(Access::Device {
                device,
                authority,
                collection,
                chain,
            })
        }
        Scope::Pairing { attempt, expires } => {
            unfenced(tx, &grant.collection)?;
            if expires <= now {
                return Err(Error::Refused);
            }
            let relay = live_relay(tx, &grant.collection, &attempt, now)?;
            if relay.expires != expires {
                return Err(Error::Refused);
            }
            Ok(Access::Pairing(attempt))
        }
    }
}

/// SPEC-CUTOVER-1: a fence stops enrollment, so pairing grants and relays.
fn unfenced(tx: &mut impl Transaction, collection: &Hash) -> Result<()> {
    match tx.collection(collection)? {
        Some(stored) if !stored.fenced => Ok(()),
        _ => Err(Error::Refused),
    }
}

struct ServeRequest<'a> {
    origin: &'a str,
    now: u64,
    key: ReceiptKey,
    grant: &'a Grant,
    signed: Signed<'a>,
    max_records: u32,
}

fn serve(
    tx: &mut impl Transaction,
    rosters: &mut RosterCache,
    request: ServeRequest<'_>,
    report: &mut RequestReport,
    entropy: &mut impl Entropy,
) -> Result<Vec<u8>> {
    let ServeRequest {
        origin,
        now,
        key,
        grant,
        signed,
        max_records,
    } = request;
    let access = access(tx, rosters, grant, now)?;
    if let Access::Device { device, .. } = &access {
        report.authenticated_device = Some((grant.collection, *device));
    }
    match (access, signed.request) {
        (_, Request::SetupReconcile) => encode(34, |out| out.bytes(&grant.collection)),
        (
            Access::Pairing(granted),
            Request::Relay {
                attempt,
                step,
                message,
            },
        ) if granted == attempt => relay(tx, grant.collection, true, attempt, step, message, now),
        (Access::Pairing(granted), Request::PairingCancel(attempt)) if granted == attempt => {
            setup::cancel(tx, grant.collection, attempt, now)
        }
        (Access::Pairing(_), _) => Err(Error::Refused),
        (
            Access::Device {
                authority,
                collection,
                ..
            },
            Request::Relay {
                attempt,
                step,
                message,
            },
        ) => {
            if collection.fenced
                || (!authority
                    && (tx.setup_managed(&grant.collection)?
                        || matches!(
                            setup::active_pairing(tx, &grant.collection, now)?,
                            Some(setup::ActivePairing::Code(_))
                        )))
            {
                return Err(Error::Refused);
            }
            relay(tx, grant.collection, false, attempt, step, message, now)
        }
        (
            Access::Device {
                authority: true, ..
            },
            Request::PairingOpen,
        ) => rendezvous::open(tx, entropy, grant.collection, now),
        (
            Access::Device {
                authority: true, ..
            },
            Request::PairingCancel(attempt),
        ) => setup::cancel(tx, grant.collection, attempt, now),
        (
            Access::Device {
                authority: true, ..
            },
            Request::PairingPending,
        ) => setup::pending(tx, grant.collection, now),
        (
            Access::Device {
                device,
                authority,
                collection,
                chain,
            },
            request,
        ) => Context {
            origin,
            now,
            key,
            scope: grant.collection,
            service_key: grant.service_key,
            challenge: signed.challenge,
            device,
            authority,
            collection: &collection,
            chain,
            max_records,
        }
        .dispatch(tx, request, report),
    }
}

fn live_relay(
    tx: &mut impl Transaction,
    collection: &Hash,
    attempt: &Id,
    now: u64,
) -> Result<Relay> {
    tx.relay(collection)?
        .filter(|relay| relay.expires > now && &relay.attempt == attempt)
        .ok_or(Error::Refused)
}

/// The enrolled peer (A) writes odd steps and opens an attempt with step 1;
/// the joiner (B) writes even steps. Steps are written once and in order, and
/// an exact duplicate write is accepted again. A read returns the step's
/// message or null.
fn relay(
    tx: &mut impl Transaction,
    collection: Hash,
    joiner: bool,
    attempt: Id,
    step: usize,
    message: Option<&[u8]>,
    now: u64,
) -> Result<Vec<u8>> {
    let Some(message) = message else {
        let relay = live_relay(tx, &collection, &attempt, now)?;
        return match relay.messages.get(step - 1) {
            Some(saved) => encode(saved.len() + 3, |out| out.bytes(saved)),
            None => Ok(vec![0xf6]),
        };
    };
    if joiner
        && step == 2
        && let Some(join) =
            setup::join_for(tx, &collection, now)?.filter(|join| join.attempt == attempt)
    {
        setup::check_hello(&join.descriptor, message)?;
    }
    if step.is_multiple_of(2) != joiner {
        return Err(Error::Refused);
    }
    let mut relay = match tx.relay(&collection)?.filter(|relay| relay.expires > now) {
        Some(relay) if relay.attempt == attempt => relay,
        None if step == 1 && !tx.setup_managed(&collection)? => Relay {
            attempt,
            expires: now.checked_add(RELAY_TTL).ok_or(Error::Invalid)?,
            messages: Vec::new(),
        },
        _ => return Err(Error::Refused),
    };
    match relay.messages.get(step - 1) {
        Some(saved) if saved.as_slice() == message => {}
        None if relay.messages.len() + 1 == step => {
            relay.messages.push(message.into());
            tx.save_relay(collection, relay)?;
        }
        _ => return Err(Error::Refused),
    }
    Ok(vec![0xf6])
}

struct Context<'a> {
    origin: &'a str,
    now: u64,
    key: ReceiptKey,
    scope: Hash,
    service_key: [u8; 65],
    challenge: Hash,
    device: Id,
    authority: bool,
    collection: &'a Collection,
    chain: &'a [VerifiedRoster],
    max_records: u32,
}

impl Context<'_> {
    fn dispatch(
        &self,
        tx: &mut impl Transaction,
        request: Request<'_>,
        report: &mut RequestReport,
    ) -> Result<Vec<u8>> {
        let head = self.chain.last().ok_or(Error::Storage)?;
        let current = head.checkpoint();
        match request {
            Request::Relay { .. }
            | Request::PairingOpen
            | Request::PairingPending
            | Request::PairingCancel(_)
            | Request::SetupReconcile => Err(Error::Refused),
            Request::RosterRead(after) => {
                let from = match after {
                    None => 0,
                    Some(hash) => self
                        .chain
                        .iter()
                        .position(|state| state.checkpoint().head == hash)
                        .ok_or(Error::Refused)?,
                };
                let successors = &self.collection.successors[from..];
                let mut out = vec![0x82];
                out.extend_from_slice(if after.is_none() {
                    &self.collection.genesis
                } else {
                    &[0xf6]
                });
                out.extend_from_slice(&encode(3, |out| out.array(successors.len()))?);
                for successor in successors {
                    out.extend_from_slice(successor);
                }
                Ok(out)
            }
            Request::RosterList => Ok(self
                .collection
                .successors
                .last()
                .unwrap_or(&self.collection.genesis)
                .clone()),
            Request::RecordRead(book) => match tx.record(&self.scope, &book)? {
                Some(record) => {
                    report.record_outcome = Some(RecordOutcome::Found);
                    Ok(record.envelope)
                }
                None => {
                    report.record_outcome = Some(RecordOutcome::Absent);
                    Ok(vec![0xf6])
                }
            },
            // A device still listed at the head reads only its own wrap, as
            // committed by any state in the stored chain, so a joiner can
            // read its enrollment wrap after later commits. A carried wrap is
            // stored under the head that issued it; a superseded one may
            // already be released, which reads as null.
            Request::WrapRead(at, recipient) => {
                let state = self
                    .chain
                    .iter()
                    .find(|state| state.checkpoint().head == at)
                    .filter(|_| recipient == self.device)
                    .ok_or(Error::Refused)?;
                let Some(version) = state.wrap_version(&recipient) else {
                    return Ok(vec![0xf6]);
                };
                let issuing = usize::try_from(version)
                    .ok()
                    .and_then(|index| self.chain.get(index))
                    .ok_or(Error::Storage)?
                    .checkpoint()
                    .head;
                match tx.wrap(&self.scope, &issuing, &recipient)? {
                    Some(wrap) => Ok(wrap),
                    None if head.wrap_version(&recipient) == Some(version) => Err(Error::Storage),
                    None => Ok(vec![0xf6]),
                }
            }
            Request::RosterCommit(signed, wraps) => {
                if self.collection.fenced {
                    return Err(Error::Refused);
                }
                if let Some(receipt) = self.receipt(tx, &self.key, current.epoch)? {
                    return self.encode_receipt(&self.key, receipt);
                }
                // An exact retry after its receipt expired, even once this
                // device has handed over authority, reports the commit. Only
                // the device that was authority over its parent could have
                // sent it, and only within this epoch, so a replay by another
                // member, of an older epoch or of a rotation is refused.
                if let Some(index) = self
                    .collection
                    .successors
                    .iter()
                    .position(|stored| stored.as_slice() == signed)
                {
                    let parent = &self.chain[index];
                    if parent.checkpoint().epoch != current.epoch
                        || parent.device_service(&self.device) != Some((self.service_key, true))
                    {
                        return Err(Error::Refused);
                    }
                    // Its wraps were checked against the same commitments
                    // when it was stored, so only those exact wraps pass.
                    let state = &self.chain[index + 1];
                    state
                        .verify_issued(wraps.iter().copied())
                        .map_err(|_| Error::Refused)?;
                    let head = state.checkpoint().head;
                    return self.remember(tx, current.epoch, Some(head));
                }
                if !self.authority {
                    return Err(Error::Refused);
                }
                // Rotations change the epoch and go through cutover instead.
                let state = head.advance(signed).map_err(|_| Error::Refused)?;
                let next = state.checkpoint();
                if next.epoch != current.epoch || state.suite() != Suite::V1 {
                    return Err(Error::Refused);
                }
                state
                    .verify_issued(wraps.iter().copied())
                    .map_err(|_| Error::Refused)?;
                for device in state.device_ids() {
                    let (service_key, is_authority) =
                        state.device_service(device).ok_or(Error::Storage)?;
                    if (is_authority || head.device_service(device).is_none())
                        && tx.retired(&self.scope, device)?
                    {
                        return Err(Error::Refused);
                    }
                    if is_authority && !tx.has_device_grant(&self.scope, device, &service_key)? {
                        return Err(Error::Refused);
                    }
                }
                // A live pending join for the added device requires verified
                // step-11 evidence before commit. Without a live promotion, a
                // setup-managed add is accepted only for a device that
                // redeemed a setup join for this collection (expired,
                // cancelled or replaced), never for an unpaired device.
                let promotion = setup::promotion(tx, head, &state, self.now)?;
                let decoded = codec().decode(Form::SignedSuccessor, signed)?;
                let core = decoded
                    .field(0)?
                    .view(Form::SignedBody)
                    .field(0)?
                    .view(Form::Core);
                let added = if core.field(4)?.uint()? == 1 && tx.setup_managed(&self.scope)? {
                    let descriptor = setup::added_device(head, &core)?;
                    if promotion.is_none() && !tx.has_setup_join(&self.scope, descriptor)? {
                        return Err(Error::Refused);
                    }
                    Some(descriptor)
                } else {
                    None
                };
                self.publish(tx, head, &state, signed, wraps, false)?;
                if let Some(promotion) = promotion {
                    setup::end_pairing(tx, self.scope, self.now, Some(promotion))?;
                }
                if let Some(descriptor) = added {
                    tx.clear_setup_join(&self.scope, descriptor)?;
                }
                self.remember(tx, current.epoch, Some(next.head))
            }
            Request::CutoverBegin(intent, signature, max_sources) => {
                self.cutover_begin(tx, head, intent, &signature, Some(max_sources))
            }
            Request::CutoverBeginMerkle(intent, signature) => {
                self.cutover_begin(tx, head, intent, &signature, None)
            }
            Request::CutoverReadBatch(fence, start, count) => {
                self.cutover_read_batch(tx, current, fence, start, count)
            }
            Request::CutoverStageBatch(fence, envelopes) => {
                self.cutover_stage_batch(tx, current, fence, &envelopes)
            }
            Request::ManifestPage(head, start, count) => {
                self.manifest_page(tx, &head, start, count)
            }
            Request::ManifestProof(head, book) => self.manifest_proof(tx, &head, &book),
            Request::CutoverStage(intent, envelope) => {
                self.cutover_stage(tx, current, &intent, envelope)
            }
            Request::CutoverCommit(intent, signed, wraps) => {
                self.cutover_commit(tx, head, &intent, signed, wraps)
            }
            Request::CutoverAbort(intent, fence, signature) => {
                self.cutover_abort(tx, head, &intent, &fence, &signature)
            }
            Request::RecordCas(base, envelope) => self.record_cas(
                tx,
                current.epoch,
                base,
                envelope,
                &mut report.record_outcome,
            ),
            // Status is a read, so a fence does not stop reconciliation.
            Request::MutationStatus(operation, request) => {
                let key = ReceiptKey {
                    grant: self.key.grant,
                    operation,
                    request,
                };
                let receipt = self.receipt(tx, &key, current.epoch)?.unwrap_or(Receipt {
                    collection: self.scope,
                    epoch: current.epoch,
                    outcome: 3,
                    identity: None,
                    expires: self.now,
                });
                self.encode_receipt(&key, receipt)
            }
        }
    }

    fn publish(
        &self,
        tx: &mut impl Transaction,
        parent: &VerifiedRoster,
        state: &VerifiedRoster,
        signed: &[u8],
        wraps: Vec<&[u8]>,
        fenced: bool,
    ) -> Result<()> {
        let next = state.checkpoint();
        for wrap in wraps {
            let header = codec().decode(Form::Wrap, wrap)?.field(0)?;
            let recipient = fixed(header.view(Form::WrapHeader).field(5)?)?;
            tx.save_wrap(self.scope, next.head, recipient, wrap.into())?;
        }
        // A carried wrap stays under its issuing head. Retire only those
        // that the new head no longer commits to.
        for (recipient, version) in parent.superseded(state) {
            let issuing = usize::try_from(version)
                .ok()
                .and_then(|index| self.chain.get(index))
                .ok_or(Error::Storage)?
                .checkpoint()
                .head;
            tx.delete_wrap(&self.scope, &issuing, &recipient)?;
        }
        let mut collection = self.collection.clone();
        collection.successors.push(signed.into());
        collection.fenced = fenced;
        tx.save_collection(self.scope, collection)
    }

    /// SPEC-REPLAY-1: fence, current epoch, a same-epoch writer head in the
    /// verified chain that lists this grant's device, then the predecessor
    /// revision and digest (or initial absence) and the next revision.
    fn record_cas(
        &self,
        tx: &mut impl Transaction,
        epoch: u64,
        base: Option<u32>,
        envelope: crate::wire::View<'_>,
        outcome: &mut Option<RecordOutcome>,
    ) -> Result<Vec<u8>> {
        let header = envelope.field(0)?.view(Form::RecordHeader);
        let collection = fixed(header.field(2)?)?;
        let book = fixed(header.field(3)?)?;
        let revision = u32::try_from(header.field(4)?.uint()?).map_err(|_| Error::Invalid)?;
        let binding = header.named(Name::Binding)?;
        if self.collection.fenced
            || collection != self.scope
            || header.field(5)?.uint()? != epoch
            || Some(binding.tag()?) != Form::OrdinaryBinding.tag()
        {
            return Err(Error::Refused);
        }
        let binding = binding.view(Form::OrdinaryBinding);
        let writer_version = binding.field(0)?.uint()?;
        let writer_head: Hash = fixed(binding.field(1)?)?;
        let writer = self
            .chain
            .iter()
            .find(|state| {
                let at = state.checkpoint();
                at.version == writer_version && at.head == writer_head && at.epoch == epoch
            })
            .ok_or(Error::Refused)?;
        if writer
            .device_service(&self.device)
            .is_none_or(|(key, _)| key != self.service_key)
        {
            return Err(Error::Refused);
        }
        if let Some(receipt) = self.receipt(tx, &self.key, epoch)? {
            *outcome = Some(RecordOutcome::ReceiptReplayed);
            return self.encode_receipt(&self.key, receipt);
        }
        let predecessor = header.named(Name::Predecessor)?;
        let digest = sha256(envelope.encoded());
        let current = tx.record(&collection, &book)?;
        // The exact envelope is already live: a lost reply after its receipt
        // expired. Its revision fixes the only base an exact retry can carry.
        if current
            .as_ref()
            .is_some_and(|record| record.digest == digest)
            && base == revision.checked_sub(1).filter(|&previous| previous != 0)
        {
            *outcome = Some(RecordOutcome::ReceiptReplayed);
            return self.remember(tx, epoch, Some(digest));
        }
        let matches = match current {
            Some(record) => {
                base == Some(record.revision)
                    && !predecessor.is_null()
                    && predecessor.bytes()? == record.digest
                    && next_revision(record.revision) == Ok(revision)
            }
            None => {
                let creates = base.is_none() && predecessor.is_null() && revision == 1;
                if creates && tx.record_count(&collection)? >= self.max_records as usize {
                    return Err(Error::Refused);
                }
                creates
            }
        };
        if !matches {
            *outcome = Some(RecordOutcome::Conflict);
            return self.remember(tx, epoch, None);
        }
        tx.save_record(
            collection,
            book,
            Record {
                revision,
                digest,
                envelope: envelope.encoded().into(),
            },
        )?;
        *outcome = Some(RecordOutcome::Committed);
        self.remember(tx, epoch, Some(digest))
    }

    /// A receipt counts only in this grant's collection and current epoch.
    fn receipt(
        &self,
        tx: &mut impl Transaction,
        key: &ReceiptKey,
        epoch: u64,
    ) -> Result<Option<Receipt>> {
        Ok(tx.receipt(key)?.filter(|row| {
            row.collection == self.scope && row.epoch == epoch && row.expires > self.now
        }))
    }

    fn remember(
        &self,
        tx: &mut impl Transaction,
        epoch: u64,
        identity: Option<Hash>,
    ) -> Result<Vec<u8>> {
        let receipt = Receipt {
            collection: self.scope,
            epoch,
            outcome: if identity.is_some() { 1 } else { 2 },
            identity,
            expires: self.now.checked_add(RECEIPT_TTL).ok_or(Error::Invalid)?,
        };
        let encoded = self.encode_receipt(&self.key, receipt)?;
        // A conflict is evaluated again on retry, so it never evicts a commit.
        if identity.is_some() {
            tx.save_receipt(self.key, receipt, self.now)?;
        }
        Ok(encoded)
    }

    fn encode_receipt(&self, key: &ReceiptKey, receipt: Receipt) -> Result<Vec<u8>> {
        encode_form(Form::Receipt, 512, |out| {
            out.array(10)?;
            out.uint(32)?;
            out.uint(1)?;
            out.uint(1)?;
            out.text(self.origin)?;
            out.bytes(&key.grant)?;
            out.bytes(&receipt.collection)?;
            out.uint(key.operation)?;
            out.bytes(&key.request)?;
            out.uint(receipt.outcome)?;
            match receipt.identity {
                Some(digest) => out.bytes(&digest),
                None => out.null(),
            }
        })
    }
}

/// Canonical service-proof preimage. The request digest covers the exact
/// inner request array.
pub fn service_proof(
    origin: &str,
    grant: &Id,
    collection: &Hash,
    operation: Operation,
    challenge: &Hash,
    request_digest: &Hash,
) -> Result<Vec<u8>> {
    let service = crate::client::Service {
        origin,
        grant,
        collection,
    };
    let mut out = vec![0; 512];
    let proof =
        crate::client::service_proof(&service, operation, challenge, request_digest, &mut out)
            .map_err(|_| Error::Invalid)?;
    Ok(proof.into())
}

/// States after genesis and after each stored successor, in order.
fn verify_chain(id: &Hash, collection: &Collection) -> Result<Vec<VerifiedRoster>> {
    let mut state =
        VerifiedRoster::genesis(P256::HOST, id, &collection.genesis).map_err(|_| Error::Storage)?;
    let mut states = Vec::with_capacity(collection.successors.len() + 1);
    for signed in &collection.successors {
        let next = state.advance(signed).map_err(|_| Error::Storage)?;
        states.push(state);
        state = next;
    }
    if state.suite() != Suite::V1 {
        return Err(Error::Storage);
    }
    states.push(state);
    Ok(states)
}

fn codec() -> Codec<'static> {
    Codec::with_max_suite(&V1Bounds, p256_point, Suite::V1)
}

fn fixed<const N: usize>(value: crate::wire::Value<'_>) -> Result<[u8; N]> {
    value.bytes()?.try_into().map_err(|_| Error::Invalid)
}

fn encode(
    capacity: usize,
    write: impl FnOnce(&mut Encoder<'_>) -> core::result::Result<(), crate::Error>,
) -> Result<Vec<u8>> {
    let mut bytes = vec![0; capacity];
    let mut out = Encoder::new(&mut bytes);
    write(&mut out)?;
    let len = out.finish().len();
    bytes.truncate(len);
    Ok(bytes)
}

fn encode_form(
    form: Form,
    capacity: usize,
    write: impl FnOnce(&mut Encoder<'_>) -> core::result::Result<(), crate::Error>,
) -> Result<Vec<u8>> {
    let bytes = encode(capacity, write)?;
    codec().validate(form, &bytes)?;
    Ok(bytes)
}
