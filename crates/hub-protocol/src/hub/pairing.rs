//! SPEC-PAIR-1 and SPEC-PAIR-2 on the device: one pairing attempt between an
//! enrolled reader (A) and a joiner (B) over the Hub relay, the authority's
//! approval of the exact enrollment, and the joiner's activation from the
//! checkpoint it compared in person.
//!
//! Each reader feeds the messages it reads from the relay into its attempt
//! and writes back what the attempt returns. Any failure closes the attempt
//! for good; a restart is a new attempt with fresh challenges and shares.

use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    string::String,
    vec,
    vec::Vec,
};

use zeroize::Zeroizing;

use super::{
    Hash, RELAY_TTL,
    client::{self, Signer},
    codec, fixed,
};
use crate::{
    Decoder,
    crypto::{
        NetworkEntropy, PairingSecret, TryCryptoRng, hkdf_sha256, hmac_sha256, open_wrap, sha256,
        verify_hmac_sha256,
    },
    roster::{
        Add, Checkpoint, P256, VerifiedRoster,
        durable::{self, DurableRoster, Observation, Package, StoreError},
        signed_successor,
    },
    verify::p256_prehash,
    wire::{Fault, Form, MAX_SUCCESSORS, Name, View},
};

const STEPS: usize = 11;
const ROLE_A: u64 = 1;
const ROLE_B: u64 = 2;
const MAX_BODY: usize = 4096;
const MAX_WRAP: usize = 512;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The attempt failed earlier. Start a new one.
    Closed,
    Expired,
    /// A step arrived out of order, or a confirmation before its time.
    Order,
    /// A step differs from the one already accepted.
    Changed,
    /// A message lacks this reader's own values or contradicts an earlier one.
    Mismatch,
    Commitment,
    Confirmation,
    Possession,
    /// The enrolling state is no longer the authority's verified head.
    Stale,
    /// The approved enrollment is not yet on the Hub, or an earlier
    /// enrollment is still pending in this directory.
    Pending,
    Invalid,
    Crypto,
    Store,
    /// A platform operation could not run. Nothing was judged.
    Unavailable,
}

impl From<crate::Error> for Error {
    fn from(_: crate::Error) -> Self {
        Self::Invalid
    }
}

impl From<Fault> for Error {
    fn from(fault: Fault) -> Self {
        client::Error::from(fault).into()
    }
}

impl From<super::Error> for Error {
    fn from(_: super::Error) -> Self {
        Self::Invalid
    }
}

impl From<crate::roster::Error> for Error {
    fn from(error: crate::roster::Error) -> Self {
        match error {
            crate::roster::Error::Unavailable => Self::Unavailable,
            crate::roster::Error::Entropy => Self::Crypto,
            _ => Self::Invalid,
        }
    }
}

impl From<StoreError> for Error {
    fn from(_: StoreError) -> Self {
        Self::Store
    }
}

impl From<client::Error> for Error {
    fn from(error: client::Error) -> Self {
        match error {
            client::Error::Unavailable => Self::Unavailable,
            _ => Self::Invalid,
        }
    }
}

/// A reader's own public descriptor and the keys it proves possession of.
pub struct Identity<'a, S> {
    pub descriptor: &'a [u8],
    pub signing: &'a S,
    pub service: &'a S,
}

/// The endpoint both readers configured locally.
pub struct Endpoint<'a> {
    pub origin: &'a str,
    pub trust: &'a [u8],
}

/// What both readers compare: three four-digit groups.
pub type Digits = [u16; 3];

/// The first 39 bits of the SAS bytes, MSB first, as three 13-bit groups
/// plus 1000.
pub fn sas_digits(sas: &[u8; 5]) -> Digits {
    let bits = u64::from_be_bytes([0, 0, 0, sas[0], sas[1], sas[2], sas[3], sas[4]]) >> 1;
    [2, 1, 0].map(|group| 1000 + ((bits >> (13 * group)) & 0x1fff) as u16)
}

/// State shared by both roles. Steps hold every message of the attempt,
/// whoever wrote it, so an exact duplicate replays the saved response.
struct Attempt {
    role: u64,
    deadline: u64,
    closed: bool,
    steps: [Option<Vec<u8>>; STEPS],
    challenge: Hash,
    secret: Option<PairingSecret>,
    share: Hash,
    origin: String,
    trust: Vec<u8>,
    descriptor: Vec<u8>,
    start: Vec<u8>,
    commitment: Hash,
    transcript: Vec<u8>,
    digits: Option<Digits>,
    // Confirmation keys for roles A and B.
    keys: Option<Zeroizing<[[u8; 32]; 2]>>,
    confirmed: bool,
}

impl Attempt {
    fn new(
        role: u64,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        descriptor: &[u8],
        endpoint: &Endpoint<'_>,
        now: u64,
    ) -> Result<Self> {
        codec().validate(Form::Device, descriptor)?;
        if !codec().trust_names(endpoint.origin, endpoint.trust)? {
            return Err(Error::Mismatch);
        }
        let challenge = *entropy.key().map_err(|_| Error::Crypto)?;
        let secret = PairingSecret::generate(entropy).map_err(|_| Error::Crypto)?;
        Ok(Self {
            role,
            deadline: now.checked_add(RELAY_TTL).ok_or(Error::Invalid)?,
            closed: false,
            steps: Default::default(),
            challenge,
            share: secret.public_key(),
            secret: Some(secret),
            origin: endpoint.origin.into(),
            trust: endpoint.trust.into(),
            descriptor: descriptor.into(),
            start: Vec::new(),
            commitment: [0; 32],
            transcript: Vec::new(),
            digits: None,
            keys: None,
            confirmed: false,
        })
    }

    /// Run `handle` on a peer step and save both the step and its response.
    fn receive(
        &mut self,
        step: usize,
        message: &[u8],
        now: u64,
        handle: impl FnOnce(&mut Self, &[u8]) -> Result<Option<Vec<u8>>>,
    ) -> Result<Option<Vec<u8>>> {
        self.guard(now, |attempt| {
            let peer_writes = if attempt.role == ROLE_A { 0 } else { 1 };
            if !(1..=STEPS).contains(&step) || step % 2 != peer_writes {
                return Err(Error::Order);
            }
            if let Some(saved) = &attempt.steps[step - 1] {
                return if saved == message {
                    Ok(attempt.steps.get(step).cloned().flatten())
                } else {
                    Err(Error::Changed)
                };
            }
            if attempt.steps[..step - 1].iter().any(Option::is_none) {
                return Err(Error::Order);
            }
            let reply = handle(attempt, message)?;
            attempt.steps[step - 1] = Some(message.into());
            if let Some(reply) = &reply {
                attempt.save(step + 1, reply.clone());
            }
            Ok(reply)
        })
    }

    /// Any failure closes the attempt and drops its secrets.
    fn guard<T>(&mut self, now: u64, run: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.closed {
            return Err(Error::Closed);
        }
        let result = if now >= self.deadline {
            Err(Error::Expired)
        } else {
            run(self)
        };
        if result.is_err() {
            self.closed = true;
            self.secret = None;
            self.keys = None;
        }
        result
    }

    fn save(&mut self, step: usize, message: Vec<u8>) {
        self.steps[step - 1] = Some(message);
    }

    fn saved(&self, step: usize) -> Option<Vec<u8>> {
        self.steps[step - 1].clone()
    }

    fn hello(&self) -> Result<Vec<u8>> {
        encode_form(Form::PairingHello, 512, |out| {
            out.array(4)?;
            out.uint(Form::PairingHello as u64)?;
            out.uint(self.role)?;
            out.bytes(&self.challenge)?;
            out.raw(&self.descriptor)
        })
    }

    fn start(&self) -> Result<View<'_>> {
        Ok(codec().decode(Form::PairStart, &self.start)?)
    }

    fn peer(&self, role: u64) -> Result<View<'_>> {
        let name = if role == ROLE_A {
            Name::PeerA
        } else {
            Name::PeerB
        };
        Ok(self.start()?.named(name)?.view(Form::Device))
    }

    /// Derive the digits and both confirmation keys from the shared secret,
    /// then forget it. Nothing the peer sends later can change the digits.
    fn agree(&mut self, peer_share: &Hash) -> Result<()> {
        let secret = self.secret.take().ok_or(Error::Order)?;
        let dh = secret.agree(peer_share).map_err(|_| Error::Crypto)?;
        let (a, b) = if self.role == ROLE_A {
            (&self.share, peer_share)
        } else {
            (peer_share, &self.share)
        };
        self.transcript = encode_form(Form::Transcript, self.start.len() + 128, |out| {
            out.array(4)?;
            out.raw(&self.start)?;
            out.bytes(&self.commitment)?;
            out.bytes(a)?;
            out.bytes(b)
        })?;
        let digest = sha256(&self.transcript);
        let info = encode_form(Form::SasInfo, 64, |out| {
            out.array(2)?;
            out.uint(Form::SasInfo as u64)?;
            out.bytes(&digest)
        })?;
        let mut sas = [0; 5];
        hkdf_sha256(None, &*dh, &info, &mut sas).map_err(|_| Error::Crypto)?;
        self.digits = Some(sas_digits(&sas));
        let mut keys = Zeroizing::new([[0; 32]; 2]);
        for (key, role) in keys.iter_mut().zip([ROLE_A, ROLE_B]) {
            let info = encode_form(Form::ConfirmationInfo, 64, |out| {
                out.array(3)?;
                out.uint(Form::ConfirmationInfo as u64)?;
                out.uint(role)?;
                out.bytes(&digest)
            })?;
            hkdf_sha256(None, &*dh, &info, key).map_err(|_| Error::Crypto)?;
        }
        self.keys = Some(keys);
        Ok(())
    }

    fn confirmation_input(&self, role: u64) -> Result<Vec<u8>> {
        encode_form(Form::ConfirmationInput, self.transcript.len() + 16, |out| {
            out.array(4)?;
            out.uint(Form::ConfirmationInput as u64)?;
            out.uint(role)?;
            out.raw(&self.transcript)?;
            out.uint(1)
        })
    }

    fn confirmation(&self) -> Result<Vec<u8>> {
        let keys = self.keys.as_ref().ok_or(Error::Order)?;
        let mac = hmac_sha256(
            &keys[(self.role - 1) as usize],
            &self.confirmation_input(self.role)?,
        );
        b32(&mac)
    }

    fn check_confirmation(&self, message: &[u8]) -> Result<()> {
        let peer = 3 - self.role;
        let keys = self.keys.as_ref().ok_or(Error::Order)?;
        let mac = read_b32(message)?;
        if !verify_hmac_sha256(
            &keys[(peer - 1) as usize],
            &self.confirmation_input(peer)?,
            &mac,
        ) {
            return Err(Error::Confirmation);
        }
        Ok(())
    }

    fn possession<S: Signer>(&self, identity: &Identity<'_, S>) -> Result<Vec<u8>> {
        let signing = identity.signing.sign_prehash(&sha256(&purpose(
            Form::SigningPossession,
            self.role,
            &self.transcript,
        )?));
        let service = identity.service.sign_prehash(&sha256(&purpose(
            Form::ServicePossession,
            self.role,
            &self.transcript,
        )?));
        encode(160, |out| {
            out.array(2)?;
            out.bytes(&signing)?;
            out.bytes(&service)
        })
    }

    fn check_possession(&self, role: u64, message: &[u8]) -> Result<()> {
        prove_possession(
            &self.peer(role)?,
            role,
            &self.transcript,
            &read_possession(message)?,
        )
    }

    /// The attestation both readers can build once both possession steps
    /// are in: T, both confirmations, then signing and service proofs.
    fn attestation(&self) -> Result<Vec<u8>> {
        let step = |index: usize| self.steps[index - 1].as_deref().ok_or(Error::Order);
        let [sign_a, service_a] = read_possession(step(9)?)?;
        let [sign_b, service_b] = read_possession(step(10)?)?;
        let (confirm_a, confirm_b) = (read_b32(step(7)?)?, read_b32(step(8)?)?);
        encode_form(
            Form::EnrollmentAttestation,
            self.transcript.len() + 512,
            |out| {
                out.array(8)?;
                out.uint(Form::EnrollmentAttestation as u64)?;
                out.raw(&self.transcript)?;
                out.bytes(&confirm_a)?;
                out.bytes(&confirm_b)?;
                for proof in [sign_a, sign_b, service_a, service_b] {
                    out.bytes(&proof)?;
                }
                Ok(())
            },
        )
    }
}

/// The enrolled reader. It opens the attempt, freezes the start array from
/// its durable checkpoint and finally relays the signed enrollment evidence.
pub struct Inviter<'a, S> {
    attempt: Attempt,
    head: VerifiedRoster,
    identity: Identity<'a, S>,
}

impl<'a, S: Signer> Inviter<'a, S> {
    /// Returns the attempt and its step 1 hello.
    pub fn open(
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        roster: &DurableRoster,
        identity: Identity<'a, S>,
        endpoint: &Endpoint<'_>,
        now: u64,
    ) -> Result<(Self, Vec<u8>)> {
        let head = roster.verified()?;
        if !head.lists(identity.descriptor)? {
            return Err(Error::Mismatch);
        }
        let mut attempt = Attempt::new(ROLE_A, entropy, identity.descriptor, endpoint, now)?;
        let hello = attempt.hello()?;
        attempt.save(1, hello.clone());
        Ok((
            Self {
                attempt,
                head,
                identity,
            },
            hello,
        ))
    }

    /// Feed an even step read from the relay. Returns the next step to write.
    pub fn receive(&mut self, step: usize, message: &[u8], now: u64) -> Result<Option<Vec<u8>>> {
        let head = &self.head;
        let identity = &self.identity;
        self.attempt
            .receive(step, message, now, |attempt, message| match step {
                2 => inviter_start(attempt, head, message).map(Some),
                4 => {
                    attempt.commitment = read_b32(message)?;
                    b32(&attempt.share).map(Some)
                }
                6 => {
                    let share = read_b32(message)?;
                    if commitment(&attempt.start, &share)? != attempt.commitment {
                        return Err(Error::Commitment);
                    }
                    attempt.agree(&share)?;
                    Ok(None)
                }
                8 => {
                    attempt.check_confirmation(message)?;
                    attempt.possession(identity).map(Some)
                }
                10 => {
                    attempt.check_possession(ROLE_B, message)?;
                    attempt.save(10, message.into());
                    evidence(attempt, head, identity).map(Some)
                }
                _ => Err(Error::Order),
            })
    }

    /// The reader confirmed that both screens show the same digits. Returns
    /// step 7.
    pub fn confirm(&mut self, now: u64) -> Result<Vec<u8>> {
        self.attempt.guard(now, |attempt| {
            if let Some(saved) = attempt.saved(7) {
                return Ok(saved);
            }
            if attempt.steps[..6].iter().any(Option::is_none) {
                return Err(Error::Order);
            }
            let confirmation = attempt.confirmation()?;
            attempt.save(7, confirmation.clone());
            Ok(confirmation)
        })
    }

    pub fn digits(&self) -> Option<Digits> {
        self.attempt.digits
    }
}

/// Step 3: freeze the start array from A's verified head and B's hello.
fn inviter_start(attempt: &mut Attempt, head: &VerifiedRoster, hello: &[u8]) -> Result<Vec<u8>> {
    let hello = codec().decode(Form::PairingHello, hello)?;
    if hello.field(0)?.uint()? != ROLE_B {
        return Err(Error::Mismatch);
    }
    let at = head.checkpoint();
    let start = encode_form(Form::PairStart, 2048, |out| {
        out.array(15)?;
        for value in [Form::PairStart as u64, 1, 1] {
            out.uint(value)?;
        }
        out.bytes(&attempt.challenge)?;
        out.raw(hello.field(1)?.encoded())?;
        out.uint(ROLE_A)?;
        out.uint(ROLE_B)?;
        out.text(&attempt.origin)?;
        out.raw(&attempt.trust)?;
        out.bytes(&at.collection)?;
        out.bytes(&at.head)?;
        out.uint(at.version)?;
        out.uint(at.epoch)?;
        out.raw(&attempt.descriptor)?;
        out.raw(hello.field(2)?.encoded())
    })?;
    attempt.start = start.clone();
    Ok(start)
}

/// Step 11: the enrollment attestation, the exact proposed core and A's
/// signature over both.
fn evidence<S: Signer>(
    attempt: &Attempt,
    head: &VerifiedRoster,
    identity: &Identity<'_, S>,
) -> Result<Vec<u8>> {
    let attestation = attempt.attestation()?;
    let mut core = vec![0; MAX_BODY];
    let joiner = attempt.peer(ROLE_B)?.encoded().to_vec();
    let core = head.add_core(&joiner, &mut core)?;
    let approval = encode_form(Form::EnrollApproval, attestation.len() + 64, |out| {
        out.array(3)?;
        out.uint(Form::EnrollApproval as u64)?;
        out.raw(&attestation)?;
        out.bytes(&sha256(core))
    })?;
    let signature = identity.signing.sign_prehash(&sha256(&approval));
    encode(approval.len() + 80, |out| {
        out.array(2)?;
        out.raw(&approval)?;
        out.bytes(&signature)
    })
}

/// The joiner. It checks that the start array carries its own values, sends
/// its commitment before it learns A's share, and activates only from an
/// authority-signed enrollment of its exact descriptor.
pub struct Joiner<'a, S> {
    attempt: Attempt,
    identity: Identity<'a, S>,
    wrap_secret: &'a [u8; 32],
    directory: PathBuf,
}

/// A collection key, wiped when dropped.
pub type Secret = Zeroizing<[u8; 32]>;

/// An activated joiner: its durable roster pinned through the compared
/// checkpoint, and the keys from its enrollment wrap.
pub struct Active {
    pub roster: DurableRoster,
    pub id_key: Secret,
    pub content_key: Secret,
    /// SHA-256 of the start whose pending record this activation came from.
    start: Hash,
}

impl Active {
    /// Remove the pending enrollment once the caller has durably saved its
    /// active state. Until then `resume` stays repeatable. Only this
    /// activation's own record is removed. The directory is synced even when
    /// the record is already gone, so an earlier unsynced delete is durable.
    pub fn finish(&self) -> Result<()> {
        let directory = self.roster.directory();
        let own = PendingEnrollment::load(directory)?
            .is_some_and(|pending| sha256(&pending.start) == self.start);
        PendingEnrollment::clear(directory, own)
    }
}

impl<'a, S: Signer> Joiner<'a, S> {
    /// `directory` holds this collection's durable state. An enrollment
    /// still pending there must be resumed, not replaced by a new attempt.
    pub fn open(
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        identity: Identity<'a, S>,
        wrap_secret: &'a [u8; 32],
        endpoint: &Endpoint<'_>,
        directory: &Path,
        now: u64,
    ) -> Result<Self> {
        if PendingEnrollment::load(directory)?.is_some() {
            return Err(Error::Pending);
        }
        Ok(Self {
            attempt: Attempt::new(ROLE_B, entropy, identity.descriptor, endpoint, now)?,
            identity,
            wrap_secret,
            directory: directory.into(),
        })
    }

    /// Feed an odd step read from the relay. Returns the next step to write.
    pub fn receive(&mut self, step: usize, message: &[u8], now: u64) -> Result<Option<Vec<u8>>> {
        let identity = &self.identity;
        let directory = &self.directory;
        self.attempt
            .receive(step, message, now, |attempt, message| match step {
                1 => {
                    let hello = codec().decode(Form::PairingHello, message)?;
                    if hello.field(0)?.uint()? != ROLE_A {
                        return Err(Error::Mismatch);
                    }
                    attempt.hello().map(Some)
                }
                3 => {
                    joiner_start(attempt, message)?;
                    attempt.start = message.into();
                    attempt.commitment = commitment(message, &attempt.share)?;
                    b32(&attempt.commitment).map(Some)
                }
                5 => {
                    attempt.agree(&read_b32(message)?)?;
                    b32(&attempt.share).map(Some)
                }
                7 => {
                    attempt.check_confirmation(message)?;
                    if !attempt.confirmed {
                        return Ok(None);
                    }
                    attempt.confirmation().map(Some)
                }
                9 => {
                    attempt.check_possession(ROLE_A, message)?;
                    let possession = attempt.possession(identity)?;
                    // Step 10 lets the authority commit the add, so save what
                    // a cold restart needs to activate before sending it.
                    PendingEnrollment {
                        start: attempt.start.clone(),
                        candidate: None,
                    }
                    .save(directory)?;
                    Ok(Some(possession))
                }
                11 => {
                    let (approval, signature) = read_evidence(message)?;
                    if approval.field(0)?.encoded() != attempt.attestation()? {
                        return Err(Error::Mismatch);
                    }
                    let signing = fixed(attempt.peer(ROLE_A)?.named(Name::Signing)?)?;
                    if !p256_prehash(&signing, &sha256(approval.encoded()), &signature) {
                        return Err(Error::Possession);
                    }
                    PendingEnrollment {
                        start: attempt.start.clone(),
                        candidate: Some(fixed(approval.field(1)?)?),
                    }
                    .save(directory)?;
                    Ok(None)
                }
                _ => Err(Error::Order),
            })
    }

    /// The reader confirmed that both screens show the same digits. Returns
    /// step 8 once A's confirmation (step 7) has been verified.
    pub fn confirm(&mut self, now: u64) -> Result<Option<Vec<u8>>> {
        self.attempt.guard(now, |attempt| {
            if let Some(saved) = attempt.saved(8) {
                return Ok(Some(saved));
            }
            if attempt.steps[..6].iter().any(Option::is_none) {
                return Err(Error::Order);
            }
            attempt.confirmed = true;
            if attempt.steps[6].is_none() {
                return Ok(None);
            }
            let confirmation = attempt.confirmation()?;
            attempt.save(8, confirmation.clone());
            Ok(Some(confirmation))
        })
    }

    pub fn digits(&self) -> Option<Digits> {
        self.attempt.digits
    }

    /// Activate from the pending enrollment saved in this attempt's
    /// directory, as `resume` does after a cold restart.
    pub fn activate(&self, chain: &[u8], wraps: Wraps<'_>) -> Result<Active> {
        if self.attempt.closed {
            return Err(Error::Closed);
        }
        resume(
            &self.directory,
            self.identity.descriptor,
            self.wrap_secret,
            chain,
            wraps,
        )
    }
}

/// The joiner's wraps, read with wrap/read: the one its enrollment issued,
/// and its current wrap at the head when later commits followed.
#[derive(Clone, Copy)]
pub struct Wraps<'a> {
    pub enrollment: &'a [u8],
    pub head: Option<&'a [u8]>,
}

/// Activate a joiner from durable state alone: its pending enrollment, its
/// own descriptor and wrap secret. Verify a full roster/read reply from
/// genesis through the compared checkpoint and the exact add, and only then
/// save the chain in one write. The enrollment wrap must open, as proof of
/// the exact enrollment; the keys come from the wrap at the head, which is
/// required exactly when the head is past the enrolled state. A retry after a
/// cut resumes from a chain an earlier activation saved. The record stays
/// until the caller has saved its active state and calls `Active::finish`.
pub fn resume(
    directory: &Path,
    descriptor: &[u8],
    wrap_secret: &[u8; 32],
    chain: &[u8],
    wraps: Wraps<'_>,
) -> Result<Active> {
    let pending = PendingEnrollment::load(directory)?.ok_or(Error::Order)?;
    let start = codec().decode(Form::PairStart, &pending.start)?;
    if start.named(Name::PeerB)?.encoded() != descriptor {
        return Err(Error::Mismatch);
    }
    let pinned = Checkpoint {
        collection: fixed(start.field(8)?)?,
        head: fixed(start.field(9)?)?,
        version: start.field(10)?.uint()?,
        epoch: start.field(11)?.uint()?,
    };
    if pinned.version >= MAX_SUCCESSORS {
        return Err(Error::Invalid);
    }
    let chain = client::chain(chain)?;
    let genesis = chain.genesis.ok_or(Error::Invalid)?;
    let mut states = vec![
        VerifiedRoster::genesis(P256::HOST, &pinned.collection, genesis)
            .map_err(|_| Error::Mismatch)?,
    ];
    for successor in &chain.successors {
        let next = states[states.len() - 1].advance(successor)?;
        states.push(next);
    }
    let index = pinned.version as usize;
    let (at_pin, enrolled) = match (states.get(index), states.get(index + 1)) {
        (Some(at_pin), Some(enrolled)) => (at_pin, enrolled),
        (Some(at_pin), None) if at_pin.checkpoint() == pinned => return Err(Error::Pending),
        _ => return Err(Error::Mismatch),
    };
    let head = &states[states.len() - 1];
    // The exact descriptor is checked at the enrolled state; a later
    // transfer may change only the role.
    if at_pin.checkpoint() != pinned || !head.lists_keys(descriptor)? {
        return Err(Error::Mismatch);
    }
    let peer_a = start.named(Name::PeerA)?.encoded();
    check_enrollment(
        at_pin,
        enrolled,
        peer_a,
        descriptor,
        pending.candidate.as_ref(),
    )?;

    // The exact wrap the enrolled state issued must open. A later head
    // pairs with this device's current wrap there, so the installed head and
    // the returned key share an epoch. Both are verified before either opens.
    let id: [u8; 16] = fixed(codec().decode(Form::Device, descriptor)?.named(Name::Id)?)?;
    let verify = |state: &VerifiedRoster, wrap: &[u8]| -> Result<()> {
        let version = state.wrap_version(&id).ok_or(Error::Mismatch)?;
        let issuing = usize::try_from(version)
            .ok()
            .and_then(|index| states.get(index))
            .ok_or(Error::Mismatch)?;
        state
            .verify_wrap(issuing, &id, wrap)
            .map_err(|_| Error::Mismatch)
    };
    verify(enrolled, wraps.enrollment)?;
    let current = match (wraps.head, head.checkpoint() == enrolled.checkpoint()) {
        (None, true) => None,
        (Some(wrap), false) => verify(head, wrap).map(|()| Some(wrap))?,
        _ => return Err(Error::Mismatch),
    };
    let open = |wrap| open_committed(wrap_secret, codec().decode(Form::Wrap, wrap)?);
    let enrollment = open(wraps.enrollment)?;
    let (id_key, content_key) = match current {
        Some(wrap) => {
            let (id_key, content_key) = open(wrap)?;
            // The ID key stays stable through rotations, and the content key
            // changes only with the epoch.
            let same_epoch = head.checkpoint().epoch == enrolled.checkpoint().epoch;
            if *id_key != *enrollment.0 || (same_epoch && *content_key != *enrollment.1) {
                return Err(Error::Mismatch);
            }
            (id_key, content_key)
        }
        None => enrollment,
    };

    let roster = match DurableRoster::open(directory, &pinned.collection) {
        // An earlier activation saved its chain and then lost power or its
        // result. Resume only from a saved prefix of this verified history.
        Ok(mut saved) => {
            let at = saved.verified()?.checkpoint();
            let index = usize::try_from(at.version).map_err(|_| Error::Mismatch)?;
            if states.get(index).map(VerifiedRoster::checkpoint) != Some(at) {
                return Err(Error::Mismatch);
            }
            for successor in &chain.successors[index..] {
                if saved.observe(successor)? != Observation::Adopted {
                    return Err(Error::Store);
                }
            }
            saved
        }
        Err(StoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            DurableRoster::install(directory, &pinned.collection, genesis, &chain.successors)?
        }
        Err(error) => return Err(error.into()),
    };
    Ok(Active {
        roster,
        id_key,
        content_key,
        start: sha256(&pending.start),
    })
}

/// The digits covered the pinned checkpoint and A's descriptor, not A's
/// candidate core. So A must be a member at the pin, and the child must be
/// exactly the kind 1 add of the joiner to that state. A's approved core,
/// when B received it before a cut, must be that same core.
fn check_enrollment(
    at_pin: &VerifiedRoster,
    enrolled: &VerifiedRoster,
    peer_a: &[u8],
    joiner: &[u8],
    candidate: Option<&Hash>,
) -> Result<()> {
    if !at_pin.lists(peer_a)? {
        return Err(Error::Mismatch);
    }
    let mut core = vec![0; MAX_BODY];
    let add = at_pin
        .add_core(joiner, &mut core)
        .map_err(|_| Error::Mismatch)?;
    let expected = sha256(add);
    if candidate.is_some_and(|candidate| candidate != &expected)
        || enrolled.core_hash() != Some(expected)
    {
        return Err(Error::Mismatch);
    }
    Ok(())
}

/// Step 3 on B: its own challenge, descriptor and endpoint, and A's values
/// exactly as A's hello offered them. The checkpoint stays provisional.
fn joiner_start(attempt: &Attempt, start: &[u8]) -> Result<()> {
    let start = codec().decode(Form::PairStart, start)?;
    let hello = codec().decode(
        Form::PairingHello,
        attempt.steps[0].as_deref().ok_or(Error::Order)?,
    )?;
    let own = start.field(2)?.encoded() == hello.field(1)?.encoded()
        && start.field(3)?.bytes()? == attempt.challenge
        && start.named(Name::Origin)?.text()? == attempt.origin
        && start.named(Name::Trust)?.encoded() == attempt.trust
        && start.named(Name::PeerA)?.encoded() == hello.field(2)?.encoded()
        && start.named(Name::PeerB)?.encoded() == attempt.descriptor;
    if !own {
        return Err(Error::Mismatch);
    }
    // An add needs a next roster_version within the chain bound.
    if start.field(10)?.uint()? >= MAX_SUCCESSORS {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// The authority's separate approval of relayed evidence (step 11). It
/// checks its own endpoint and current checkpoint, the enrolled peer's
/// signature and both readers' possession proofs, then signs exactly the
/// proposed core and stages it with the joiner's wrap. Publish the staged
/// package from `roster.retry()` with roster/commit.
/// The confirmation MACs need the pairing secret, so only the two readers
/// can check them.
#[allow(clippy::too_many_arguments)]
pub fn approve<S: Signer>(
    roster: &mut DurableRoster,
    endpoint: &Endpoint<'_>,
    evidence: &[u8],
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    id_key: &[u8; 32],
    content_key: &[u8; 32],
    signing: &S,
) -> Result<()> {
    let (approval, signature) = read_evidence(evidence)?;
    let attestation = approval.field(0)?.view(Form::EnrollmentAttestation);
    let transcript = attestation.field(0)?.view(Form::Transcript);
    let start = transcript.field(0)?.view(Form::PairStart);
    if start.named(Name::Origin)?.text()? != endpoint.origin
        || start.named(Name::Trust)?.encoded() != endpoint.trust
    {
        return Err(Error::Mismatch);
    }
    let head = roster.verified()?;
    let at = head.checkpoint();
    if fixed::<32>(start.field(8)?)? != at.collection
        || fixed::<32>(start.field(9)?)? != at.head
        || start.field(10)?.uint()? != at.version
        || start.field(11)?.uint()? != at.epoch
    {
        return Err(Error::Stale);
    }
    let peer_a = start.named(Name::PeerA)?.view(Form::Device);
    let peer_b = start.named(Name::PeerB)?.view(Form::Device);
    if !head.lists(peer_a.encoded())? {
        return Err(Error::Mismatch);
    }
    let signing_a = fixed(peer_a.named(Name::Signing)?)?;
    if !p256_prehash(&signing_a, &sha256(approval.encoded()), &signature) {
        return Err(Error::Possession);
    }
    let proof = |index| fixed::<64>(attestation.field(index)?);
    let transcript = transcript.encoded();
    prove_possession(&peer_a, ROLE_A, transcript, &[proof(3)?, proof(5)?])?;
    prove_possession(&peer_b, ROLE_B, transcript, &[proof(4)?, proof(6)?])?;

    let (mut body, mut wrap) = (vec![0; MAX_BODY], vec![0; MAX_WRAP]);
    let add = head.add_device(
        peer_b.encoded(),
        entropy,
        id_key,
        content_key,
        &mut body,
        &mut wrap,
    )?;
    let core = codec().decode(Form::SignedBody, add.body)?.field(0)?;
    if sha256(core.encoded()) != fixed::<32>(approval.field(1)?)? {
        return Err(Error::Mismatch);
    }
    let Add { body, wrap } = add;
    roster.stage(|_| {
        let signature = signing.sign_prehash(&sha256(body));
        let mut out = vec![0; body.len() + 80];
        let len = signed_successor(body, &signature, &mut out)
            .map_err(|error| StoreError::Protocol(error.into()))?
            .len();
        out.truncate(len);
        Ok(Package {
            successor: out,
            wraps: vec![wrap.into()],
        })
    })?;
    Ok(())
}

const PENDING: &str = "enroll.pending";
const PENDING_NEXT: &str = "enroll.next";
const PENDING_MAGIC: &[u8] = b"NHE1";
const MAX_PENDING: usize = 4096;

/// B's durable record of an enrollment the authority may commit: the start
/// it compared, and A's approved core once received. Host form only.
struct PendingEnrollment {
    start: Vec<u8>,
    candidate: Option<Hash>,
}

impl PendingEnrollment {
    /// Save this record under the directory's roster lock: a new record only
    /// where none exists, otherwise only over the same attempt's record, so
    /// a second attempt in the directory cannot replace the first.
    fn save(&self, directory: &Path) -> Result<()> {
        let _lock = durable::lock(directory).map_err(|_| Error::Pending)?;
        match (Self::load(directory)?, &self.candidate) {
            (None, None) => self.write(directory),
            // A replayed step 9 keeps what this attempt already saved.
            (Some(saved), None) if saved.start == self.start => Ok(()),
            (Some(saved), Some(_)) if saved.start == self.start => self.write(directory),
            _ => Err(Error::Pending),
        }
    }

    /// MAGIC, a two-byte start length, the start, a candidate flag and the
    /// candidate, then a SHA-256 of everything before it.
    fn write(&self, directory: &Path) -> Result<()> {
        let mut out = PENDING_MAGIC.to_vec();
        let length = u16::try_from(self.start.len()).map_err(|_| Error::Invalid)?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&self.start);
        match &self.candidate {
            Some(candidate) => {
                out.push(1);
                out.extend_from_slice(candidate);
            }
            None => out.push(0),
        }
        let digest = sha256(&out);
        out.extend_from_slice(&digest);
        durable::replace(directory, PENDING, PENDING_NEXT, &out)?;
        Ok(())
    }

    fn load(directory: &Path) -> Result<Option<Self>> {
        let file = match fs::File::open(directory.join(PENDING)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::Store),
        };
        let mut bytes = Vec::new();
        file.take(MAX_PENDING as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Store)?;
        if bytes.len() > MAX_PENDING || bytes.len() < 32 {
            return Err(Error::Store);
        }
        let (body, digest) = bytes.split_at(bytes.len() - 32);
        let rest = body.strip_prefix(PENDING_MAGIC).ok_or(Error::Store)?;
        if sha256(body) != digest {
            return Err(Error::Store);
        }
        let (length, rest) = rest.split_first_chunk::<2>().ok_or(Error::Store)?;
        let (start, rest) = rest
            .split_at_checked(u16::from_be_bytes(*length).into())
            .ok_or(Error::Store)?;
        let candidate = match rest {
            [0] => None,
            [1, candidate @ ..] => Some(candidate.try_into().map_err(|_| Error::Store)?),
            _ => return Err(Error::Store),
        };
        codec().validate(Form::PairStart, start)?;
        Ok(Some(Self {
            start: start.into(),
            candidate,
        }))
    }

    /// Remove the record when `remove`, then sync the directory either way.
    fn clear(directory: &Path, remove: bool) -> Result<()> {
        match remove.then(|| fs::remove_file(directory.join(PENDING))) {
            None | Some(Ok(())) => {}
            Some(Err(error)) if error.kind() == io::ErrorKind::NotFound => {}
            Some(Err(_)) => return Err(Error::Store),
        }
        fs::File::open(directory)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| Error::Store)
    }
}

fn open_committed(secret: &[u8; 32], wrap: View<'_>) -> Result<(Secret, Secret)> {
    let header = wrap.field(0)?.encoded();
    let mut info = header.to_vec();
    // Wrap info is the header under its own tag, the second byte.
    info[1] = Form::WrapInfo as u8;
    let sealed = wrap.named(Name::Sealed)?.bytes()?;
    let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
    let mut payload = Zeroizing::new([0; 70]);
    payload.copy_from_slice(ciphertext);
    open_wrap(
        secret,
        &fixed(wrap.field(1)?)?,
        &info,
        header,
        tag.try_into().map_err(|_| Error::Invalid)?,
        &mut payload[..],
    )
    .map_err(|_| Error::Crypto)?;
    let payload = codec().decode(Form::WrapPayload, &payload[..])?;
    Ok((
        Zeroizing::new(fixed(payload.field(0)?)?),
        Zeroizing::new(fixed(payload.field(1)?)?),
    ))
}

fn encode_form(
    form: Form,
    capacity: usize,
    write: impl FnOnce(&mut crate::Encoder<'_>) -> core::result::Result<(), crate::Error>,
) -> Result<Vec<u8>> {
    Ok(super::encode_form(form, capacity, write)?)
}

fn encode(
    capacity: usize,
    write: impl FnOnce(&mut crate::Encoder<'_>) -> core::result::Result<(), crate::Error>,
) -> Result<Vec<u8>> {
    Ok(super::encode(capacity, write)?)
}

fn b32(value: &Hash) -> Result<Vec<u8>> {
    encode(34, |out| out.bytes(value))
}

fn read_b32(message: &[u8]) -> Result<Hash> {
    let mut input = Decoder::new(message);
    let value = *input.fixed::<32>()?;
    if !input.remaining().is_empty() {
        return Err(Error::Invalid);
    }
    Ok(value)
}

fn read_possession(message: &[u8]) -> Result<[[u8; 64]; 2]> {
    let mut input = Decoder::new(message);
    if input.array(2)? != 2 {
        return Err(Error::Invalid);
    }
    let proofs = [*input.fixed::<64>()?, *input.fixed::<64>()?];
    if !input.remaining().is_empty() {
        return Err(Error::Invalid);
    }
    Ok(proofs)
}

/// Step 11 is [enroll approval, enrolled peer's signature].
fn read_evidence(evidence: &[u8]) -> Result<(View<'_>, [u8; 64])> {
    let mut input = Decoder::new(evidence);
    if input.array(2)? != 2 {
        return Err(Error::Invalid);
    }
    let approval = codec().take(Form::EnrollApproval, &mut input)?;
    let signature = *input.fixed::<64>()?;
    if !input.remaining().is_empty() {
        return Err(Error::Invalid);
    }
    Ok((approval, signature))
}

/// [purpose, role, T] for the possession proofs.
fn purpose(form: Form, role: u64, transcript: &[u8]) -> Result<Vec<u8>> {
    encode_form(form, transcript.len() + 16, |out| {
        out.array(3)?;
        out.uint(form as u64)?;
        out.uint(role)?;
        out.raw(transcript)
    })
}

/// SHA-256 of [commitment purpose, start, B share].
fn commitment(start: &[u8], share: &Hash) -> Result<Hash> {
    let bytes = encode_form(Form::PairCommitment, start.len() + 48, |out| {
        out.array(3)?;
        out.uint(Form::PairCommitment as u64)?;
        out.raw(start)?;
        out.bytes(share)
    })?;
    Ok(sha256(&bytes))
}

/// Check [signing proof, service proof] against the peer's descriptor keys.
fn prove_possession(
    peer: &View<'_>,
    role: u64,
    transcript: &[u8],
    proofs: &[[u8; 64]; 2],
) -> Result<()> {
    for ((name, form), proof) in [
        (Name::Signing, Form::SigningPossession),
        (Name::Service, Form::ServicePossession),
    ]
    .into_iter()
    .zip(proofs)
    {
        let key = fixed(peer.named(name)?)?;
        if !p256_prehash(&key, &sha256(&purpose(form, role, transcript)?), proof) {
            return Err(Error::Possession);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        let line = include_str!("../../tests/fixtures/roster.txt")
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .unwrap();
        (0..line.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap())
            .collect()
    }

    fn states(names: &[&str]) -> Vec<VerifiedRoster> {
        let genesis = fixture("genesis");
        let mut states =
            vec![VerifiedRoster::genesis(P256::HOST, &sha256(&genesis), &genesis).unwrap()];
        for name in names {
            let next = states[states.len() - 1].advance(&fixture(name)).unwrap();
            states.push(next);
        }
        states
    }

    /// The device descriptors in a signed successor's core.
    fn devices(name: &str) -> Vec<Vec<u8>> {
        let signed = fixture(name);
        let signed = codec().decode(Form::SignedSuccessor, &signed).unwrap();
        let core = signed
            .field(0)
            .unwrap()
            .view(Form::SignedBody)
            .field(0)
            .unwrap();
        let core = core.view(Form::Core);
        core.named(Name::Devices)
            .unwrap()
            .items()
            .unwrap()
            .map(|row| row.unwrap().encoded().to_vec())
            .collect()
    }

    // P1a controls. B is already listed at the pin, so a signed child that
    // keeps B (recovery provisioning) is no enrollment, even with A's
    // approval of its core.
    #[test]
    fn an_unrelated_child_that_keeps_the_joiner_is_no_enrollment() {
        let chain = states(&["first-add", "carry-provision"]);
        let [a, b] = <[_; 2]>::try_from(devices("first-add")).unwrap();
        let candidate = chain[2].core_hash().unwrap();
        assert_eq!(
            check_enrollment(&chain[1], &chain[2], &a, &b, Some(&candidate)),
            Err(Error::Mismatch)
        );
    }

    // A's descriptor must be listed exactly at the pin: the same keys under
    // another role are not A.
    #[test]
    fn the_peer_must_be_a_member_at_the_pin() {
        let chain = states(&["first-add"]);
        let [a, b] = <[_; 2]>::try_from(devices("first-add")).unwrap();
        let [a_ordinary, _] = <[_; 2]>::try_from(devices("transfer")).unwrap();
        let candidate = chain[1].core_hash().unwrap();
        assert_eq!(
            check_enrollment(&chain[0], &chain[1], &a, &b, Some(&candidate)),
            Ok(())
        );
        assert_eq!(
            check_enrollment(&chain[0], &chain[1], &a_ordinary, &b, Some(&candidate)),
            Err(Error::Mismatch)
        );
        assert_eq!(
            check_enrollment(&chain[0], &chain[1], &a, &b, Some(&[0; 32])),
            Err(Error::Mismatch)
        );
        // B lost power before A's approval arrived: the exact add still holds.
        assert_eq!(check_enrollment(&chain[0], &chain[1], &a, &b, None), Ok(()));
    }

    // A child that never adds the joiner is no enrollment, even when A
    // approved its core.
    #[test]
    fn only_the_exact_add_of_the_joiner_enrolls_it() {
        let chain = states(&["first-alternative"]);
        let [a, b] = <[_; 2]>::try_from(devices("first-add")).unwrap();
        let candidate = chain[1].core_hash().unwrap();
        assert_eq!(
            check_enrollment(&chain[0], &chain[1], &a, &b, Some(&candidate)),
            Err(Error::Mismatch)
        );
    }
}
