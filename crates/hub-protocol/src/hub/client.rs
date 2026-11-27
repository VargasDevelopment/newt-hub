//! Device side of the service routes: challenge, proof, bounded retries,
//! receipt checks and record envelopes. What triggered a call (a manual Sync,
//! setup or a test) never reaches this module, so every trigger sends the same
//! bytes over the same path.

use std::{string::String, vec, vec::Vec};

use super::{Hash, Id, Operation, codec, encode, encode_form, fixed, service_proof};
use crate::{
    Decoder,
    crypto::{NetworkEntropy, TryCryptoRng, open_record, seal_record, sha256},
    roster::{Checkpoint, durable::DurableRoster},
    wire::{Bounds, Form, MAX_SUCCESSORS, Name, V1Bounds},
};

/// Waits after consecutive retryable failures. After the last one the
/// operation stays pending for manual reconciliation.
pub const RETRY_DELAYS: [u64; 3] = [1, 2, 4];

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Every automatic retry failed; reconcile later with `status`.
    Pending,
    Refused,
    Invalid,
    Crypto,
}

impl From<crate::Error> for Error {
    fn from(_: crate::Error) -> Self {
        Self::Invalid
    }
}

impl From<super::Error> for Error {
    fn from(_: super::Error) -> Self {
        Self::Invalid
    }
}

/// Signs with the device's service key: deterministic ECDSA P-256 over a
/// SHA-256 prehash, low-s, r ‖ s.
pub trait Signer {
    fn sign_prehash(&self, digest: &Hash) -> [u8; 64];
}

/// The adapter's network path and clock.
pub trait Transport {
    fn post(&mut self, operation: Operation, body: &[u8])
    -> core::result::Result<Vec<u8>, Failure>;
    /// Wait before an automatic retry.
    fn pause(&mut self, seconds: u64);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The request or its reply may have been lost.
    Retryable,
    Refused,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Committed(Hash),
    Conflict,
    Pending,
}

pub struct Client<S> {
    origin: String,
    grant: Id,
    collection: Hash,
    signer: S,
}

impl<S: Signer> Client<S> {
    /// The trust descriptor must name `origin`.
    pub fn new(origin: &str, trust: &[u8], grant: Id, collection: Hash, signer: S) -> Result<Self> {
        if !codec().trust_names(origin, trust)? {
            return Err(Error::Invalid);
        }
        Ok(Self {
            origin: origin.into(),
            grant,
            collection,
            signer,
        })
    }

    /// Send one request. Each attempt takes a fresh challenge and sends the
    /// identical request bytes.
    pub fn call(
        &self,
        transport: &mut impl Transport,
        operation: Operation,
        request: &[u8],
    ) -> Result<Vec<u8>> {
        let digest = sha256(request);
        let mut delays = RETRY_DELAYS.into_iter();
        loop {
            match self.attempt(transport, operation, request, &digest) {
                Ok(reply) => return Ok(reply),
                Err(Failure::Retryable) => match delays.next() {
                    Some(seconds) => transport.pause(seconds),
                    None => return Err(Error::Pending),
                },
                Err(Failure::Refused) => return Err(Error::Refused),
                Err(Failure::Invalid) => return Err(Error::Invalid),
            }
        }
    }

    /// Send a mutation and check that the receipt answers exactly it.
    pub fn mutate(
        &self,
        transport: &mut impl Transport,
        operation: Operation,
        request: &[u8],
    ) -> Result<Outcome> {
        let reply = self.call(transport, operation, request)?;
        self.outcome(&reply, operation, &sha256(request))
    }

    /// Reconcile a mutation whose reply was lost, from its exact saved bytes.
    pub fn status(
        &self,
        transport: &mut impl Transport,
        operation: Operation,
        request: &[u8],
    ) -> Result<Outcome> {
        let digest = sha256(request);
        let status = encode(38, |out| {
            out.array(2)?;
            out.uint(operation as u64)?;
            out.bytes(&digest)
        })?;
        let reply = self.call(transport, Operation::MutationStatus, &status)?;
        self.outcome(&reply, operation, &digest)
    }

    fn attempt(
        &self,
        transport: &mut impl Transport,
        operation: Operation,
        request: &[u8],
        digest: &Hash,
    ) -> core::result::Result<Vec<u8>, Failure> {
        let ask = encode(19, |out| {
            out.array(1)?;
            out.bytes(&self.grant)
        })
        .map_err(|_| Failure::Invalid)?;
        let reply = transport.post(Operation::Challenge, &ask)?;
        let mut input = Decoder::new(&reply);
        let challenge = match (input.array(1), input.fixed::<32>()) {
            (Ok(1), Ok(challenge)) if input.remaining().is_empty() => *challenge,
            _ => return Err(Failure::Invalid),
        };
        let proof = service_proof(
            &self.origin,
            &self.grant,
            &self.collection,
            operation,
            &challenge,
            digest,
        )
        .map_err(|_| Failure::Invalid)?;
        let signature = self.signer.sign_prehash(&sha256(&proof));
        let mut body = encode(52, |out| {
            out.array(4)?;
            out.bytes(&self.grant)?;
            out.bytes(&challenge)
        })
        .map_err(|_| Failure::Invalid)?;
        body.extend_from_slice(request);
        body.extend(encode(66, |out| out.bytes(&signature)).map_err(|_| Failure::Invalid)?);
        transport.post(operation, &body)
    }

    fn outcome(&self, reply: &[u8], operation: Operation, request: &Hash) -> Result<Outcome> {
        let receipt = codec().decode(Form::Receipt, reply)?;
        let field = |index| receipt.field(index);
        let text = field(2)?.text()?;
        let scoped = text == self.origin
            && fixed::<16>(field(3)?).ok() == Some(self.grant)
            && fixed::<32>(field(4)?).ok() == Some(self.collection)
            && field(5)?.uint().ok() == Some(operation as u64)
            && fixed::<32>(field(6)?).ok().as_ref() == Some(request);
        if !scoped {
            return Err(Error::Invalid);
        }
        let identity = field(8)?;
        match (field(7)?.uint()?, identity.is_null()) {
            (1, false) => Ok(Outcome::Committed(fixed(identity)?)),
            (2, true) => Ok(Outcome::Conflict),
            (3, true) => Ok(Outcome::Pending),
            (4, true) => Err(Error::Refused),
            _ => Err(Error::Invalid),
        }
    }
}

/// Request arrays for the record and roster routes.
pub fn record_read(book: &Id) -> Vec<u8> {
    let mut request = vec![0x81, 0x50];
    request.extend_from_slice(book);
    request
}

pub fn record_cas(base: Option<u32>, envelope: &[u8]) -> Result<Vec<u8>> {
    let mut request = encode(6, |out| {
        out.array(2)?;
        match base {
            Some(revision) => out.uint(revision.into()),
            None => out.null(),
        }
    })?;
    request.extend_from_slice(envelope);
    Ok(request)
}

pub fn roster_read(after: Option<&Hash>) -> Vec<u8> {
    match after {
        Some(head) => [&[0x81, 0x58, 0x20][..], head].concat(),
        None => vec![0x81, 0xf6],
    }
}

/// A pairing/relay request: write `message` at `step`, or read it with None.
pub fn relay(attempt: &Id, step: usize, message: Option<&[u8]>) -> Result<Vec<u8>> {
    Ok(encode(message.map_or(0, <[u8]>::len) + 32, |out| {
        out.array(3)?;
        out.bytes(attempt)?;
        out.uint(step as u64)?;
        match message {
            Some(message) => out.bytes(message),
            None => out.null(),
        }
    })?)
}

/// A relay read reply: the step's message, or None while it is unwritten.
pub fn relay_message(reply: &[u8]) -> Result<Option<&[u8]>> {
    let mut input = Decoder::new(reply);
    let message = if input.next()? == 0xf6 {
        input.null()?;
        None
    } else {
        Some(input.bytes(super::MAX_RELAY_MESSAGE)?)
    };
    if !input.remaining().is_empty() {
        return Err(Error::Invalid);
    }
    Ok(message)
}

/// A roster/commit request: the signed successor and the wraps it issues,
/// in recipient order.
pub fn roster_commit(signed: &[u8], wraps: &[impl AsRef<[u8]>]) -> Result<Vec<u8>> {
    commit(None, signed, wraps)
}

/// A cutover/commit request for the staged intent with this digest.
pub fn cutover_commit(intent: &Hash, signed: &[u8], wraps: &[impl AsRef<[u8]>]) -> Result<Vec<u8>> {
    commit(Some(intent), signed, wraps)
}

fn commit(intent: Option<&Hash>, signed: &[u8], wraps: &[impl AsRef<[u8]>]) -> Result<Vec<u8>> {
    let size = wraps.iter().map(|wrap| wrap.as_ref().len()).sum::<usize>() + signed.len() + 48;
    Ok(encode(size, |out| {
        out.array(2 + usize::from(intent.is_some()))?;
        if let Some(intent) = intent {
            out.bytes(intent)?;
        }
        out.raw(signed)?;
        out.array(wraps.len())?;
        wraps.iter().try_for_each(|wrap| out.raw(wrap.as_ref()))
    })?)
}

/// A wrap/read request for this device's wrap at its verified head.
pub fn wrap_read(head: &Hash, recipient: &Id) -> Vec<u8> {
    [&[0x82, 0x58, 0x20][..], head, &[0x50], recipient].concat()
}

/// A wrap/read reply: the committed wrap, or None when the head commits
/// none to this device. Verify it against the head before opening it.
pub fn wrap(reply: &[u8]) -> Result<Option<&[u8]>> {
    if reply == [0xf6] {
        return Ok(None);
    }
    Ok(Some(codec().decode(Form::Wrap, reply)?.encoded()))
}

/// A roster/read reply: genesis (null for a suffix) and signed successors.
/// Each object still needs verification against the durable head.
pub struct Chain<'a> {
    pub genesis: Option<&'a [u8]>,
    pub successors: Vec<&'a [u8]>,
}

pub fn chain(reply: &[u8]) -> Result<Chain<'_>> {
    let codec = codec();
    let mut input = Decoder::new(reply);
    if input.array(2)? != 2 {
        return Err(Error::Invalid);
    }
    let genesis = if input.next()? == 0xf6 {
        input.null()?;
        None
    } else {
        Some(codec.take(Form::Genesis, &mut input)?.encoded())
    };
    let count = input.array(MAX_SUCCESSORS as usize)?;
    let successors = (0..count)
        .map(|_| Ok(codec.take(Form::SignedSuccessor, &mut input)?.encoded()))
        .collect::<Result<_>>()?;
    if !input.remaining().is_empty() {
        return Err(Error::Invalid);
    }
    Ok(Chain {
        genesis,
        successors,
    })
}

/// A reading position for one book, written by the verified `writer` state.
pub struct Position<'a> {
    pub book: Id,
    pub revision: u32,
    pub predecessor: Option<Hash>,
    pub writer: Checkpoint,
    pub locator: &'a [u8],
}

/// Seal a fresh envelope. A retry sends the saved bytes, never a new seal.
pub fn seal_position(
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    content_key: &[u8; 32],
    position: &Position<'_>,
) -> Result<Vec<u8>> {
    let writer = position.writer;
    let header = encode_form(Form::RecordHeader, 256, |out| {
        out.array(9)?;
        out.uint(20)?;
        out.uint(1)?;
        out.uint(1)?;
        out.bytes(&writer.collection)?;
        out.bytes(&position.book)?;
        out.uint(position.revision.into())?;
        out.uint(writer.epoch)?;
        match &position.predecessor {
            Some(digest) => out.bytes(digest)?,
            None => out.null()?,
        }
        out.array(3)?;
        out.uint(21)?;
        out.uint(writer.version)?;
        out.bytes(&writer.head)
    })?;
    let mut bucket = vec![0; V1Bounds.record_bucket()];
    codec().pad_locator(position.locator, &mut bucket)?;
    let seal =
        seal_record(entropy, content_key, &header, &mut bucket).map_err(|_| Error::Crypto)?;
    let mut envelope = vec![0x84];
    envelope.extend_from_slice(&header);
    envelope.extend(encode(bucket.len() + 64, |out| {
        out.bytes(&seal.nonce)?;
        out.bytes(&bucket)?;
        out.bytes(&seal.tag)
    })?);
    codec().validate(Form::Envelope, &envelope)?;
    Ok(envelope)
}

pub struct Opened {
    pub revision: u32,
    pub predecessor: Option<Hash>,
    pub writer: Checkpoint,
    pub locator: Vec<u8>,
}

/// Open a live envelope for `book`. The cited writer must be a same-epoch
/// state at or before the durable verified head; the Hub's word is not enough.
pub fn open_position(
    roster: &DurableRoster,
    content_key: &[u8; 32],
    book: &Id,
    envelope: &[u8],
) -> Result<Opened> {
    let envelope = codec().decode(Form::Envelope, envelope)?;
    let header = envelope.field(0)?.view(Form::RecordHeader);
    let field = |index| header.field(index);
    let head = roster.verified().map_err(|_| Error::Refused)?.checkpoint();
    let binding = header.named(Name::Binding)?;
    if Some(binding.tag()?) != Form::OrdinaryBinding.tag() {
        return Err(Error::Refused);
    }
    let binding = binding.view(Form::OrdinaryBinding);
    let cited: Hash = fixed(binding.field(1)?)?;
    let writer = roster
        .find(&cited)
        .map_err(|_| Error::Refused)?
        .ok_or(Error::Refused)?
        .checkpoint();
    let epoch = field(5)?.uint()?;
    if fixed::<32>(field(2)?).ok() != Some(head.collection)
        || fixed::<16>(field(3)?).ok().as_ref() != Some(book)
        || epoch != head.epoch
        || writer.epoch != epoch
        || binding.field(0)?.uint()? != writer.version
    {
        return Err(Error::Refused);
    }
    let predecessor = field(6)?;
    let nonce: [u8; 12] = fixed(envelope.field(1)?)?;
    let tag: [u8; 16] = fixed(envelope.field(3)?)?;
    let mut bucket = envelope.field(2)?.bytes()?.to_vec();
    open_record(content_key, &nonce, header.encoded(), &tag, &mut bucket)
        .map_err(|_| Error::Crypto)?;
    let locator = codec().unpad_locator(&bucket)?.to_vec();
    Ok(Opened {
        revision: u32::try_from(field(4)?.uint()?).map_err(|_| Error::Invalid)?,
        predecessor: if predecessor.is_null() {
            None
        } else {
            Some(fixed(predecessor)?)
        },
        writer,
        locator,
    })
}
