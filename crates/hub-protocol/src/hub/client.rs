//! Device side of the service routes: challenge, proof, bounded retries,
//! receipt checks and record envelopes. What triggered a call (a manual Sync,
//! setup or a test) never reaches this module, so every trigger sends the same
//! bytes over the same path.

use std::{string::String, vec, vec::Vec};

use super::{Hash, Id, Operation, codec, encode, encode_form, fixed, service_proof};
use crate::{
    Decoder,
    crypto::{NetworkEntropy, TryCryptoRng, open_record, seal_record, sha256},
    roster::{Checkpoint, VerifiedRoster, durable::DurableRoster},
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
    /// The record cites roster state this reader has not adopted. Fetch and
    /// adopt the chain after the durable head, then open it again.
    Ahead,
    /// A proven fork froze sync.
    Frozen,
    /// The Hub's chain does not end at this reader's verified head, so its
    /// replies prove neither absence nor missing edges.
    Behind,
    /// The verified head is in an epoch whose content key this reader does
    /// not hold yet. Open its wrap at the head first.
    Rekey,
    /// A local durable read or write failed.
    Store,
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

/// A record/read drop proof: the signed rotation whose manifest drops the
/// book, the hash of its signed body (the state it adopts) and the book ID.
/// None of it counts until the rotation is found in the durable chain.
pub struct DropProof<'a> {
    pub successor: &'a [u8],
    pub head: Hash,
    pub book: Id,
}

pub fn drop_proof(reply: &[u8]) -> Result<DropProof<'_>> {
    let codec = codec();
    let mut input = Decoder::new(reply);
    if input.array(2)? != 2 {
        return Err(Error::Invalid);
    }
    let successor = codec.take(Form::SignedSuccessor, &mut input)?;
    let book = *input.fixed()?;
    if !input.remaining().is_empty() {
        return Err(Error::Invalid);
    }
    Ok(DropProof {
        successor: successor.encoded(),
        head: successor_head(successor.encoded())?,
        book,
    })
}

/// The one gate every record/read reply passes before anything else reads
/// it: a record or drop proof for another collection or book is refused
/// outright, never re-read as if it only cited newer roster state. An
/// envelope names both in its header; a drop proof names its book and its
/// rotation's core names the collection. An absent reply names nothing.
pub fn scoped(reply: &[u8], collection: &Hash, book: &Id) -> Result<()> {
    let codec = codec();
    let named: (Hash, Id) = match reply.first() {
        Some(0xf6) if reply.len() == 1 => return Ok(()),
        Some(0x82) => {
            let proof = drop_proof(reply)?;
            let core = codec
                .decode(Form::SignedSuccessor, proof.successor)?
                .field(0)?
                .view(Form::SignedBody)
                .field(0)?
                .view(Form::Core);
            (fixed(core.field(2)?)?, proof.book)
        }
        _ => {
            let header = codec
                .decode(Form::Envelope, reply)?
                .field(0)?
                .view(Form::RecordHeader);
            (fixed(header.field(2)?)?, fixed(header.field(3)?)?)
        }
    };
    if named != (*collection, *book) {
        return Err(Error::Refused);
    }
    Ok(())
}

/// The head of the state a signed successor adopts: the hash of its signed
/// body.
pub fn successor_head(signed: &[u8]) -> Result<Hash> {
    let successor = codec().decode(Form::SignedSuccessor, signed)?;
    Ok(sha256(successor.field(0)?.encoded()))
}

/// The roster state a record is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binding {
    /// An ordinary write by the verified writer state.
    Writer(Checkpoint),
    /// A rotation's replacement of the predecessor: `target` is the adopting
    /// state, `parent` its parent and `core` the hash of its core.
    Migration {
        parent: Checkpoint,
        target: Checkpoint,
        core: Hash,
    },
}

impl Binding {
    /// The state the record was written in: the writer, or the adopting
    /// rotation.
    pub fn state(&self) -> Checkpoint {
        match *self {
            Self::Writer(writer) => writer,
            Self::Migration { target, .. } => target,
        }
    }
}

/// A reading position for one book under `binding`.
pub struct Position<'a> {
    pub book: Id,
    pub revision: u32,
    pub predecessor: Option<Hash>,
    pub binding: Binding,
    pub locator: &'a [u8],
}

/// Seal a fresh envelope. A retry sends the saved bytes, never a new seal.
/// A migration seals the original locator over its source, the predecessor.
pub fn seal_position(
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    content_key: &[u8; 32],
    position: &Position<'_>,
) -> Result<Vec<u8>> {
    let state = position.binding.state();
    let header = encode_form(Form::RecordHeader, 256, |out| {
        out.array(9)?;
        out.uint(20)?;
        out.uint(1)?;
        out.uint(1)?;
        out.bytes(&state.collection)?;
        out.bytes(&position.book)?;
        out.uint(position.revision.into())?;
        out.uint(state.epoch)?;
        match &position.predecessor {
            Some(digest) => out.bytes(digest)?,
            None => out.null()?,
        }
        match (position.binding, &position.predecessor) {
            (Binding::Writer(writer), _) => {
                out.array(3)?;
                out.uint(21)?;
                out.uint(writer.version)?;
                out.bytes(&writer.head)
            }
            (
                Binding::Migration {
                    parent,
                    target,
                    core,
                },
                Some(source),
            ) => {
                out.array(6)?;
                out.uint(22)?;
                out.uint(parent.version)?;
                out.bytes(&parent.head)?;
                out.uint(target.version)?;
                out.bytes(&core)?;
                out.bytes(source)
            }
            (Binding::Migration { .. }, None) => Err(crate::Error::Schema),
        }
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
    pub binding: Binding,
    pub locator: Vec<u8>,
    /// SHA-256 of the complete envelope.
    pub digest: Hash,
}

/// Open a live envelope for `book` in the durable head's epoch. An ordinary
/// writer must be a same-epoch state at or before the head. A migrated record
/// must be the exact replacement its adopting rotation's signed manifest
/// lists for the predecessor. The Hub's word is not enough for either.
pub fn open_position(
    roster: &DurableRoster,
    content_key: &[u8; 32],
    book: &Id,
    bytes: &[u8],
) -> Result<Opened> {
    let head = roster.verified().map_err(|_| Error::Refused)?.checkpoint();
    scoped(bytes, &head.collection, book)?;
    let envelope = codec().decode(Form::Envelope, bytes)?;
    let digest = sha256(bytes);
    let header = envelope.field(0)?.view(Form::RecordHeader);
    let field = |index| header.field(index);
    let epoch = field(5)?.uint()?;
    if epoch > head.epoch {
        return Err(Error::Ahead);
    }
    if epoch != head.epoch {
        return Err(Error::Refused);
    }
    let revision = u32::try_from(field(4)?.uint()?).map_err(|_| Error::Invalid)?;
    let predecessor = field(6)?;
    let predecessor = if predecessor.is_null() {
        None
    } else {
        Some(fixed(predecessor)?)
    };
    let binding = header.named(Name::Binding)?;
    let binding = if Some(binding.tag()?) == Form::OrdinaryBinding.tag() {
        let binding = binding.view(Form::OrdinaryBinding);
        let writer = known(roster, &fixed(binding.field(1)?)?)?.checkpoint();
        if writer.epoch != epoch || binding.field(0)?.uint()? != writer.version {
            return Err(Error::Refused);
        }
        Binding::Writer(writer)
    } else {
        let binding = binding.view(Form::MigrationBinding);
        let parent = known(roster, &fixed(binding.field(1)?)?)?;
        let core: Hash = fixed(binding.field(3)?)?;
        let version = binding.field(2)?.uint()?;
        if binding.field(0)?.uint()? != parent.checkpoint().version
            || parent.checkpoint().version.checked_add(1) != Some(version)
        {
            return Err(Error::Refused);
        }
        let signed = roster
            .successor(version)
            .map_err(|_| Error::Refused)?
            .ok_or(Error::Ahead)?;
        let state = parent.advance(signed).map_err(|_| Error::Refused)?;
        let target = state.checkpoint();
        // The source equals the predecessor; the codec has checked that.
        let source = (
            book,
            revision.checked_sub(1).ok_or(Error::Refused)?,
            predecessor.ok_or(Error::Refused)?,
        );
        if state.core_hash() != Some(core)
            || target.epoch != epoch
            || !replaces(signed, source, &digest)?
        {
            return Err(Error::Refused);
        }
        Binding::Migration {
            parent: parent.checkpoint(),
            target,
            core,
        }
    };
    let nonce: [u8; 12] = fixed(envelope.field(1)?)?;
    let tag: [u8; 16] = fixed(envelope.field(3)?)?;
    let mut bucket = envelope.field(2)?.bytes()?.to_vec();
    open_record(content_key, &nonce, header.encoded(), &tag, &mut bucket)
        .map_err(|_| Error::Crypto)?;
    let locator = codec().unpad_locator(&bucket)?.to_vec();
    Ok(Opened {
        revision,
        predecessor,
        binding,
        locator,
        digest,
    })
}

/// A cited state at or before the durable head, or `Ahead` for one this
/// reader has not adopted.
fn known(roster: &DurableRoster, head: &Hash) -> Result<VerifiedRoster> {
    roster
        .find(head)
        .map_err(|_| Error::Refused)?
        .ok_or(Error::Ahead)
}

/// One manifest outcome for a book's source record: the replacement's
/// digest, or the canonical drop that stands in for it. Either is the
/// source's next revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edge {
    Replaced(Hash),
    Dropped(Hash),
}

/// A manifest row: the frozen source's revision and digest, and its edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub revision: u32,
    pub digest: Hash,
    pub edge: Edge,
}

/// The row a rotation's signed manifest lists for `book`, or None if it
/// lists none or the successor is no rotation.
pub fn manifest_entry(signed: &[u8], book: &Id) -> Result<Option<Entry>> {
    let codec = codec();
    let successor = codec.decode(Form::SignedSuccessor, signed)?;
    let manifest = successor.field(0)?.view(Form::SignedBody).field(2)?;
    if manifest.is_null() {
        return Ok(None);
    }
    for row in manifest
        .view(Form::RotationManifest)
        .named(Name::Rows)?
        .items()?
    {
        let row = row?.view(Form::ManifestRow);
        let source = row.named(Name::Source)?.view(Form::InventoryRow);
        if source.named(Name::Id)?.bytes()? != book {
            continue;
        }
        let replacement = row.named(Name::Replacement)?;
        let edge = if replacement.is_null() {
            let mut drop = [0; 128];
            let drop = codec
                .rebuild_drop(row.encoded(), &mut drop)?
                .ok_or(Error::Invalid)?;
            Edge::Dropped(sha256(drop))
        } else {
            Edge::Replaced(fixed(replacement)?)
        };
        return Ok(Some(Entry {
            revision: u32::try_from(source.named(Name::Revision)?.uint()?)
                .map_err(|_| Error::Invalid)?,
            digest: fixed(source.named(Name::Digest)?)?,
            edge,
        }));
    }
    Ok(None)
}

fn replaces(signed: &[u8], source: (&Id, u32, Hash), digest: &Hash) -> Result<bool> {
    let (book, revision, from) = source;
    Ok(manifest_entry(signed, book)?.is_some_and(|entry| {
        entry.revision == revision && entry.digest == from && entry.edge == Edge::Replaced(*digest)
    }))
}
