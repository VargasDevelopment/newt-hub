//! Device side of the service routes: challenge, proof, bounded retries,
//! receipt checks and record envelopes. What triggered a call (a manual Sync,
//! setup or a test) never reaches this module, so every trigger sends the same
//! bytes over the same path.

use std::{string::String, vec, vec::Vec};

use super::{Hash, Id, Operation, codec, encode, fixed};
pub use crate::client::{Binding, DropProof, Outcome, Position};
use crate::{
    client::{self, Body, Challenge, Cites, MAX_ORDINARY_ENVELOPE, Read, Request, Service, Writer},
    crypto::{NetworkEntropy, TryCryptoRng, sha256},
    roster::{Checkpoint, P256, SignedSuccessor, VerifiedRoster, durable::DurableRoster},
    wire::{Fault, Form, Name, RECORD_BUCKET},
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
    /// A platform operation could not run. Nothing was judged; try again.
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

impl From<client::Error> for Error {
    fn from(error: client::Error) -> Self {
        match error {
            client::Error::Wire(_) | client::Error::Invalid => Self::Invalid,
            client::Error::Refused => Self::Refused,
            client::Error::Ahead => Self::Ahead,
            client::Error::Unavailable => Self::Unavailable,
            client::Error::Crypto | client::Error::Sign(_) => Self::Crypto,
        }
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
        let mut delays = RETRY_DELAYS.into_iter();
        loop {
            match self.attempt(transport, operation, request) {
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

    /// Begin or resume the exact frozen write set for a signed removal.
    pub fn begin_cutover(
        &self,
        transport: &mut impl Transport,
        intent: &[u8],
        signature: &[u8; 64],
    ) -> Result<Vec<client::cutover::Source>> {
        let request = encode(intent.len() + 70, |out| {
            client::cutover::write_begin(out, intent, signature)
        })?;
        let reply = self.call(transport, Operation::CutoverBegin, &request)?;
        let service = Service {
            origin: &self.origin,
            grant: &self.grant,
            collection: &self.collection,
        };
        Ok(
            client::cutover::began(&service, &sha256(&request), intent, &reply)?
                .sources()?
                .collect::<client::Result<_>>()?,
        )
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
    ) -> core::result::Result<Vec<u8>, Failure> {
        let service = self.service();
        let reply = transport.post(Operation::Challenge, &service.ask())?;
        let challenge = Challenge::decode(&reply).map_err(|_| Failure::Invalid)?;
        let mut buffer = vec![0; request.len() + Body::OVERHEAD];
        let mut body = Body::write(operation, &mut buffer, |out| out.raw(request))
            .map_err(|_| Failure::Invalid)?;
        let body = body
            .sign(&service, challenge, |digest| {
                Ok(self.signer.sign_prehash(digest))
            })
            .map_err(|_| Failure::Invalid)?;
        transport.post(operation, body)
    }

    fn outcome(&self, reply: &[u8], operation: Operation, request: &Hash) -> Result<Outcome> {
        Ok(self.service().outcome(reply, operation, request)?)
    }

    fn service(&self) -> Service<'_> {
        Service {
            origin: &self.origin,
            grant: &self.grant,
            collection: &self.collection,
        }
    }
}

/// Request arrays for the record and roster routes.
pub fn record_read(book: &Id) -> Vec<u8> {
    request(&Request::RecordRead { book }).expect("fits")
}

pub fn record_cas(base: Option<u32>, envelope: &[u8]) -> Result<Vec<u8>> {
    request(&Request::RecordCas { base, envelope })
}

pub fn roster_read(after: Option<&Hash>) -> Vec<u8> {
    request(&Request::RosterRead { after }).expect("fits")
}

fn request(request: &Request<'_>) -> Result<Vec<u8>> {
    let size = match request {
        Request::RecordCas { envelope, .. } => envelope.len(),
        _ => 0,
    };
    Ok(encode(size + 40, |out| request.write(out))?)
}

/// A pairing/relay request: write `message` at `step`, or read it with None.
pub fn relay(attempt: &Id, step: usize, message: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut output = [0; client::pairing::MAX_MESSAGE + 32];
    let request = client::pairing::PairingRequest::Relay {
        attempt,
        step: step as u64,
        message,
    };
    Ok(request.encode(&mut output)?.into())
}

/// A relay read reply: the step's message, or None while it is unwritten.
pub fn relay_message(reply: &[u8]) -> Result<Option<&[u8]>> {
    Ok(client::pairing::relay_message(reply)?)
}

/// A roster/commit request: the signed successor and the wraps it issues,
/// in recipient order.
pub fn roster_commit(signed: &[u8], wraps: &[impl AsRef<[u8]>]) -> Result<Vec<u8>> {
    let size = wraps.iter().map(|wrap| wrap.as_ref().len()).sum::<usize>() + signed.len() + 48;
    Ok(encode(size, |out| {
        client::pairing::write_commit(out, signed, wraps.iter().map(AsRef::as_ref))
    })?)
}

/// A cutover/stage request for one sealed replacement.
pub fn cutover_stage(intent: &Hash, envelope: &[u8]) -> Result<Vec<u8>> {
    Ok(encode(envelope.len() + 35, |out| {
        client::cutover::write_stage(out, intent, envelope)
    })?)
}

/// A cutover/commit request for the staged intent with this digest.
pub fn cutover_commit(intent: &Hash, signed: &[u8], wraps: &[impl AsRef<[u8]>]) -> Result<Vec<u8>> {
    let size = wraps.iter().map(|wrap| wrap.as_ref().len()).sum::<usize>() + signed.len() + 48;
    Ok(encode(size, |out| {
        client::cutover::write_commit(out, intent, signed, wraps.iter().map(AsRef::as_ref))
    })?)
}

/// A wrap/read request for this device's wrap at its verified head.
pub fn wrap_read(head: &Hash, recipient: &Id) -> Vec<u8> {
    encode(52, |out| {
        client::pairing::write_wrap_read(out, head, recipient)
    })
    .expect("fits")
}

/// A wrap/read reply: the committed wrap, or None when the head commits
/// none to this device. Verify it against the head before opening it.
pub fn wrap(reply: &[u8]) -> Result<Option<&[u8]>> {
    Ok(client::pairing::wrap(reply)?)
}

/// A roster/read reply: genesis (null for a suffix) and signed successors.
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

pub fn drop_proof(reply: &[u8]) -> Result<DropProof<'_>> {
    Ok(client::drop_proof(P256::HOST, reply)?)
}

pub fn scoped(reply: &[u8], collection: &Hash, book: &Id) -> Result<()> {
    Read::decode(P256::HOST, reply, collection, book)?;
    Ok(())
}

pub fn successor_head(signed: &[u8]) -> Result<Hash> {
    Ok(SignedSuccessor::decode(P256::HOST, signed)?.head()?)
}

pub fn seal_position(
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    content_key: &[u8; 32],
    position: &Position<'_>,
) -> Result<Vec<u8>> {
    // A migration binding is longer than an ordinary one.
    let mut out = vec![0; MAX_ORDINARY_ENVELOPE + 128];
    Ok(client::seal_position(entropy, content_key, position, &mut out)?.into())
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
    let Read::Record(envelope) = Read::decode(P256::HOST, bytes, &head.collection, book)? else {
        return Err(Error::Invalid);
    };
    let epoch = envelope.current(&head)?;
    let digest = envelope.digest();
    let revision = envelope.revision()?;
    let predecessor = envelope.predecessor()?;
    let mut bucket = [0; RECORD_BUCKET];
    let (binding, locator) = match envelope.cites()? {
        Cites::Writer(_) => {
            let record = envelope.admit(&head, |writer| cited(roster, writer))?;
            let locator = record.open(content_key, &mut bucket)?;
            (Binding::Writer(record.writer()), locator)
        }
        Cites::Migration(binding) => {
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
            let binding = Binding::Migration {
                parent: parent.checkpoint(),
                target,
                core,
            };
            (binding, envelope.open(content_key, &mut bucket)?)
        }
    };
    Ok(Opened {
        revision,
        predecessor,
        binding,
        locator: locator.to_vec(),
        digest,
    })
}

fn cited(roster: &DurableRoster, writer: &Writer) -> client::Result<Checkpoint> {
    match roster.find(&writer.head) {
        Ok(Some(state)) => Ok(state.checkpoint()),
        Ok(None) => Err(client::Error::Ahead),
        Err(_) => Err(client::Error::Refused),
    }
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
    let codec = P256::HOST.codec();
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
