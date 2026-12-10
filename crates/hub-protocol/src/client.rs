//! The device side of the service routes without allocation: the caller owns
//! every buffer. Each wire format of a request, a reply and an ordinary
//! record is written once, here; `hub::client` adds the host's retries,
//! durable roster and owned buffers.

pub mod cutover;
pub mod merkle;
pub mod pairing;
pub mod roster;
use zeroize::Zeroize;

use crate::{
    Decoder, Encoder,
    crypto::{NetworkEntropy, TryCryptoRng, open_record, seal_record, sha256},
    ecdsa::{self, P256Port, SignError},
    roster::{Checkpoint, P256, SignedSuccessor},
    wire::{
        self, Codec, Fault, Form, MAX_ORIGIN, MAX_SUCCESSORS, Name, RECORD_BUCKET, V1Bounds, Value,
        View,
    },
};

pub type Id = [u8; 16];
pub type Hash = [u8; 32];
pub type Result<T> = core::result::Result<T, Error>;

// CBOR heads: an ID is 16 B after 1 B, a hash is 32 B after 2 B.
const ID: usize = 1 + 16;
const HASH: usize = 2 + 32;
// [purpose, version, suite, origin, grant, collection, operation, digest of
// the request], which a proof and a receipt both hold. Operations 24 and
// higher in the one-byte integer range need a two-byte CBOR encoding.
const SCOPE: usize = 1 + 2 + 1 + 1 + 3 + MAX_ORIGIN + ID + HASH + 2 + HASH;
/// The largest service proof preimage: its scope and the challenge.
const MAX_PROOF: usize = SCOPE + HASH;
// The CBOR head of a bucket.
const BUCKET_HEAD: [u8; 3] = [0x59, (RECORD_BUCKET >> 8) as u8, RECORD_BUCKET as u8];
// [grant, challenge, around the request array, and the signature after it.
const BODY_HEAD: usize = 1 + ID + HASH;
const BODY_TAIL: usize = 2 + 64;
// [purpose, version, suite, collection, book, revision, epoch, predecessor,
// [purpose, writer version, writer head]].
const ORDINARY_HEADER: usize = 1 + 1 + 1 + 1 + HASH + ID + 5 + 9 + HASH + 1 + 1 + 9 + HASH;

/// The largest envelope a device seals: an ordinary one. A record/read reply
/// can be larger, a migrated record or a drop proof, so this is no size for
/// its buffer.
pub const MAX_ORDINARY_ENVELOPE: usize =
    // [header, nonce, sealed bucket, tag].
    1 + ORDINARY_HEADER + (1 + 12) + (BUCKET_HEAD.len() + RECORD_BUCKET) + (1 + 16);
/// The largest body of a record request.
pub const RECORD_BODY: usize = BODY_HEAD + 1 + 5 + MAX_ORDINARY_ENVELOPE + BODY_TAIL;
/// A challenge reply: [nonce].
pub const CHALLENGE_REPLY: usize = 1 + HASH;
/// The largest receipt: its scope, the outcome and the identity.
pub const MAX_RECEIPT: usize = SCOPE + 1 + HASH;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not the canonical form, or the caller's buffer is too small (`Space`).
    Wire(crate::Error),
    /// A well-formed receipt that does not answer this request.
    Invalid,
    /// Another collection, book or epoch, or the Hub's refusal.
    Refused,
    /// The record cites roster state this reader has not adopted.
    Ahead,
    Crypto,
    /// A platform operation could not run. Nothing was judged; try again.
    Unavailable,
    /// The key or the entropy.
    Sign(SignError),
}

impl From<Fault> for Error {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::Form(error) => Self::Wire(error),
            Fault::Unavailable => Self::Unavailable,
        }
    }
}

impl From<SignError> for Error {
    fn from(error: SignError) -> Self {
        match error {
            SignError::Unavailable => Self::Unavailable,
            error => Self::Sign(error),
        }
    }
}

impl From<crate::Error> for Error {
    fn from(error: crate::Error) -> Self {
        Self::Wire(error)
    }
}

#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Challenge = 1,
    Relay = 3,
    RosterRead = 4,
    RosterCommit = 5,
    WrapRead = 6,
    RecordRead = 7,
    RecordCas = 8,
    CutoverBegin = 9,
    CutoverStage = 10,
    CutoverCommit = 11,
    MutationStatus = 12,
    RosterList = 17,
    SetupFirst = 19,
    SetupJoin = 20,
    PairingPending = 21,
    PairingCancel = 22,
    SetupReconcile = 23,
    CutoverAbort = 24,
    SetupPublicFirst = 25,
    PairingOpen = 26,
    PairingRedeem = 27,
    CutoverBeginMerkle = 28,
    CutoverReadBatch = 29,
    CutoverStageBatch = 30,
    ManifestPage = 31,
    ManifestProof = 32,
}

const ROUTES: &[(Operation, &str)] = &[
    (Operation::Challenge, "challenge"),
    (Operation::Relay, "pairing/relay"),
    (Operation::RosterRead, "roster/read"),
    (Operation::RosterCommit, "roster/commit"),
    (Operation::WrapRead, "wrap/read"),
    (Operation::RecordRead, "record/read"),
    (Operation::RecordCas, "record/cas"),
    (Operation::CutoverBegin, "cutover/begin"),
    (Operation::CutoverStage, "cutover/stage"),
    (Operation::CutoverCommit, "cutover/commit"),
    (Operation::MutationStatus, "mutation/status"),
    (Operation::RosterList, "roster/list"),
    (Operation::SetupFirst, "setup/first"),
    (Operation::SetupPublicFirst, "setup/public-first"),
    (Operation::SetupJoin, "setup/join"),
    (Operation::PairingOpen, "pairing/open"),
    (Operation::PairingRedeem, "pairing/redeem"),
    (Operation::PairingPending, "pairing/pending"),
    (Operation::PairingCancel, "pairing/cancel"),
    (Operation::SetupReconcile, "setup/reconcile"),
    (Operation::CutoverAbort, "cutover/abort"),
    (Operation::CutoverBeginMerkle, "cutover/begin_merkle"),
    (Operation::CutoverReadBatch, "cutover/read_batch"),
    (Operation::CutoverStageBatch, "cutover/stage_batch"),
    (Operation::ManifestPage, "manifest/page"),
    (Operation::ManifestProof, "manifest/proof"),
];

impl Operation {
    /// The route under `/v1/`.
    pub fn suffix(self) -> &'static str {
        ROUTES
            .iter()
            .find_map(|&(operation, suffix)| (operation == self).then_some(suffix))
            .unwrap_or_default()
    }

    pub fn from_suffix(suffix: &str) -> Option<Self> {
        ROUTES
            .iter()
            .find_map(|&(operation, route)| (route == suffix).then_some(operation))
    }
}

/// A setup redemption sent only over authenticated HTTPS (a saved pin or qualified CA trust). The ID
/// must come from fresh reader entropy and be saved before redemption.
pub fn setup_request<'a>(
    invite: &Hash,
    grant: &Id,
    genesis_or_device: &[u8],
    output: &'a mut [u8],
) -> Result<&'a [u8]> {
    let mut out = Encoder::new(output);
    out.array(3)?;
    out.bytes(invite)?;
    out.bytes(grant)?;
    out.raw(genesis_or_device)?;
    Ok(out.finish())
}

/// The exact collection named by a setup or reconciliation reply.
pub fn setup_collection(reply: &[u8]) -> Result<Hash> {
    let mut input = Decoder::new(reply);
    let collection = *input.fixed()?;
    end(&input)?;
    Ok(collection)
}

/// Canonical service-proof preimage. The request digest covers the exact
/// inner request array. Setup reconciliation is the sole signed operation
/// that uses null for the collection, since the reader may not know it yet.
pub fn service_proof<'o>(
    service: &Service<'_>,
    operation: Operation,
    challenge: &Hash,
    request_digest: &Hash,
    out: &'o mut [u8],
) -> Result<&'o [u8]> {
    Ok(wire::encode(&codec(), Form::ServiceProof, out, |out| {
        out.array(9)?;
        out.uint(31)?;
        out.uint(1)?;
        out.uint(1)?;
        out.text(service.origin)?;
        out.bytes(service.grant)?;
        if operation == Operation::SetupReconcile {
            out.null()?;
        } else {
            out.bytes(service.collection)?;
        }
        out.uint(operation as u64)?;
        out.bytes(challenge)?;
        out.bytes(request_digest)
    })?)
}

/// One device's grant at one Hub. The origin is the one its trust descriptor
/// names.
#[derive(Clone, Copy)]
pub struct Service<'a> {
    pub origin: &'a str,
    pub grant: &'a Id,
    pub collection: &'a Hash,
}

impl Service<'_> {
    /// The challenge request: [grant].
    pub fn ask(&self) -> [u8; 18] {
        let mut ask = [0; 18];
        ask[..2].copy_from_slice(&[0x81, 0x50]);
        ask[2..].copy_from_slice(self.grant);
        ask
    }

    /// What a receipt says of the request with this digest. A receipt of any
    /// other request is invalid.
    pub fn outcome(&self, reply: &[u8], operation: Operation, request: &Hash) -> Result<Outcome> {
        let receipt = codec().decode(Form::Receipt, reply)?;
        let field = |index| receipt.field(index);
        let scoped = field(2)?.text()? == self.origin
            && field(3)?.bytes()? == self.grant
            && field(4)?.bytes()? == self.collection
            && field(5)?.uint()? == operation as u64
            && field(6)?.bytes()? == request;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Committed(Hash),
    Conflict,
    Pending,
}

/// A fresh challenge. Signing consumes it, so no two bodies answer one.
pub struct Challenge(Hash);

impl Challenge {
    pub fn decode(reply: &[u8]) -> Result<Self> {
        let mut input = Decoder::new(reply);
        array(&mut input, 1)?;
        let challenge = *input.fixed()?;
        end(&input)?;
        Ok(Self(challenge))
    }
}

/// The request array of a route a one-book sync uses.
#[derive(Clone, Copy)]
pub enum Request<'a> {
    SetupReconcile,
    /// The chain after a known head, or all of it.
    RosterRead {
        after: Option<&'a Hash>,
    },
    WrapRead {
        head: &'a Hash,
        device: &'a Id,
    },
    RecordRead {
        book: &'a Id,
    },
    /// Replace the record at revision `base`, or create it.
    RecordCas {
        base: Option<u32>,
        envelope: &'a [u8],
    },
}

impl Request<'_> {
    pub fn operation(&self) -> Operation {
        match self {
            Self::SetupReconcile => Operation::SetupReconcile,
            Self::RosterRead { .. } => Operation::RosterRead,
            Self::WrapRead { .. } => Operation::WrapRead,
            Self::RecordRead { .. } => Operation::RecordRead,
            Self::RecordCas { .. } => Operation::RecordCas,
        }
    }

    /// What the Hub would refuse of the bytes the caller saved.
    fn check(&self) -> Result<()> {
        let Self::RecordCas { base, envelope } = *self else {
            return Ok(());
        };
        if base == Some(0) {
            return Err(Error::Wire(crate::Error::Schema));
        }
        codec().validate(Form::Envelope, envelope)?;
        Ok(())
    }

    pub(crate) fn write(&self, out: &mut Encoder<'_>) -> core::result::Result<(), crate::Error> {
        match *self {
            Self::SetupReconcile => out.array(0),
            Self::RosterRead { after } => {
                out.array(1)?;
                match after {
                    Some(head) => out.bytes(head),
                    None => out.null(),
                }
            }
            Self::WrapRead { head, device } => pairing::write_wrap_read(out, head, device),
            Self::RecordRead { book } => {
                out.array(1)?;
                out.bytes(book)
            }
            Self::RecordCas { base, envelope } => {
                out.array(2)?;
                match base {
                    Some(revision) => out.uint(revision.into())?,
                    None => out.null()?,
                }
                out.raw(envelope)
            }
        }
    }
}

/// A request in the caller's buffer, ready to sign for one challenge at a
/// time. Each attempt sends the identical request bytes.
pub struct Body<'b> {
    buffer: &'b mut [u8],
    operation: Operation,
    end: usize,
    digest: Hash,
}

impl<'b> Body<'b> {
    /// The bytes a body needs around its request array.
    pub const OVERHEAD: usize = BODY_HEAD + BODY_TAIL;

    pub fn new(request: &Request<'_>, buffer: &'b mut [u8]) -> Result<Self> {
        request.check()?;
        Self::write(request.operation(), buffer, |out| request.write(out))
    }

    pub(crate) fn write(
        operation: Operation,
        buffer: &'b mut [u8],
        write: impl FnOnce(&mut Encoder<'_>) -> core::result::Result<(), crate::Error>,
    ) -> Result<Self> {
        let space = buffer.len().saturating_sub(BODY_TAIL);
        let space = buffer
            .get_mut(BODY_HEAD..space)
            .ok_or(Error::Wire(crate::Error::Space))?;
        let mut out = Encoder::new(space);
        write(&mut out)?;
        let request = out.finish();
        let (end, digest) = (BODY_HEAD + request.len(), sha256(request));
        Ok(Self {
            buffer,
            operation,
            end,
            digest,
        })
    }

    pub fn operation(&self) -> Operation {
        self.operation
    }

    /// SHA-256 of the request array, which its receipt names.
    pub fn digest(&self) -> &Hash {
        &self.digest
    }

    pub fn request(&self) -> &[u8] {
        &self.buffer[BODY_HEAD..self.end]
    }

    /// The complete body: [grant, challenge, request, signature]. `sign` is
    /// `ecdsa::sign` with the device's service key.
    pub fn sign(
        &mut self,
        service: &Service<'_>,
        challenge: Challenge,
        sign: impl FnOnce(&Hash) -> core::result::Result<[u8; 64], SignError>,
    ) -> Result<&[u8]> {
        let signature = sign(&self.proof(service, &challenge)?)?;
        let mut out = Encoder::new(&mut self.buffer[..BODY_HEAD]);
        out.array(4)?;
        out.bytes(service.grant)?;
        out.bytes(&challenge.0)?;
        let mut out = Encoder::new(&mut self.buffer[self.end..]);
        out.bytes(&signature)?;
        Ok(&self.buffer[..self.end + BODY_TAIL])
    }

    /// The device's single signed-request path for setup, Sync, and cutover.
    #[inline(never)]
    pub fn sign_p256<P: P256Port>(
        &mut self,
        service: &Service<'_>,
        challenge: Challenge,
        secret: &[u8; 32],
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    ) -> Result<&[u8]> {
        self.sign(service, challenge, |digest| {
            ecdsa::sign::<P>(secret, digest, entropy)
        })
    }

    // Out of line: the signature runs without the preimage on the stack.
    #[inline(never)]
    fn proof(&self, service: &Service<'_>, challenge: &Challenge) -> Result<Hash> {
        let mut proof = [0; MAX_PROOF];
        service_proof(
            service,
            self.operation,
            &challenge.0,
            &self.digest,
            &mut proof,
        )
        .map(sha256)
    }
}

/// A roster/read reply: genesis (null for a suffix) and the signed
/// successors in order. Each object still needs verification against the
/// durable head.
pub struct Chain<'a> {
    pub genesis: Option<&'a [u8]>,
    p256: P256,
    input: Decoder<'a>,
    left: usize,
}

pub fn chain(p256: P256, reply: &[u8]) -> Result<Chain<'_>> {
    let mut input = Decoder::new(reply);
    array(&mut input, 2)?;
    let genesis = if input.next()? == 0xf6 {
        input.null()?;
        None
    } else {
        Some(p256.codec().take(Form::Genesis, &mut input)?.encoded())
    };
    let left = input.array(MAX_SUCCESSORS as usize)?;
    if left == 0 {
        end(&input)?;
    }
    Ok(Chain {
        genesis,
        p256,
        input,
        left,
    })
}

impl<'a> Iterator for Chain<'a> {
    type Item = Result<SignedSuccessor<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.left = self.left.checked_sub(1)?;
        let next = SignedSuccessor::take(self.p256, &mut self.input)
            .map_err(Error::from)
            .and_then(|signed| {
                if self.left == 0 {
                    end(&self.input)?;
                }
                Ok(signed)
            });
        if next.is_err() {
            self.left = 0;
        }
        Some(next)
    }
}

/// A record/read drop proof: the signed rotation whose manifest drops the
/// book, the hash of its signed body (the state it adopts) and the book ID.
/// None of it counts until the rotation is found in the durable chain.
pub struct DropProof<'a> {
    pub successor: SignedSuccessor<'a>,
    pub head: Hash,
    pub book: Id,
}

pub fn drop_proof(p256: P256, reply: &[u8]) -> Result<DropProof<'_>> {
    let mut input = Decoder::new(reply);
    array(&mut input, 2)?;
    let successor = SignedSuccessor::take(p256, &mut input)?;
    let book = *input.fixed()?;
    end(&input)?;
    Ok(DropProof {
        successor,
        head: successor.head()?,
        book,
    })
}

/// A record/read reply for one collection and book. A migrated record decodes
/// like any other. Opening it requires the adopted rotation's manifest.
pub enum Read<'a> {
    Absent,
    Record(Envelope<'a>),
    Dropped(DropProof<'a>),
}

impl<'a> Read<'a> {
    /// The one gate every record/read reply passes before anything else
    /// reads it: a record or drop proof for another collection or book is
    /// refused outright, never re-read as if it only cited newer roster
    /// state. An envelope names both in its header; a drop proof names its
    /// book and its rotation's core names the collection. An absent reply
    /// names nothing. Only a drop proof holds P-256 points.
    pub fn decode(p256: P256, reply: &'a [u8], collection: &Hash, book: &Id) -> Result<Self> {
        match reply.first() {
            Some(0xf6) if reply.len() == 1 => Ok(Self::Absent),
            Some(0x82) => {
                let proof = drop_proof(p256, reply)?;
                if proof.successor.collection()? != collection || proof.book != *book {
                    return Err(Error::Refused);
                }
                Ok(Self::Dropped(proof))
            }
            _ => Envelope::decode(reply, collection, book).map(Self::Record),
        }
    }
}

/// A record in the wanted scope. Its writer and contents are not checked yet.
pub struct Envelope<'a> {
    view: View<'a>,
    header: View<'a>,
}

impl<'a> Envelope<'a> {
    fn decode(bytes: &'a [u8], collection: &Hash, book: &Id) -> Result<Self> {
        let view = codec().decode(Form::Envelope, bytes)?;
        let header = view.field(0)?.view(Form::RecordHeader);
        if header.field(2)?.bytes()? != collection || header.field(3)?.bytes()? != book {
            return Err(Error::Refused);
        }
        Ok(Self { view, header })
    }

    pub fn revision(&self) -> Result<u32> {
        u32::try_from(self.header.field(4)?.uint()?).map_err(|_| Error::Invalid)
    }

    pub fn epoch(&self) -> Result<u64> {
        Ok(self.header.field(5)?.uint()?)
    }

    pub fn predecessor(&self) -> Result<Option<Hash>> {
        let predecessor = self.header.field(6)?;
        if predecessor.is_null() {
            return Ok(None);
        }
        fixed(predecessor).map(Some)
    }

    /// SHA-256 of the complete envelope.
    pub fn digest(&self) -> Hash {
        sha256(self.view.encoded())
    }

    /// Who wrote it: a verified writer state, or a rotation's migration.
    pub fn cites(&self) -> Result<Cites<'a>> {
        let binding = self.header.named(Name::Binding)?;
        if Some(binding.tag()?) != Form::OrdinaryBinding.tag() {
            return Ok(Cites::Migration(binding.view(Form::MigrationBinding)));
        }
        let binding = binding.view(Form::OrdinaryBinding);
        Ok(Cites::Writer(Writer {
            version: binding.field(0)?.uint()?,
            head: fixed(binding.field(1)?)?,
        }))
    }

    /// Admit a live record written in `head`'s epoch by the adopted state it
    /// cites. `adopted` finds that state, or says `Ahead` or `Refused`. A
    /// migrated record needs its rotation's manifest, so it is refused here.
    pub fn admit(
        self,
        head: &Checkpoint,
        adopted: impl FnOnce(&Writer) -> Result<Checkpoint>,
    ) -> Result<Admitted<'a>> {
        let epoch = self.current(head)?;
        let Cites::Writer(writer) = self.cites()? else {
            return Err(Error::Refused);
        };
        let state = adopted(&writer)?;
        if state.collection != head.collection
            || state.epoch != epoch
            || state.version != writer.version
            || state.head != writer.head
        {
            return Err(Error::Refused);
        }
        Ok(Admitted {
            envelope: self,
            writer: state,
        })
    }

    /// The parent the manifest-carrying successor must extend.
    pub fn migration_parent(&self) -> Result<Option<Writer>> {
        let Cites::Migration(binding) = self.cites()? else {
            return Ok(None);
        };
        Ok(Some(Writer {
            version: binding.field(0)?.uint()?,
            head: fixed(binding.field(1)?)?,
        }))
    }

    /// Check a migration against the exact successor this device previously
    /// authenticated and adopted. `adopted` supplies only durable table rows.
    pub fn verify_migration(
        &self,
        head: &Checkpoint,
        successor: &SignedSuccessor<'_>,
        adopted: impl FnMut(u64) -> Option<Hash>,
    ) -> Result<MigrationProof> {
        let (manifest, writer) = self.migration_context(head, successor, adopted)?;
        if Some(manifest.tag()?) != Form::RotationManifest.tag() {
            return Err(Error::Refused);
        }
        let book = self.header.field(3)?.bytes()?;
        for row in manifest
            .view(Form::RotationManifest)
            .named(Name::Rows)?
            .items()?
        {
            let row = row?.view(Form::ManifestRow);
            let source = row.named(Name::Source)?.view(Form::InventoryRow);
            if source.named(Name::Id)?.bytes()? == book {
                return self.verify_migration_row(row, writer);
            }
        }
        Err(Error::Refused)
    }

    /// Admit a migrated record using a manifest/proof reply and the exact
    /// rotation independently authenticated and adopted by this device.
    pub fn verify_merkle_migration(
        &self,
        head: &Checkpoint,
        successor: &SignedSuccessor<'_>,
        adopted: impl FnMut(u64) -> Option<Hash>,
        reply: &[u8],
    ) -> Result<MigrationProof> {
        let (manifest, writer) = self.migration_context(head, successor, adopted)?;
        let root = crate::merkle::Root::decode(manifest.encoded())?;
        let book = fixed(self.header.field(3)?)?;
        let row = merkle::proved(root, &book, reply)?.ok_or(Error::Refused)?;
        self.verify_migration_row(codec().decode(Form::ManifestRow, row.encoded())?, writer)
    }

    fn migration_context<'b>(
        &self,
        head: &Checkpoint,
        successor: &SignedSuccessor<'b>,
        mut adopted: impl FnMut(u64) -> Option<Hash>,
    ) -> Result<(Value<'b>, Checkpoint)> {
        let epoch = self.current(head)?;
        let Cites::Migration(binding) = self.cites()? else {
            return Err(Error::Refused);
        };
        let parent = self.migration_parent()?.ok_or(Error::Refused)?;
        let version = binding.field(2)?.uint()?;
        let body = successor.body()?;
        let core = body.field(0)?.view(Form::Core);
        let target = successor.head()?;
        if adopted(parent.version) != Some(parent.head)
            || parent.version.checked_add(1) != Some(version)
            || adopted(version) != Some(target)
            || version > head.version
            || core.field(2)?.bytes()? != head.collection
            || core.field(3)?.bytes()? != parent.head
            || !crate::roster::is_rotation_kind(core.field(4)?.uint()?)
            || core.field(5)?.uint()? != version
            || core.field(6)?.uint()? != epoch
            || binding.field(3)?.bytes()? != sha256(core.encoded())
        {
            return Err(Error::Refused);
        }
        Ok((
            body.field(2)?,
            Checkpoint {
                collection: head.collection,
                version,
                head: target,
                epoch,
            },
        ))
    }

    fn verify_migration_row(&self, row: View<'_>, writer: Checkpoint) -> Result<MigrationProof> {
        let revision = self.revision()?.checked_sub(1).ok_or(Error::Refused)?;
        let from = self.predecessor()?.ok_or(Error::Refused)?;
        let digest = self.digest();
        let source = row.named(Name::Source)?.view(Form::InventoryRow);
        if source.named(Name::Id)?.bytes()? != self.header.field(3)?.bytes()?
            || source.named(Name::Revision)?.uint()? != u64::from(revision)
            || source.named(Name::Digest)?.bytes()? != from
            || row.named(Name::Replacement)?.bytes()? != digest
        {
            return Err(Error::Refused);
        }
        Ok(MigrationProof { writer, digest })
    }

    /// Open only the exact envelope the checked manifest authorized.
    pub fn admit_migration(self, proof: &MigrationProof) -> Result<Admitted<'a>> {
        if self.digest() != proof.digest {
            return Err(Error::Refused);
        }
        Ok(Admitted {
            envelope: self,
            writer: proof.writer,
        })
    }

    /// The epoch, if it is the head's.
    pub(crate) fn current(&self, head: &Checkpoint) -> Result<u64> {
        match self.epoch()? {
            epoch if epoch > head.epoch => Err(Error::Ahead),
            epoch if epoch < head.epoch => Err(Error::Refused),
            epoch => Ok(epoch),
        }
    }

    pub(crate) fn open<'b>(
        &self,
        content_key: &[u8; 32],
        bucket: &'b mut [u8; RECORD_BUCKET],
    ) -> Result<&'b [u8]> {
        let nonce = fixed(self.view.field(1)?)?;
        let tag = fixed(self.view.field(3)?)?;
        // The codec has checked the bucket's size.
        bucket.copy_from_slice(self.view.field(2)?.bytes()?);
        open_record(
            content_key,
            &nonce,
            self.header.encoded(),
            &tag,
            &mut bucket[..],
        )
        .map_err(|_| Error::Crypto)?;
        let length = match codec().unpad_locator(&bucket[..]) {
            Ok(locator) => locator.len(),
            Err(error) => {
                bucket.zeroize();
                return Err(error.into());
            }
        };
        Ok(&bucket[2..][..length])
    }
}

/// The roster state an ordinary record cites.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Writer {
    pub version: u64,
    pub head: Hash,
}

pub enum Cites<'a> {
    Writer(Writer),
    Migration(View<'a>),
}

/// A manifest entry tied to its exact replacement envelope.
pub struct MigrationProof {
    writer: Checkpoint,
    digest: Hash,
}

impl MigrationProof {
    pub fn writer(&self) -> Checkpoint {
        self.writer
    }

    pub fn digest(&self) -> &Hash {
        &self.digest
    }
}

/// A live ordinary record by an adopted writer.
pub struct Admitted<'a> {
    envelope: Envelope<'a>,
    writer: Checkpoint,
}

impl<'a> Admitted<'a> {
    pub fn envelope(&self) -> &Envelope<'a> {
        &self.envelope
    }

    pub fn writer(&self) -> Checkpoint {
        self.writer
    }

    /// Open the locator into the caller's bucket, which is cleared if the
    /// record does not open. The caller clears it after use.
    pub fn open<'b>(
        &self,
        content_key: &[u8; 32],
        bucket: &'b mut [u8; RECORD_BUCKET],
    ) -> Result<&'b [u8]> {
        self.envelope.open(content_key, bucket)
    }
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

impl Position<'_> {
    fn write_header(&self, out: &mut Encoder<'_>) -> core::result::Result<(), crate::Error> {
        if (self.revision == 1) != self.predecessor.is_none() {
            return Err(crate::Error::Schema);
        }
        let state = self.binding.state();
        out.array(9)?;
        out.uint(20)?;
        out.uint(1)?;
        out.uint(1)?;
        out.bytes(&state.collection)?;
        out.bytes(&self.book)?;
        out.uint(self.revision.into())?;
        out.uint(state.epoch)?;
        match &self.predecessor {
            Some(digest) => out.bytes(digest)?,
            None => out.null()?,
        }
        match (self.binding, &self.predecessor) {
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
    }
}

/// Seal a fresh envelope in `out`, which is cleared on any failure. A retry
/// sends the saved bytes, never a new seal. A migration seals the original
/// locator over its source, the predecessor.
pub fn seal_position<'o>(
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    content_key: &[u8; 32],
    position: &Position<'_>,
    out: &'o mut [u8],
) -> Result<&'o [u8]> {
    match seal(entropy, content_key, position, out) {
        Ok(length) => Ok(&out[..length]),
        Err(error) => {
            out.zeroize();
            Err(error)
        }
    }
}

fn seal(
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    content_key: &[u8; 32],
    position: &Position<'_>,
    out: &mut [u8],
) -> Result<usize> {
    const SPACE: Error = Error::Wire(crate::Error::Space);
    let (head, rest) = out.split_first_mut().ok_or(SPACE)?;
    *head = 0x84;
    let length = wire::encode(&codec(), Form::RecordHeader, rest, |out| {
        position.write_header(out)
    })?
    .len();
    let (header, rest) = rest.split_at_mut(length);
    // [.., nonce, bucket, tag] with the locator sealed where it is sent.
    let (nonce, rest) = rest.split_at_mut_checked(13).ok_or(SPACE)?;
    let (bucket, rest) = rest.split_at_mut_checked(3 + RECORD_BUCKET).ok_or(SPACE)?;
    let (bucket_head, bucket) = bucket.split_at_mut(3);
    let tag = rest.get_mut(..17).ok_or(SPACE)?;
    codec().pad_locator(position.locator, bucket)?;
    let sealed = seal_record(entropy, content_key, header, bucket).map_err(|_| Error::Crypto)?;
    Encoder::new(nonce).bytes(&sealed.nonce)?;
    bucket_head.copy_from_slice(&BUCKET_HEAD);
    Encoder::new(tag).bytes(&sealed.tag)?;
    let length = 1 + length + 13 + 3 + RECORD_BUCKET + 17;
    codec().validate(Form::Envelope, &out[..length])?;
    Ok(length)
}

/// Only a successor and a genesis hold points; those take the caller's port.
fn codec() -> Codec<'static> {
    Codec::without_points(&V1Bounds)
}

fn fixed<const N: usize>(value: Value<'_>) -> Result<[u8; N]> {
    value.bytes()?.try_into().map_err(|_| Error::Invalid)
}

fn array(input: &mut Decoder<'_>, count: usize) -> Result<()> {
    if input.array(count)? != count {
        return Err(Error::Wire(crate::Error::Schema));
    }
    Ok(())
}

fn end(input: &Decoder<'_>) -> Result<()> {
    if !input.remaining().is_empty() {
        return Err(Error::Wire(crate::Error::NonCanonical));
    }
    Ok(())
}

/// Immutable file-free enrollment payload. Persist this, the grant and reader
/// keys before sending. Sign its digest with `service_proof`, operation 25,
/// collection SHA-256(genesis), and an all-zero challenge.
pub fn public_setup_payload<'a>(
    grant: &Id,
    genesis: &[u8],
    output: &'a mut [u8],
) -> Result<&'a [u8]> {
    let mut out = Encoder::new(output);
    out.array(2)?;
    out.bytes(grant)?;
    out.raw(genesis)?;
    Ok(out.finish())
}

/// Wrap the immutable payload and service-key possession signature. Retries
/// send these same bytes; confirmation uses signed `setup/reconcile`.
pub fn public_setup_request<'a>(
    payload: &[u8],
    signature: &[u8; 64],
    output: &'a mut [u8],
) -> Result<&'a [u8]> {
    let mut out = Encoder::new(output);
    out.array(2)?;
    out.raw(payload)?;
    out.bytes(signature)?;
    Ok(out.finish())
}
