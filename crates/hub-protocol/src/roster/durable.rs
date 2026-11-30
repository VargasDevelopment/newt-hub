//! Host persistence for a single enrolled collection on a local filesystem.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    string::String,
    vec::Vec,
};

use super::{Checkpoint, Error, Hash, P256, VerifiedRoster, fixed};
use crate::{
    crypto::sha256,
    wire::{Form, MAX_DEVICES, MAX_SUCCESSORS},
};

const MAGIC: &[u8] = b"NHR2";
const MAX_OBJECT: usize = 64 * 1024;
// One wrap per signed-body commitment.
const MAX_WRAPS: usize = MAX_DEVICES + 1;
const MAX_SNAPSHOT: usize = (MAX_OBJECT + 4) * (MAX_SUCCESSORS as usize + 3 + MAX_WRAPS) + 65;
const STATE: &str = "roster.state";
const NEXT: &str = "roster.next";

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    Protocol(Error),
    Corrupt,
    AlreadyExists,
    Uncertain,
    Frozen,
}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Error> for StoreError {
    fn from(error: Error) -> Self {
        Self::Protocol(error)
    }
}

type Result<T> = core::result::Result<T, StoreError>;

/// A signed child and the wraps it issues, in recipient order. They are
/// saved, published and retried together as one roster/commit request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub successor: Vec<u8>,
    pub wraps: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observation {
    Adopted,
    Known,
    Pending,
    Frozen,
}

/// Owns an exclusive writer lock on the dedicated collection directory.
/// A failed save disables this handle until the caller reopens and reconciles it.
pub struct DurableRoster {
    directory: PathBuf,
    _lock: File,
    snapshot: Snapshot,
    uncertain: bool,
}

struct Snapshot {
    genesis: Vec<u8>,
    chain: Vec<Vec<u8>>,
    pending: Option<Package>,
    fork: Option<Vec<u8>>,
}

impl DurableRoster {
    pub fn initialize(directory: &Path, collection: &Hash, genesis: &[u8]) -> Result<Self> {
        Self::install(directory, collection, genesis, &[])
    }

    /// Verify a chain from genesis and save it in one durable write, so a
    /// power cut leaves either no roster or the whole chain.
    pub fn install(
        directory: &Path,
        collection: &Hash,
        genesis: &[u8],
        successors: &[&[u8]],
    ) -> Result<Self> {
        let oversized = |item: &[u8]| item.len() > MAX_OBJECT;
        if successors.len() > MAX_SUCCESSORS as usize
            || oversized(genesis)
            || successors.iter().any(|signed| oversized(signed))
        {
            return Err(Error::Wire(crate::Error::Bound).into());
        }
        let lock = lock(directory)?;
        if directory.join(STATE).try_exists()? {
            return Err(StoreError::AlreadyExists);
        }
        let snapshot = Snapshot {
            genesis: genesis.into(),
            chain: successors.iter().map(|signed| signed.to_vec()).collect(),
            pending: None,
            fork: None,
        };
        snapshot.validate(collection)?;
        let mut store = Self {
            directory: directory.into(),
            _lock: lock,
            snapshot,
            uncertain: false,
        };
        store.persist()?;
        Ok(store)
    }

    pub fn open(directory: &Path, collection: &Hash) -> Result<Self> {
        let lock = lock(directory)?;
        // A predecessor may have renamed its snapshot and failed the directory sync.
        File::open(directory)?.sync_all()?;
        let path = directory.join(STATE);
        let mut bytes = Vec::new();
        File::open(path)?
            .take((MAX_SNAPSHOT + 1) as u64)
            .read_to_end(&mut bytes)?;
        let snapshot = Snapshot::decode(&bytes)?;
        snapshot.validate(collection)?;
        Ok(Self {
            directory: directory.into(),
            _lock: lock,
            snapshot,
            uncertain: false,
        })
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn verified(&self) -> Result<VerifiedRoster> {
        self.active()?;
        Ok(self.snapshot.head()?)
    }

    /// Sign only after checking that the parent is resolved, then save the exact
    /// signed child and its wraps before making them available through retry().
    pub fn stage(&mut self, sign: impl FnOnce(Checkpoint) -> Result<Package>) -> Result<()> {
        self.active()?;
        if self.snapshot.pending.is_some() {
            return Err(StoreError::Uncertain);
        }
        let head = self.snapshot.head()?;
        let package = sign(head.checkpoint())?;
        package.verify(&head)?;
        self.snapshot.pending = Some(package);
        self.persist()
    }

    /// The staged package to publish, until its successor is observed.
    pub fn retry(&self) -> Result<Option<&Package>> {
        self.active()?;
        Ok(self.snapshot.pending.as_ref())
    }

    /// The verified state at `head` if it is the durable head or one of its
    /// ancestors.
    pub fn find(&self, head: &Hash) -> Result<Option<VerifiedRoster>> {
        self.active()?;
        Ok(self.snapshot.find(head)?)
    }

    /// The durable signed successor at `version`, if the chain reaches it.
    pub fn successor(&self, version: u64) -> Result<Option<&[u8]>> {
        self.active()?;
        let index = version
            .checked_sub(1)
            .and_then(|index| usize::try_from(index).ok());
        Ok(index
            .and_then(|index| self.snapshot.chain.get(index))
            .map(Vec::as_slice))
    }

    /// One book's saved sync journal, read up to `limit` bytes.
    pub(crate) fn journal(&self, book: &[u8; 16], limit: usize) -> Result<Option<Vec<u8>>> {
        self.active()?;
        let file = match File::open(self.directory.join(journal_name(book))) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(StoreError::Corrupt);
        }
        Ok(Some(bytes))
    }

    /// Replace one book's sync journal under this handle's lock. As with
    /// the snapshot, a failure after the rename leaves the installed bytes
    /// unknown, so the handle stays disabled until a reopen syncs the
    /// directory: nothing is sent from an unconfirmed journal.
    pub(crate) fn save_journal(&mut self, book: &[u8; 16], bytes: &[u8]) -> Result<()> {
        self.active()?;
        self.uncertain = true;
        let name = journal_name(book);
        replace(&self.directory, &name, &(name.clone() + ".next"), bytes)?;
        self.uncertain = false;
        Ok(())
    }

    pub fn status(&self, head: &Hash) -> Result<Observation> {
        if self.frozen()? {
            return Ok(Observation::Frozen);
        }
        Ok(if self.snapshot.find(head)?.is_some() {
            Observation::Known
        } else {
            Observation::Pending
        })
    }

    /// Observe a successor retrieved from the Hub. Unknown ancestry or invalid
    /// bytes leave the head pending. Only two valid children prove a fork.
    pub fn observe(&mut self, signed: &[u8]) -> Result<Observation> {
        if self.frozen()? {
            return Ok(Observation::Frozen);
        }
        let outcome = self.snapshot.verify_observation(signed)?;
        match outcome {
            Observation::Adopted => {
                self.snapshot.chain.push(signed.into());
                self.snapshot.pending = None;
                self.persist()?;
            }
            Observation::Frozen => {
                self.snapshot.fork = Some(signed.into());
                self.persist()?;
            }
            Observation::Known | Observation::Pending => {}
        }
        Ok(outcome)
    }

    fn frozen(&self) -> Result<bool> {
        if self.uncertain {
            return Err(StoreError::Uncertain);
        }
        Ok(self.snapshot.fork.is_some())
    }

    fn active(&self) -> Result<()> {
        if self.frozen()? {
            return Err(StoreError::Frozen);
        }
        Ok(())
    }

    fn persist(&mut self) -> Result<()> {
        self.uncertain = true;
        let bytes = self.snapshot.encode()?;
        replace(&self.directory, STATE, NEXT, &bytes)?;
        self.uncertain = false;
        Ok(())
    }
}

fn journal_name(book: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut name = String::from("book-");
    for byte in book {
        name.push(char::from(HEX[usize::from(byte >> 4)]));
        name.push(char::from(HEX[usize::from(byte & 15)]));
    }
    name
}

/// Replace `name` with `bytes` through `next`: write and sync, rename, sync
/// the directory, then read the installed file back.
pub(crate) fn replace(directory: &Path, name: &str, next: &str, bytes: &[u8]) -> Result<()> {
    let next = directory.join(next);
    let path = directory.join(name);
    let mut file = File::create(&next)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(next, &path)?;
    sync_directory(directory)?;
    let mut installed = Vec::new();
    File::open(path)?
        .take((bytes.len() + 1) as u64)
        .read_to_end(&mut installed)?;
    if bytes != installed {
        return Err(StoreError::Corrupt);
    }
    Ok(())
}

fn sync_directory(directory: &Path) -> Result<()> {
    #[cfg(feature = "test-faults")]
    if faults::DIRECTORY_SYNC.replace(false) {
        return Err(io::Error::other("injected directory sync failure").into());
    }
    File::open(directory)?.sync_all()?;
    Ok(())
}

/// Failure injection for this crate's host tests only, not API. Only
/// `--all-features` test builds enable `test-faults`; the device and server
/// crates never do.
#[cfg(feature = "test-faults")]
#[doc(hidden)]
pub mod faults {
    use core::cell::Cell;

    std::thread_local! {
        pub(super) static DIRECTORY_SYNC: Cell<bool> = const { Cell::new(false) };
    }

    /// Fail this thread's next directory sync, after its rename.
    pub fn fail_next_directory_sync() {
        DIRECTORY_SYNC.set(true);
    }
}

impl Snapshot {
    fn anchor(&self) -> super::Result<VerifiedRoster> {
        VerifiedRoster::genesis(P256::HOST, &sha256(&self.genesis), &self.genesis)
    }

    fn head(&self) -> super::Result<VerifiedRoster> {
        self.chain
            .iter()
            .try_fold(self.anchor()?, |head, signed| head.advance(signed))
    }

    fn find(&self, wanted: &Hash) -> super::Result<Option<VerifiedRoster>> {
        let mut head = self.anchor()?;
        for signed in &self.chain {
            if &head.checkpoint().head == wanted {
                return Ok(Some(head));
            }
            head = head.advance(signed)?;
        }
        Ok((&head.checkpoint().head == wanted).then_some(head))
    }

    fn verify_observation(&self, signed: &[u8]) -> Result<Observation> {
        let Ok(parent) = parent_hash(signed) else {
            return Ok(Observation::Pending);
        };
        let Some(parent) = self.find(&parent)? else {
            return Ok(Observation::Pending);
        };
        let Ok(candidate) = parent.advance(signed) else {
            return Ok(Observation::Pending);
        };
        let checkpoint = candidate.checkpoint();
        if let Some(existing) = self.chain.get(parent.checkpoint().version as usize) {
            let existing = parent.advance(existing)?;
            return Ok(if checkpoint == existing.checkpoint() {
                Observation::Known
            } else {
                Observation::Frozen
            });
        }
        if let Some(saved) = &self.pending {
            let expected = parent.advance(&saved.successor)?;
            if checkpoint != expected.checkpoint() {
                return Ok(Observation::Frozen);
            }
            if signed != saved.successor {
                return Ok(Observation::Pending);
            }
        }
        Ok(Observation::Adopted)
    }

    fn validate(&self, collection: &Hash) -> Result<()> {
        VerifiedRoster::genesis(P256::HOST, collection, &self.genesis)?;
        let head = self.head()?;
        if let Some(package) = &self.pending {
            package.verify(&head)?;
        }
        if let Some(fork) = &self.fork
            && self.verify_observation(fork)? != Observation::Frozen
        {
            return Err(StoreError::Corrupt);
        }
        Ok(())
    }

    /// MAGIC, chain count, then length-prefixed genesis, chain, pending
    /// successor and fork (empty when absent), the pending wrap count and its
    /// wraps, and a SHA-256 of everything before it.
    fn encode(&self) -> Result<Vec<u8>> {
        let (pending, wraps) = match &self.pending {
            Some(package) => (package.successor.as_slice(), package.wraps.as_slice()),
            None => (&[][..], &[][..]),
        };
        let count = |len: usize| u8::try_from(len).map_err(|_| StoreError::Corrupt);
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(count(self.chain.len())?);
        let items = core::iter::once(self.genesis.as_slice())
            .chain(self.chain.iter().map(Vec::as_slice))
            .chain([pending, self.fork.as_deref().unwrap_or_default()]);
        for item in items {
            push_object(&mut out, item)?;
        }
        out.push(count(wraps.len())?);
        for wrap in wraps {
            push_object(&mut out, wrap)?;
        }
        let digest = sha256(&out);
        out.extend_from_slice(&digest);
        Ok(out)
    }

    fn decode(encoded: &[u8]) -> Result<Self> {
        if encoded.len() < 32 || encoded.len() > MAX_SNAPSHOT {
            return Err(StoreError::Corrupt);
        }
        let (body, digest) = encoded.split_at(encoded.len() - 32);
        let (&count, mut items) = body
            .strip_prefix(MAGIC)
            .and_then(|body| body.split_first())
            .ok_or(StoreError::Corrupt)?;
        if sha256(body) != digest || u64::from(count) > MAX_SUCCESSORS {
            return Err(StoreError::Corrupt);
        }
        let genesis = object(&mut items)?.into();
        let mut chain = Vec::with_capacity(count.into());
        for _ in 0..count {
            chain.push(object(&mut items)?.into());
        }
        let pending = object(&mut items)?;
        let fork = object(&mut items)?;
        let (&wrap_count, mut items) = items.split_first().ok_or(StoreError::Corrupt)?;
        if usize::from(wrap_count) > MAX_WRAPS || (pending.is_empty() && wrap_count != 0) {
            return Err(StoreError::Corrupt);
        }
        let wraps = (0..wrap_count)
            .map(|_| Ok(object(&mut items)?.into()))
            .collect::<Result<_>>()?;
        if !items.is_empty() {
            return Err(StoreError::Corrupt);
        }
        Ok(Self {
            genesis,
            chain,
            pending: (!pending.is_empty()).then(|| Package {
                successor: pending.into(),
                wraps,
            }),
            fork: (!fork.is_empty()).then(|| fork.into()),
        })
    }
}

impl Package {
    /// The successor must extend `head` and carry exactly the wraps it issues.
    fn verify(&self, head: &VerifiedRoster) -> super::Result<()> {
        head.advance(&self.successor)?
            .verify_issued(self.wraps.iter().map(Vec::as_slice))
    }
}

fn push_object(out: &mut Vec<u8>, item: &[u8]) -> Result<()> {
    if item.len() > MAX_OBJECT {
        return Err(StoreError::Corrupt);
    }
    out.extend_from_slice(&(item.len() as u32).to_be_bytes());
    out.extend_from_slice(item);
    Ok(())
}

fn object<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (length, rest) = input.split_first_chunk().ok_or(StoreError::Corrupt)?;
    let length = u32::from_be_bytes(*length) as usize;
    if length > MAX_OBJECT {
        return Err(StoreError::Corrupt);
    }
    let (object, rest) = rest.split_at_checked(length).ok_or(StoreError::Corrupt)?;
    *input = rest;
    Ok(object)
}

fn parent_hash(signed: &[u8]) -> super::Result<Hash> {
    let signed = P256::HOST.codec().decode(Form::SignedSuccessor, signed)?;
    let body = signed.field(0)?.view(Form::SignedBody);
    let core = body.field(0)?.view(Form::Core);
    fixed(core.field(3)?).copied()
}

/// The collection directory's exclusive lock, held while its files change.
pub(crate) fn lock(directory: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join("roster.lock"))?;
    file.try_lock().map_err(io::Error::from)?;
    Ok(file)
}
