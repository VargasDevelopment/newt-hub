//! The verified local activation journal (SPEC-NET-2). One durable record
//! says whether this reader is Off, has an enrollment pending, or is active,
//! and carries the sealed credentials. The in-memory state moves only after
//! a verified commit: a failed save keeps the previous state, and an
//! unconfirmed save blocks further changes until the journal is read again.
//! Missing or corrupt state is Off. Only explicit Sync or setup connects, so
//! the boot gate reads the status alone and loads no key.
//!
//! Every write waits for the radio fence: the radio verifiably stopped and
//! the NVS flash fence clear.

use core::borrow::BorrowMut;
use zeroize::{Zeroize, Zeroizing};

use super::{
    credentials::{CollectionKeys, DeviceCredentials, MAX_PAYLOAD, Trust},
    seal::{self, MAX_RECORD, Purpose},
};
use crate::{
    crypto::{NetworkEntropy, TryCryptoRng},
    record::{Hash, Id},
    roster::Checkpoint,
};

/// The result of one durable write as the storage port verified it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Saved {
    /// Written, synced and read back from durable storage.
    Saved,
    /// Nothing changed: the previous record stands.
    NotSaved,
    /// Written, but durability could not be confirmed.
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JournalLoad {
    /// The record's length in the caller's buffer.
    Loaded(usize),
    Empty,
    Corrupt,
    /// Known outer magic with a verified version this image does not know.
    Newer,
    Failed,
}

/// The journal's durable two-slot record on the card.
pub trait Journal {
    fn load(&mut self, output: &mut [u8]) -> JournalLoad;
    /// Write, sync and verify by durable read-back.
    fn commit(&mut self, bytes: &[u8]) -> Saved;
    /// Save Off in both slots so fallback cannot re-enable sync.
    fn commit_off(&mut self, bytes: &[u8]) -> Saved;
    /// Save Off in both slots for a warned Forget, replacing even a newer-format slot.
    fn commit_forget(&mut self, bytes: &[u8]) -> Saved;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyRead {
    Present,
    Missing,
    Failed,
}

/// Permission to replace or erase the device's sealing key. Activation
/// grants it on its own evidence; other code can only show an empty key.
pub struct KeyChange(());

impl KeyChange {
    /// Pass the key about to change, with the radio fenced: the permit isn't
    /// tied to the key it read.
    pub fn for_empty_key(key: &mut impl SealingKey) -> Result<Self, Refusal> {
        if key.read(&mut Zeroizing::new([0; 32])) == KeyRead::Missing {
            Ok(Self(()))
        } else {
            Err(Refusal::WarnSoleAuthority)
        }
    }
}

/// The dedicated 32-byte NVS sealing key.
pub trait SealingKey {
    fn read(&mut self, key: &mut [u8; 32]) -> KeyRead;
    /// Write and verify a fresh key. Refuse when NVS lacks room; never
    /// reclaim another owner's entries to make it.
    fn create(&mut self, permit: KeyChange, key: &[u8; 32]) -> Saved;
    /// Saved only when the key is verified durably absent.
    fn erase(&mut self, permit: KeyChange) -> Saved;
}

pub trait Radio {
    /// True only when the radio is verifiably stopped and the NVS flash
    /// fence is clear.
    fn fenced(&mut self) -> bool;
}

/// The durable status, readable without the sealing key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Off,
    /// `attempt` is SHA-256 of the pairing transcript; `candidate` is the
    /// approved core hash once the authority's approval arrives.
    Pending {
        attempt: Hash,
        candidate: Option<Hash>,
    },
    /// The first Newt saved its identity and initial keys. Only Set up can
    /// resume it, and Sync cannot use these credentials before activation.
    Bootstrap,
    /// A joiner saved its own identity before redeeming the file. It has
    /// neither accepted a checkpoint nor obtained any collection keys.
    Joining,
    Active {
        enabled: bool,
    },
    /// Known record format with a version or suite this image does not know.
    Newer,
}

impl Status {
    /// Whether an explicit Sync or setup may enter network work at all.
    pub fn may_connect(self) -> bool {
        matches!(self, Self::Pending { .. } | Self::Active { enabled: true })
    }

    fn purpose(self) -> Purpose {
        match self {
            Self::Bootstrap => Purpose::Bootstrap,
            Self::Joining => Purpose::Joining,
            _ => Purpose::Credentials,
        }
    }

    fn holds_collection_keys(self) -> bool {
        matches!(self, Self::Bootstrap | Self::Active { .. })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The radio is on or the NVS fence is held.
    RadioOn,
    /// An earlier save is unconfirmed; read the journal again first.
    Uncertain,
    /// Not valid from the current status.
    Status,
    /// Another pairing attempt or approved core.
    Attempt,
    /// The sealing key could not be read, or is gone.
    Key,
    /// The sealed credentials do not open or decode.
    Sealed,
    /// The record was written by a newer version and must not be used or overwritten.
    Newer,
    /// The sole authority must first see the warning and transfer offer.
    WarnSoleAuthority,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Saved,
    NotSaved,
    Unconfirmed,
    Refused(Refusal),
}

impl From<Refusal> for Outcome {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Restored {
    Loaded,
    Missing,
    Corrupt,
    Newer,
    Unreadable,
}

/// Whether this reader is the collection's sole authority (main Sync reader).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForgetRole {
    Member,
    SoleAuthority {
        warned_and_offered_transfer: bool,
    },
    /// The private setup flow warned that this could strand the collection.
    /// Explicit Forget accepts that choice. Setup cannot use this permission.
    AcknowledgedPrivateForget,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForgetReport {
    pub journal: Saved,
    pub key: Saved,
}

impl ForgetReport {
    /// Sync is durably off and every older sealed copy is unusable here.
    pub fn verified(self) -> bool {
        self.journal == Saved::Saved && self.key == Saved::Saved
    }
}

/// A trust descriptor the reader approved from an independent source.
/// Never construct one from what an untrusted connection presented.
pub struct ApprovedTrust(pub Trust);

const VERSION: u8 = 1;
const OFF: u8 = 0;
const PENDING: u8 = 1;
const ACTIVE: u8 = 2;
const BOOTSTRAP_VERSION: u8 = 2;
const BOOTSTRAP: u8 = 3;
const JOINING: u8 = 4;
pub const BEFORE_JOIN: Checkpoint = Checkpoint {
    collection: [0; 32],
    head: [0; 32],
    version: 0,
    epoch: 0,
};
/// Version, kind, pending fields (65), sealed length (2) and record.
pub const MAX_JOURNAL: usize = 2 + 65 + 2 + MAX_RECORD;

/// Read the status from journal bytes. None for anything malformed;
/// `Status::Newer` for any unknown journal or sealing-header version.
pub fn decode_status(bytes: &[u8]) -> Option<(Status, &[u8])> {
    let [version, rest @ ..] = bytes else {
        return None;
    };
    let (status, rest) = match (*version, rest) {
        (BOOTSTRAP_VERSION, [BOOTSTRAP, rest @ ..]) => (Status::Bootstrap, rest),
        (BOOTSTRAP_VERSION, [JOINING, rest @ ..]) => (Status::Joining, rest),
        (VERSION, [OFF]) => return Some((Status::Off, &[])),
        (VERSION, [PENDING, rest @ ..]) if rest.len() >= 65 => {
            let (fixed, rest) = rest.split_at(65);
            let attempt = fixed[..32].try_into().ok()?;
            let candidate: Hash = fixed[33..].try_into().ok()?;
            let candidate = match fixed[32] {
                0 if candidate == [0; 32] => None,
                1 => Some(candidate),
                _ => return None,
            };
            (Status::Pending { attempt, candidate }, rest)
        }
        (VERSION, [ACTIVE, enabled @ (0 | 1), rest @ ..]) => (
            Status::Active {
                enabled: *enabled == 1,
            },
            rest,
        ),
        (VERSION, _) => return None,
        _ => return Some((Status::Newer, &[])),
    };
    let (length, sealed) = rest.split_first_chunk::<2>()?;
    let length = usize::from(u16::from_be_bytes(*length));
    if length != sealed.len() {
        return None;
    }
    match seal::describe(sealed) {
        Ok((_, purpose)) if length <= MAX_RECORD && purpose == status.purpose() => {
            Some((status, sealed))
        }
        Err(super::Error::Newer) => Some((Status::Newer, &[])),
        _ => None,
    }
}

// Sealed records are the tail of Pending and Active journals. Leave their
// length field for the caller to fill once the ciphertext is available.
fn sealed_offset(status: Status, out: &mut [u8; MAX_JOURNAL]) -> usize {
    out[0] = VERSION;
    match status {
        Status::Off | Status::Newer => unreachable!("no sealed record"),
        Status::Pending { attempt, candidate } => {
            out[1] = PENDING;
            out[2..34].copy_from_slice(&attempt);
            out[34] = u8::from(candidate.is_some());
            out[35..67].copy_from_slice(&candidate.unwrap_or_default());
            69
        }
        Status::Bootstrap => {
            out[..2].copy_from_slice(&[BOOTSTRAP_VERSION, BOOTSTRAP]);
            4
        }
        Status::Joining => {
            out[..2].copy_from_slice(&[BOOTSTRAP_VERSION, JOINING]);
            4
        }
        Status::Active { enabled } => {
            out[1] = ACTIVE;
            out[2] = u8::from(enabled);
            5
        }
    }
}

/// Read the durable status for the boot gate, without the sealing key.
pub fn boot_status(journal: &mut impl Journal) -> Status {
    let mut bytes = [0; MAX_JOURNAL];
    match journal.load(&mut bytes) {
        JournalLoad::Loaded(len) => bytes
            .get(..len)
            .and_then(decode_status)
            .map_or(Status::Off, |(status, _)| status),
        JournalLoad::Newer => Status::Newer,
        _ => Status::Off,
    }
}

/// Why `open_journal` returned no credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unopened {
    Restored(Restored),
    Refused(Refusal),
}

impl From<Refusal> for Unopened {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

/// Open the credentials straight from the journal for an explicit Sync.
/// The record decrypts in place in one buffer, zeroed on return: unlike
/// `Activation::restore` and `open`, no second copy is held, so the boot
/// that connects can afford it.
pub fn open_journal(
    journal: &mut impl Journal,
    key: &mut impl SealingKey,
) -> Result<DeviceCredentials, Unopened> {
    let mut bytes = Zeroizing::new([0; MAX_JOURNAL]);
    let len = match journal.load(&mut bytes[..]) {
        JournalLoad::Loaded(len) => len,
        JournalLoad::Empty => return Err(Unopened::Restored(Restored::Missing)),
        JournalLoad::Corrupt => return Err(Unopened::Restored(Restored::Corrupt)),
        JournalLoad::Newer => return Err(Unopened::Restored(Restored::Newer)),
        JournalLoad::Failed => return Err(Unopened::Restored(Restored::Unreadable)),
    };
    let (status, sealed) = bytes
        .get(..len)
        .and_then(decode_status)
        .ok_or(Unopened::Restored(Restored::Corrupt))?;
    if status == Status::Newer {
        return Err(Unopened::Restored(Restored::Newer));
    }
    if matches!(status, Status::Bootstrap | Status::Joining) {
        return Err(Unopened::Refused(Refusal::Status));
    }
    // The sealed record is the journal's tail.
    let at = len - sealed.len();
    let (collection, plain) = unseal(status, &mut bytes[at..len], key)?;
    decode(status, collection, plain, || {})
}

/// Decrypt `sealed` in place and return its collection and plaintext. Out of
/// line, and apart from `decode`: the cipher is the deepest call here, so no
/// frame above it may hold decoded credentials.
#[inline(never)]
fn unseal<'a>(
    status: Status,
    sealed: &'a mut [u8],
    key: &mut impl SealingKey,
) -> Result<(Hash, &'a [u8]), Refusal> {
    if status == Status::Off {
        return Err(Refusal::Status);
    }
    let collection = seal::collection(sealed).map_err(|_| Refusal::Sealed)?;
    let mut nvs_key = Zeroizing::new([0; 32]);
    if key.read(&mut nvs_key) != KeyRead::Present {
        return Err(Refusal::Key);
    }
    let plain =
        seal::open(&nvs_key, &collection, status.purpose(), sealed).map_err(|_| Refusal::Sealed)?;
    Ok((collection, plain))
}

/// Decode unsealed credentials directly into the caller's return slot so no
/// unwiped copy is left on the stack. Pending credentials carry no keys.
#[inline(never)]
fn decode<E: From<Refusal>>(
    status: Status,
    collection: Hash,
    plain: &[u8],
    on_newer: impl FnOnce(),
) -> Result<DeviceCredentials, E> {
    let active = status.holds_collection_keys();
    DeviceCredentials::decode_checked(plain, active, Some(&collection), |error| {
        if error == super::Error::Newer {
            on_newer();
            Refusal::Newer.into()
        } else {
            Refusal::Sealed.into()
        }
    })
}

/// Saved ciphertext, the pending journal record, and scratch for one
/// plaintext operation at a time. The device can lend existing memory.
pub const ACTIVATION_BYTES: usize = MAX_RECORD + MAX_JOURNAL + MAX_RECORD;

struct Workspace<'a> {
    sealed: &'a mut [u8],
    journal: &'a mut [u8; MAX_JOURNAL],
    plain: &'a mut [u8],
}

fn workspace(bytes: &mut [u8; ACTIVATION_BYTES]) -> Workspace<'_> {
    let (sealed, work) = bytes.split_at_mut(MAX_RECORD);
    let (journal, plain) = work
        .split_first_chunk_mut::<MAX_JOURNAL>()
        .expect("activation workspace");
    Workspace {
        sealed,
        journal,
        plain,
    }
}

struct Plain<'a>(&'a mut [u8]);

impl Drop for Plain<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Copy)]
enum Evidence {
    Known(Status),
    Unknown,
}

pub struct Activation<J, K, S = [u8; ACTIVATION_BYTES]> {
    journal: J,
    key: K,
    evidence: Evidence,
    scratch: S,
    sealed_len: usize,
}

impl<J: Journal, K: SealingKey> Activation<J, K> {
    /// Restore from the durable journal alone. Nothing volatile is consulted.
    pub fn restore(journal: J, key: K) -> (Self, Restored) {
        Self::restore_in(journal, key, [0; ACTIVATION_BYTES])
    }
}

impl<J: Journal, K: SealingKey, S: BorrowMut<[u8; ACTIVATION_BYTES]>> Activation<J, K, S> {
    /// Restore with caller-owned scratch, without returning any record bytes.
    pub fn restore_in(journal: J, key: K, scratch: S) -> (Self, Restored) {
        let mut activation = Self {
            journal,
            key,
            evidence: Evidence::Unknown,
            scratch,
            sealed_len: 0,
        };
        let restored = activation.read_saved();
        (activation, restored)
    }

    #[inline(never)]
    fn read_saved(&mut self) -> Restored {
        let work = workspace(self.scratch.borrow_mut());
        let (status, sealed) = match self.journal.load(work.journal) {
            JournalLoad::Loaded(len) => match work.journal.get(..len).and_then(decode_status) {
                Some(decoded) => decoded,
                None => {
                    self.evidence = Evidence::Known(Status::Off);
                    return Restored::Corrupt;
                }
            },
            JournalLoad::Empty => {
                self.evidence = Evidence::Known(Status::Off);
                return Restored::Missing;
            }
            JournalLoad::Corrupt => {
                self.evidence = Evidence::Known(Status::Off);
                return Restored::Corrupt;
            }
            JournalLoad::Newer => (Status::Newer, &[][..]),
            JournalLoad::Failed => return Restored::Unreadable,
        };
        work.sealed[..sealed.len()].copy_from_slice(sealed);
        self.evidence = Evidence::Known(status);
        self.sealed_len = sealed.len();
        if status == Status::Newer {
            Restored::Newer
        } else {
            Restored::Loaded
        }
    }

    /// Unknown is Off for connection decisions, but conveys no write authority.
    /// Newer is reported distinctly and never connects.
    pub fn status(&self) -> Status {
        match self.evidence {
            Evidence::Known(status) => status,
            Evidence::Unknown => Status::Off,
        }
    }

    fn known(&self) -> Result<Status, Refusal> {
        match self.evidence {
            Evidence::Known(Status::Newer) => Err(Refusal::Newer),
            Evidence::Known(status) => Ok(status),
            Evidence::Unknown => Err(Refusal::Uncertain),
        }
    }

    fn observe(&mut self, outcome: Outcome, intended: Status) {
        match outcome {
            Outcome::Saved => self.evidence = Evidence::Known(intended),
            Outcome::Unconfirmed => self.evidence = Evidence::Unknown,
            Outcome::Refused(Refusal::Newer) => self.evidence = Evidence::Known(Status::Newer),
            _ => {}
        }
    }

    pub fn into_parts(self) -> (J, K) {
        (self.journal, self.key)
    }

    /// Open the sealed credentials. Pending credentials carry no keys.
    #[inline(never)]
    pub fn open(&mut self) -> Result<DeviceCredentials, Refusal> {
        let status = self.known()?;
        if matches!(status, Status::Bootstrap | Status::Joining) {
            return Err(Refusal::Status);
        }
        self.open_status(status)
    }

    pub fn open_bootstrap(&mut self) -> Result<DeviceCredentials, Refusal> {
        let status = self.known()?;
        if status != Status::Bootstrap {
            return Err(Refusal::Status);
        }
        self.open_status(status)
    }

    pub fn open_joining(&mut self) -> Result<DeviceCredentials, Refusal> {
        let status = self.known()?;
        if status != Status::Joining {
            return Err(Refusal::Status);
        }
        self.open_status(status)
    }

    fn open_status(&mut self, status: Status) -> Result<DeviceCredentials, Refusal> {
        let Self {
            key,
            evidence,
            scratch,
            sealed_len,
            ..
        } = self;
        let work = workspace(scratch.borrow_mut());
        open_saved(status, &work.sealed[..*sealed_len], key, work.plain, || {
            *evidence = Evidence::Known(Status::Newer);
        })
    }

    /// Verify the inner AEAD-protected credentials without copying any secret
    /// out of the zeroized plaintext scratch.
    #[inline(never)]
    fn verify_inner(&mut self) -> Result<(), Refusal> {
        let status = self.known()?;
        let Self {
            key,
            evidence,
            scratch,
            sealed_len,
            ..
        } = self;
        let work = workspace(scratch.borrow_mut());
        verify_saved(status, &work.sealed[..*sealed_len], key, work.plain, || {
            *evidence = Evidence::Known(Status::Newer);
        })
    }

    /// Seal a pending enrollment, verify the new key, then save the journal.
    pub fn begin_pending(
        &mut self,
        radio: &mut impl Radio,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        credentials: &DeviceCredentials,
        attempt: Hash,
        role: ForgetRole,
    ) -> Outcome {
        let current = match self.known() {
            Ok(current) => current,
            Err(refusal) => return Outcome::Refused(refusal),
        };
        match current {
            Status::Off => {}
            Status::Pending { attempt: saved, .. } if saved == attempt => {
                if let Some(refusal) = self.gate(radio) {
                    return Outcome::Refused(refusal);
                }
                return match self.verify_inner() {
                    Ok(()) => Outcome::Saved,
                    Err(refusal) => Outcome::Refused(refusal),
                };
            }
            Status::Pending { .. } => return Outcome::Refused(Refusal::Attempt),
            Status::Bootstrap | Status::Joining | Status::Active { .. } => {
                return Outcome::Refused(Refusal::Status);
            }
            Status::Newer => return Outcome::Refused(Refusal::Newer),
        }
        if credentials.keys.is_some() {
            return Outcome::Refused(Refusal::Status);
        }
        if let Some(refusal) = self.gate(radio) {
            return Outcome::Refused(refusal);
        }
        let permit = match self.key_change(role) {
            Ok(permit) => permit,
            Err(refusal) => return Outcome::Refused(refusal),
        };
        let status = Status::Pending {
            attempt,
            candidate: None,
        };
        self.seal_and_commit(status, |key, _, output, plain| {
            seal_pending(
                key,
                permit,
                entropy,
                credentials,
                Purpose::Credentials,
                output,
                plain,
            )
        })
    }

    /// Save the initial keys in the bootstrap domain before giving the Hub
    /// a chance to own the collection. Do not replace an existing attempt.
    pub fn begin_bootstrap(
        &mut self,
        radio: &mut impl Radio,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        credentials: &DeviceCredentials,
    ) -> Outcome {
        self.stage_setup(radio, entropy, credentials, Status::Bootstrap)
    }

    /// Preserve the candidate's service key and grant before using a join
    /// file. A lost join-redemption reply can then be reconciled.
    pub fn begin_joining(
        &mut self,
        radio: &mut impl Radio,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        credentials: &DeviceCredentials,
    ) -> Outcome {
        self.stage_setup(radio, entropy, credentials, Status::Joining)
    }

    fn stage_setup(
        &mut self,
        radio: &mut impl Radio,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        credentials: &DeviceCredentials,
        status: Status,
    ) -> Outcome {
        match self.known() {
            Ok(Status::Off) => {}
            Ok(_) => return Refusal::Status.into(),
            Err(refusal) => return refusal.into(),
        }
        let at = credentials.checkpoint;
        let valid = match status {
            Status::Bootstrap => {
                credentials.keys.is_some()
                    && at.version == 0
                    && at.epoch == 0
                    && at.collection == at.head
            }
            Status::Joining => credentials.keys.is_none() && at == BEFORE_JOIN,
            _ => false,
        };
        if !valid {
            return Refusal::Attempt.into();
        }
        if let Some(refusal) = self.gate(radio) {
            return refusal.into();
        }
        let permit = match KeyChange::for_empty_key(&mut self.key) {
            Ok(permit) => permit,
            Err(refusal) => return refusal.into(),
        };
        self.seal_and_commit(status, |key, _, output, plain| {
            seal_pending(
                key,
                permit,
                entropy,
                credentials,
                status.purpose(),
                output,
                plain,
            )
        })
    }

    /// A fresh file can replace an unused or expired relay grant after the
    /// caller has tried signed reconciliation at the same pinned Hub.
    pub fn refresh_joining(
        &mut self,
        radio: &mut impl Radio,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        previous: &Id,
        replacement: Id,
    ) -> Outcome {
        match self.known() {
            Ok(Status::Joining) => {}
            Ok(_) => return Refusal::Status.into(),
            Err(refusal) => return refusal.into(),
        }
        self.replace_join_grant(radio, entropy, Status::Joining, previous, replacement)
    }

    /// Restart a compared enrollment with a new file after signed
    /// reconciliation refused the old grant. The caller must first rule out
    /// a committed enrollment and check the new file's exact endpoint.
    pub fn restart_pending(
        &mut self,
        radio: &mut impl Radio,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        attempt: &Hash,
        previous: &Id,
        replacement: Id,
    ) -> Outcome {
        match self.known() {
            Ok(status @ Status::Pending { attempt: saved, .. }) if &saved == attempt => {
                self.replace_join_grant(radio, entropy, status, previous, replacement)
            }
            Ok(Status::Pending { .. }) => Refusal::Attempt.into(),
            Ok(_) => Refusal::Status.into(),
            Err(refusal) => refusal.into(),
        }
    }

    fn replace_join_grant(
        &mut self,
        radio: &mut impl Radio,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        old: Status,
        previous: &Id,
        replacement: Id,
    ) -> Outcome {
        if let Some(refusal) = self.gate(radio) {
            return refusal.into();
        }
        if replacement == [0; 16] || &replacement == previous {
            return Refusal::Attempt.into();
        }
        self.seal_and_commit(Status::Joining, |key, sealed, output, plain| {
            reseal(
                (old, Purpose::Joining),
                key,
                sealed,
                entropy,
                output,
                plain,
                |credentials| {
                    if credentials.grant != *previous {
                        return Err(Refusal::Attempt);
                    }
                    credentials.grant = replacement;
                    credentials.checkpoint = BEFORE_JOIN;
                    Ok(())
                },
            )
        })
    }

    /// Called after local Same and the peer's confirmation, before sending
    /// the proof that permits membership. The caller saves the transcript
    /// whose hash this records and verifies it against the pinned Hub reply.
    pub fn pin_joining(
        &mut self,
        radio: &mut impl Radio,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        grant: &Id,
        checkpoint: Checkpoint,
        attempt: Hash,
    ) -> Outcome {
        match self.known() {
            Ok(Status::Joining) => {}
            Ok(_) => return Refusal::Status.into(),
            Err(refusal) => return refusal.into(),
        }
        if let Some(refusal) = self.gate(radio) {
            return refusal.into();
        }
        if checkpoint.collection == [0; 32] || checkpoint.head == [0; 32] || attempt == [0; 32] {
            return Refusal::Attempt.into();
        }
        self.seal_and_commit(
            Status::Pending {
                attempt,
                candidate: None,
            },
            |key, sealed, output, plain| {
                reseal(
                    (Status::Joining, Purpose::Credentials),
                    key,
                    sealed,
                    entropy,
                    output,
                    plain,
                    |credentials| {
                        if credentials.grant != *grant || credentials.checkpoint != BEFORE_JOIN {
                            return Err(Refusal::Attempt);
                        }
                        credentials.checkpoint = checkpoint;
                        Ok(())
                    },
                )
            },
        )
    }

    /// Use the collection from a pinned Hub reply for this saved grant.
    /// Reseal in the active domain so changing a journal flag cannot activate
    /// the earlier bootstrap ciphertext.
    pub fn activate_bootstrap(
        &mut self,
        radio: &mut impl Radio,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        grant: &Id,
        confirmed: &Hash,
    ) -> Outcome {
        match self.known() {
            Ok(Status::Bootstrap) => {}
            Ok(_) => return Refusal::Status.into(),
            Err(refusal) => return refusal.into(),
        }
        if let Some(refusal) = self.gate(radio) {
            return refusal.into();
        }
        self.seal_and_commit(
            Status::Active { enabled: true },
            |key, sealed, output, plain| {
                reseal(
                    (Status::Bootstrap, Purpose::Credentials),
                    key,
                    sealed,
                    entropy,
                    output,
                    plain,
                    |credentials| {
                        if credentials.grant != *grant
                            || credentials.checkpoint.collection != *confirmed
                        {
                            return Err(Refusal::Attempt);
                        }
                        Ok(())
                    },
                )
            },
        )
    }

    /// Record the authority's approved core for the same attempt.
    pub fn record_candidate(
        &mut self,
        radio: &mut impl Radio,
        attempt: Hash,
        core: Hash,
    ) -> Outcome {
        let current = match self.known() {
            Ok(current) => current,
            Err(refusal) => return Outcome::Refused(refusal),
        };
        let Status::Pending {
            attempt: saved,
            candidate,
        } = current
        else {
            return Outcome::Refused(Refusal::Status);
        };
        if saved != attempt || candidate.is_some_and(|known| known != core) {
            return Outcome::Refused(Refusal::Attempt);
        }
        if let Some(refusal) = self.gate(radio) {
            return Outcome::Refused(refusal);
        }
        if let Err(refusal) = self.verify_inner() {
            return Outcome::Refused(refusal);
        }
        if candidate == Some(core) {
            Outcome::Saved
        } else {
            self.recommit(Status::Pending {
                attempt,
                candidate: Some(core),
            })
        }
    }

    /// Activate the exact pending attempt after the signed outcome verified
    /// and its wrap opened: `checkpoint` is the newly pinned head and `core`
    /// the committed core hash.
    pub fn activate(
        &mut self,
        radio: &mut impl Radio,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        attempt: Hash,
        core: Hash,
        checkpoint: Checkpoint,
        keys: CollectionKeys,
    ) -> Outcome {
        let current = match self.known() {
            Ok(current) => current,
            Err(refusal) => return Outcome::Refused(refusal),
        };
        let Status::Pending {
            attempt: saved,
            candidate,
        } = current
        else {
            return Outcome::Refused(Refusal::Status);
        };
        if saved != attempt || candidate.is_some_and(|known| known != core) {
            return Outcome::Refused(Refusal::Attempt);
        }
        if let Some(refusal) = self.gate(radio) {
            return Outcome::Refused(refusal);
        }
        let old = current;
        self.seal_and_commit(
            Status::Active { enabled: true },
            |key, sealed, output, plain| {
                reseal(
                    (old, Purpose::Credentials),
                    key,
                    sealed,
                    entropy,
                    output,
                    plain,
                    |credentials| {
                        if checkpoint.collection != credentials.checkpoint.collection {
                            return Err(Refusal::Attempt);
                        }
                        credentials.keys = Some(keys);
                        credentials.checkpoint = checkpoint;
                        Ok(())
                    },
                )
            },
        )
    }

    /// Turn sync on or off and keep the credentials.
    pub fn set_enabled(&mut self, radio: &mut impl Radio, enabled: bool) -> Outcome {
        let current = match self.known() {
            Ok(current) => current,
            Err(refusal) => return Outcome::Refused(refusal),
        };
        if !matches!(current, Status::Active { .. }) {
            return Outcome::Refused(Refusal::Status);
        }
        if let Some(refusal) = self.gate(radio) {
            return Outcome::Refused(refusal);
        }
        if let Err(refusal) = self.verify_inner() {
            if enabled || refusal == Refusal::Newer {
                return Outcome::Refused(refusal);
            }
        }
        match current {
            Status::Active { enabled: true } if enabled => Outcome::Saved,
            Status::Active { .. } => self.recommit(Status::Active { enabled }),
            _ => Outcome::Refused(Refusal::Status),
        }
    }

    /// Reseal an active identity with keys verified against a durable
    /// rotation. A torn save retains the previous sealed credentials.
    pub fn adopt_epoch(
        &mut self,
        radio: &mut impl Radio,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        keys: super::pairing::EpochKeys,
    ) -> Outcome {
        let status = match self.known() {
            Ok(status @ Status::Active { .. }) => status,
            Ok(_) => return Refusal::Status.into(),
            Err(refusal) => return refusal.into(),
        };
        if let Some(refusal) = self.gate(radio) {
            return refusal.into();
        }
        self.seal_and_commit(status, |key, sealed, output, plain| {
            reseal(
                (status, Purpose::Credentials),
                key,
                sealed,
                entropy,
                output,
                plain,
                |credentials| {
                    keys.apply(credentials)
                        .then_some(())
                        .ok_or(Refusal::Attempt)
                },
            )
        })
    }

    /// Replace the endpoint trust with an approved descriptor.
    pub fn replace_trust(
        &mut self,
        radio: &mut impl Radio,
        entropy: &mut NetworkEntropy<impl TryCryptoRng>,
        approved: ApprovedTrust,
    ) -> Outcome {
        let current = match self.known() {
            Ok(current) => current,
            Err(refusal) => return Outcome::Refused(refusal),
        };
        let Status::Active { .. } = current else {
            return Outcome::Refused(Refusal::Status);
        };
        if let Some(refusal) = self.gate(radio) {
            return Outcome::Refused(refusal);
        }
        let old = current;
        self.seal_and_commit(old, |key, sealed, output, plain| {
            reseal(
                (old, Purpose::Credentials),
                key,
                sealed,
                entropy,
                output,
                plain,
                |credentials| {
                    credentials.trust = approved.0;
                    Ok(())
                },
            )
        })
    }

    /// Durably turn sync off, drop the credentials and erase the sealing
    /// key with verification. Both steps run even if one fails, and each
    /// reports separately. Forget revokes nothing on the Hub.
    pub fn forget(
        &mut self,
        radio: &mut impl Radio,
        role: ForgetRole,
    ) -> Result<ForgetReport, Refusal> {
        if !radio.fenced() {
            return Err(Refusal::RadioOn);
        }
        let (permit, journal) = match role {
            ForgetRole::AcknowledgedPrivateForget
            | ForgetRole::SoleAuthority {
                warned_and_offered_transfer: true,
            } => (KeyChange(()), self.journal.commit_forget(&[VERSION, OFF])),
            _ => (
                self.key_change(role)?,
                self.journal.commit_off(&[VERSION, OFF]),
            ),
        };
        let key = self.key.erase(permit);
        let report = ForgetReport { journal, key };
        if report.verified() {
            self.clear_saved();
            self.evidence = Evidence::Known(Status::Off);
        } else if journal != Saved::NotSaved || key != Saved::NotSaved {
            if journal == Saved::Saved || key == Saved::Saved {
                self.clear_saved();
            }
            self.evidence = Evidence::Unknown;
        }
        Ok(report)
    }

    fn key_change(&mut self, role: ForgetRole) -> Result<KeyChange, Refusal> {
        match (role, self.evidence) {
            (
                ForgetRole::SoleAuthority {
                    warned_and_offered_transfer: true,
                },
                _,
            ) => return Ok(KeyChange(())),
            (
                ForgetRole::Member,
                Evidence::Known(Status::Joining | Status::Pending { .. } | Status::Active { .. }),
            ) if self.record_opens() => return Ok(KeyChange(())),
            _ if matches!(self.evidence, Evidence::Known(Status::Newer)) => {}
            (ForgetRole::Member, Evidence::Known(_)) => {
                return KeyChange::for_empty_key(&mut self.key);
            }
            _ => {}
        }
        Err(Refusal::WarnSoleAuthority)
    }

    // Verify in place inside the wiped scratch without constructing credentials on the stack.
    #[inline(never)]
    fn record_opens(&mut self) -> bool {
        self.verify_inner().is_ok()
    }

    fn gate(&mut self, radio: &mut impl Radio) -> Option<Refusal> {
        if !radio.fenced() {
            Some(Refusal::RadioOn)
        } else {
            None
        }
    }

    /// Rewrite the same sealed credentials under a new status.
    fn recommit(&mut self, status: Status) -> Outcome {
        let work = workspace(self.scratch.borrow_mut());
        let at = sealed_offset(status, work.journal);
        let len = self.sealed_len;
        work.journal[at..at + len].copy_from_slice(&work.sealed[..len]);
        let outcome = write_status(
            &mut self.journal,
            work.journal,
            at,
            len,
            status == (Status::Active { enabled: false }),
        );
        self.observe(outcome, status);
        outcome
    }

    #[inline(never)]
    fn seal_and_commit(
        &mut self,
        status: Status,
        seal: impl FnOnce(&mut K, &[u8], &mut [u8], &mut [u8]) -> Result<usize, Outcome>,
    ) -> Outcome {
        let work = workspace(self.scratch.borrow_mut());
        let at = sealed_offset(status, work.journal);
        let len = match seal(
            &mut self.key,
            &work.sealed[..self.sealed_len],
            &mut work.journal[at..],
            work.plain,
        ) {
            Ok(len) => len,
            Err(outcome) => {
                self.observe(outcome, status);
                return outcome;
            }
        };
        let mut outcome = write_status(
            &mut self.journal,
            work.journal,
            at,
            len,
            status == (Status::Active { enabled: false }),
        );
        // Starting setup or enrollment can change the key before the card
        // write. A card refusal cannot confirm the whole attempt left no change.
        if matches!(
            status,
            Status::Pending { .. } | Status::Bootstrap | Status::Joining
        ) && outcome == Outcome::NotSaved
        {
            outcome = Outcome::Unconfirmed;
        }
        if outcome == Outcome::Saved {
            work.sealed[..len].copy_from_slice(&work.journal[at..at + len]);
            work.sealed[len..].fill(0);
            self.sealed_len = len;
        }
        self.observe(outcome, status);
        outcome
    }

    fn clear_saved(&mut self) {
        workspace(self.scratch.borrow_mut()).sealed.fill(0);
        self.sealed_len = 0;
    }
}

fn write_status(
    journal: &mut impl Journal,
    bytes: &mut [u8; MAX_JOURNAL],
    at: usize,
    len: usize,
    off: bool,
) -> Outcome {
    bytes[at - 2..at].copy_from_slice(&(len as u16).to_be_bytes());
    let bytes = &bytes[..at + len];
    let saved = if off {
        journal.commit_off(bytes)
    } else {
        journal.commit(bytes)
    };
    match saved {
        Saved::Saved => Outcome::Saved,
        Saved::NotSaved => Outcome::NotSaved,
        Saved::Unconfirmed => Outcome::Unconfirmed,
    }
}

#[inline(never)]
fn verify_saved(
    status: Status,
    sealed: &[u8],
    key: &mut impl SealingKey,
    scratch: &mut [u8],
    on_newer: impl FnOnce(),
) -> Result<(), Refusal> {
    let record = Plain(scratch);
    let bytes = &mut record.0[..sealed.len()];
    bytes.copy_from_slice(sealed);
    let (collection, plain) = unseal(status, bytes, key)?;
    let active = status.holds_collection_keys();
    match DeviceCredentials::verify_checked(plain, active, &collection) {
        Ok(()) => Ok(()),
        Err(super::Error::Newer) => {
            on_newer();
            Err(Refusal::Newer)
        }
        Err(_) => Err(Refusal::Sealed),
    }
}

#[inline(never)]
fn open_saved<E: From<Refusal>>(
    status: Status,
    sealed: &[u8],
    key: &mut impl SealingKey,
    scratch: &mut [u8],
    on_newer: impl FnOnce(),
) -> Result<DeviceCredentials, E> {
    let record = Plain(scratch);
    let bytes = &mut record.0[..sealed.len()];
    bytes.copy_from_slice(sealed);
    let (collection, plain) = unseal(status, bytes, key)?;
    decode(status, collection, plain, on_newer)
}

#[inline(never)]
fn reseal(
    (status, purpose): (Status, Purpose),
    sealing_key: &mut impl SealingKey,
    sealed: &[u8],
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    output: &mut [u8],
    scratch: &mut [u8],
    edit: impl FnOnce(&mut DeviceCredentials) -> Result<(), Refusal>,
) -> Result<usize, Outcome> {
    // Borrow the decoded value in its return slot. Moving it out of the
    // Result can leave a second, unwiped credentials copy on the stack.
    let mut opened = open_saved::<Outcome>(status, sealed, sealing_key, scratch, || {});
    let credentials = match &mut opened {
        Ok(credentials) => credentials,
        Err(outcome) => return Err(*outcome),
    };
    edit(credentials)?;
    let mut key = Zeroizing::new([0; 32]);
    if sealing_key.read(&mut key) != KeyRead::Present {
        return Err(Outcome::Refused(Refusal::Key));
    }
    seal_credentials(entropy, &key, credentials, purpose, output, scratch)
}

#[inline(never)]
fn seal_pending(
    sealing_key: &mut impl SealingKey,
    permit: KeyChange,
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    credentials: &DeviceCredentials,
    purpose: Purpose,
    output: &mut [u8],
    scratch: &mut [u8],
) -> Result<usize, Outcome> {
    let Ok(key) = entropy.key() else {
        return Err(Outcome::Refused(Refusal::Key));
    };
    let len = seal_credentials(entropy, &key, credentials, purpose, output, scratch)?;
    match sealing_key.create(permit, &key) {
        Saved::Saved => Ok(len),
        Saved::NotSaved => Err(Outcome::NotSaved),
        Saved::Unconfirmed => Err(Outcome::Unconfirmed),
    }
}

// Wipe and release the plaintext scratch before starting the card transaction.
#[inline(never)]
fn seal_credentials(
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    key: &[u8; 32],
    credentials: &DeviceCredentials,
    purpose: Purpose,
    output: &mut [u8],
    scratch: &mut [u8],
) -> Result<usize, Outcome> {
    let plain = Plain(scratch);
    credentials
        .encode(&mut plain.0[..MAX_PAYLOAD])
        .and_then(|plain| {
            seal::seal(
                entropy,
                key,
                &credentials.checkpoint.collection,
                purpose,
                plain,
                output,
            )
        })
        .map(|sealed| sealed.len())
        .map_err(|_| Outcome::Refused(Refusal::Sealed))
}
