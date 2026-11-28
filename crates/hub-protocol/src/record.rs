//! SPEC-RECORD-1 book identity, the SPEC-CRYPTO-1 initial keys, and the
//! SPEC-REPLAY verdicts a reader acts on. The verdicts come from
//! `hub::sync`, which judges records and saved uploads against the signed
//! chain.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    crypto::{self, hkdf_sha256, hmac_sha256},
    roster::Checkpoint,
};

pub type Hash = [u8; 32];
pub type Id = [u8; 16];

// Canonical [content derivation info, 1, 1] and [ID derivation info, 1, 1].
const CONTENT_INFO: [u8; 4] = [0x83, 17, 1, 1];
const ID_INFO: [u8; 4] = [0x83, 18, 1, 1];

pub struct InitialKeys {
    pub content: Zeroizing<[u8; 32]>,
    pub id: Zeroizing<[u8; 32]>,
}

/// The first content key and the stable ID key, expanded from the setup root
/// with the genesis hash as salt. The caller disposes of the root.
pub fn initial_keys(setup_root: &[u8; 32], genesis: &Hash) -> Result<InitialKeys, crypto::Error> {
    let mut keys = InitialKeys {
        content: Zeroizing::new([0; 32]),
        id: Zeroizing::new([0; 32]),
    };
    hkdf_sha256(
        Some(genesis),
        setup_root,
        &CONTENT_INFO,
        &mut keys.content[..],
    )?;
    hkdf_sha256(Some(genesis), setup_root, &ID_INFO, &mut keys.id[..])?;
    Ok(keys)
}

/// Streaming SHA-256 of the complete local book file. The raw digest stays
/// on the reader.
#[derive(Default)]
pub struct FileDigest(Sha256);

impl FileDigest {
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub fn finish(self) -> Hash {
        self.0.finalize().into()
    }
}

/// The first 16 bytes of HMAC-SHA256(ID key, [book ID, 1, collection, file
/// digest]). Identical files match under any name; each collection has its
/// own ID scope.
pub fn book_id(id_key: &[u8; 32], collection: &Hash, file: &Hash) -> Id {
    let mut input = [0; 71];
    input[..5].copy_from_slice(&[0x84, 19, 1, 0x58, 0x20]);
    input[5..37].copy_from_slice(collection);
    input[37..39].copy_from_slice(&[0x58, 0x20]);
    input[39..].copy_from_slice(file);
    let mac = hmac_sha256(id_key, &input);
    let mut id = [0; 16];
    id.copy_from_slice(&mac[..16]);
    id
}

/// What this reader last verified for one book: the record's revision and
/// digest, and its writer state or adopting rotation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observed {
    pub revision: u32,
    pub digest: Hash,
    pub binding: Checkpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No record and nothing observed.
    Nothing,
    /// The record already observed.
    Repeat,
    /// A first observation of this book.
    New,
    /// The direct successor of the observed record, possibly after
    /// migrations.
    Successor,
    /// The observed record carried into a later epoch. It needs no new choice.
    Migrated,
    /// A signed drop continues this reader's history, or is the first it
    /// sees of the book: show the loss. A walk that crosses a drop gives
    /// this whatever the live record, so the loss is never skipped.
    Dropped,
    /// A higher revision without continuity. Offer only with explicit review.
    Gap,
    /// Stop: the same revision with another digest, or a next revision over
    /// another base.
    Conflict,
    /// Stop: a lower revision.
    Regression,
    /// Stop: no record after one was observed.
    Absent,
}

impl Verdict {
    /// Whether the record becomes the new observation. A stop keeps the old
    /// one, and a gap waits for the reader's review.
    pub fn observes(self) -> bool {
        matches!(
            self,
            Self::New | Self::Successor | Self::Migrated | Self::Dropped
        )
    }
}

/// What to do with a saved upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settle {
    /// The exact envelope is live, or signed migration evidence names it.
    Confirmed,
    /// A signed drop names the exact envelope: it was accepted, then lost.
    /// The next observation reports the loss.
    ConfirmedLost,
    /// Same epoch and the base still matches: send the saved bytes again.
    RetryExact,
    /// The epoch advanced and the base only migrated, or a first revision
    /// stayed verifiably absent: seal the saved locator again at `revision`
    /// over `predecessor`, without a prompt.
    Reseal {
        revision: u32,
        predecessor: Option<Hash>,
    },
    /// A competing edit or creation, offered as the reader's choice.
    Choice,
    /// A signed drop decided rule 4 and left nothing to choose: the
    /// reader's position stays with no prompt, the upload clears, and local
    /// progress uploads again over the drop.
    Kept,
    /// Evidence is missing: keep the intent.
    Unconfirmed,
}
