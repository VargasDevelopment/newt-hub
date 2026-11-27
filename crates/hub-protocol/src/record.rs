//! SPEC-RECORD-1 book identity, the SPEC-CRYPTO-1 initial keys, the
//! SPEC-REPLAY-1 judgment of a verified record against what this reader has
//! already observed for the book, and the SPEC-REPLAY-3 rules for a saved
//! upload. Network and storage live in `hub::sync`.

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

/// Where signed migration edges lead from an observed record: the last
/// revision and digest reached, how many edges were followed, and whether the
/// last edge was a signed drop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Walk {
    pub revision: u32,
    pub digest: Hash,
    pub edges: usize,
    pub dropped: bool,
}

impl Walk {
    pub fn from(revision: u32, digest: Hash) -> Self {
        Self {
            revision,
            digest,
            edges: 0,
            dropped: false,
        }
    }
}

/// A verified live record in the current epoch, or the signed drop that
/// stands for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Live {
    pub revision: u32,
    pub digest: Hash,
    pub predecessor: Option<Hash>,
    pub dropped: bool,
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
    /// this too, even under a later record, so the loss is never skipped.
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

/// Judge `live` against the observation, after following its signed
/// migration edges to `walk`; `None` when nothing was observed. Compare on
/// revision and digest only; the caller has already verified the record in
/// the current epoch.
pub fn judge(walk: Option<&Walk>, live: Option<&Live>) -> Verdict {
    let crossed = walk.is_some_and(|walk| walk.dropped);
    match continuity(walk, live) {
        Verdict::New | Verdict::Successor | Verdict::Migrated
            if live.is_some_and(|live| live.dropped) =>
        {
            Verdict::Dropped
        }
        Verdict::Absent | Verdict::Successor | Verdict::Migrated if crossed => Verdict::Dropped,
        verdict => verdict,
    }
}

fn continuity(walk: Option<&Walk>, live: Option<&Live>) -> Verdict {
    let (walk, live) = match (walk, live) {
        (None, None) => return Verdict::Nothing,
        (None, Some(_)) => return Verdict::New,
        (Some(_), None) => return Verdict::Absent,
        (Some(walk), Some(live)) => (walk, live),
    };
    if live.digest == walk.digest {
        return if walk.edges == 0 {
            Verdict::Repeat
        } else {
            Verdict::Migrated
        };
    }
    if live.revision == walk.revision {
        Verdict::Conflict
    } else if live.revision < walk.revision {
        Verdict::Regression
    } else if walk.revision.checked_add(1) != Some(live.revision) {
        Verdict::Gap
    } else if live.predecessor == Some(walk.digest) {
        Verdict::Successor
    } else {
        Verdict::Conflict
    }
}

/// A saved upload as SPEC-REPLAY-3 sees it: the exact envelope's revision,
/// digest and key_epoch, and its base digest, None for a first revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upload {
    pub revision: u32,
    pub digest: Hash,
    pub base: Option<Hash>,
    pub epoch: u64,
}

/// What to do with a saved upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settle {
    /// The exact envelope is live, or signed migration evidence names it.
    Confirmed,
    /// Same epoch and the base still matches: send the saved bytes again.
    RetryExact,
    /// The epoch advanced and the base only migrated, or a first revision
    /// stayed verifiably absent: seal the saved locator again at `revision`
    /// over `predecessor`, without a prompt.
    Reseal {
        revision: u32,
        predecessor: Option<Hash>,
    },
    /// A competing edit, creation or signed drop: the reader chooses.
    Choice,
    /// Evidence is missing: keep the intent.
    Unconfirmed,
}

/// Evidence for one saved upload, gathered from the verified chain.
pub struct Evidence<'a> {
    /// The verified head's key_epoch.
    pub epoch: u64,
    /// The live record in that epoch. None only for absence that
    /// `hub::sync` has verified against the adopted manifests.
    pub live: Option<&'a Live>,
    /// Signed migration edges followed from the upload itself.
    pub saved: &'a Walk,
    /// Edges followed from the base; None for a first revision.
    pub base: Option<&'a Walk>,
    /// This reader's durable observation, carried along its signed
    /// migration edges; None if it has observed nothing.
    pub observed: Option<&'a Walk>,
}

/// SPEC-REPLAY-3 rules 1 to 4. A Hub reply alone never reaches here: the
/// caller passes only verified records and signed manifest edges.
pub fn settle(upload: &Upload, evidence: &Evidence<'_>) -> Settle {
    let live = evidence.live;
    if live.is_some_and(|live| live.digest == upload.digest) || evidence.saved.edges > 0 {
        return Settle::Confirmed;
    }
    if evidence.epoch < upload.epoch {
        return Settle::Unconfirmed;
    }
    // A record that stops automatic action against the observation, or
    // its absence, authorizes no write.
    if let Some(seen) = evidence.observed
        && matches!(
            judge(Some(seen), live),
            Verdict::Conflict | Verdict::Regression | Verdict::Absent
        )
    {
        return Settle::Unconfirmed;
    }
    if evidence.epoch == upload.epoch {
        return match (upload.base, live) {
            (None, None) => Settle::RetryExact,
            (Some(base), Some(live)) if live.digest == base => Settle::RetryExact,
            (_, Some(_)) => Settle::Choice,
            (Some(_), None) => Settle::Unconfirmed,
        };
    }
    // The epoch advanced: never retry the old-epoch bytes.
    match (evidence.base, live) {
        (Some(base), _) if base.dropped => Settle::Choice,
        (Some(base), Some(live)) if base.edges > 0 && live.digest == base.digest => {
            match base.revision.checked_add(1) {
                Some(revision) => Settle::Reseal {
                    revision,
                    predecessor: Some(live.digest),
                },
                None => Settle::Choice,
            }
        }
        (Some(_), None) => Settle::Unconfirmed,
        // An observation with no live record already stopped above.
        (None, None) => Settle::Reseal {
            revision: 1,
            predecessor: None,
        },
        _ => Settle::Choice,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: [Hash; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];

    fn live(revision: u32, digest: Hash, predecessor: Option<Hash>) -> Live {
        Live {
            revision,
            digest,
            predecessor,
            dropped: false,
        }
    }

    // TEST-S6-01. Repeat, successor, regression, equal revision with another
    // digest, a next revision over another base, absence and a gap, each
    // against the same observation.
    #[test]
    fn a_record_is_judged_by_revision_and_digest_continuity() {
        let at = Walk::from(3, D[0]);
        let judged = |live: Option<Live>| judge(Some(&at), live.as_ref());
        assert_eq!(judged(Some(live(3, D[0], None))), Verdict::Repeat);
        assert_eq!(judged(Some(live(4, D[1], Some(D[0])))), Verdict::Successor);
        assert_eq!(judged(Some(live(3, D[1], Some(D[2])))), Verdict::Conflict);
        assert_eq!(judged(Some(live(2, D[1], None))), Verdict::Regression);
        assert_eq!(judged(None), Verdict::Absent);
        // A next revision over another base is conflicting ancestry; only a
        // skipped revision is a gap.
        assert_eq!(judged(Some(live(4, D[1], Some(D[2])))), Verdict::Conflict);
        assert_eq!(judged(Some(live(5, D[1], Some(D[0])))), Verdict::Gap);
        assert_eq!(judge(None, Some(&live(5, D[1], None))), Verdict::New);
        assert_eq!(judge(None, None), Verdict::Nothing);
    }

    // Signed migration edges move the comparison point, so the migrated copy
    // needs no new choice and an edit on top of it is a successor.
    #[test]
    fn migration_edges_carry_the_observation_forward() {
        let migrated = Walk {
            revision: 5,
            digest: D[2],
            edges: 2,
            dropped: false,
        };
        let judged = |walk: &Walk, live: Option<Live>| judge(Some(walk), live.as_ref());
        assert_eq!(
            judged(&migrated, Some(live(5, D[2], Some(D[1])))),
            Verdict::Migrated
        );
        assert_eq!(
            judged(&migrated, Some(live(6, D[3], Some(D[2])))),
            Verdict::Successor
        );
        assert_eq!(
            judged(&migrated, Some(live(4, D[1], Some(D[0])))),
            Verdict::Regression
        );
        // A walk that crosses a signed drop shows the loss, whether the
        // live record is the drop, nothing, or a re-upload over it. From
        // the observed drop itself, the re-upload is a successor.
        let dropped = Walk {
            dropped: true,
            ..migrated
        };
        let drop = Live {
            dropped: true,
            ..live(5, D[2], Some(D[1]))
        };
        let reupload = live(6, D[3], Some(D[2]));
        assert_eq!(judged(&dropped, Some(drop)), Verdict::Dropped);
        assert_eq!(judge(None, Some(&drop)), Verdict::Dropped);
        assert_eq!(judged(&dropped, None), Verdict::Dropped);
        assert_eq!(judged(&dropped, Some(reupload)), Verdict::Dropped);
        assert_eq!(
            judged(&Walk::from(5, D[2]), Some(reupload)),
            Verdict::Successor
        );
        assert_eq!(
            judged(&dropped, Some(live(4, D[1], Some(D[0])))),
            Verdict::Regression
        );
        // Without the edges the same records are a gap.
        let unwalked = Walk::from(3, D[0]);
        assert_eq!(
            judged(&unwalked, Some(live(5, D[2], Some(D[1])))),
            Verdict::Gap
        );
    }

    fn upload(revision: u32, digest: Hash, base: Option<Hash>) -> Upload {
        Upload {
            revision,
            digest,
            base,
            epoch: 1,
        }
    }

    fn evidence<'a>(epoch: u64, live: Option<&'a Live>, saved: &'a Walk) -> Evidence<'a> {
        Evidence {
            epoch,
            live,
            saved,
            base: None,
            observed: None,
        }
    }

    // TEST-S6-02. Rules 1 and 2: the exact envelope live, or a signed
    // migration naming it, confirms the upload, even under a later edit. In
    // the same epoch only a matching base allows the exact bytes again; a
    // competing edit is the reader's choice, not a retry.
    #[test]
    fn a_saved_upload_confirms_from_verified_evidence_or_retries_exactly() {
        let saved = upload(4, D[1], Some(D[0]));
        let unwalked = Walk::from(4, D[1]);
        let mine = live(4, D[1], Some(D[0]));
        let base = live(3, D[0], None);
        let other = live(4, D[2], Some(D[0]));
        let check =
            |live: Option<&Live>, walk: &Walk, epoch| settle(&saved, &evidence(epoch, live, walk));
        assert_eq!(check(Some(&mine), &unwalked, 1), Settle::Confirmed);
        assert_eq!(check(Some(&base), &unwalked, 1), Settle::RetryExact);
        assert_eq!(check(Some(&other), &unwalked, 1), Settle::Choice);
        assert_eq!(check(None, &unwalked, 1), Settle::Unconfirmed);
        let migrated = Walk {
            revision: 5,
            digest: D[3],
            edges: 1,
            dropped: false,
        };
        let edit = live(6, D[2], Some(D[3]));
        assert_eq!(check(Some(&edit), &migrated, 2), Settle::Confirmed);
        // Without the signed edge the same later edit is a competing record.
        assert_eq!(check(Some(&edit), &unwalked, 2), Settle::Choice);
        let first = upload(1, D[1], None);
        assert_eq!(
            settle(&first, &evidence(1, None, &Walk::from(1, D[1]))),
            Settle::RetryExact
        );
    }

    // SPEC-REPLAY-1 before SPEC-REPLAY-3: settle decides against the durable
    // observation, so a Hub that rolls back what this reader saw gets no
    // write, even the exact bytes.
    #[test]
    fn a_rollback_of_the_observation_authorizes_no_write() {
        let first = upload(1, D[1], None);
        let creation = Walk::from(1, D[2]);
        let saved = Walk::from(1, D[1]);
        let check = |live: Option<&Live>| {
            settle(
                &first,
                &Evidence {
                    observed: Some(&creation),
                    ..evidence(1, live, &saved)
                },
            )
        };
        assert_eq!(check(None), Settle::Unconfirmed);
        assert_eq!(check(Some(&live(1, D[3], None))), Settle::Unconfirmed);
        assert_eq!(check(Some(&live(1, D[2], None))), Settle::Choice);
        // The exact envelope live still confirms.
        assert_eq!(check(Some(&live(1, D[1], None))), Settle::Confirmed);
        // Negative control: with nothing observed, absence retries.
        assert_eq!(
            settle(&first, &evidence(1, None, &saved)),
            Settle::RetryExact
        );
    }

    // TEST-S6-02. Rules 3 and 4 after a verified epoch advance: a base that
    // only migrated reseals at the next revision over the migrated copy. An
    // edit or a signed drop of the base is the reader's choice, missing
    // evidence keeps the intent, and the old bytes are never retried.
    #[test]
    fn an_epoch_advance_reseals_only_over_a_migrated_base() {
        let saved = upload(4, D[1], Some(D[0]));
        let unwalked = Walk::from(4, D[1]);
        let migrated = Walk {
            revision: 4,
            digest: D[2],
            edges: 1,
            dropped: false,
        };
        let check = |base: &Walk, live: Option<&Live>| {
            settle(
                &saved,
                &Evidence {
                    base: Some(base),
                    ..evidence(2, live, &unwalked)
                },
            )
        };
        let copy = live(4, D[2], Some(D[0]));
        assert_eq!(
            check(&migrated, Some(&copy)),
            Settle::Reseal {
                revision: 5,
                predecessor: Some(D[2]),
            }
        );
        // The base itself in the old epoch, an edit over the copy, a drop,
        // and no live record.
        assert_eq!(check(&Walk::from(3, D[0]), Some(&copy)), Settle::Choice);
        let edit = live(5, D[3], Some(D[2]));
        assert_eq!(check(&migrated, Some(&edit)), Settle::Choice);
        let dropped = Walk {
            dropped: true,
            ..migrated
        };
        assert_eq!(check(&dropped, None), Settle::Choice);
        assert_eq!(check(&migrated, None), Settle::Unconfirmed);
        // A head older than the upload's epoch proves nothing.
        assert_eq!(
            settle(&saved, &evidence(0, Some(&copy), &unwalked)),
            Settle::Unconfirmed
        );
    }

    // TEST-S6-04. A first revision reseals across an epoch advance only on
    // verified absence with no observation. Manifest rows reach settle as
    // a drop or as withheld evidence, never as absence.
    #[test]
    fn a_first_revision_reseals_only_on_verified_absence() {
        let first = upload(1, D[1], None);
        let unwalked = Walk::from(1, D[1]);
        let check = |live: Option<&Live>, observed: Option<&Walk>| {
            settle(
                &first,
                &Evidence {
                    observed,
                    ..evidence(2, live, &unwalked)
                },
            )
        };
        assert_eq!(
            check(None, None),
            Settle::Reseal {
                revision: 1,
                predecessor: None,
            }
        );
        let creation = live(1, D[2], None);
        assert_eq!(check(Some(&creation), None), Settle::Choice);
        let drop = Live {
            dropped: true,
            ..live(2, D[3], Some(D[2]))
        };
        assert_eq!(check(Some(&drop), None), Settle::Choice);
        // An observed creation that is now absent is a rollback, not absence.
        let seen = Walk::from(1, D[2]);
        assert_eq!(check(None, Some(&seen)), Settle::Unconfirmed);
        let accepted = Walk {
            revision: 2,
            digest: D[3],
            edges: 1,
            dropped: false,
        };
        assert_eq!(
            settle(&first, &evidence(2, None, &accepted)),
            Settle::Confirmed
        );
    }
}
