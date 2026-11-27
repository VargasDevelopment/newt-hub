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

/// Where a book's signed history leads from a record, edge by edge: the
/// last revision and digest reached, and how many edges were followed
/// unbroken from the record itself. The walk ends at the first signed drop
/// or conflicting entry. An entry past the position is a gap: the walk goes
/// on from it, but continuity is lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Walk {
    pub revision: u32,
    pub digest: Hash,
    pub edges: usize,
    /// The last edge was a signed drop.
    pub dropped: bool,
    /// An entry skipped revisions this walk never saw.
    pub gap: bool,
    /// An entry at or below the position named another record.
    pub conflict: bool,
}

impl Walk {
    pub fn from(revision: u32, digest: Hash) -> Self {
        Self {
            revision,
            digest,
            edges: 0,
            dropped: false,
            gap: false,
            conflict: false,
        }
    }

    /// Edges lead unbroken from the record to a live replacement.
    pub fn migrated(&self) -> bool {
        self.edges > 0 && !(self.dropped || self.gap || self.conflict)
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

/// Judge `live` against the observation, after walking its signed history
/// to `walk`; `None` when nothing was observed. The first conflicting entry
/// or drop on that path decides before the live record. Compare on
/// revision and digest only; the caller has already verified the record in
/// the current epoch.
pub fn judge(walk: Option<&Walk>, live: Option<&Live>) -> Verdict {
    match walk {
        Some(walk) if walk.conflict => return Verdict::Conflict,
        Some(walk) if walk.dropped => return Verdict::Dropped,
        Some(walk) if walk.gap && live.is_some() => return Verdict::Gap,
        _ => {}
    }
    match continuity(walk, live) {
        Verdict::New | Verdict::Successor | Verdict::Migrated
            if live.is_some_and(|live| live.dropped) =>
        {
            Verdict::Dropped
        }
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
    /// A competing edit, creation or signed drop: the reader chooses.
    Choice,
    /// Evidence is missing: keep the intent.
    Unconfirmed,
}

/// The current record, as `hub::sync` checks it against the signed chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Current {
    /// A verified live record, or the standing signed drop.
    Record(Live),
    /// Absence the adopted manifests do not contradict.
    Absent,
    /// Absence where the adopted manifests prove a live replacement.
    Withheld,
    /// The Hub's chain does not end at this reader's pinned head, or the
    /// head is older than the upload.
    Behind,
}

/// Evidence for one saved upload, gathered from the verified chain.
pub struct Evidence<'a> {
    /// The verified head's key_epoch.
    pub epoch: u64,
    pub current: Current,
    /// The signed history walked from the upload itself.
    pub saved: &'a Walk,
    /// The signed history walked from the base; None for a first revision.
    pub base: Option<&'a Walk>,
    /// The signed history walked from this reader's durable observation;
    /// None if it has observed nothing.
    pub observed: Option<&'a Walk>,
}

/// The settle table's rows, part one: what the journal holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Journaled {
    NoIntent,
    First,
    OverBase,
}

impl Journaled {
    pub fn of(upload: &Upload) -> Self {
        if upload.base.is_some() {
            Self::OverBase
        } else {
            Self::First
        }
    }
}

/// The settle table's rows, part two: the durable observation against the
/// current record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    Nothing,
    Consistent,
    /// SPEC-REPLAY-1 stops automatic action: conflict, regression or
    /// absence after observation.
    Contradicted,
}

/// The settle table's columns: what the evidence proves about the upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// The exact envelope is live.
    Ours,
    /// Signed edges carry the exact envelope to a replacement.
    Migrated,
    /// Signed edges end in a drop of the exact envelope.
    OursDropped,
    /// The live record is the base, in the upload's epoch.
    Base,
    /// The epoch advanced and the live record is the base carried only by
    /// signed replacement edges.
    MigratedBase {
        revision: u32,
        digest: Hash,
    },
    /// A signed drop of a record other than the upload.
    OtherDropped,
    /// Another live record.
    Competing,
    Withheld,
    /// Verified absence in the upload's epoch.
    Absent,
    /// Verified absence after the epoch advanced.
    AbsentRotated,
    Behind,
}

pub fn seen(evidence: &Evidence<'_>) -> Seen {
    let Some(walk) = evidence.observed else {
        return Seen::Nothing;
    };
    let live = match &evidence.current {
        Current::Record(live) => Some(live),
        Current::Absent => None,
        // No record to judge; those columns never act.
        Current::Withheld | Current::Behind => return Seen::Consistent,
    };
    match judge(Some(walk), live) {
        Verdict::Conflict | Verdict::Regression | Verdict::Absent => Seen::Contradicted,
        _ => Seen::Consistent,
    }
}

/// SPEC-REPLAY-3 rule 1 comes first: our digest, live or proven by a signed
/// edge, decides before any Hub absence or withholding.
pub fn found(upload: &Upload, evidence: &Evidence<'_>) -> Found {
    if let Current::Record(live) = evidence.current
        && live.digest == upload.digest
    {
        return Found::Ours;
    }
    // Only an unbroken edge from our digest names it.
    if evidence.saved.dropped && !evidence.saved.gap {
        return Found::OursDropped;
    }
    if evidence.saved.edges > 0 {
        return Found::Migrated;
    }
    let rotated = match evidence.epoch.cmp(&upload.epoch) {
        core::cmp::Ordering::Less => return Found::Behind,
        core::cmp::Ordering::Equal => false,
        core::cmp::Ordering::Greater => true,
    };
    let live = match evidence.current {
        Current::Record(live) => live,
        Current::Absent if rotated => return Found::AbsentRotated,
        Current::Absent => return Found::Absent,
        Current::Withheld => return Found::Withheld,
        Current::Behind => return Found::Behind,
    };
    match evidence.base {
        Some(_) if !rotated && upload.base == Some(live.digest) => Found::Base,
        Some(base) if rotated && base.migrated() && base.digest == live.digest => {
            Found::MigratedBase {
                revision: base.revision,
                digest: base.digest,
            }
        }
        _ if live.dropped => Found::OtherDropped,
        _ => Found::Competing,
    }
}

/// SPEC-REPLAY-3 rules 1 to 4 as one table: a row per journal state and
/// observation, a column per `Found`. Every cell is spelled out so a new
/// column must be decided in every row. A Hub reply alone never reaches
/// here. None is the no-intent row: nothing to settle.
pub fn decide(journaled: Journaled, seen: Seen, found: Found) -> Option<Settle> {
    use Found::*;
    use Settle::*;
    Some(match (journaled, seen) {
        (Journaled::NoIntent, _) => return None,
        // A stop authorizes no write and no prompt; only rule 1 settles.
        (_, Seen::Contradicted) => match found {
            Ours | Migrated => Confirmed,
            OursDropped => ConfirmedLost,
            Base
            | MigratedBase { .. }
            | OtherDropped
            | Competing
            | Withheld
            | Absent
            | AbsentRotated
            | Behind => Unconfirmed,
        },
        (Journaled::First, Seen::Nothing) => match found {
            Ours | Migrated => Confirmed,
            OursDropped => ConfirmedLost,
            Absent => RetryExact,
            AbsentRotated => Reseal {
                revision: 1,
                predecessor: None,
            },
            OtherDropped | Competing => Choice,
            // A first revision has no base.
            Base | MigratedBase { .. } | Withheld | Behind => Unconfirmed,
        },
        // The reader saw a record, so a first revision is never sent
        // automatically.
        (Journaled::First, Seen::Consistent) => match found {
            Ours | Migrated => Confirmed,
            OursDropped => ConfirmedLost,
            OtherDropped | Competing => Choice,
            Base | MigratedBase { .. } | Withheld | Absent | AbsentRotated | Behind => Unconfirmed,
        },
        (Journaled::OverBase, Seen::Nothing | Seen::Consistent) => match found {
            Ours | Migrated => Confirmed,
            OursDropped => ConfirmedLost,
            Base => RetryExact,
            MigratedBase { revision, digest } => match revision.checked_add(1) {
                Some(revision) => Reseal {
                    revision,
                    predecessor: Some(digest),
                },
                None => Choice,
            },
            OtherDropped | Competing => Choice,
            Withheld | Absent | AbsentRotated | Behind => Unconfirmed,
        },
    })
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
            gap: false,
            conflict: false,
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
            Verdict::Dropped
        );
        // A conflicting entry on the path stops before anything after it,
        // and a gap gives no continuity even to a matching record.
        let conflict = Walk {
            conflict: true,
            ..migrated
        };
        assert_eq!(
            judged(&conflict, Some(live(6, D[3], Some(D[2])))),
            Verdict::Conflict
        );
        assert_eq!(judged(&conflict, None), Verdict::Conflict);
        let gap = Walk {
            gap: true,
            ..migrated
        };
        assert_eq!(judged(&gap, Some(live(5, D[2], Some(D[1])))), Verdict::Gap);
        assert_eq!(judged(&gap, None), Verdict::Absent);
        // Without the edges the same records are a gap.
        let unwalked = Walk::from(3, D[0]);
        assert_eq!(
            judged(&unwalked, Some(live(5, D[2], Some(D[1])))),
            Verdict::Gap
        );
    }

    // The settle table, one entry per cell. Columns, in order: Ours,
    // Migrated, OursDropped, Base, MigratedBase, OtherDropped, Competing,
    // Withheld, Absent, AbsentRotated, Behind. C confirm, L confirm then
    // report the loss, R retry exact, S reseal, H reader choice, U
    // unconfirmed, - nothing to settle.
    #[test]
    fn every_settle_cell_is_decided() {
        const COLUMNS: [Found; 11] = [
            Found::Ours,
            Found::Migrated,
            Found::OursDropped,
            Found::Base,
            Found::MigratedBase {
                revision: 4,
                digest: D[2],
            },
            Found::OtherDropped,
            Found::Competing,
            Found::Withheld,
            Found::Absent,
            Found::AbsentRotated,
            Found::Behind,
        ];
        let table = [
            (Journaled::NoIntent, Seen::Nothing, "-----------"),
            (Journaled::NoIntent, Seen::Consistent, "-----------"),
            (Journaled::NoIntent, Seen::Contradicted, "-----------"),
            (Journaled::First, Seen::Nothing, "CCLUUHHURSU"),
            (Journaled::First, Seen::Consistent, "CCLUUHHUUUU"),
            (Journaled::First, Seen::Contradicted, "CCLUUUUUUUU"),
            (Journaled::OverBase, Seen::Nothing, "CCLRSHHUUUU"),
            (Journaled::OverBase, Seen::Consistent, "CCLRSHHUUUU"),
            (Journaled::OverBase, Seen::Contradicted, "CCLUUUUUUUU"),
        ];
        for (journaled, seen, row) in table {
            for (found, code) in COLUMNS.into_iter().zip(row.chars()) {
                let expected = match code {
                    '-' => None,
                    'C' => Some(Settle::Confirmed),
                    'L' => Some(Settle::ConfirmedLost),
                    'R' => Some(Settle::RetryExact),
                    'S' if journaled == Journaled::First => Some(Settle::Reseal {
                        revision: 1,
                        predecessor: None,
                    }),
                    'S' => Some(Settle::Reseal {
                        revision: 5,
                        predecessor: Some(D[2]),
                    }),
                    'H' => Some(Settle::Choice),
                    _ => Some(Settle::Unconfirmed),
                };
                assert_eq!(
                    decide(journaled, seen, found),
                    expected,
                    "{journaled:?} {seen:?} {found:?}"
                );
            }
        }
        let last = Found::MigratedBase {
            revision: u32::MAX,
            digest: D[2],
        };
        assert_eq!(
            decide(Journaled::OverBase, Seen::Nothing, last),
            Some(Settle::Choice)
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

    fn evidence<'a>(epoch: u64, current: Current, saved: &'a Walk) -> Evidence<'a> {
        Evidence {
            epoch,
            current,
            saved,
            base: None,
            observed: None,
        }
    }

    fn drop(revision: u32, digest: Hash, predecessor: Hash) -> Live {
        Live {
            dropped: true,
            ..live(revision, digest, Some(predecessor))
        }
    }

    // TEST-S6-02. Rule 1 first: the exact envelope live, a signed edge from
    // it, or a signed drop of it decides before any absence, withholding or
    // a Hub behind the reader.
    #[test]
    fn our_digest_is_found_before_anything_else() {
        let saved = upload(4, D[1], Some(D[0]));
        let unwalked = Walk::from(4, D[1]);
        let migrated = Walk {
            revision: 5,
            digest: D[3],
            edges: 1,
            dropped: false,
            gap: false,
            conflict: false,
        };
        let lost = Walk {
            dropped: true,
            ..migrated
        };
        let check = |current, walk: &Walk| found(&saved, &evidence(2, current, walk));
        let mine = live(4, D[1], Some(D[0]));
        assert_eq!(check(Current::Record(mine), &unwalked), Found::Ours);
        for current in [Current::Withheld, Current::Absent, Current::Behind] {
            assert_eq!(check(current, &migrated), Found::Migrated);
            assert_eq!(check(current, &lost), Found::OursDropped);
        }
        let edit = live(6, D[2], Some(D[3]));
        assert_eq!(check(Current::Record(edit), &migrated), Found::Migrated);
        // A drop reached only across a gap is not ours.
        let elsewhere = Walk {
            edges: 0,
            gap: true,
            ..lost
        };
        assert_eq!(check(Current::Absent, &elsewhere), Found::AbsentRotated);
        // Without the edge the same edit competes, and withholding is
        // only withholding.
        assert_eq!(check(Current::Record(edit), &unwalked), Found::Competing);
        assert_eq!(check(Current::Withheld, &unwalked), Found::Withheld);
        // A head older than the upload proves nothing.
        assert_eq!(
            found(&saved, &evidence(0, Current::Record(edit), &unwalked)),
            Found::Behind
        );
    }

    // TEST-S6-02. The base in the upload's epoch, or after a rotation the
    // base carried only by replacement edges. Anything else after a
    // rotation, even the unmigrated base, competes or is a drop.
    #[test]
    fn the_base_is_found_by_epoch_and_edges() {
        let saved = upload(4, D[1], Some(D[0]));
        let unwalked = Walk::from(4, D[1]);
        let check = |epoch, base: &Walk, current| {
            found(
                &saved,
                &Evidence {
                    base: Some(base),
                    ..evidence(epoch, current, &unwalked)
                },
            )
        };
        let at = Walk::from(3, D[0]);
        assert_eq!(
            check(1, &at, Current::Record(live(3, D[0], None))),
            Found::Base
        );
        let migrated = Walk {
            revision: 4,
            digest: D[2],
            edges: 1,
            dropped: false,
            gap: false,
            conflict: false,
        };
        let copy = live(4, D[2], Some(D[0]));
        assert_eq!(
            check(2, &migrated, Current::Record(copy)),
            Found::MigratedBase {
                revision: 4,
                digest: D[2],
            }
        );
        let standing = drop(3, D[0], D[3]);
        assert_eq!(
            check(2, &at, Current::Record(standing)),
            Found::OtherDropped
        );
        let dropped = Walk {
            dropped: true,
            ..migrated
        };
        let base_drop = drop(4, D[2], D[0]);
        assert_eq!(
            check(2, &dropped, Current::Record(base_drop)),
            Found::OtherDropped
        );
        // The base itself after a rotation, and an edit over the copy.
        assert_eq!(
            check(2, &at, Current::Record(live(3, D[0], None))),
            Found::Competing
        );
        let edit = live(5, D[3], Some(D[2]));
        assert_eq!(check(2, &migrated, Current::Record(edit)), Found::Competing);
        // The same copy reached across a gap or past a conflict is no
        // migration of the base.
        for broken in [
            Walk {
                gap: true,
                ..migrated
            },
            Walk {
                conflict: true,
                ..migrated
            },
        ] {
            assert_eq!(check(2, &broken, Current::Record(copy)), Found::Competing);
        }
        assert_eq!(check(2, &migrated, Current::Absent), Found::AbsentRotated);
        assert_eq!(check(1, &at, Current::Absent), Found::Absent);
    }

    // SPEC-REPLAY-1 before SPEC-REPLAY-3. The durable observation against
    // the current record: a rollback contradicts it, a crossed drop does
    // not.
    #[test]
    fn the_observation_row_follows_the_replay_stops() {
        let unwalked = Walk::from(1, D[1]);
        let check = |observed: Option<&Walk>, current| {
            seen(&Evidence {
                observed,
                ..evidence(1, current, &unwalked)
            })
        };
        let creation = Walk::from(1, D[2]);
        assert_eq!(check(None, Current::Absent), Seen::Nothing);
        assert_eq!(check(Some(&creation), Current::Absent), Seen::Contradicted);
        assert_eq!(
            check(Some(&creation), Current::Record(live(1, D[3], None))),
            Seen::Contradicted
        );
        assert_eq!(
            check(Some(&creation), Current::Record(live(1, D[2], None))),
            Seen::Consistent
        );
        let crossed = Walk {
            revision: 2,
            digest: D[3],
            edges: 1,
            dropped: true,
            gap: false,
            conflict: false,
        };
        assert_eq!(
            check(Some(&crossed), Current::Record(drop(2, D[3], D[2]))),
            Seen::Consistent
        );
    }
}
