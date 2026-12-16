//! The operator purge: every row of one collection, and the markers that
//! refuse its IDs afterwards.

use newt_hub_protocol::hub::{
    Error, Hash, Id, Result,
    storage::{Purged, PurgedKind},
};

use super::{PgTx, fixed};

/// Whether any row belongs to collection `$1`, or a challenge outlives its
/// grant.
const HOLDS: &str = "SELECT EXISTS (SELECT 1 FROM collections WHERE id = $1)
    OR EXISTS (SELECT 1 FROM challenges
        WHERE NOT EXISTS (SELECT 1 FROM grants WHERE grants.id = challenges.grant_id))
    OR EXISTS (SELECT 1 FROM successors WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM grants WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM wraps WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM relays WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM relay_messages WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM records WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM receipts WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM setup_invite WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM pending_join WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM setup_managed WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM setup_joins WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM cutovers WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM retired_devices WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM staged_records WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM manifest_rows WHERE collection = $1)
    OR EXISTS (SELECT 1 FROM pairing_rendezvous WHERE collection = $1)";

/// Whether a receipt, pending join or rendezvous ties one of the grants `$2`
/// of collection `$1` to another collection, or another grant to `$1`. Grants
/// are never deleted outside a purge, so a challenge without its grant is
/// damage too: no purge can attribute it.
const CROSSED: &str = "SELECT EXISTS (SELECT 1 FROM challenges
        WHERE NOT EXISTS (SELECT 1 FROM grants WHERE grants.id = challenges.grant_id))
    OR EXISTS (SELECT 1 FROM receipts
        WHERE (collection = $1) <> (grant_id = ANY($2)))
    OR EXISTS (SELECT 1 FROM pending_join WHERE (collection = $1) <> (grant_id = ANY($2)))
    OR EXISTS (SELECT 1 FROM pairing_rendezvous
        WHERE grant_id IS NOT NULL AND (collection = $1) <> (grant_id = ANY($2)))";

/// The rows of collection `$1`, in dependency order after its challenges and
/// before its grants and its own row. Global rows (`hub`, `restore_latch`,
/// `schema_migrations`, `purged_ids`) and an unbound first-setup invite stay.
const OWNED_ROWS: [&str; 15] = [
    "DELETE FROM receipts WHERE collection = $1",
    "DELETE FROM setup_invite WHERE collection = $1",
    "DELETE FROM pending_join WHERE collection = $1",
    "DELETE FROM pairing_rendezvous WHERE collection = $1",
    "DELETE FROM setup_joins WHERE collection = $1",
    "DELETE FROM setup_managed WHERE collection = $1",
    "DELETE FROM relay_messages WHERE collection = $1",
    "DELETE FROM relays WHERE collection = $1",
    "DELETE FROM staged_records WHERE collection = $1",
    "DELETE FROM manifest_rows WHERE collection = $1",
    "DELETE FROM cutovers WHERE collection = $1",
    "DELETE FROM records WHERE collection = $1",
    "DELETE FROM wraps WHERE collection = $1",
    "DELETE FROM successors WHERE collection = $1",
    "DELETE FROM retired_devices WHERE collection = $1",
];

/// The `purged_ids.kind` value.
fn kind(kind: PurgedKind) -> &'static str {
    match kind {
        PurgedKind::Collection => "collection",
        PurgedKind::Grant => "grant",
    }
}

/// Whether `id` was purged.
pub(super) fn purged(tx: &mut PgTx<'_>, id: Purged) -> Result<bool> {
    tx.exists(
        "SELECT EXISTS (SELECT 1 FROM purged_ids WHERE kind = $1 AND digest = $2)",
        &[&kind(id.kind), &&id.digest[..]],
    )
}

pub(super) fn holds(tx: &mut PgTx<'_>, collection: &Hash) -> Result<bool> {
    tx.save_records()?;
    tx.exists(HOLDS, &[&&collection[..]])
}

pub(super) fn purge(tx: &mut PgTx<'_>, collection: &Hash) -> Result<()> {
    tx.save_records()?;
    tx.staged = None;
    let id = &collection[..];
    let grants: Vec<Id> = tx.all(
        "SELECT id FROM grants WHERE collection = $1",
        &[&id],
        |row| fixed(row, 0),
    )?;
    let grant_ids: Vec<&[u8]> = grants.iter().map(|grant| &grant[..]).collect();
    if tx.exists(CROSSED, &[&id, &grant_ids])? {
        return Err(Error::Refused);
    }
    let markers: Vec<Purged> = grants
        .iter()
        .map(Purged::grant)
        .chain([Purged::collection(collection)])
        .collect();
    let kinds: Vec<&str> = markers.iter().map(|marker| kind(marker.kind)).collect();
    let digests: Vec<&[u8]> = markers.iter().map(|marker| &marker.digest[..]).collect();
    tx.execute(
        "INSERT INTO purged_ids (kind, digest) SELECT * FROM unnest($1::text[], $2::bytea[])",
        &[&kinds, &digests],
    )?;
    tx.execute(
        "DELETE FROM challenges WHERE grant_id = ANY($1)",
        &[&grant_ids],
    )?;
    for sql in OWNED_ROWS {
        tx.execute(sql, &[&id])?;
    }
    let deleted_grants = tx.execute("DELETE FROM grants WHERE collection = $1", &[&id])?;
    let deleted_collections = tx.execute("DELETE FROM collections WHERE id = $1", &[&id])?;
    if usize::try_from(deleted_grants) != Ok(grants.len())
        || deleted_collections != 1
        || tx.exists(
            "SELECT EXISTS (SELECT 1 FROM challenges WHERE grant_id = ANY($1))",
            &[&grant_ids],
        )?
    {
        return Err(Error::Refused);
    }
    Ok(())
}
