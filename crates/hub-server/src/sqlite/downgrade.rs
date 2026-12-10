use std::{fs, io, path::Path, time::Duration};

use newt_hub_protocol::{
    verify::p256_point,
    wire::{Codec, Form, Suite, V1Bounds},
};

use rusqlite::{Connection, OpenFlags, TransactionBehavior, config::DbConfig};

use super::{APPLICATION_ID, SCHEMA_VERSION, schema::migrate};

/// Remove the unified schema additions from a stopped Hub's database. Keep the
/// database and its WAL together until the previous binary opens them.
pub fn downgrade_v6(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let path = fs::canonicalize(path)?;
    let mut journal = path.as_os_str().to_owned();
    journal.push("-journal");
    // SQLite can replay a hot rollback journal before reading the application
    // ID. Hub runs in WAL mode, so leave rollback journals for separate recovery.
    match fs::symlink_metadata(journal) {
        Ok(_) => {
            return Err("rollback journal present; database requires separate recovery".into());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(Duration::ZERO)?;
    // A refused operation must not checkpoint an existing WAL at close.
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    // BEGIN EXCLUSIVE alone still permits concurrent readers in WAL mode.
    connection.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    let tx = connection.transaction_with_behavior(TransactionBehavior::Exclusive)?;

    let app_id: i64 = tx.pragma_query_value(None, "application_id", |row| row.get(0))?;
    if app_id != APPLICATION_ID {
        return Err("not a Newt Hub database".into());
    }
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version != SCHEMA_VERSION {
        return Err(format!("expected schema version {SCHEMA_VERSION}, found {version}").into());
    }

    let reference = Connection::open_in_memory()?;
    migrate(&reference, 0, 6)?;
    let v6 = schema(&reference)?;
    migrate(&reference, 6, SCHEMA_VERSION)?;
    if schema(&tx)? != schema(&reference)? {
        return Err("unexpected schema objects or definitions in unified database".into());
    }
    check_integrity(&tx)?;
    let _: String = tx.query_one("SELECT origin FROM hub", [], |row| row.get(0))?;

    let active_pairing: bool = tx.query_one(
        "SELECT EXISTS(SELECT 1 FROM pairing_rendezvous WHERE expires > unixepoch())",
        [],
        |row| row.get(0),
    )?;
    if active_pairing {
        return Err("active file-free pairing prevents downgrade".into());
    }
    let merkle_state: bool = tx.query_one(
        "SELECT EXISTS(SELECT 1 FROM cutovers WHERE inventory_root IS NOT NULL)
             OR EXISTS(SELECT 1 FROM manifest_rows)",
        [],
        |row| row.get(0),
    )?;
    if merkle_state || has_merkle_successor(&tx)? {
        return Err("Merkle cutover state prevents downgrade".into());
    }
    let oversized: bool = tx.query_one(
        "SELECT EXISTS(SELECT 1 FROM records GROUP BY collection HAVING count(*) > ?1)",
        [newt_hub_protocol::wire::MAX_ROTATION_ROWS as u32],
        |row| row.get(0),
    )?;
    if oversized {
        return Err("collection exceeds the v6 inline cutover limit".into());
    }
    tx.execute_batch(
        "DROP TABLE pairing_rendezvous;
         DROP TABLE manifest_rows;
         ALTER TABLE cutovers DROP COLUMN source_count;
         ALTER TABLE cutovers DROP COLUMN inventory_root;
         PRAGMA user_version = 6;",
    )?;
    check_integrity(&tx)?;
    if schema(&tx)? != v6 {
        return Err("resulting schema does not match v6".into());
    }
    tx.commit()?;
    Ok(())
}

// Empty Merkle rotations still have a signed ManifestRoot in the roster.
// Pin the v6 downgrade check to Suite 1 so Suite >= 2 successors fail closed.
fn has_merkle_successor(connection: &Connection) -> Result<bool, Box<dyn std::error::Error>> {
    let codec = Codec::with_max_suite(&V1Bounds, p256_point, Suite::V1);
    let mut statement = connection.prepare("SELECT bytes FROM successors")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let bytes: Vec<u8> = row.get(0)?;
        let manifest = codec
            .decode(Form::SignedSuccessor, &bytes)
            .and_then(|signed| codec.decode(Form::SignedBody, signed.field(0)?.encoded()))
            .and_then(|body| Ok(body.field(2)?))
            .map_err(|_| "invalid stored roster successor")?;
        if codec.decode(Form::ManifestRoot, manifest.encoded()).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(PartialEq)]
struct SchemaObject {
    kind: String,
    name: String,
    table: String,
    definition: Option<String>,
}

fn schema(connection: &Connection) -> rusqlite::Result<Vec<SchemaObject>> {
    let mut statement = connection
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name")?;
    statement
        .query_map([], |row| {
            Ok(SchemaObject {
                kind: row.get(0)?,
                name: row.get(1)?,
                table: row.get(2)?,
                definition: row.get(3)?,
            })
        })?
        .collect()
}

fn check_integrity(connection: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    let mut statement = connection.prepare("PRAGMA integrity_check")?;
    let mut rows = statement.query([])?;
    if rows
        .next()?
        .map(|row| row.get::<_, String>(0))
        .transpose()?
        .as_deref()
        == Some("ok")
        && rows.next()?.is_none()
    {
        Ok(())
    } else {
        Err("SQLite integrity_check failed".into())
    }
}
