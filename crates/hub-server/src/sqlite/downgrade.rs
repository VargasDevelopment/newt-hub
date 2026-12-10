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
    if merkle_state {
        return Err("Merkle cutover state prevents downgrade".into());
    }
    check_v6_compatible_data(&tx)?;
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

/// Legacy v6 relay message byte limit; Suite 2 messages exceed this bound.
const V6_MAX_RELAY_MESSAGE: usize = 2048;

// Inspect collections.genesis, successors, wraps, relay messages, and join
// descriptors so any Suite >= 2 record, agile PairStart, or invalid/Merkle
// roster fails closed before altering the database.
fn check_v6_compatible_data(connection: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    let v1 = Codec::with_max_suite(&V1Bounds, p256_point, Suite::V1);
    let v2 = Codec::new(&V1Bounds, p256_point);

    let mut genesis_stmt = connection.prepare("SELECT genesis FROM collections")?;
    let mut genesis_rows = genesis_stmt.query([])?;
    while let Some(row) = genesis_rows.next()? {
        let bytes: Vec<u8> = row.get(0)?;
        if v1.decode(Form::Genesis, &bytes).is_err() {
            if v2.decode(Form::Genesis, &bytes).is_ok() {
                return Err("Suite 2 or higher genesis prevents downgrade".into());
            }
            return Err("invalid or unsupported stored genesis".into());
        }
    }

    let mut succ_stmt = connection.prepare("SELECT bytes FROM successors")?;
    let mut succ_rows = succ_stmt.query([])?;
    while let Some(row) = succ_rows.next()? {
        let bytes: Vec<u8> = row.get(0)?;
        let Ok(signed) = v1.decode(Form::SignedSuccessor, &bytes) else {
            if v2.decode(Form::SignedSuccessor, &bytes).is_ok() {
                return Err("Suite 2 or higher successor prevents downgrade".into());
            }
            return Err("invalid stored roster successor".into());
        };
        let body = signed
            .field(0)
            .map_err(|_| "invalid stored roster successor")?;
        let manifest = v1
            .decode(Form::SignedBody, body.encoded())
            .and_then(|body| Ok(body.field(2)?))
            .map_err(|_| "invalid stored roster successor")?;
        if v1.decode(Form::ManifestRoot, manifest.encoded()).is_ok() {
            return Err("Merkle cutover state prevents downgrade".into());
        }
    }

    let mut wrap_stmt = connection.prepare("SELECT bytes FROM wraps")?;
    let mut wrap_rows = wrap_stmt.query([])?;
    while let Some(row) = wrap_rows.next()? {
        let bytes: Vec<u8> = row.get(0)?;
        if v1.decode(Form::Wrap, &bytes).is_err() {
            if v2.decode(Form::Wrap, &bytes).is_ok() {
                return Err("Suite 2 or higher wrap prevents downgrade".into());
            }
            return Err("invalid or unsupported stored wrap".into());
        }
    }

    check_v6_relay_messages(connection, &v1, &v2)?;
    check_v6_pending_cutovers(connection)?;

    for sql in [
        "SELECT descriptor FROM pending_join",
        "SELECT descriptor FROM setup_joins",
    ] {
        let mut stmt = connection.prepare(sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let bytes: Vec<u8> = row.get(0)?;
            if v1.decode(Form::Device, &bytes).is_err() {
                if v2.decode(Form::Device, &bytes).is_ok() {
                    return Err("Suite 2 or higher join descriptor prevents downgrade".into());
                }
                return Err("invalid or unsupported stored join descriptor".into());
            }
        }
    }

    Ok(())
}

fn check_v6_relay_messages(
    connection: &Connection,
    v1: &Codec<'_>,
    v2: &Codec<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let oversized_relay: bool = connection.query_one(
        "SELECT EXISTS(SELECT 1 FROM relay_messages WHERE length(message) > ?1)",
        [V6_MAX_RELAY_MESSAGE as u32],
        |row| row.get(0),
    )?;
    if oversized_relay {
        return Err("Suite 2 relay message prevents downgrade".into());
    }

    // relay_messages.step is 0-indexed (0 = protocol step 1 Hello A, 1 = step 2
    // Hello B, 2 = step 3 PairStart, 10 = step 11 Evidence). Inspect every
    // suite-bearing step so <= 2048 B Suite 2 Hellos or agile PairStart/Evidence
    // cannot slip into a v6 database (and step 3 = 32-byte commitment is untouched).
    let mut hello_stmt =
        connection.prepare("SELECT message FROM relay_messages WHERE step IN (0, 1)")?;
    let mut hello_rows = hello_stmt.query([])?;
    while let Some(row) = hello_rows.next()? {
        let bytes: Vec<u8> = row.get(0)?;
        if v1.decode(Form::PairingHello, &bytes).is_err() {
            if v2.decode(Form::PairingHello, &bytes).is_ok() {
                return Err("Suite 2 PairingHello relay prevents downgrade".into());
            }
            return Err("invalid or unsupported PairingHello relay prevents downgrade".into());
        }
    }

    let mut pair_start_stmt =
        connection.prepare("SELECT message FROM relay_messages WHERE step = 2")?;
    let mut pair_start_rows = pair_start_stmt.query([])?;
    while let Some(row) = pair_start_rows.next()? {
        let bytes: Vec<u8> = row.get(0)?;
        // v6 PairStart is always the canonical 15-element CBOR array (header byte 0x8f);
        // agile 17-element PairStart uses 0x91 and is unrecognized by v6.
        if bytes.first() != Some(&0x8f) || v1.decode(Form::PairStart, &bytes).is_err() {
            return Err("agile or Suite 2 PairStart relay prevents downgrade".into());
        }
    }

    let mut evidence_stmt =
        connection.prepare("SELECT message FROM relay_messages WHERE step = 10")?;
    let mut evidence_rows = evidence_stmt.query([])?;
    while let Some(row) = evidence_rows.next()? {
        let bytes: Vec<u8> = row.get(0)?;
        if evidence_pair_start_header(v1, &bytes) != Some(0x8f) {
            return Err("agile or Suite 2 Evidence relay prevents downgrade".into());
        }
    }
    Ok(())
}

fn evidence_pair_start_header(v1: &Codec<'_>, bytes: &[u8]) -> Option<u8> {
    let evidence = newt_hub_protocol::device::pairing::Evidence::decode(v1, bytes).ok()?;
    let att_bytes = evidence.approval.field(0).ok()?.encoded();
    let att = v1.decode(Form::EnrollmentAttestation, att_bytes).ok()?;
    let tr_bytes = att.field(0).ok()?.encoded();
    let tr = v1.decode(Form::Transcript, tr_bytes).ok()?;
    tr.field(0).ok()?.encoded().first().copied()
}

// Any active inline cutover in v6 MUST be a v6-committable single-device
// Suite 1 removal; reject pending inline kind = 8 upgrades or other
// non-removal cutovers that v6 cannot commit.
fn check_v6_pending_cutovers(connection: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    const ERR: &str = "non-removal or Suite 2 pending cutover prevents downgrade";
    let mut cutover_stmt = connection.prepare("SELECT collection, core FROM cutovers")?;
    let mut genesis_stmt = connection.prepare("SELECT genesis FROM collections WHERE id = ?1")?;
    let mut succ_stmt = connection
        .prepare("SELECT bytes FROM successors WHERE collection = ?1 ORDER BY position")?;
    let mut cutover_rows = cutover_stmt.query([])?;
    let mut work = vec![0u8; V6_MAX_RELAY_MESSAGE];
    while let Some(row) = cutover_rows.next()? {
        let col_bytes: Vec<u8> = row.get(0)?;
        let core_bytes: Vec<u8> = row.get(1)?;
        let collection: [u8; 32] = col_bytes.as_slice().try_into().map_err(|_| ERR)?;
        let core: [u8; 32] = core_bytes.as_slice().try_into().map_err(|_| ERR)?;
        let genesis: Vec<u8> = genesis_stmt
            .query_one([collection.as_slice()], |r| r.get(0))
            .map_err(|_| ERR)?;
        let mut state = newt_hub_protocol::roster::VerifiedRoster::genesis(
            newt_hub_protocol::roster::P256::HOST,
            &collection,
            &genesis,
        )
        .map_err(|_| ERR)?;
        let mut s_rows = succ_stmt.query([collection.as_slice()])?;
        while let Some(s_row) = s_rows.next()? {
            let s_bytes: Vec<u8> = s_row.get(0)?;
            state = state.advance(&s_bytes).map_err(|_| ERR)?;
        }
        if !state
            .matches_v1_single_removal(&core, &mut work)
            .map_err(|_| ERR)?
        {
            return Err(ERR.into());
        }
    }
    Ok(())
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
