//! The five subcommands. Each returns the JSON it prints.

use std::{fs, io, path::Path, time::Duration};

use newt_hub_protocol::hub::{self, Audit, Hash};
use newt_hub_server::pg::{self, Limits, OpenError};
use postgres::{Client, Config, IsolationLevel, Transaction};

use crate::{
    Error,
    audit::{self, Rows},
    canonical::{Dump, Manifest, Value, hex},
    files,
    sqlite::{self, Source},
    store,
};

/// The Hub's own session bounds, widened for copying a whole database in one
/// transaction.
pub const LIMITS: Limits = Limits {
    lock: Duration::from_secs(5),
    statement: Duration::from_secs(300),
    transaction: Duration::from_secs(900),
    idle_in_transaction: Duration::from_secs(60),
};

/// Check the SQLite database as `copy` will, and print its digests and
/// audits. Changes nothing.
pub fn preflight(
    path: &Path,
    control: &Path,
    origin: &str,
    now: u64,
    max_records: u32,
) -> Result<String, Error> {
    not_restored(path, control)?;
    let source = Source::open(path, Some(origin))?;
    let audits = movable(&source.dump, now, max_records)?;
    let manifest = Manifest::of(&source.dump)?;
    Ok(manifest.json(&[file_sha256(&source), ("collections", audit::json(&audits))]))
}

pub struct Copy<'a> {
    pub sqlite: &'a Path,
    /// The SQLite Hub's control directory.
    pub control: &'a Path,
    pub database: &'a Config,
    pub origin: &'a str,
    pub now: u64,
    pub max_records: u32,
    pub manifest_out: Option<&'a Path>,
}

/// Copy a quiescent SQLite database into an empty PostgreSQL database in one
/// transaction that commits only when its digests equal the source's and
/// every collection passes the Hub core's audit, then check the commit from
/// a new session. The instance lock keeps a Hub from serving the database
/// until the tool exits. Everything that can refuse the copy runs before the
/// commit, the source checks last; a failure from the commit on is
/// [`Error::Committed`], since PostgreSQL may hold the copy.
pub fn copy(copy: &Copy<'_>) -> Result<String, Error> {
    let mut manifest = copy.manifest_out.map(files::Staging::new).transpose()?;
    not_restored(copy.sqlite, copy.control)?;
    let source = Source::open(copy.sqlite, Some(copy.origin))?;
    movable(&source.dump, copy.now, copy.max_records)?;
    let expected = Manifest::of(&source.dump)?;
    let mut client = pg::connect_tool(copy.database, LIMITS, true)?;
    let mut tx = begin(&mut client, false)?;
    let audits = load(
        &mut tx,
        copy.origin,
        &source.dump,
        &expected,
        copy.max_records,
    )?;
    source.unchanged()?;
    not_restored(copy.sqlite, copy.control)?;
    let committed = tx.commit();
    let json = expected.json(&[file_sha256(&source), ("collections", audit::json(&audits))]);
    let after_commit = || {
        committed?;
        let (_, committed) = read_existing(copy.database, false)?;
        expected.require_equal(&Manifest::of(&committed)?)?;
        if let Some(manifest) = manifest.as_mut() {
            manifest.write(json.as_bytes())?;
        }
        manifest
            .take()
            .map_or(Ok(()), |manifest| manifest.publish(|| Ok(())))
    };
    after_commit().map_err(|error| Error::Committed(Box::new(error)))?;
    drop(client);
    Ok(json)
}

/// Initialize the empty database and write `dump` into it, then require what
/// the transaction now holds to match `expected` and pass the audit. On an
/// error the caller's transaction rolls back, leaving the database empty.
fn load(
    tx: &mut Transaction<'_>,
    origin: &str,
    dump: &Dump,
    expected: &Manifest,
    max_records: u32,
) -> Result<Vec<(Hash, Audit)>, Error> {
    pg::initialize(tx, origin)?;
    store::write(tx, dump)?;
    let copied = store::read(tx)?;
    expected.require_equal(&Manifest::of(&copied)?)?;
    // The source passed the same audit; this one reads through the serving
    // Hub's own storage.
    store::audit(tx, &copied, max_records)
}

/// Compare both stores and audit PostgreSQL's collections. Changes nothing.
pub fn verify(
    path: &Path,
    control: &Path,
    database: &Config,
    origin: &str,
    now: u64,
    max_records: u32,
) -> Result<String, Error> {
    not_restored(path, control)?;
    let source = Source::open(path, Some(origin))?;
    quiescent(&source.dump, now)?;
    let expected = Manifest::of(&source.dump)?;
    let mut client = pg::connect_tool(database, LIMITS, false)?;
    let mut tx = begin(&mut client, true)?;
    pg::check_existing(&mut tx, Some(origin))?;
    let dump = store::read(&mut tx)?;
    expected.require_equal(&Manifest::of(&dump)?)?;
    let audits = store::audit(&mut tx, &dump, max_records)?;
    drop(tx);
    source.unchanged()?;
    not_restored(path, control)?;
    Ok(expected.json(&[file_sha256(&source), ("collections", audit::json(&audits))]))
}

pub fn digest_sqlite(path: &Path) -> Result<String, Error> {
    let source = Source::open(path, None)?;
    Ok(Manifest::of(&source.dump)?.json(&[file_sha256(&source)]))
}

/// The manifest of a PostgreSQL Hub database, even one a restore latched
/// closed: inspecting a restored snapshot is what a drill does.
pub fn digest_postgres(database: &Config) -> Result<String, Error> {
    let (latched, dump) = read_existing(database, true)?;
    Ok(Manifest::of(&dump)?.json(&[("restore_latched", latched.to_string())]))
}

/// Write PostgreSQL's Hub state to a new SQLite schema version 8 database at
/// `out`, for the SQLite Hub to serve again. The file appears only once its
/// digests equal PostgreSQL's, and only from a database `copy` would accept
/// back. The instance lock keeps a Hub from serving PostgreSQL meanwhile,
/// and the open transaction's write lock keeps `retire` from changing it
/// before the file appears.
pub fn reverse(
    database: &Config,
    out: &Path,
    origin: &str,
    now: u64,
    max_records: u32,
) -> Result<String, Error> {
    let mut client = pg::connect_tool(database, LIMITS, true)?;
    let mut tx = begin(&mut client, true)?;
    pg::check_existing(&mut tx, Some(origin))?;
    let dump = store::read(&mut tx)?;
    quiescent(&dump, now)?;
    let expected = Manifest::of(&dump)?;
    let audits = store::audit(&mut tx, &dump, max_records)?;
    let staging = files::Staging::new(out)?;
    sqlite::create(staging.path(), &dump)?;
    let written = Source::open(staging.path(), Some(origin))?;
    expected.require_equal(&Manifest::of(&written.dump)?)?;
    let json = expected.json(&[file_sha256(&written), ("collections", audit::json(&audits))]);
    drop(written);
    // The session must still hold both locks, which a timeout would have
    // released with it.
    staging.publish(|| Ok(tx.batch_execute("SELECT 1")?))?;
    drop(tx);
    drop(client);
    Ok(json)
}

/// Read committed Hub state on a new session after the startup checks.
/// Returns whether a restore latched the database, which only `allow_latched`
/// accepts.
fn read_existing(database: &Config, allow_latched: bool) -> Result<(bool, Dump), Error> {
    let mut client = pg::connect_tool(database, LIMITS, false)?;
    let mut tx = begin(&mut client, true)?;
    let latched = match pg::check_existing(&mut tx, None) {
        Ok(_) => false,
        Err(OpenError::Restored) if allow_latched => true,
        Err(error) => return Err(error.into()),
    };
    Ok((latched, store::read(&mut tx)?))
}

/// `READ COMMITTED` under the write lock that the startup checks take: no
/// Hub transaction commits meanwhile, so every statement sees one state.
fn begin(client: &mut Client, read_only: bool) -> Result<Transaction<'_>, Error> {
    Ok(client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .read_only(read_only)
        .start()?)
}

/// What a move accepts: a quiescent database whose collections pass the
/// Hub core's audit within `max_records`.
fn movable(dump: &Dump, now: u64, max_records: u32) -> Result<Vec<(Hash, Audit)>, Error> {
    quiescent(dump, now)?;
    audit::collections(dump, max_records, |id| hub::audit(&mut Rows(dump), id))
}

/// A database mid-pairing or mid-cutover is refused, so the move never
/// carries work a reader is waiting on.
fn quiescent(dump: &Dump, now: u64) -> Result<(), Error> {
    let live = |value: &Value| match value {
        Value::Int(expires) => u64::try_from(*expires).is_ok_and(|expires| expires > now),
        _ => false,
    };
    if dump.column("pairing_rendezvous", "expires").any(live) {
        return Err(Error::Busy("a pairing rendezvous is live"));
    }
    if dump.column("pending_join", "expires").any(live) {
        return Err(Error::Busy("a setup-file pairing is live"));
    }
    // A pairing without a setup file or code holds only its relay.
    if dump.column("relays", "expires").any(live) {
        return Err(Error::Busy("a pairing relay is live"));
    }
    if !dump.rows("cutovers").is_empty() {
        return Err(Error::Busy("a cutover is open"));
    }
    if !dump.rows("staged_records").is_empty() {
        return Err(Error::Busy("records are staged for a cutover"));
    }
    if dump
        .column("collections", "fenced")
        .any(|fenced| fenced != &Value::Int(0))
    {
        return Err(Error::Busy("a collection is fenced"));
    }
    Ok(())
}

/// The SQLite build latched a restored snapshot closed with a marker beside
/// the file, and with one in its control directory. PostgreSQL's latch is a
/// `restore_latch` row that a copy can't carry, so a latched file is refused.
fn not_restored(path: &Path, control: &Path) -> Result<(), Error> {
    let io = |error| Error::Io("the control directory", error);
    if !fs::metadata(control).map_err(io)?.is_dir() {
        return Err(io(io::ErrorKind::NotADirectory.into()));
    }
    let mut beside = path.as_os_str().to_owned();
    beside.push(".restored-closed");
    for marker in [beside.into(), control.join("restored-closed")] {
        if files::exists(&marker).map_err(io)? {
            return Err(Error::Restored(marker));
        }
    }
    Ok(())
}

fn file_sha256(source: &Source) -> (&'static str, String) {
    ("sqlite_file_sha256", format!("\"{}\"", hex(&source.sha256)))
}

#[cfg(test)]
mod tests;
