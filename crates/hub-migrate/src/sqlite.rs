//! The SQLite schema version 8 database of the last SQLite Hub (767fe206):
//! read without changing it, or written new for a rollback.

use std::{
    fs,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
};

use newt_hub_protocol::{crypto::sha256, hub::Hash};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, types::ValueRef};

use crate::{
    Error,
    canonical::{Dump, Value},
    tables::TABLES,
};

/// "NHUB", which the SQLite Hub set on every database it initialized.
pub const APPLICATION_ID: i64 = 0x4e48_5542;
pub const VERSION: i64 = 8;

/// The SQLite Hub's migrations 2 to 8, verbatim from 767fe206. A new
/// database replays them in order, as that Hub did, so its schema matches
/// one the Hub created byte for byte.
const MIGRATIONS: [&str; 7] = [
    "
-- The one origin every stored grant, challenge and receipt belongs to.
CREATE TABLE hub (origin TEXT NOT NULL) STRICT;
CREATE TABLE collections (
    id BLOB PRIMARY KEY, genesis BLOB NOT NULL, fenced INTEGER NOT NULL
) STRICT;
CREATE TABLE successors (
    collection BLOB NOT NULL, position INTEGER NOT NULL, bytes BLOB NOT NULL,
    PRIMARY KEY (collection, position)
) STRICT;
-- A pairing grant has an expiry; a device grant has none.
CREATE TABLE grants (
    id BLOB PRIMARY KEY, collection BLOB NOT NULL, service_key BLOB NOT NULL,
    scope BLOB NOT NULL, expires INTEGER
) STRICT;
CREATE TABLE challenges (
    grant_id BLOB PRIMARY KEY, nonce BLOB NOT NULL, expires INTEGER NOT NULL
) STRICT;
-- Each wrap is kept under the successor head that issued it, until a later
-- head stops carrying it.
CREATE TABLE wraps (
    collection BLOB NOT NULL, issuing BLOB NOT NULL, recipient BLOB NOT NULL,
    bytes BLOB NOT NULL,
    PRIMARY KEY (collection, issuing, recipient)
) STRICT;
CREATE TABLE relays (
    collection BLOB PRIMARY KEY, attempt BLOB NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE TABLE relay_messages (
    collection BLOB NOT NULL, step INTEGER NOT NULL, message BLOB NOT NULL,
    PRIMARY KEY (collection, step)
) STRICT;
CREATE TABLE records (
    collection BLOB NOT NULL, book BLOB NOT NULL, revision INTEGER NOT NULL,
    digest BLOB NOT NULL, envelope BLOB NOT NULL,
    PRIMARY KEY (collection, book)
) STRICT;
CREATE TABLE receipts (
    grant_id BLOB NOT NULL, operation INTEGER NOT NULL, request BLOB NOT NULL,
    collection BLOB NOT NULL, epoch INTEGER NOT NULL, outcome INTEGER NOT NULL,
    identity BLOB, expires INTEGER NOT NULL,
    PRIMARY KEY (grant_id, operation, request)
) STRICT;
CREATE INDEX receipts_by_collection ON receipts (collection, expires);
",
    "
CREATE TABLE setup_invite (
    slot INTEGER PRIMARY KEY CHECK (slot = 0), digest BLOB NOT NULL,
    collection BLOB, expires INTEGER NOT NULL
) STRICT;
CREATE TABLE pending_join (
    slot INTEGER PRIMARY KEY CHECK (slot = 0), collection BLOB NOT NULL,
    grant_id BLOB NOT NULL, expires INTEGER NOT NULL, descriptor BLOB NOT NULL
) STRICT;
CREATE TABLE setup_managed (
    collection BLOB PRIMARY KEY
) STRICT;
",
    "
CREATE TABLE cutovers (
    collection BLOB PRIMARY KEY, intent BLOB NOT NULL, core BLOB NOT NULL
) STRICT;
CREATE TABLE retired_devices (
    collection BLOB NOT NULL, device BLOB NOT NULL, PRIMARY KEY (collection, device)
) STRICT;
CREATE TABLE staged_records (
    collection BLOB NOT NULL, book BLOB NOT NULL, revision INTEGER NOT NULL,
    digest BLOB NOT NULL, envelope BLOB NOT NULL, PRIMARY KEY (collection, book)
) STRICT;
",
    "
CREATE TABLE setup_joins (
    collection BLOB NOT NULL, descriptor BLOB NOT NULL,
    PRIMARY KEY (collection, descriptor)
) STRICT;
INSERT OR IGNORE INTO setup_joins (collection, descriptor)
SELECT collection, descriptor FROM pending_join;
",
    "
ALTER TABLE cutovers ADD COLUMN fence BLOB;
UPDATE cutovers SET fence = intent;
",
    "
CREATE TABLE pairing_rendezvous (
    collection BLOB PRIMARY KEY, attempt BLOB NOT NULL,
    code INTEGER NOT NULL UNIQUE CHECK (code BETWEEN 0 AND 999999),
    expires INTEGER NOT NULL, grant_id BLOB, descriptor BLOB,
    CHECK ((grant_id IS NULL) = (descriptor IS NULL))
) STRICT;
",
    "
ALTER TABLE cutovers ADD COLUMN inventory_root BLOB;
ALTER TABLE cutovers ADD COLUMN source_count INTEGER
    CHECK ((inventory_root IS NULL) = (source_count IS NULL));
CREATE TABLE manifest_rows (
    collection BLOB NOT NULL, version INTEGER NOT NULL, idx INTEGER NOT NULL,
    book BLOB NOT NULL, source_rev INTEGER NOT NULL, source_digest BLOB NOT NULL,
    replacement_digest BLOB NOT NULL,
    PRIMARY KEY (collection, version, idx),
    UNIQUE (collection, version, book)
) STRICT;
",
];

/// A checked SQLite Hub database and everything in it, read in one
/// transaction from a file with no pending journal.
pub struct Source {
    path: PathBuf,
    stamp: Stamp,
    pub sha256: Hash,
    pub dump: Dump,
}

impl Source {
    /// Open the database read-only and check it is a Hub database at schema
    /// version 8 that passes `integrity_check`, bound to `origin` when given.
    /// A pending WAL or rollback journal is refused: the file alone would not
    /// hold every commit. Nothing is written beside the file.
    pub fn open(path: &Path, origin: Option<&str>) -> Result<Self, Error> {
        let path =
            std::path::absolute(path).map_err(|error| Error::Io("the SQLite path", error))?;
        let metadata =
            fs::symlink_metadata(&path).map_err(|error| Error::Io("the SQLite file", error))?;
        if !metadata.is_file() {
            return Err(Error::NotFile(path));
        }
        let stamp = stamp(&path)?;
        no_journal(&path)?;
        let sha256 = file_sha256(&path)?;
        // `immutable` reads the file alone, without the WAL and shared-memory
        // files a read would otherwise create. The journal checks and the
        // hash, repeated by `unchanged`, are what keep that sound.
        let mut connection = Connection::open_with_flags(
            immutable_uri(&path),
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let read = |pragma| connection.pragma_query_value(None, pragma, |row| row.get::<_, i64>(0));
        let application_id = read("application_id")?;
        if application_id != APPLICATION_ID {
            return Err(Error::ApplicationId(application_id));
        }
        let version = read("user_version")?;
        if version != VERSION {
            return Err(Error::UserVersion(version));
        }
        let integrity: Vec<String> = connection
            .prepare("PRAGMA integrity_check")?
            .query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        if integrity != ["ok"] {
            return Err(Error::Integrity(integrity.join("; ")));
        }
        // An extra table, column or index would hold data the copy never
        // reads, so the schema must be the one the migrations build.
        let pinned = Connection::open_in_memory()?;
        for migration in MIGRATIONS {
            pinned.execute_batch(migration)?;
        }
        if schema(&connection)? != schema(&pinned)? {
            return Err(Error::Schema);
        }
        let dump = read_dump(&mut connection)?;
        if let Some(expected) = origin {
            let found = dump.origin()?;
            if found != expected {
                return Err(Error::Origin(found.to_owned()));
            }
        }
        Ok(Self {
            path,
            stamp,
            sha256,
            dump,
        })
    }

    /// Require that nothing changed the database since it was opened: the
    /// same file bytes, still no journal, and then the same file, unwritten.
    /// A commit made meanwhile is in the WAL or, checkpointed, changed the
    /// file's times.
    pub fn unchanged(&self) -> Result<(), Error> {
        if file_sha256(&self.path)? != self.sha256 {
            return Err(Error::Changed);
        }
        no_journal(&self.path)?;
        if stamp(&self.path)? != self.stamp {
            return Err(Error::Changed);
        }
        Ok(())
    }
}

/// Refuse a non-empty `-wal` or `-journal` beside the database. A clean
/// shutdown or `PRAGMA wal_checkpoint(TRUNCATE)` leaves none.
fn no_journal(path: &Path) -> Result<(), Error> {
    for suffix in ["-wal", "-journal"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        let sidecar = PathBuf::from(sidecar);
        match fs::symlink_metadata(&sidecar) {
            Ok(metadata) if metadata.size() == 0 && metadata.is_file() => {}
            Ok(_) => return Err(Error::Journal(sidecar)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(Error::Io("the SQLite journal", error)),
        }
    }
    Ok(())
}

/// The file's identity, size and modification and change times.
type Stamp = (u64, u64, u64, i64, i64, i64, i64);

fn stamp(path: &Path) -> Result<Stamp, Error> {
    let m = fs::symlink_metadata(path).map_err(|error| Error::Io("the SQLite file", error))?;
    Ok((
        m.dev(),
        m.ino(),
        m.size(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    ))
}

/// A `file:` URI naming the absolute `path`, opened immutable.
fn immutable_uri(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt as _;
    let mut uri = String::from("file:");
    for &byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri.push_str("?immutable=1");
    uri
}

/// Every table, index and trigger with its SQL, in a fixed order.
fn schema(connection: &Connection) -> Result<Vec<[Option<String>; 4]>, Error> {
    let mut statement = connection
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name")?;
    let rows = statement.query_map([], |row| {
        Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?])
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub fn file_sha256(path: &Path) -> Result<Hash, Error> {
    let bytes = fs::read(path).map_err(|error| Error::Io("the SQLite file", error))?;
    Ok(sha256(&bytes))
}

fn read_dump(connection: &mut Connection) -> Result<Dump, Error> {
    let tx = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let mut tables = Vec::with_capacity(TABLES.len());
    for table in &TABLES {
        let sql = format!(
            "SELECT {} FROM {} ORDER BY {}",
            table.select_list(),
            table.name,
            table.key.join(", ")
        );
        let mut statement = tx.prepare(&sql)?;
        let mut rows = statement.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let values = (0..table.columns.len())
                .map(|index| {
                    Ok(match row.get_ref(index)? {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(int) => Value::Int(int),
                        ValueRef::Blob(bytes) => Value::Bytes(bytes.to_vec()),
                        ValueRef::Text(text) => {
                            Value::Text(String::from_utf8(text.to_vec()).map_err(|_| {
                                Error::Invalid {
                                    table: table.name,
                                    column: table.columns[index].name,
                                    reason: "text is not UTF-8",
                                }
                            })?)
                        }
                        ValueRef::Real(_) => {
                            return Err(Error::Invalid {
                                table: table.name,
                                column: table.columns[index].name,
                                reason: "wrong type",
                            });
                        }
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            table.check(&values)?;
            out.push(values);
        }
        tables.push(out);
    }
    Ok(Dump(tables))
}

/// Write `dump` to a new schema version 8 database in the empty file at
/// `path`, as the SQLite Hub would hold it: WAL with `synchronous=FULL`, its
/// application ID and version, everything in one transaction. The WAL is
/// checkpointed into the file before it closes.
pub fn create(path: &Path, dump: &Dump) -> Result<(), Error> {
    let mut connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mode: String = connection.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(Error::Wal("it did not enter WAL mode"));
    }
    connection.pragma_update(None, "synchronous", "FULL")?;
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for migration in MIGRATIONS {
        tx.execute_batch(migration)?;
    }
    for (table, rows) in TABLES.iter().zip(&dump.0) {
        let placeholders = vec!["?"; table.columns.len()].join(", ");
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({placeholders})",
            table.name,
            table.select_list()
        );
        let mut statement = tx.prepare(&sql)?;
        for row in rows {
            table.check(row)?;
            // A boolean is an INTEGER 0 or 1 in SQLite, as `check` kept it.
            let values = row.iter().map(|value| match value {
                Value::Null => rusqlite::types::Value::Null,
                Value::Int(int) => rusqlite::types::Value::Integer(*int),
                Value::Bytes(bytes) => rusqlite::types::Value::Blob(bytes.clone()),
                Value::Text(text) => rusqlite::types::Value::Text(text.clone()),
            });
            statement.execute(rusqlite::params_from_iter(values))?;
        }
    }
    tx.pragma_update(None, "application_id", APPLICATION_ID)?;
    tx.pragma_update(None, "user_version", VERSION)?;
    tx.commit()?;
    let busy: i64 =
        connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
    if busy != 0 {
        return Err(Error::Wal("its WAL checkpoint did not complete"));
    }
    connection
        .close()
        .map_err(|(_, error)| Error::Sqlite(error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tables::Kind;

    // Every column of every table, as the v8 schema declares it, in order.
    #[test]
    fn the_table_description_matches_the_v8_schema() {
        let connection = Connection::open_in_memory().unwrap();
        for migration in MIGRATIONS {
            connection.execute_batch(migration).unwrap();
        }
        let tables: Vec<String> = connection
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let mut described: Vec<_> = TABLES.iter().map(|table| table.name).collect();
        described.sort_unstable();
        assert_eq!(tables, described);
        for table in &TABLES {
            let columns: Vec<(String, String, bool, i64)> = connection
                .prepare(&format!("PRAGMA table_info({})", table.name))
                .unwrap()
                .query_map([], |row| {
                    Ok((row.get(1)?, row.get(2)?, row.get(3)?, row.get(5)?))
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let names: Vec<_> = columns.iter().map(|column| column.0.as_str()).collect();
            let described: Vec<_> = table.columns.iter().map(|column| column.name).collect();
            assert_eq!(names, described, "{}", table.name);
            for (column, (name, kind, not_null, _)) in table.columns.iter().zip(&columns) {
                let expected = match column.kind {
                    Kind::Int(_) | Kind::Bool => "INTEGER",
                    Kind::Bytes(_) => "BLOB",
                    Kind::Text => "TEXT",
                };
                assert_eq!(kind, expected, "{}.{name}", table.name);
                // SQLite lets fence be NULL; the description is stricter.
                if *not_null {
                    assert!(!column.nullable, "{}.{name}", table.name);
                }
            }
            let mut key: Vec<_> = columns.iter().filter(|column| column.3 > 0).collect();
            key.sort_by_key(|column| column.3);
            let key: Vec<_> = key.iter().map(|column| column.0.as_str()).collect();
            if table.name != "hub" {
                assert_eq!(key, table.key, "{}", table.name);
            }
        }
    }

    // Verbatim from 767fe206; an edit would make `reverse` write a schema the
    // SQLite Hub never did.
    #[test]
    fn the_v8_migrations_are_the_shipped_ones() {
        let digest = sha256(MIGRATIONS.concat().as_bytes());
        assert_eq!(
            crate::canonical::hex(&digest),
            "798e604b2a4dbed347dba463f68e0fcab022b50bf8a3f8125cc1ba1b4de20156"
        );
    }
}
