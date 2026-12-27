//! `newt-hub-migrate`: the one-time move of a SQLite Hub database (schema
//! version 8, as 767fe206 left it) to PostgreSQL 17, and its reverse for a
//! rollback during the cutover window. Both directions copy the 19 Hub
//! tables exactly and prove it with the canonical digest of every table.
//! This tool is temporary and is not part of the `newt-hub` binary, which
//! never links SQLite.
#![forbid(unsafe_code)]

mod audit;
pub mod canonical;
mod commands;
mod files;
pub mod sqlite;
mod store;
pub mod tables;

use std::{fmt, io, path::PathBuf};

use newt_hub_protocol::hub::{AuditError, Hash};
use newt_hub_server::pg::OpenError;

pub use commands::{
    Copy, LIMITS, copy, digest_postgres, digest_sqlite, preflight, reverse, verify,
};

#[derive(Debug)]
pub enum Error {
    Io(&'static str, io::Error),
    Sqlite(rusqlite::Error),
    /// A PostgreSQL failure or refusal, shown without the connection string
    /// or any row value.
    Postgres(OpenError),
    NotFile(PathBuf),
    /// A non-empty WAL or rollback journal beside the SQLite database.
    Journal(PathBuf),
    ApplicationId(i64),
    UserVersion(i64),
    Integrity(String),
    /// The tables, columns, indexes or triggers differ from schema version 8.
    Schema,
    /// The new SQLite file could not be left as the SQLite Hub keeps it.
    Wal(&'static str),
    /// The database belongs to this other origin.
    Origin(String),
    /// `hub` must hold exactly one row.
    HubRows(usize),
    Invalid {
        table: &'static str,
        column: &'static str,
        reason: &'static str,
    },
    TooLarge,
    /// The source is not quiescent.
    Busy(&'static str),
    /// The two stores differ, first in this table.
    Mismatch(&'static str),
    /// The SQLite database changed while the tool ran.
    Changed,
    Audit(Hash, AuditError),
    Fenced(Hash),
    Records(Hash, usize),
    /// An output path that already exists, as any kind of file or link.
    Exists(PathBuf),
    /// A marker from the SQLite build latches the file closed as a restored
    /// snapshot.
    Restored(PathBuf),
    /// The copy's commit was sent, then this failed: PostgreSQL may hold the
    /// copy.
    Committed(Box<Error>),
    /// PostgreSQL holds purge markers, which SQLite schema version 8 cannot
    /// carry.
    Purged,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = canonical::hex;
        match self {
            Self::Io(what, error) => write!(f, "{what}: {error}"),
            Self::Sqlite(error) => write!(f, "SQLite: {error}"),
            // PostgreSQL's own text names the user the connection string gave.
            Self::Postgres(OpenError::Postgres(error))
                if error
                    .code()
                    .is_some_and(|code| code.code().starts_with("28")) =>
            {
                write!(
                    f,
                    "PostgreSQL refused the connection's credentials (SQLSTATE {})",
                    error.code().map_or("", |code| code.code())
                )
            }
            Self::Postgres(error) => write!(f, "PostgreSQL: {error}"),
            Self::NotFile(path) => write!(f, "{} is not a regular file", path.display()),
            Self::Journal(path) => write!(
                f,
                "{} is not empty: the database has commits outside its file \
                 (stop the Hub cleanly or run PRAGMA wal_checkpoint(TRUNCATE))",
                path.display()
            ),
            Self::ApplicationId(id) => write!(f, "not a Newt Hub database (application_id {id})"),
            Self::UserVersion(version) => write!(
                f,
                "SQLite schema version {version}, not {}: open it with the 767fe206 Hub first",
                sqlite::VERSION
            ),
            Self::Integrity(report) => write!(f, "integrity check failed: {report}"),
            Self::Schema => f.write_str("the SQLite schema is not the Hub's schema version 8"),
            Self::Wal(what) => write!(f, "the new SQLite file: {what}"),
            Self::Origin(origin) => write!(f, "the database belongs to {origin}"),
            Self::HubRows(rows) => write!(f, "the hub table holds {rows} rows, not 1"),
            Self::Invalid {
                table,
                column,
                reason,
            } => write!(f, "{table}.{column}: {reason}"),
            Self::TooLarge => f.write_str("a value is too large to encode"),
            Self::Busy(what) => write!(f, "the Hub is not quiescent: {what}"),
            Self::Mismatch(table) => write!(f, "the stores differ in table {table}"),
            Self::Changed => f.write_str("the SQLite database changed while the tool ran"),
            Self::Audit(id, error) => {
                // A wrap's recipient is a device ID, which stays out of output.
                let reason = match error {
                    AuditError::Storage => "storage failed",
                    AuditError::Absent => "it is absent",
                    AuditError::Chain => "its roster chain does not verify",
                    AuditError::Wrap(_) => "a committed wrap is missing or differs",
                };
                write!(f, "collection {}: audit failed: {reason}", hex(id))
            }
            Self::Fenced(id) => write!(f, "collection {} is fenced by a cutover", hex(id)),
            Self::Records(id, records) => {
                write!(
                    f,
                    "collection {} holds {records} records, over --max-records",
                    hex(id)
                )
            }
            Self::Exists(path) => write!(f, "{} already exists", path.display()),
            Self::Purged => f.write_str(
                "the database holds purge markers, which SQLite schema version 8 cannot carry",
            ),
            Self::Restored(marker) => write!(
                f,
                "{} latches the database closed as a restored snapshot; left unchanged",
                marker.display()
            ),
            Self::Committed(error) => write!(
                f,
                "PostgreSQL may hold the copy: {error}. Run verify; to copy again, \
                 start from a new empty database"
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl From<postgres::Error> for Error {
    fn from(error: postgres::Error) -> Self {
        Self::Postgres(OpenError::Postgres(error))
    }
}

impl From<OpenError> for Error {
    fn from(error: OpenError) -> Self {
        Self::Postgres(error)
    }
}
