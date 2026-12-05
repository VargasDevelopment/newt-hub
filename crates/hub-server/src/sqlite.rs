//! SQLite storage behind the Hub's transaction trait. Each Hub transaction is
//! one `BEGIN IMMEDIATE` transaction, so a crash leaves the old or the new
//! state, never a mix.

use std::{fmt, fs, io, path::Path, time::Duration};

use newt_hub_protocol::hub::{
    Error, Hash, Id, Result,
    storage::{
        Challenge, Collection, Cutover, Grant, Invite, ManifestEntry, PendingJoin, Receipt, ReceiptKey, Record, Relay, Rendezvous, RendezvousJoiner,
        Scope, Source, Storage, Transaction,
    },
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

mod downgrade;
pub use downgrade::downgrade_v6;

const SCHEMA_VERSION: i64 = 8;
// "NHUB": marks the file as a Hub database before anything changes it.
const APPLICATION_ID: i64 = 0x4e48_5542;
// Matches the core's per-collection receipt bound.
const MAX_RECEIPTS: i64 = 256;

const SCHEMA: &str = "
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
";

const SETUP_SCHEMA: &str = "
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
";

const CUTOVER_SCHEMA: &str = "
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
";

const SETUP_JOIN_HISTORY_SCHEMA: &str = "
CREATE TABLE setup_joins (
    collection BLOB NOT NULL, descriptor BLOB NOT NULL,
    PRIMARY KEY (collection, descriptor)
) STRICT;
INSERT OR IGNORE INTO setup_joins (collection, descriptor)
SELECT collection, descriptor FROM pending_join;
";

const FENCE_SCHEMA: &str = "ALTER TABLE cutovers ADD COLUMN fence BLOB;";

const RENDEZVOUS_SCHEMA: &str = "
CREATE TABLE pairing_rendezvous (
    collection BLOB PRIMARY KEY, attempt BLOB NOT NULL,
    code INTEGER NOT NULL UNIQUE CHECK (code BETWEEN 0 AND 999999),
    expires INTEGER NOT NULL, grant_id BLOB, descriptor BLOB,
    CHECK ((grant_id IS NULL) = (descriptor IS NULL))
) STRICT;
";

const MERKLE_SCHEMA: &str = "
ALTER TABLE cutovers ADD COLUMN inventory_root BLOB;
ALTER TABLE cutovers ADD COLUMN source_count INTEGER
    CHECK ((inventory_root IS NULL) = (source_count IS NULL));
CREATE TABLE manifest_versions (
    collection BLOB NOT NULL, version INTEGER NOT NULL,
    PRIMARY KEY (collection, version)
) STRICT;
CREATE TABLE manifest_rows (
    collection BLOB NOT NULL, version INTEGER NOT NULL, idx INTEGER NOT NULL,
    book BLOB NOT NULL, source_rev INTEGER NOT NULL, source_digest BLOB NOT NULL,
    replacement_digest BLOB NOT NULL,
    PRIMARY KEY (collection, version, idx),
    UNIQUE (collection, version, book)
) STRICT;
";

pub struct SqliteStorage {
    connection: Connection,
}

#[derive(Debug)]
pub enum OpenError {
    /// The path could not be resolved or, for `create`, reserved.
    Io(io::Error),
    Sqlite(rusqlite::Error),
    /// Neither empty nor a Hub database of this schema; left unchanged.
    Foreign,
    /// A Hub database whose schema version does not match the current version
    /// on a non-migrating open; left unchanged.
    SchemaVersion(i64),
    /// A Hub database for another origin. Challenges, grants and receipts
    /// are bound to the origin they were issued under.
    Origin(String),
    /// WAL or `synchronous=FULL` did not take effect.
    Durability,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Sqlite(error) => write!(f, "{error}"),
            Self::Foreign => f.write_str("not an empty or Newt Hub database; left unchanged"),
            Self::SchemaVersion(version) => write!(
                f,
                "database schema version {version} is not the current version ({SCHEMA_VERSION}); left unchanged"
            ),
            Self::Origin(bound) => write!(f, "the database belongs to {bound}"),
            Self::Durability => f.write_str("WAL with synchronous=FULL is unavailable"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<rusqlite::Error> for OpenError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

/// What the file is, read without changing it.
enum Kind {
    Empty,
    Hub,
    Foreign,
}

fn kind(connection: &Connection) -> rusqlite::Result<Kind> {
    let read = |pragma| connection.pragma_query_value(None, pragma, |row| row.get::<_, i64>(0));
    let objects: i64 =
        connection.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
    Ok(match (read("application_id")?, read("user_version")?) {
        (APPLICATION_ID, 2..=SCHEMA_VERSION) => Kind::Hub,
        (0, 0) if objects == 0 => Kind::Empty,
        _ => Kind::Foreign,
    })
}

/// Refuse any file but an empty one or this origin's Hub database, without
/// changing it. True when the file is empty and needs its schema.
fn check(connection: &Connection, origin: &str) -> std::result::Result<bool, OpenError> {
    match kind(connection)? {
        Kind::Empty => Ok(true),
        Kind::Foreign => Err(OpenError::Foreign),
        Kind::Hub => {
            let bound: String =
                connection.query_row("SELECT origin FROM hub", [], |row| row.get(0))?;
            if bound == origin {
                Ok(false)
            } else {
                Err(OpenError::Origin(bound))
            }
        }
    }
}

impl SqliteStorage {
    /// Open the Hub database for `origin`, or initialize an empty file. Any
    /// other file, including another origin's Hub database, is refused
    /// before its journal mode or contents change. WAL with
    /// `synchronous=FULL` makes every acknowledged commit survive power loss;
    /// both are read back. A second connection, such as local provisioning,
    /// waits for the writer.
    pub fn open(path: &Path, origin: &str) -> std::result::Result<Self, OpenError> {
        // The bundled SQLite reads any name starting with `file:` as a URI
        // that can name another file. An absolute path never does.
        let path = std::path::absolute(path).map_err(OpenError::Io)?;
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        check(&connection, origin)?;
        let mode: String = connection.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        let synchronous: i64 =
            connection.pragma_query_value(None, "synchronous", |row| row.get(0))?;
        // 2 is FULL.
        if !mode.eq_ignore_ascii_case("wal") || synchronous != 2 {
            return Err(OpenError::Durability);
        }
        // Check again under the write lock: another process may have
        // initialized the file since.
        let setup = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let new = check(&setup, origin)?;
        let version = setup.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?;
        if new {
            setup.execute_batch(SCHEMA)?;
            setup.execute("INSERT INTO hub (origin) VALUES (?1)", [origin])?;
            setup.pragma_update(None, "application_id", APPLICATION_ID)?;
        }
        if version < 3 {
            setup.execute_batch(SETUP_SCHEMA)?;
        }
        if version < 4 {
            setup.execute_batch(CUTOVER_SCHEMA)?;
        }
        if version < 5 {
            setup.execute_batch(SETUP_JOIN_HISTORY_SCHEMA)?;
        }
        if version < 6 {
            // An existing fence has no begin challenge saved. Give it its
            // intent digest as the identifier so it can also be abandoned.
            setup.execute_batch(FENCE_SCHEMA)?;
            setup.execute_batch("UPDATE cutovers SET fence = intent;")?;
        }
        if version < 7 {
            setup.execute_batch(RENDEZVOUS_SCHEMA)?;
        }
        if version < 8 {
            setup.execute_batch(MERKLE_SCHEMA)?;
            setup.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        setup.commit()?;
        Ok(Self { connection })
    }

    /// Open an existing Hub database at the exact current schema version
    /// without creating, initializing, migrating or changing its journal mode.
    /// Returns the storage and the origin stored in the database.
    pub fn open_existing(path: &Path) -> std::result::Result<(Self, String), OpenError> {
        let path = std::path::absolute(path).map_err(OpenError::Io)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(Duration::from_secs(5))?;
        let read = |pragma| connection.pragma_query_value(None, pragma, |row| row.get::<_, i64>(0));
        let app_id = read("application_id")?;
        let version = read("user_version")?;
        if app_id != APPLICATION_ID {
            return Err(OpenError::Foreign);
        }
        if version != SCHEMA_VERSION {
            return Err(OpenError::SchemaVersion(version));
        }
        let origin: String =
            connection.query_row("SELECT origin FROM hub", [], |row| row.get(0))?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        let synchronous: i64 =
            connection.pragma_query_value(None, "synchronous", |row| row.get(0))?;
        if synchronous != 2 {
            return Err(OpenError::Durability);
        }
        Ok((Self { connection }, origin))
    }

    /// Initialize a new Hub database at `path`, refusing any file that
    /// already exists. The name is reserved atomically, then SQLite opens it
    /// again by name, so nothing may replace it in between. If a later step
    /// fails, the reserved file stays.
    pub fn create(path: &Path, origin: &str) -> std::result::Result<Self, OpenError> {
        fs::File::create_new(path).map_err(OpenError::Io)?;
        Self::open(path, origin)
    }
}

impl Storage for SqliteStorage {
    type Tx<'a> = SqliteTx<'a>;

    fn transaction<T>(
        &mut self,
        operation: impl FnOnce(&mut SqliteTx<'_>) -> Result<T>,
    ) -> Result<T> {
        let mut tx = SqliteTx(
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(storage)?,
        );
        // Dropping the transaction on error rolls it back.
        let value = operation(&mut tx)?;
        tx.0.commit().map_err(storage)?;
        Ok(value)
    }
}

pub struct SqliteTx<'a>(rusqlite::Transaction<'a>);

fn storage(_: rusqlite::Error) -> Error {
    Error::Storage
}

/// SQLite integers are signed; every stored counter fits below 2^63.
fn int(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::Storage)
}

fn uint(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| Error::Storage)
}

impl SqliteTx<'_> {
    fn find_rendezvous(
        &self,
        sql: &str,
        key: &dyn rusqlite::ToSql,
    ) -> Result<Option<Rendezvous>> {
        self.0
            .query_row(sql, [key], |row| {
                Ok(Rendezvous {
                    collection: row.get(0)?,
                    attempt: row.get(1)?,
                    code: row.get(2)?,
                    expires: u64::try_from(row.get::<_, i64>(3)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
                    joiner: match row.get(4)? {
                        Some(grant) => Some(RendezvousJoiner {
                            grant,
                            descriptor: row.get(5)?,
                        }),
                        None => None,
                    },
                })
            })
            .optional()
            .map_err(storage)
    }
}

impl Transaction for SqliteTx<'_> {
    fn collection_count(&mut self) -> Result<usize> {
        let count: i64 = self.0.query_row("SELECT count(*) FROM collections", [], |row| row.get(0)).map_err(storage)?;
        usize::try_from(count).map_err(|_| Error::Storage)
    }

    fn setup_collection(&mut self) -> Result<Option<Hash>> {
        let mut stmt = self
            .0
            .prepare("SELECT id FROM collections LIMIT 2")
            .map_err(storage)?;
        let mut rows = stmt.query([]).map_err(storage)?;
        let first = rows
            .next()
            .map_err(storage)?
            .map(|row| row.get(0))
            .transpose()
            .map_err(storage)?;
        if rows.next().map_err(storage)?.is_some() {
            return Err(Error::Refused);
        }
        Ok(first)
    }

    fn invite(&mut self) -> Result<Option<Invite>> {
        let row = self
            .0
            .query_row(
                "SELECT digest, collection, expires FROM setup_invite WHERE slot = 0",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(storage)?;
        row.map(|(digest, collection, expires)| {
            Ok(Invite {
                digest,
                collection,
                expires: uint(expires)?,
            })
        })
        .transpose()
    }

    fn set_invite(&mut self, invite: Option<Invite>) -> Result<()> {
        if let Some(Invite {
            digest,
            collection,
            expires,
        }) = invite
        {
            self.0
                .execute(
                    "INSERT OR REPLACE INTO setup_invite VALUES (0, ?1, ?2, ?3)",
                    params![digest, collection, int(expires)?],
                )
                .map_err(storage)?;
        } else {
            self.0
                .execute("DELETE FROM setup_invite WHERE slot = 0", [])
                .map_err(storage)?;
        }
        Ok(())
    }

    fn pending_join(&mut self) -> Result<Option<PendingJoin>> {
        let row = self
            .0
            .query_row(
                "SELECT collection, grant_id, expires, descriptor FROM pending_join WHERE slot = 0",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(storage)?;
        row.map(|(collection, grant, expires, descriptor)| {
            Ok(PendingJoin {
                collection,
                grant,
                expires: uint(expires)?,
                descriptor,
            })
        })
        .transpose()
    }

    fn set_pending_join(&mut self, pending: Option<PendingJoin>) -> Result<()> {
        if let Some(PendingJoin {
            collection,
            grant,
            expires,
            descriptor,
        }) = pending
        {
            self.0
                .execute(
                    "INSERT OR REPLACE INTO pending_join VALUES (0, ?1, ?2, ?3, ?4)",
                    params![collection, grant, int(expires)?, descriptor],
                )
                .map_err(storage)?;
        } else {
            self.0
                .execute("DELETE FROM pending_join WHERE slot = 0", [])
                .map_err(storage)?;
        }
        Ok(())
    }

    fn rendezvous(&mut self, collection: &Hash) -> Result<Option<Rendezvous>> {
        self.find_rendezvous(
            "SELECT collection, attempt, code, expires, grant_id, descriptor
             FROM pairing_rendezvous WHERE collection = ?1",
            collection,
        )
    }

    fn rendezvous_by_code(&mut self, code: u32) -> Result<Option<Rendezvous>> {
        self.find_rendezvous(
            "SELECT collection, attempt, code, expires, grant_id, descriptor
             FROM pairing_rendezvous WHERE code = ?1",
            &code,
        )
    }

    fn save_rendezvous(&mut self, row: Rendezvous) -> Result<()> {
        let (grant, descriptor) = match row.joiner {
            Some(joiner) => (Some(joiner.grant), Some(joiner.descriptor)),
            None => (None, None),
        };
        self.0
            .execute(
                "INSERT INTO pairing_rendezvous (collection, attempt, code, expires, grant_id, descriptor)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(collection) DO UPDATE SET attempt = excluded.attempt,
                    code = excluded.code, expires = excluded.expires,
                    grant_id = excluded.grant_id, descriptor = excluded.descriptor",
                params![row.collection, row.attempt, row.code, int(row.expires)?, grant, descriptor],
            )
            .map_err(storage)?;
        Ok(())
    }

    fn delete_rendezvous(&mut self, collection: &Hash) -> Result<()> {
        self.0
            .execute("DELETE FROM pairing_rendezvous WHERE collection = ?1", [collection])
            .map_err(storage)?;
        Ok(())
    }

    fn prune_rendezvous(&mut self, now: u64) -> Result<()> {
        self.0
            .execute("DELETE FROM pairing_rendezvous WHERE expires <= ?1", [int(now)?])
            .map_err(storage)?;
        Ok(())
    }

    fn expire_pairing_grant(&mut self, id: &Id) -> Result<()> {
        self.0
            .execute("UPDATE grants SET expires = 0 WHERE id = ?1 AND expires IS NOT NULL", [id])
            .map_err(storage)?;
        Ok(())
    }

    fn record_setup_join(&mut self, collection: Hash, descriptor: Vec<u8>) -> Result<()> {
        self.0
            .execute(
                "INSERT OR IGNORE INTO setup_joins (collection, descriptor) VALUES (?1, ?2)",
                params![collection, descriptor],
            )
            .map_err(storage)?;
        Ok(())
    }

    fn has_setup_join(&mut self, collection: &Hash, descriptor: &[u8]) -> Result<bool> {
        self.0
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM setup_joins WHERE collection = ?1 AND descriptor = ?2)",
                params![collection, descriptor],
                |row| row.get(0),
            )
            .map_err(storage)
    }

    fn clear_setup_join(&mut self, collection: &Hash, descriptor: &[u8]) -> Result<()> {
        self.0
            .execute(
                "DELETE FROM setup_joins WHERE collection = ?1 AND descriptor = ?2",
                params![collection, descriptor],
            )
            .map_err(storage)?;
        Ok(())
    }

    fn activate_join_grant(&mut self, id: &Id, device: Id) -> Result<()> {
        let changed = self.0.execute(
            "UPDATE grants SET scope = ?2, expires = NULL WHERE id = ?1 AND expires IS NOT NULL",
            params![id, device],
        ).map_err(storage)?;
        if changed != 1 {
            return Err(Error::Storage);
        }
        Ok(())
    }

    fn manage_setup(&mut self, collection: Hash) -> Result<()> {
        self.0
            .execute(
                "INSERT OR IGNORE INTO setup_managed VALUES (?1)",
                [collection],
            )
            .map_err(storage)?;
        Ok(())
    }

    fn setup_managed(&mut self, collection: &Hash) -> Result<bool> {
        self.0
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM setup_managed WHERE collection = ?1)",
                [collection],
                |row| row.get(0),
            )
            .map_err(storage)
    }

    fn collection(&mut self, id: &Hash) -> Result<Option<Collection>> {
        let Some((genesis, fenced)) = self
            .0
            .query_row(
                "SELECT genesis, fenced FROM collections WHERE id = ?1",
                [id],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, bool>(1)?)),
            )
            .optional()
            .map_err(storage)?
        else {
            return Ok(None);
        };
        let mut statement = self
            .0
            .prepare_cached("SELECT bytes FROM successors WHERE collection = ?1 ORDER BY position")
            .map_err(storage)?;
        let successors = statement
            .query_map([id], |row| row.get(0))
            .and_then(Iterator::collect)
            .map_err(storage)?;
        Ok(Some(Collection {
            genesis,
            successors,
            fenced,
        }))
    }

    fn save_collection(&mut self, id: Hash, value: Collection) -> Result<()> {
        self.0
            .execute(
                "INSERT OR REPLACE INTO collections (id, genesis, fenced) VALUES (?1, ?2, ?3)",
                params![id, value.genesis, value.fenced],
            )
            .map_err(storage)?;
        self.0
            .execute("DELETE FROM successors WHERE collection = ?1", [id])
            .map_err(storage)?;
        for (position, bytes) in value.successors.iter().enumerate() {
            self.0
                .execute(
                    "INSERT INTO successors (collection, position, bytes) VALUES (?1, ?2, ?3)",
                    params![id, position as i64, bytes],
                )
                .map_err(storage)?;
        }
        Ok(())
    }

    fn grant(&mut self, id: &Id) -> Result<Option<Grant>> {
        self.0
            .query_row(
                "SELECT collection, service_key, scope, expires FROM grants WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(storage)?
            .map(
                |(collection, service_key, scope, expires): (_, _, _, Option<i64>)| {
                    Ok(Grant {
                        collection,
                        service_key,
                        scope: match expires {
                            None => Scope::Device(scope),
                            Some(expires) => Scope::Pairing {
                                attempt: scope,
                                expires: uint(expires)?,
                            },
                        },
                    })
                },
            )
            .transpose()
    }

    fn has_device_grant(
        &mut self,
        collection: &Hash,
        device: &Id,
        service_key: &[u8; 65],
    ) -> Result<bool> {
        self.0
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM grants
                 WHERE collection = ?1 AND scope = ?2 AND service_key = ?3 AND expires IS NULL)",
                params![collection, device, service_key],
                |row| row.get(0),
            )
            .map_err(storage)
    }

    fn save_grant(&mut self, id: Id, grant: Grant) -> Result<()> {
        let (scope, expires) = match grant.scope {
            Scope::Device(device) => (device, None),
            Scope::Pairing { attempt, expires } => (attempt, Some(int(expires)?)),
        };
        // A reused ID means the entropy failed; the primary key refuses it.
        self.0
            .execute(
                "INSERT INTO grants (id, collection, service_key, scope, expires)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id, grant.collection, grant.service_key, scope, expires],
            )
            .map_err(|error| match error.sqlite_error_code() {
                Some(rusqlite::ErrorCode::ConstraintViolation) => Error::Entropy,
                _ => Error::Storage,
            })?;
        Ok(())
    }

    fn challenge(&mut self, grant: &Id) -> Result<Option<Challenge>> {
        self.0
            .query_row(
                "SELECT nonce, expires FROM challenges WHERE grant_id = ?1",
                [grant],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(storage)?
            .map(|(nonce, expires)| {
                Ok(Challenge {
                    nonce,
                    expires: uint(expires)?,
                })
            })
            .transpose()
    }

    fn save_challenge(&mut self, grant: Id, challenge: Option<Challenge>) -> Result<()> {
        match challenge {
            Some(challenge) => self.0.execute(
                "INSERT OR REPLACE INTO challenges (grant_id, nonce, expires) VALUES (?1, ?2, ?3)",
                params![grant, challenge.nonce, int(challenge.expires)?],
            ),
            None => self
                .0
                .execute("DELETE FROM challenges WHERE grant_id = ?1", [grant]),
        }
        .map_err(storage)?;
        Ok(())
    }

    fn wrap(
        &mut self,
        collection: &Hash,
        issuing: &Hash,
        recipient: &Id,
    ) -> Result<Option<Vec<u8>>> {
        self.0
            .query_row(
                "SELECT bytes FROM wraps WHERE collection = ?1 AND issuing = ?2 AND recipient = ?3",
                params![collection, issuing, recipient],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)
    }

    fn save_wrap(
        &mut self,
        collection: Hash,
        issuing: Hash,
        recipient: Id,
        wrap: Vec<u8>,
    ) -> Result<()> {
        self.0
            .execute(
                "INSERT INTO wraps (collection, issuing, recipient, bytes) VALUES (?1, ?2, ?3, ?4)",
                params![collection, issuing, recipient, wrap],
            )
            .map_err(storage)?;
        Ok(())
    }

    fn delete_wrap(&mut self, collection: &Hash, issuing: &Hash, recipient: &Id) -> Result<()> {
        self.0
            .execute(
                "DELETE FROM wraps WHERE collection = ?1 AND issuing = ?2 AND recipient = ?3",
                params![collection, issuing, recipient],
            )
            .map_err(storage)?;
        Ok(())
    }

    fn relay(&mut self, collection: &Hash) -> Result<Option<Relay>> {
        let Some((attempt, expires)) = self
            .0
            .query_row(
                "SELECT attempt, expires FROM relays WHERE collection = ?1",
                [collection],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(storage)?
        else {
            return Ok(None);
        };
        let mut statement = self
            .0
            .prepare_cached(
                "SELECT message FROM relay_messages WHERE collection = ?1 ORDER BY step",
            )
            .map_err(storage)?;
        let messages = statement
            .query_map([collection], |row| row.get(0))
            .and_then(Iterator::collect)
            .map_err(storage)?;
        Ok(Some(Relay {
            attempt,
            expires: uint(expires)?,
            messages,
        }))
    }

    fn save_relay(&mut self, collection: Hash, relay: Relay) -> Result<()> {
        self.0
            .execute(
                "INSERT OR REPLACE INTO relays (collection, attempt, expires) VALUES (?1, ?2, ?3)",
                params![collection, relay.attempt, int(relay.expires)?],
            )
            .map_err(storage)?;
        self.0
            .execute(
                "DELETE FROM relay_messages WHERE collection = ?1",
                [collection],
            )
            .map_err(storage)?;
        for (step, message) in relay.messages.iter().enumerate() {
            self.0
                .execute(
                    "INSERT INTO relay_messages (collection, step, message) VALUES (?1, ?2, ?3)",
                    params![collection, step as i64, message],
                )
                .map_err(storage)?;
        }
        Ok(())
    }

    fn record(&mut self, collection: &Hash, book: &Id) -> Result<Option<Record>> {
        self.0
            .query_row(
                "SELECT revision, digest, envelope FROM records WHERE collection = ?1 AND book = ?2",
                params![collection, book],
                |row| {
                    Ok(Record {
                        revision: row.get(0)?,
                        digest: row.get(1)?,
                        envelope: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(storage)
    }

    fn record_count(&mut self, collection: &Hash) -> Result<usize> {
        self.0
            .query_row(
                "SELECT count(*) FROM records WHERE collection = ?1",
                [collection],
                |row| row.get::<_, i64>(0),
            )
            .map_err(storage)
            .and_then(|count| usize::try_from(count).map_err(|_| Error::Storage))
    }

    fn save_record(&mut self, collection: Hash, book: Id, record: Record) -> Result<()> {
        self.0
            .execute(
                "INSERT OR REPLACE INTO records (collection, book, revision, digest, envelope)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    collection,
                    book,
                    record.revision,
                    record.digest,
                    record.envelope
                ],
            )
            .map_err(storage)?;
        Ok(())
    }

    fn inventory(&mut self, collection: &Hash) -> Result<Vec<Source>> {
        let mut statement = self.0.prepare_cached(
            "SELECT book, revision, digest FROM records WHERE collection = ?1 ORDER BY book",
        ).map_err(storage)?;
        statement.query_map([collection], |row| Ok(Source {
            book: row.get(0)?, revision: row.get(1)?, digest: row.get(2)?,
        })).and_then(Iterator::collect).map_err(storage)
    }

    fn cutover(&mut self, collection: &Hash) -> Result<Option<Cutover>> {
        self.0.query_row(
            "SELECT intent, core, fence, source_count, inventory_root FROM cutovers WHERE collection = ?1",
            [collection],
            |row| Ok(Cutover {
                intent: row.get(0)?, core: row.get(1)?, fence: row.get(2)?,
                inventory: match row.get::<_, Option<u32>>(3)? {
                    Some(count) => Some(newt_hub_protocol::merkle::Root { count, hash: row.get(4)? }),
                    None => None,
                },
            }),
        ).optional().map_err(storage)
    }

    fn save_cutover(&mut self, collection: Hash, cutover: Option<Cutover>) -> Result<()> {
        if let Some(row) = cutover {
            self.0.execute(
                "INSERT INTO cutovers (collection, intent, core, fence, source_count, inventory_root)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![collection, row.intent, row.core, row.fence,
                        row.inventory.map(|root| root.count), row.inventory.map(|root| root.hash)],
            ).map_err(storage)?;
        } else {
            self.0.execute("DELETE FROM staged_records WHERE collection = ?1", [collection]).map_err(storage)?;
            self.0.execute("DELETE FROM cutovers WHERE collection = ?1", [collection]).map_err(storage)?;
        }
        Ok(())
    }

    fn manifest(&mut self, collection: &Hash, version: u64) -> Result<Vec<ManifestEntry>> {
        let mut statement = self.0.prepare_cached(
            "SELECT book, source_rev, source_digest, replacement_digest
             FROM manifest_rows WHERE collection = ?1 AND version = ?2 ORDER BY idx",
        ).map_err(storage)?;
        statement.query_map(params![collection, i64::try_from(version).map_err(|_| Error::Storage)?], |row| Ok(ManifestEntry {
            source: Source { book: row.get(0)?, revision: row.get(1)?, digest: row.get(2)? },
            replacement: row.get(3)?,
        })).and_then(Iterator::collect).map_err(storage)
    }

    fn save_manifest(&mut self, collection: Hash, version: u64, rows: Vec<ManifestEntry>) -> Result<()> {
        let version = i64::try_from(version).map_err(|_| Error::Storage)?;
        self.0.execute(
            "INSERT INTO manifest_versions VALUES (?1, ?2)",
            params![collection, version],
        ).map_err(storage)?;
        let mut insert = self.0.prepare_cached(
            "INSERT INTO manifest_rows
             (collection, version, idx, book, source_rev, source_digest, replacement_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        ).map_err(storage)?;
        for (index, entry) in rows.into_iter().enumerate() {
            insert.execute(params![collection, version, index as u32, entry.source.book,
                entry.source.revision, entry.source.digest, entry.replacement]).map_err(storage)?;
        }
        Ok(())
    }

    fn retired(&mut self, collection: &Hash, device: &Id) -> Result<bool> {
        self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM retired_devices WHERE collection = ?1 AND device = ?2)",
            params![collection, device], |row| row.get(0),
        ).map_err(storage)
    }

    fn retire(&mut self, collection: Hash, device: Id) -> Result<()> {
        self.0.execute("INSERT OR IGNORE INTO retired_devices VALUES (?1, ?2)", params![collection, device])
            .map_err(storage)?;
        Ok(())
    }

    fn staged_record(&mut self, collection: &Hash, book: &Id) -> Result<Option<Record>> {
        self.0.query_row(
            "SELECT revision, digest, envelope FROM staged_records WHERE collection = ?1 AND book = ?2",
            params![collection, book],
            |row| Ok(Record { revision: row.get(0)?, digest: row.get(1)?, envelope: row.get(2)? }),
        ).optional().map_err(storage)
    }

    fn stage_record(&mut self, collection: Hash, book: Id, record: Record) -> Result<()> {
        self.0.execute("INSERT OR REPLACE INTO staged_records VALUES (?1, ?2, ?3, ?4, ?5)",
            params![collection, book, record.revision, record.digest, record.envelope],
        ).map_err(storage)?;
        Ok(())
    }

    fn receipt(&mut self, key: &ReceiptKey) -> Result<Option<Receipt>> {
        self.0
            .query_row(
                "SELECT collection, epoch, outcome, identity, expires FROM receipts
                 WHERE grant_id = ?1 AND operation = ?2 AND request = ?3",
                params![key.grant, int(key.operation)?, key.request],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(storage)?
            .map(|(collection, epoch, outcome, identity, expires)| {
                Ok(Receipt {
                    collection,
                    epoch: uint(epoch)?,
                    outcome: uint(outcome)?,
                    identity,
                    expires: uint(expires)?,
                })
            })
            .transpose()
    }

    fn save_receipt(&mut self, key: ReceiptKey, receipt: Receipt, now: u64) -> Result<()> {
        let operation = int(key.operation)?;
        self.0
            .execute("DELETE FROM receipts WHERE expires <= ?1", [int(now)?])
            .map_err(storage)?;
        // Evict the oldest row of a full collection, in the memory store's order.
        self.0
            .execute(
                "DELETE FROM receipts WHERE rowid = (
                     SELECT rowid FROM receipts WHERE collection = ?1
                     ORDER BY expires, grant_id, operation, request LIMIT 1)
                 AND (SELECT count(*) FROM receipts WHERE collection = ?1) >= ?2
                 AND NOT EXISTS (SELECT 1 FROM receipts
                     WHERE grant_id = ?3 AND operation = ?4 AND request = ?5)",
                params![
                    receipt.collection,
                    MAX_RECEIPTS,
                    key.grant,
                    operation,
                    key.request
                ],
            )
            .map_err(storage)?;
        self.0
            .execute(
                "INSERT OR REPLACE INTO receipts
                 (grant_id, operation, request, collection, epoch, outcome, identity, expires)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    key.grant,
                    operation,
                    key.request,
                    receipt.collection,
                    int(receipt.epoch)?,
                    int(receipt.outcome)?,
                    receipt.identity,
                    int(receipt.expires)?
                ],
            )
            .map_err(storage)?;
        Ok(())
    }
}
