//! SQLite storage behind the Hub's transaction trait. Each Hub transaction is
//! one `BEGIN IMMEDIATE` transaction, so a crash leaves the old or the new
//! state, never a mix.

use std::{path::Path, time::Duration};

use newt_hub_protocol::hub::{
    Error, Hash, Id, Result,
    storage::{
        Challenge, Collection, Grant, Receipt, ReceiptKey, Record, Relay, Scope, Storage,
        Transaction,
    },
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

const SCHEMA_VERSION: i64 = 1;
// Matches the core's per-collection receipt bound.
const MAX_RECEIPTS: i64 = 256;

const SCHEMA: &str = "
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

pub struct SqliteStorage {
    connection: Connection,
}

impl SqliteStorage {
    /// Open or create the database. WAL with `synchronous=FULL` makes every
    /// acknowledged commit survive power loss; both are read back. A second
    /// connection, such as local provisioning, waits for the writer.
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        let mode: String = connection.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        let synchronous: i64 =
            connection.pragma_query_value(None, "synchronous", |row| row.get(0))?;
        // 2 is FULL.
        if !mode.eq_ignore_ascii_case("wal") || synchronous != 2 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let setup = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = setup.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match version {
            0 => {
                setup.execute_batch(SCHEMA)?;
                setup.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
            SCHEMA_VERSION => {}
            _ => return Err(rusqlite::Error::InvalidQuery),
        }
        setup.commit()?;
        Ok(Self { connection })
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

impl Transaction for SqliteTx<'_> {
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
