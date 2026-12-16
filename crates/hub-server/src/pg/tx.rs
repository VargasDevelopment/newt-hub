//! One Hub transaction on the storage connection.

use std::collections::{BTreeMap, HashMap};

use newt_hub_protocol::hub::{
    Error, Hash, Id, Result,
    storage::{
        Challenge, Collection, Cutover, Grant, Invite, ManifestEntry, PendingJoin, Purged, Receipt,
        ReceiptKey, Record, Relay, Rendezvous, RendezvousJoiner, Scope, Source, Transaction,
    },
};
use newt_hub_protocol::merkle::Root;
use postgres::{Client, IsolationLevel, Row, Statement, error::SqlState, types::ToSql};

use super::{Fault, WRITE_KEY};

mod purge;

// Matches the core's per-collection receipt bound.
const MAX_RECEIPTS: i64 = 256;

pub struct PgTx<'a> {
    tx: postgres::Transaction<'a>,
    statements: &'a mut HashMap<&'static str, Statement>,
    // Set by the first storage failure. PostgreSQL may have aborted the
    // transaction, so every later call fails and the transaction never
    // commits. Every `Error::Storage` a method returns sets it first.
    failed: Option<Fault>,
    // A cutover commit reads and writes thousands of places. Each statement
    // costs a network round trip, so saved records wait here until the next
    // read of `records` or the commit and are written in one statement, and
    // the first staged lookup reads every staged row of its collection.
    unsaved: BTreeMap<(Hash, Id), Record>,
    staged: Option<(Hash, HashMap<Id, Record>)>,
}

/// Run `operation` as one transaction under the write lock and commit it
/// unless it failed or a statement in it failed.
pub(super) fn run<T>(
    client: &mut Client,
    statements: &mut HashMap<&'static str, Statement>,
    fault: &mut Option<Fault>,
    operation: impl FnOnce(&mut PgTx<'_>) -> Result<T>,
) -> Result<T> {
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start();
    match tx {
        Ok(tx) => complete(tx, statements, fault, operation),
        Err(error) => {
            *fault = Some(classify(&error));
            Err(Error::Storage)
        }
    }
}

/// Run `operation` as a savepoint of the caller's open transaction, which a
/// failure poisons like any other: the caller can then only roll back.
pub(super) fn within<T>(
    outer: &mut postgres::Transaction<'_>,
    operation: impl FnOnce(&mut PgTx<'_>) -> Result<T>,
) -> Result<T> {
    let tx = outer.transaction().map_err(|_| Error::Storage)?;
    complete(tx, &mut HashMap::new(), &mut None, operation)
}

fn complete<T>(
    tx: postgres::Transaction<'_>,
    statements: &mut HashMap<&'static str, Statement>,
    fault: &mut Option<Fault>,
    operation: impl FnOnce(&mut PgTx<'_>) -> Result<T>,
) -> Result<T> {
    let mut tx = PgTx {
        tx,
        statements,
        failed: None,
        unsaved: BTreeMap::new(),
        staged: None,
    };
    let result = tx
        .lock()
        .and_then(|()| operation(&mut tx))
        .and_then(|value| tx.save_records().map(|()| value));
    let PgTx { tx, failed, .. } = tx;
    *fault = failed;
    // Dropping the transaction on error rolls it back.
    let value = result?;
    if fault.is_some() {
        return Err(Error::Storage);
    }
    tx.commit().map_err(|error| {
        *fault = Some(classify(&error));
        Error::Storage
    })?;
    Ok(value)
}

/// The write lock rules out serialization failures and deadlocks, so either
/// one is reported apart from an ordinary outage.
fn classify(error: &postgres::Error) -> Fault {
    match error.code() {
        Some(&SqlState::T_R_SERIALIZATION_FAILURE | &SqlState::T_R_DEADLOCK_DETECTED) => {
            Fault::Serialization
        }
        _ => Fault::Unavailable,
    }
}

impl PgTx<'_> {
    /// Refuse every call after a failure, including ones served from the
    /// adapter's buffers.
    fn live(&self) -> Result<()> {
        match self.failed {
            Some(_) => Err(Error::Storage),
            None => Ok(()),
        }
    }

    fn statement(&mut self, sql: &'static str) -> Result<Statement> {
        self.live()?;
        if let Some(statement) = self.statements.get(sql) {
            return Ok(statement.clone());
        }
        let statement = self.tx.prepare(sql).map_err(|error| self.fail(&error))?;
        self.statements.insert(sql, statement.clone());
        Ok(statement)
    }

    /// Take the write lock, then check in the same round trip that a commit
    /// is still durable: `fsync` and `full_page_writes` can be reloaded after
    /// the Hub connected. This catches a misconfigured server, not a reload
    /// during a transaction: turning `fsync` off can also lose commits made
    /// before it, so keeping it on is the operator's duty.
    fn lock(&mut self) -> Result<()> {
        let durable = self.one(
            "SELECT current_setting('fsync') = 'on' AND current_setting('full_page_writes') = 'on'
             FROM pg_advisory_xact_lock($1)",
            &[&WRITE_KEY],
            |row| get::<bool>(row, 0),
        )?;
        if durable != Some(true) {
            return Err(self.refuse(Fault::Durability));
        }
        Ok(())
    }

    fn fail(&mut self, error: &postgres::Error) -> Error {
        self.refuse(classify(error))
    }

    /// Poison the transaction; the first failure is the one reported.
    fn refuse(&mut self, fault: Fault) -> Error {
        self.failed.get_or_insert(fault);
        Error::Storage
    }

    /// Every unsigned value is stored as a bigint.
    fn int(&mut self, value: u64) -> Result<i64> {
        i64::try_from(value).map_err(|_| self.refuse(Fault::Unavailable))
    }

    fn execute(&mut self, sql: &'static str, params: &[&(dyn ToSql + Sync)]) -> Result<u64> {
        let statement = self.statement(sql)?;
        self.tx
            .execute(&statement, params)
            .map_err(|error| self.fail(&error))
    }

    /// Every row, decoded. A row that does not decode poisons the
    /// transaction like a failed statement.
    fn all<T>(
        &mut self,
        sql: &'static str,
        params: &[&(dyn ToSql + Sync)],
        decode: impl FnMut(&Row) -> Result<T>,
    ) -> Result<Vec<T>> {
        let statement = self.statement(sql)?;
        let rows = self
            .tx
            .query(&statement, params)
            .map_err(|error| self.fail(&error))?;
        rows.iter()
            .map(decode)
            .collect::<Result<Vec<T>>>()
            .map_err(|_| self.refuse(Fault::Unavailable))
    }

    fn one<T>(
        &mut self,
        sql: &'static str,
        params: &[&(dyn ToSql + Sync)],
        decode: impl FnMut(&Row) -> Result<T>,
    ) -> Result<Option<T>> {
        let mut rows = self.all(sql, params, decode)?;
        if rows.len() > 1 {
            return Err(self.refuse(Fault::Unavailable));
        }
        Ok(rows.pop())
    }

    fn exists(&mut self, sql: &'static str, params: &[&(dyn ToSql + Sync)]) -> Result<bool> {
        Ok(self.one(sql, params, |row| get(row, 0))?.unwrap_or(false))
    }

    fn count(&mut self, sql: &'static str, params: &[&(dyn ToSql + Sync)]) -> Result<usize> {
        match self.one(sql, params, |row| unsigned(row, 0))? {
            Some(count) => Ok(count),
            None => Err(self.refuse(Fault::Unavailable)),
        }
    }

    fn find_rendezvous(
        &mut self,
        sql: &'static str,
        key: &(dyn ToSql + Sync),
    ) -> Result<Option<Rendezvous>> {
        self.one(sql, &[key], |row| {
            Ok(Rendezvous {
                collection: fixed(row, 0)?,
                attempt: fixed(row, 1)?,
                code: unsigned(row, 2)?,
                expires: unsigned(row, 3)?,
                joiner: match get::<Option<&[u8]>>(row, 4)? {
                    Some(grant) => Some(RendezvousJoiner {
                        grant: grant.try_into().map_err(|_| Error::Storage)?,
                        descriptor: get(row, 5)?,
                    }),
                    None => None,
                },
            })
        })
    }

    /// Write the records saved since the last read of `records`.
    fn save_records(&mut self) -> Result<()> {
        if self.unsaved.is_empty() {
            return Ok(());
        }
        let unsaved = std::mem::take(&mut self.unsaved);
        let mut collections = Vec::with_capacity(unsaved.len());
        let mut books = Vec::with_capacity(unsaved.len());
        let mut revisions = Vec::with_capacity(unsaved.len());
        let mut digests = Vec::with_capacity(unsaved.len());
        let mut envelopes = Vec::with_capacity(unsaved.len());
        for ((collection, book), record) in &unsaved {
            collections.push(&collection[..]);
            books.push(&book[..]);
            revisions.push(i64::from(record.revision));
            digests.push(&record.digest[..]);
            envelopes.push(&record.envelope[..]);
        }
        self.execute(
            "INSERT INTO records (collection, book, revision, digest, envelope)
             SELECT * FROM unnest($1::bytea[], $2::bytea[], $3::bigint[], $4::bytea[], $5::bytea[])
             ON CONFLICT (collection, book) DO UPDATE SET revision = excluded.revision,
                digest = excluded.digest, envelope = excluded.envelope",
            &[&collections, &books, &revisions, &digests, &envelopes],
        )?;
        Ok(())
    }
}

fn get<'r, T: postgres::types::FromSql<'r>>(row: &'r Row, index: usize) -> Result<T> {
    row.try_get(index).map_err(|_| Error::Storage)
}

fn fixed<const N: usize>(row: &Row, index: usize) -> Result<[u8; N]> {
    get::<&[u8]>(row, index)?
        .try_into()
        .map_err(|_| Error::Storage)
}

fn fixed_opt<const N: usize>(row: &Row, index: usize) -> Result<Option<[u8; N]>> {
    get::<Option<&[u8]>>(row, index)?
        .map(|bytes| bytes.try_into().map_err(|_| Error::Storage))
        .transpose()
}

/// Every unsigned value is stored as a bigint within its type's range.
fn unsigned<T: TryFrom<i64>>(row: &Row, index: usize) -> Result<T> {
    T::try_from(get::<i64>(row, index)?).map_err(|_| Error::Storage)
}

fn record(row: &Row) -> Result<Record> {
    Ok(Record {
        revision: unsigned(row, 0)?,
        digest: fixed(row, 1)?,
        envelope: get(row, 2)?,
    })
}

fn source(row: &Row) -> Result<Source> {
    Ok(Source {
        book: fixed(row, 0)?,
        revision: unsigned(row, 1)?,
        digest: fixed(row, 2)?,
    })
}

impl Transaction for PgTx<'_> {
    fn collection_count(&mut self) -> Result<usize> {
        self.count("SELECT count(*) FROM collections", &[])
    }

    fn setup_collection(&mut self) -> Result<Option<Hash>> {
        let ids = self.all("SELECT id FROM collections LIMIT 2", &[], |row| {
            fixed(row, 0)
        })?;
        match ids[..] {
            [] => Ok(None),
            [id] => Ok(Some(id)),
            _ => Err(Error::Refused),
        }
    }

    fn invite(&mut self) -> Result<Option<Invite>> {
        self.one(
            "SELECT digest, collection, expires FROM setup_invite WHERE slot = 0",
            &[],
            |row| {
                Ok(Invite {
                    digest: fixed(row, 0)?,
                    collection: fixed_opt(row, 1)?,
                    expires: unsigned(row, 2)?,
                })
            },
        )
    }

    fn set_invite(&mut self, invite: Option<Invite>) -> Result<()> {
        match invite {
            Some(invite) => {
                let expires = self.int(invite.expires)?;
                self.execute(
                "INSERT INTO setup_invite (slot, digest, collection, expires) VALUES (0, $1, $2, $3)
                 ON CONFLICT (slot) DO UPDATE SET digest = excluded.digest,
                    collection = excluded.collection, expires = excluded.expires",
                &[
                    &&invite.digest[..],
                    &invite.collection.as_ref().map(|id| &id[..]),
                    &expires,
                ],
                )
            }
            None => self.execute("DELETE FROM setup_invite WHERE slot = 0", &[]),
        }?;
        Ok(())
    }

    fn pending_join(&mut self) -> Result<Option<PendingJoin>> {
        self.one(
            "SELECT collection, grant_id, expires, descriptor FROM pending_join WHERE slot = 0",
            &[],
            |row| {
                Ok(PendingJoin {
                    collection: fixed(row, 0)?,
                    grant: fixed(row, 1)?,
                    expires: unsigned(row, 2)?,
                    descriptor: get(row, 3)?,
                })
            },
        )
    }

    fn set_pending_join(&mut self, pending: Option<PendingJoin>) -> Result<()> {
        match pending {
            Some(pending) => {
                let expires = self.int(pending.expires)?;
                self.execute(
                    "INSERT INTO pending_join (slot, collection, grant_id, expires, descriptor)
                 VALUES (0, $1, $2, $3, $4)
                 ON CONFLICT (slot) DO UPDATE SET collection = excluded.collection,
                    grant_id = excluded.grant_id, expires = excluded.expires,
                    descriptor = excluded.descriptor",
                    &[
                        &&pending.collection[..],
                        &&pending.grant[..],
                        &expires,
                        &pending.descriptor,
                    ],
                )
            }
            None => self.execute("DELETE FROM pending_join WHERE slot = 0", &[]),
        }?;
        Ok(())
    }

    fn rendezvous(&mut self, collection: &Hash) -> Result<Option<Rendezvous>> {
        self.find_rendezvous(
            "SELECT collection, attempt, code, expires, grant_id, descriptor
             FROM pairing_rendezvous WHERE collection = $1",
            &&collection[..],
        )
    }

    fn rendezvous_by_code(&mut self, code: u32) -> Result<Option<Rendezvous>> {
        self.find_rendezvous(
            "SELECT collection, attempt, code, expires, grant_id, descriptor
             FROM pairing_rendezvous WHERE code = $1",
            &i64::from(code),
        )
    }

    fn save_rendezvous(&mut self, row: Rendezvous) -> Result<()> {
        let (grant, descriptor) = match &row.joiner {
            Some(joiner) => (Some(&joiner.grant[..]), Some(&joiner.descriptor[..])),
            None => (None, None),
        };
        let expires = self.int(row.expires)?;
        self.execute(
            "INSERT INTO pairing_rendezvous (collection, attempt, code, expires, grant_id, descriptor)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (collection) DO UPDATE SET attempt = excluded.attempt,
                code = excluded.code, expires = excluded.expires,
                grant_id = excluded.grant_id, descriptor = excluded.descriptor",
            &[
                &&row.collection[..],
                &&row.attempt[..],
                &i64::from(row.code),
                &expires,
                &grant,
                &descriptor,
            ],
        )?;
        Ok(())
    }

    fn delete_rendezvous(&mut self, collection: &Hash) -> Result<()> {
        self.execute(
            "DELETE FROM pairing_rendezvous WHERE collection = $1",
            &[&&collection[..]],
        )?;
        Ok(())
    }

    fn prune_rendezvous(&mut self, now: u64) -> Result<()> {
        let now = self.int(now)?;
        self.execute(
            "DELETE FROM pairing_rendezvous WHERE expires <= $1",
            &[&now],
        )?;
        Ok(())
    }

    fn expire_pairing_grant(&mut self, id: &Id) -> Result<()> {
        self.execute(
            "UPDATE grants SET expires = 0 WHERE id = $1 AND expires IS NOT NULL",
            &[&&id[..]],
        )?;
        Ok(())
    }

    fn record_setup_join(&mut self, collection: Hash, descriptor: Vec<u8>) -> Result<()> {
        self.execute(
            "INSERT INTO setup_joins (collection, descriptor) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
            &[&&collection[..], &descriptor],
        )?;
        Ok(())
    }

    fn has_setup_join(&mut self, collection: &Hash, descriptor: &[u8]) -> Result<bool> {
        self.exists(
            "SELECT EXISTS (SELECT 1 FROM setup_joins WHERE collection = $1 AND descriptor = $2)",
            &[&&collection[..], &descriptor],
        )
    }

    fn clear_setup_join(&mut self, collection: &Hash, descriptor: &[u8]) -> Result<()> {
        self.execute(
            "DELETE FROM setup_joins WHERE collection = $1 AND descriptor = $2",
            &[&&collection[..], &descriptor],
        )?;
        Ok(())
    }

    fn activate_join_grant(&mut self, id: &Id, device: Id) -> Result<()> {
        let changed = self.execute(
            "UPDATE grants SET scope = $2, expires = NULL WHERE id = $1 AND expires IS NOT NULL",
            &[&&id[..], &&device[..]],
        )?;
        if changed != 1 {
            return Err(self.refuse(Fault::Unavailable));
        }
        Ok(())
    }

    fn manage_setup(&mut self, collection: Hash) -> Result<()> {
        self.execute(
            "INSERT INTO setup_managed (collection) VALUES ($1) ON CONFLICT DO NOTHING",
            &[&&collection[..]],
        )?;
        Ok(())
    }

    fn setup_managed(&mut self, collection: &Hash) -> Result<bool> {
        self.exists(
            "SELECT EXISTS (SELECT 1 FROM setup_managed WHERE collection = $1)",
            &[&&collection[..]],
        )
    }

    fn collection(&mut self, id: &Hash) -> Result<Option<Collection>> {
        let Some((genesis, fenced)) = self.one(
            "SELECT genesis, fenced FROM collections WHERE id = $1",
            &[&&id[..]],
            |row| Ok((get(row, 0)?, get(row, 1)?)),
        )?
        else {
            return Ok(None);
        };
        let successors = self.all(
            "SELECT bytes FROM successors WHERE collection = $1 ORDER BY position",
            &[&&id[..]],
            |row| get(row, 0),
        )?;
        Ok(Some(Collection {
            genesis,
            successors,
            fenced,
        }))
    }

    fn save_collection(&mut self, id: Hash, value: Collection) -> Result<()> {
        if self.purged(Purged::collection(&id))? {
            return Err(Error::Refused);
        }
        self.execute(
            "INSERT INTO collections (id, genesis, fenced) VALUES ($1, $2, $3)
             ON CONFLICT (id) DO UPDATE SET genesis = excluded.genesis, fenced = excluded.fenced",
            &[&&id[..], &value.genesis, &value.fenced],
        )?;
        self.execute("DELETE FROM successors WHERE collection = $1", &[&&id[..]])?;
        self.execute(
            "INSERT INTO successors (collection, position, bytes)
             SELECT $1, position - 1, bytes FROM pg_catalog.unnest($2::bytea[]) WITH ORDINALITY AS s (bytes, position)",
            &[&&id[..], &value.successors],
        )?;
        Ok(())
    }

    fn grant(&mut self, id: &Id) -> Result<Option<Grant>> {
        self.one(
            "SELECT collection, service_key, scope, expires FROM grants WHERE id = $1",
            &[&&id[..]],
            |row| {
                let scope = fixed(row, 2)?;
                Ok(Grant {
                    collection: fixed(row, 0)?,
                    service_key: fixed(row, 1)?,
                    scope: match get::<Option<i64>>(row, 3)? {
                        None => Scope::Device(scope),
                        Some(expires) => Scope::Pairing {
                            attempt: scope,
                            expires: u64::try_from(expires).map_err(|_| Error::Storage)?,
                        },
                    },
                })
            },
        )
    }

    fn has_device_grant(
        &mut self,
        collection: &Hash,
        device: &Id,
        service_key: &[u8; 65],
    ) -> Result<bool> {
        self.exists(
            "SELECT EXISTS (SELECT 1 FROM grants WHERE collection = $1 AND scope = $2
                AND service_key = $3 AND expires IS NULL)",
            &[&&collection[..], &&device[..], &&service_key[..]],
        )
    }

    fn save_grant(&mut self, id: Id, grant: Grant) -> Result<()> {
        if self.purged(Purged::grant(&id))? || self.purged(Purged::collection(&grant.collection))? {
            return Err(Error::Refused);
        }
        let (scope, expires) = match grant.scope {
            Scope::Device(device) => (device, None),
            Scope::Pairing { attempt, expires } => (attempt, Some(self.int(expires)?)),
        };
        let inserted = self.execute(
            "INSERT INTO grants (id, collection, service_key, scope, expires)
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (id) DO NOTHING",
            &[
                &&id[..],
                &&grant.collection[..],
                &&grant.service_key[..],
                &&scope[..],
                &expires,
            ],
        )?;
        // A reused ID means the entropy failed. Nothing was written, so the
        // transaction stays usable, as in the other stores.
        if inserted == 0 {
            return Err(Error::Entropy);
        }
        Ok(())
    }

    fn challenge(&mut self, grant: &Id) -> Result<Option<Challenge>> {
        self.one(
            "SELECT nonce, expires FROM challenges WHERE grant_id = $1",
            &[&&grant[..]],
            |row| {
                Ok(Challenge {
                    nonce: fixed(row, 0)?,
                    expires: unsigned(row, 1)?,
                })
            },
        )
    }

    fn save_challenge(&mut self, grant: Id, challenge: Option<Challenge>) -> Result<()> {
        match challenge {
            Some(challenge) => {
                let expires = self.int(challenge.expires)?;
                self.execute(
                    "INSERT INTO challenges (grant_id, nonce, expires) VALUES ($1, $2, $3)
                     ON CONFLICT (grant_id) DO UPDATE SET nonce = excluded.nonce,
                        expires = excluded.expires",
                    &[&&grant[..], &&challenge.nonce[..], &expires],
                )
            }
            None => self.execute("DELETE FROM challenges WHERE grant_id = $1", &[&&grant[..]]),
        }?;
        Ok(())
    }

    fn wrap(
        &mut self,
        collection: &Hash,
        issuing: &Hash,
        recipient: &Id,
    ) -> Result<Option<Vec<u8>>> {
        self.one(
            "SELECT bytes FROM wraps WHERE collection = $1 AND issuing = $2 AND recipient = $3",
            &[&&collection[..], &&issuing[..], &&recipient[..]],
            |row| get(row, 0),
        )
    }

    fn save_wrap(
        &mut self,
        collection: Hash,
        issuing: Hash,
        recipient: Id,
        wrap: Vec<u8>,
    ) -> Result<()> {
        self.execute(
            "INSERT INTO wraps (collection, issuing, recipient, bytes) VALUES ($1, $2, $3, $4)",
            &[&&collection[..], &&issuing[..], &&recipient[..], &wrap],
        )?;
        Ok(())
    }

    fn delete_wrap(&mut self, collection: &Hash, issuing: &Hash, recipient: &Id) -> Result<()> {
        self.execute(
            "DELETE FROM wraps WHERE collection = $1 AND issuing = $2 AND recipient = $3",
            &[&&collection[..], &&issuing[..], &&recipient[..]],
        )?;
        Ok(())
    }

    fn relay(&mut self, collection: &Hash) -> Result<Option<Relay>> {
        let Some((attempt, expires)) = self.one(
            "SELECT attempt, expires FROM relays WHERE collection = $1",
            &[&&collection[..]],
            |row| Ok((fixed(row, 0)?, unsigned(row, 1)?)),
        )?
        else {
            return Ok(None);
        };
        let messages = self.all(
            "SELECT message FROM relay_messages WHERE collection = $1 ORDER BY step",
            &[&&collection[..]],
            |row| get(row, 0),
        )?;
        Ok(Some(Relay {
            attempt,
            expires,
            messages,
        }))
    }

    fn save_relay(&mut self, collection: Hash, relay: Relay) -> Result<()> {
        let expires = self.int(relay.expires)?;
        self.execute(
            "INSERT INTO relays (collection, attempt, expires) VALUES ($1, $2, $3)
             ON CONFLICT (collection) DO UPDATE SET attempt = excluded.attempt,
                expires = excluded.expires",
            &[&&collection[..], &&relay.attempt[..], &expires],
        )?;
        self.execute(
            "DELETE FROM relay_messages WHERE collection = $1",
            &[&&collection[..]],
        )?;
        self.execute(
            "INSERT INTO relay_messages (collection, step, message)
             SELECT $1, step - 1, message FROM pg_catalog.unnest($2::bytea[]) WITH ORDINALITY AS m (message, step)",
            &[&&collection[..], &relay.messages],
        )?;
        Ok(())
    }

    fn record(&mut self, collection: &Hash, book: &Id) -> Result<Option<Record>> {
        self.save_records()?;
        self.one(
            "SELECT revision, digest, envelope FROM records WHERE collection = $1 AND book = $2",
            &[&&collection[..], &&book[..]],
            record,
        )
    }

    fn record_count(&mut self, collection: &Hash) -> Result<usize> {
        self.save_records()?;
        self.count(
            "SELECT count(*) FROM records WHERE collection = $1",
            &[&&collection[..]],
        )
    }

    fn save_record(&mut self, collection: Hash, book: Id, record: Record) -> Result<()> {
        self.live()?;
        self.unsaved.insert((collection, book), record);
        Ok(())
    }

    fn inventory(&mut self, collection: &Hash) -> Result<Vec<Source>> {
        self.save_records()?;
        self.all(
            "SELECT book, revision, digest FROM records WHERE collection = $1 ORDER BY book",
            &[&&collection[..]],
            source,
        )
    }

    fn cutover(&mut self, collection: &Hash) -> Result<Option<Cutover>> {
        self.one(
            "SELECT intent, core, fence, source_count, inventory_root
             FROM cutovers WHERE collection = $1",
            &[&&collection[..]],
            |row| {
                Ok(Cutover {
                    intent: fixed(row, 0)?,
                    core: fixed(row, 1)?,
                    fence: fixed(row, 2)?,
                    inventory: match get::<Option<i64>>(row, 3)? {
                        Some(count) => Some(Root {
                            count: u32::try_from(count).map_err(|_| Error::Storage)?,
                            hash: fixed(row, 4)?,
                        }),
                        None => None,
                    },
                })
            },
        )
    }

    fn save_cutover(&mut self, collection: Hash, cutover: Option<Cutover>) -> Result<()> {
        self.staged = None;
        let Some(cutover) = cutover else {
            self.execute(
                "DELETE FROM staged_records WHERE collection = $1",
                &[&&collection[..]],
            )?;
            self.execute(
                "DELETE FROM cutovers WHERE collection = $1",
                &[&&collection[..]],
            )?;
            return Ok(());
        };
        let count = cutover.inventory.map(|root| i64::from(root.count));
        let root = cutover.inventory.map(|root| root.hash);
        self.execute(
            "INSERT INTO cutovers (collection, intent, core, fence, source_count, inventory_root)
             VALUES ($1, $2, $3, $4, $5, $6)",
            &[
                &&collection[..],
                &&cutover.intent[..],
                &&cutover.core[..],
                &&cutover.fence[..],
                &count,
                &root.as_ref().map(|hash| &hash[..]),
            ],
        )?;
        Ok(())
    }

    fn manifest(&mut self, collection: &Hash, version: u64) -> Result<Vec<ManifestEntry>> {
        let version = self.int(version)?;
        self.all(
            "SELECT book, source_rev, source_digest, replacement_digest
             FROM manifest_rows WHERE collection = $1 AND version = $2 ORDER BY idx",
            &[&&collection[..], &version],
            |row| {
                Ok(ManifestEntry {
                    source: source(row)?,
                    replacement: fixed(row, 3)?,
                })
            },
        )
    }

    fn save_manifest(
        &mut self,
        collection: Hash,
        version: u64,
        rows: Vec<ManifestEntry>,
    ) -> Result<()> {
        let version = self.int(version)?;
        let mut books = Vec::with_capacity(rows.len());
        let mut revisions = Vec::with_capacity(rows.len());
        let mut digests = Vec::with_capacity(rows.len());
        let mut replacements = Vec::with_capacity(rows.len());
        for entry in &rows {
            books.push(&entry.source.book[..]);
            revisions.push(i64::from(entry.source.revision));
            digests.push(&entry.source.digest[..]);
            replacements.push(&entry.replacement[..]);
        }
        self.execute(
            "INSERT INTO manifest_rows
                (collection, version, idx, book, source_rev, source_digest, replacement_digest)
             SELECT $1, $2, idx - 1, book, source_rev, source_digest, replacement_digest
             FROM unnest($3::bytea[], $4::bigint[], $5::bytea[], $6::bytea[]) WITH ORDINALITY
                AS m (book, source_rev, source_digest, replacement_digest, idx)",
            &[
                &&collection[..],
                &version,
                &books,
                &revisions,
                &digests,
                &replacements,
            ],
        )?;
        Ok(())
    }

    fn retired(&mut self, collection: &Hash, device: &Id) -> Result<bool> {
        self.exists(
            "SELECT EXISTS (SELECT 1 FROM retired_devices WHERE collection = $1 AND device = $2)",
            &[&&collection[..], &&device[..]],
        )
    }

    fn retire(&mut self, collection: Hash, device: Id) -> Result<()> {
        self.execute(
            "INSERT INTO retired_devices (collection, device) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
            &[&&collection[..], &&device[..]],
        )?;
        Ok(())
    }

    fn staged_record(&mut self, collection: &Hash, book: &Id) -> Result<Option<Record>> {
        self.live()?;
        if self
            .staged
            .as_ref()
            .is_none_or(|(cached, _)| cached != collection)
        {
            let rows = self.all(
                "SELECT book, revision, digest, envelope FROM staged_records
                 WHERE collection = $1",
                &[&&collection[..]],
                |row| {
                    let staged = Record {
                        revision: unsigned(row, 1)?,
                        digest: fixed(row, 2)?,
                        envelope: get(row, 3)?,
                    };
                    Ok((fixed(row, 0)?, staged))
                },
            )?;
            self.staged = Some((*collection, rows.into_iter().collect()));
        }
        Ok(self
            .staged
            .as_ref()
            .and_then(|(_, rows)| rows.get(book).cloned()))
    }

    fn stage_record(&mut self, collection: Hash, book: Id, record: Record) -> Result<()> {
        self.staged = None;
        self.execute(
            "INSERT INTO staged_records (collection, book, revision, digest, envelope)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (collection, book) DO UPDATE SET revision = excluded.revision,
                digest = excluded.digest, envelope = excluded.envelope",
            &[
                &&collection[..],
                &&book[..],
                &i64::from(record.revision),
                &&record.digest[..],
                &record.envelope,
            ],
        )?;
        Ok(())
    }

    fn receipt(&mut self, key: &ReceiptKey) -> Result<Option<Receipt>> {
        let operation = self.int(key.operation)?;
        self.one(
            "SELECT collection, epoch, outcome, identity, expires FROM receipts
             WHERE grant_id = $1 AND operation = $2 AND request = $3",
            &[&&key.grant[..], &operation, &&key.request[..]],
            |row| {
                Ok(Receipt {
                    collection: fixed(row, 0)?,
                    epoch: unsigned(row, 1)?,
                    outcome: unsigned(row, 2)?,
                    identity: fixed_opt(row, 3)?,
                    expires: unsigned(row, 4)?,
                })
            },
        )
    }

    fn save_receipt(&mut self, key: ReceiptKey, receipt: Receipt, now: u64) -> Result<()> {
        let operation = self.int(key.operation)?;
        let (epoch, outcome) = (self.int(receipt.epoch)?, self.int(receipt.outcome)?);
        let (expires, now) = (self.int(receipt.expires)?, self.int(now)?);
        self.execute("DELETE FROM receipts WHERE expires <= $1", &[&now])?;
        // Evict the oldest row of a full collection, in the memory store's order.
        self.execute(
            "DELETE FROM receipts WHERE (grant_id, operation, request) = (
                 SELECT grant_id, operation, request FROM receipts WHERE collection = $1
                 ORDER BY expires, grant_id, operation, request LIMIT 1)
             AND (SELECT count(*) FROM receipts WHERE collection = $1) >= $2
             AND NOT EXISTS (SELECT 1 FROM receipts
                 WHERE grant_id = $3 AND operation = $4 AND request = $5)",
            &[
                &&receipt.collection[..],
                &MAX_RECEIPTS,
                &&key.grant[..],
                &operation,
                &&key.request[..],
            ],
        )?;
        self.execute(
            "INSERT INTO receipts
                (grant_id, operation, request, collection, epoch, outcome, identity, expires)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (grant_id, operation, request) DO UPDATE SET
                collection = excluded.collection, epoch = excluded.epoch,
                outcome = excluded.outcome, identity = excluded.identity,
                expires = excluded.expires",
            &[
                &&key.grant[..],
                &operation,
                &&key.request[..],
                &&receipt.collection[..],
                &epoch,
                &outcome,
                &receipt.identity.as_ref().map(|hash| &hash[..]),
                &expires,
            ],
        )?;
        Ok(())
    }

    fn purged(&mut self, id: Purged) -> Result<bool> {
        purge::purged(self, id)
    }

    fn holds(&mut self, collection: &Hash) -> Result<bool> {
        purge::holds(self, collection)
    }

    fn purge(&mut self, collection: &Hash) -> Result<()> {
        purge::purge(self, collection)
    }
}
