//! PostgreSQL storage behind the Hub's transaction trait.
//!
//! Every Hub transaction is `READ COMMITTED` and first takes one
//! transaction-scoped advisory lock, [`WRITE_KEY`]. Hub transactions
//! therefore run one at a time across every connection and process, and none
//! can fail with a serialization error or deadlock. `READ COMMITTED` is required: each later statement reads a
//! snapshot taken after the lock was granted, so a transaction that waited
//! sees every commit before it. `REPEATABLE READ` or `SERIALIZABLE` would fix
//! the snapshot before the wait.
//!
//! PostgreSQL aborts a transaction at its first failed statement and answers a
//! later `COMMIT` with a rollback, not an error. A storage failure therefore
//! poisons the transaction, and a poisoned transaction never commits, so a
//! caller that ignored the failure cannot acknowledge a write that was never
//! saved.

use std::{
    collections::HashMap,
    fmt,
    time::{Duration, Instant},
};

use newt_hub_protocol::hub::{Error, Result, storage::Storage};
use postgres::{Client, Config, NoTls, Statement};

mod schema;
mod tx;

pub use schema::LATEST as SCHEMA_VERSION;
use schema::Startup;
pub use tx::PgTx;

/// Advisory lock keys, with "NHUB" in the high half. Every Hub transaction
/// holds [`WRITE_KEY`]; the serving Hub's session holds [`INSTANCE_KEY`].
pub const WRITE_KEY: i64 = 0x4e48_5542_0000_0001;
pub const INSTANCE_KEY: i64 = 0x4e48_5542_0000_0002;

/// The only server major version whose durability and catalog this adapter
/// has qualified.
const MAJOR: i32 = 17;
// While the database is unreachable, transactions fail at once and only one
// attempt per interval waits for a connection.
const RECONNECT_INTERVAL: Duration = Duration::from_secs(1);

/// Server-side bounds on one session, applied at connect.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Waiting for another writer's [`WRITE_KEY`].
    pub lock: Duration,
    pub statement: Duration,
    /// The whole Hub transaction, including the largest cutover commit.
    pub transaction: Duration,
    /// A stalled caller inside a transaction; the server ends the session.
    pub idle_in_transaction: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            lock: Duration::from_secs(5),
            statement: Duration::from_secs(10),
            transaction: Duration::from_secs(30),
            idle_in_transaction: Duration::from_secs(15),
        }
    }
}

impl Limits {
    /// Client options override the server, database and role defaults, so the
    /// session pins every setting the Hub relies on: it commits synchronously,
    /// can write, and reads the catalog in the form the fingerprint expects.
    ///
    /// The TCP settings make the server notice a Hub host that vanished
    /// without closing its connection within about 20 seconds instead of the
    /// system default of hours, so that session's instance lock is released
    /// in time for the replacement Hub's startup wait.
    fn options(self) -> String {
        let ms = |duration: Duration| duration.as_millis();
        format!(
            "-c search_path=public -c synchronous_commit=on \
             -c default_transaction_read_only=off -c quote_all_identifiers=off \
             -c tcp_keepalives_idle=10 -c tcp_keepalives_interval=2 \
             -c tcp_keepalives_count=3 -c tcp_user_timeout=10000 \
             -c lock_timeout={} \
             -c statement_timeout={} -c transaction_timeout={} \
             -c idle_in_transaction_session_timeout={}",
            ms(self.lock),
            ms(self.statement),
            ms(self.transaction),
            ms(self.idle_in_transaction),
        )
    }
}

/// Why the last transaction failed in storage, for the operational log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A lost or refused connection, a timeout or any other storage failure.
    Unavailable,
    /// SQLSTATE 40001 or 40P01. The write lock rules both out, so either is
    /// a broken invariant.
    Serialization,
    /// `fsync` or `full_page_writes` was turned off after the Hub connected.
    Durability,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreLatch {
    Clear,
    Closed,
}

impl fmt::Display for RestoreLatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Clear => "clear",
            Self::Closed => "closed",
        })
    }
}

#[derive(Debug)]
pub enum OpenError {
    Postgres(postgres::Error),
    /// Neither empty nor a Hub database; left unchanged.
    Foreign,
    /// A Hub database at another schema version: newer than this build, or
    /// not the current version on a non-migrating open. Left unchanged.
    SchemaVersion(i64),
    /// An applied migration whose text differs from this build's.
    Drift(i64),
    /// The catalog differs from the one the migrations create, at the
    /// first differing line.
    Fingerprint(String),
    /// A Hub database where an empty one is required; left unchanged.
    NotEmpty,
    /// A Hub database for another origin. Challenges, grants and receipts
    /// are bound to the origin they were issued under.
    Origin(String),
    /// The named setting is not `on`, so a commit could be lost.
    Durability(&'static str),
    ServerVersion(i32),
    /// A restored live snapshot, latched closed until its supervised
    /// restore completes (SPEC-REF-1).
    Restored,
    /// Another Hub instance serves this database.
    InstanceHeld,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // The driver's own text names only the error's kind, such as
            // "db error". A server error adds its code and message but not
            // its detail, which can quote row values; any other cause is
            // local, such as a refused connection. None holds the
            // connection string.
            Self::Postgres(error) => match (error.as_db_error(), std::error::Error::source(error)) {
                (Some(db), _) => write!(f, "{} {}: {}", db.severity(), db.code().code(), db.message()),
                (None, Some(cause)) => write!(f, "{error}: {cause}"),
                (None, None) => write!(f, "{error}"),
            },
            Self::Foreign => f.write_str("not an empty or Newt Hub database; left unchanged"),
            Self::NotEmpty => f.write_str("the database is not empty; left unchanged"),
            Self::SchemaVersion(version) => write!(
                f,
                "database schema version {version} is not the current version ({SCHEMA_VERSION}); left unchanged"
            ),
            Self::Drift(version) => write!(
                f,
                "applied migration {version} differs from this build's; left unchanged"
            ),
            Self::Fingerprint(difference) => write!(
                f,
                "the database catalog is not the expected Hub schema ({difference}); left unchanged"
            ),
            Self::Origin(bound) => write!(f, "the database belongs to {bound}"),
            Self::Durability(setting) => write!(f, "PostgreSQL {setting} is not on"),
            Self::ServerVersion(version) => {
                write!(f, "PostgreSQL {version} is not major version {MAJOR}")
            }
            Self::Restored => f.write_str(
                "the database is a restored snapshot latched closed (restore_latch); left unchanged",
            ),
            Self::InstanceHeld => f.write_str("another Hub instance serves this database"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<postgres::Error> for OpenError {
    fn from(error: postgres::Error) -> Self {
        Self::Postgres(error)
    }
}

struct Live {
    client: Client,
    // Prepared once per connection: a statement then takes one round trip.
    statements: HashMap<&'static str, Statement>,
}

pub struct PgStorage {
    config: Config,
    origin: String,
    instance: bool,
    live: Option<Live>,
    retry_at: Option<Instant>,
    fault: Option<Fault>,
}

impl PgStorage {
    /// Open the database for the serving Hub, initializing an empty database
    /// or migrating an older one. The session holds [`INSTANCE_KEY`], so a
    /// second instance is refused. Any database but an empty one or this
    /// origin's Hub database at this or an older schema is refused unchanged,
    /// as is a server that could lose an acknowledged commit.
    pub fn serve(
        database: &Config,
        origin: &str,
        limits: Limits,
    ) -> std::result::Result<Self, OpenError> {
        Self::open_for(database, origin, limits, true)
    }

    /// [`serve`](Self::serve) without the instance lock, for a database no
    /// Hub serves, such as a test fixture. Beside a serving Hub it could
    /// migrate the schema under it; tools there use
    /// [`open_existing`](Self::open_existing).
    pub fn open(
        database: &Config,
        origin: &str,
        limits: Limits,
    ) -> std::result::Result<Self, OpenError> {
        Self::open_for(database, origin, limits, false)
    }

    fn open_for(
        database: &Config,
        origin: &str,
        limits: Limits,
        instance: bool,
    ) -> std::result::Result<Self, OpenError> {
        let config = config(database, limits);
        let mut client = connect(&config, instance)?;
        schema::startup(&mut client, Some(origin), Startup::Migrate)?;
        Ok(Self::new(config, origin.into(), instance, client))
    }

    /// Open an existing Hub database at the exact current schema version
    /// without initializing or migrating it, beside a running Hub. Returns
    /// the storage and the origin stored in the database.
    pub fn open_existing(
        database: &Config,
        limits: Limits,
    ) -> std::result::Result<(Self, String), OpenError> {
        let config = config(database, limits);
        let mut client = connect(&config, false)?;
        let origin = schema::startup(&mut client, None, Startup::Existing)?.origin;
        Ok((Self::new(config, origin.clone(), false, client), origin))
    }

    /// Verify the current schema and origin without changing the database.
    pub fn check(database: &Config, origin: &str) -> std::result::Result<RestoreLatch, OpenError> {
        let mut client = connect(&config(database, Limits::default()), false)?;
        Ok(schema::startup(&mut client, Some(origin), Startup::Inspect)?.latch)
    }

    fn new(config: Config, origin: String, instance: bool, client: Client) -> Self {
        Self {
            config,
            origin,
            instance,
            live: Some(Live {
                client,
                statements: HashMap::new(),
            }),
            retry_at: None,
            fault: None,
        }
    }

    /// The storage fault behind the last failed transaction, if any.
    pub fn take_fault(&mut self) -> Option<Fault> {
        self.fault.take()
    }

    /// Reconnect after a lost connection, at most once per interval, with the
    /// same checks as the first open.
    fn reconnect(&mut self) -> Result<()> {
        if self.live.is_some() {
            return Ok(());
        }
        let now = Instant::now();
        if self.retry_at.is_some_and(|at| now < at) {
            return Err(Error::Storage);
        }
        let connected = connect(&self.config, self.instance).and_then(|mut client| {
            schema::startup(&mut client, Some(&self.origin), Startup::Existing).map(|_| client)
        });
        match connected {
            Ok(client) => {
                self.retry_at = None;
                self.live = Some(Live {
                    client,
                    statements: HashMap::new(),
                });
                Ok(())
            }
            Err(_) => {
                // From the failure, so a slow failed attempt still waits.
                self.retry_at = Some(Instant::now() + RECONNECT_INTERVAL);
                Err(Error::Storage)
            }
        }
    }
}

impl Storage for PgStorage {
    type Tx<'a> = PgTx<'a>;

    fn transaction<T>(&mut self, operation: impl FnOnce(&mut PgTx<'_>) -> Result<T>) -> Result<T> {
        self.fault = None;
        if self
            .live
            .as_ref()
            .is_some_and(|live| live.client.is_closed())
        {
            self.live = None;
        }
        if let Err(error) = self.reconnect() {
            self.fault = Some(Fault::Unavailable);
            return Err(error);
        }
        let Some(live) = self.live.as_mut() else {
            return Err(Error::Storage);
        };
        let result = tx::run(
            &mut live.client,
            &mut live.statements,
            &mut self.fault,
            operation,
        );
        if live.client.is_closed() {
            self.live = None;
        }
        result
    }
}

/// A session for an offline tool, such as the storage migration, with the
/// Hub's session settings and checks. With `instance`, it holds
/// [`INSTANCE_KEY`], so no Hub serves the database meanwhile.
pub fn connect_tool(
    database: &Config,
    limits: Limits,
    instance: bool,
) -> std::result::Result<Client, OpenError> {
    connect(&config(database, limits), instance)
}

/// Inside the caller's transaction, under the write lock: initialize an empty
/// database for `origin` with every migration and the startup checks, and
/// refuse any other. Nothing is committed.
pub fn initialize(
    tx: &mut postgres::Transaction<'_>,
    origin: &str,
) -> std::result::Result<(), OpenError> {
    schema::initialize(tx, origin)
}

/// Inside the caller's transaction, under the write lock: the startup checks
/// of [`PgStorage::open_existing`], and the origin when `expected` names one,
/// changing nothing. Returns the stored origin.
pub fn check_existing(
    tx: &mut postgres::Transaction<'_>,
    expected: Option<&str>,
) -> std::result::Result<String, OpenError> {
    schema::check(tx, expected, Startup::Existing).map(|inspection| inspection.origin)
}

/// Run Hub storage calls, such as the core's audit, as a savepoint of the
/// caller's transaction.
pub fn within<T>(
    tx: &mut postgres::Transaction<'_>,
    operation: impl FnOnce(&mut PgTx<'_>) -> Result<T>,
) -> Result<T> {
    tx::within(tx, operation)
}

/// The connect timeout bounds reaching the server, keepalives and the TCP user
/// timeout bound a lost peer, and the server's own timeouts bound a slow
/// statement. A server that stays connected but never answers is not bounded,
/// like a hung local disk.
fn config(database: &Config, limits: Limits) -> Config {
    let mut config = database.clone();
    config
        .application_name("newt-hub")
        .options(&limits.options())
        .connect_timeout(Duration::from_secs(3))
        .keepalives(true)
        .keepalives_idle(Duration::from_secs(10))
        .keepalives_interval(Duration::from_secs(2))
        .keepalives_retries(3)
        .tcp_user_timeout(Duration::from_secs(10));
    config
}

/// Connect without TLS (the database is reached over a private network) and
/// refuse a server that could lose an acknowledged commit.
fn connect(config: &Config, instance: bool) -> std::result::Result<Client, OpenError> {
    let mut client = config.connect(NoTls)?;
    let row = client.query_one(
        "SELECT current_setting('server_version_num')::int, current_setting('fsync'),
                current_setting('full_page_writes')",
        &[],
    )?;
    let version: i32 = row.try_get(0)?;
    if version / 10_000 != MAJOR {
        return Err(OpenError::ServerVersion(version));
    }
    for (index, setting) in [(1, "fsync"), (2, "full_page_writes")] {
        if row.try_get::<_, &str>(index)? != "on" {
            return Err(OpenError::Durability(setting));
        }
    }
    if instance {
        let held: bool = client
            .query_one("SELECT pg_try_advisory_lock($1)", &[&INSTANCE_KEY])?
            .try_get(0)?;
        if !held {
            return Err(OpenError::InstanceHeld);
        }
    }
    Ok(client)
}
