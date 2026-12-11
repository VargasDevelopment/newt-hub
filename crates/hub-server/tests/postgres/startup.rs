//! Startup: initialization, and refusals that leave the database unchanged.

use std::{
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};

use newt_hub_protocol::hub::{
    Error,
    storage::{Storage, Transaction},
};
use newt_hub_server::pg::{Fault, Limits, OpenError, PgStorage, SCHEMA_VERSION};
use postgres::Client;

use crate::{COLLECTION, ORIGIN, open, record, serve, support::pg::Cluster};

/// Every table's rows in a stable text form, to show a refusal changed
/// nothing.
fn snapshot(client: &mut Client) -> Vec<String> {
    let tables: Vec<String> = client
        .query(
            "SELECT format('%I.%I', nspname, relname) FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE nspname NOT IN ('pg_catalog', 'information_schema') AND relkind = 'r'
             ORDER BY 1",
            &[],
        )
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    let mut lines = Vec::new();
    for table in tables {
        for row in client
            .query(&format!("SELECT t::text FROM {table} t ORDER BY 1"), &[])
            .unwrap()
        {
            lines.push(format!("{table} {}", row.get::<_, String>(0)));
        }
        lines.push(table);
    }
    lines
}

/// Whether an open refused a database for the expected reason.
type Refusal = fn(&OpenError) -> bool;

fn refused(url: &postgres::Config) -> OpenError {
    open(url).err().unwrap()
}

#[test]
fn an_empty_database_is_initialized_once_and_reopened() {
    let cluster = Cluster::start();
    let name = cluster.database();
    let url = cluster.url(&name);
    assert!(matches!(
        PgStorage::open_existing(&url, Limits::default()),
        Err(OpenError::Foreign)
    ));
    assert!(snapshot(&mut cluster.admin(&name)).is_empty());
    let mut store = serve(&url);
    store
        .transaction(|tx| tx.save_record(COLLECTION, [5; 16], record(1)))
        .unwrap();
    drop(store);
    let (_, origin) = PgStorage::open_existing(&url, Limits::default()).unwrap();
    assert_eq!(origin, ORIGIN);
    let mut store = serve(&url);
    let count = store.transaction(|tx| tx.record_count(&COLLECTION));
    assert_eq!(count, Ok(1));
    let versions: Vec<i64> = cluster
        .admin(&name)
        .query("SELECT version FROM schema_migrations", &[])
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(versions, [SCHEMA_VERSION]);
}

// Each case changes a current Hub database, or creates a foreign one; every
// open then refuses it and leaves every row as it was.
#[test]
fn foreign_newer_drifted_altered_rebound_or_latched_databases_are_refused_unchanged() {
    let cluster = Cluster::start();
    for objects in [
        "CREATE TABLE notes (text text); INSERT INTO notes VALUES ('kept')",
        "CREATE SCHEMA unrelated; CREATE TABLE unrelated.notes (text text);
         INSERT INTO unrelated.notes VALUES ('kept')",
        "CREATE TYPE mood AS ENUM ('kept')",
        "SELECT lo_create(42)",
        "CREATE SUBSCRIPTION copy CONNECTION 'dbname=none'
         PUBLICATION everything WITH (connect = false)",
    ] {
        let foreign = cluster.database();
        cluster.admin(&foreign).batch_execute(objects).unwrap();
        let before = snapshot(&mut cluster.admin(&foreign));
        assert!(matches!(
            refused(&cluster.url(&foreign)),
            OpenError::Foreign
        ));
        assert_eq!(snapshot(&mut cluster.admin(&foreign)), before, "{objects}");
        let hub = cluster
            .admin(&foreign)
            .query_one("SELECT to_regclass('schema_migrations') IS NOT NULL", &[])
            .unwrap()
            .get::<_, bool>(0);
        assert!(!hub, "{objects}");
    }

    let newer = format!(
        "INSERT INTO schema_migrations VALUES ({}, sha256('next'))",
        SCHEMA_VERSION + 1
    );
    let cases: [(&str, Refusal); 15] = [
        (
            &newer,
            |error| matches!(error, OpenError::SchemaVersion(version) if *version == SCHEMA_VERSION + 1),
        ),
        (
            "UPDATE schema_migrations SET sha256 = sha256('edited')",
            |error| matches!(error, OpenError::Drift(1)),
        ),
        ("DELETE FROM schema_migrations", |error| {
            matches!(error, OpenError::Foreign)
        }),
        ("ALTER TABLE records ADD COLUMN note text", |error| {
            matches!(error, OpenError::Fingerprint(_))
        }),
        ("ALTER TABLE records SET UNLOGGED", |error| {
            matches!(error, OpenError::Fingerprint(_))
        }),
        ("ALTER TABLE receipts ENABLE ROW LEVEL SECURITY", |error| {
            matches!(error, OpenError::Fingerprint(_))
        }),
        (
            "CREATE RULE keep AS ON DELETE TO receipts DO INSTEAD NOTHING",
            |error| matches!(error, OpenError::Fingerprint(_)),
        ),
        (
            "CREATE SCHEMA other; CREATE TABLE other.child () INHERITS (public.records)",
            |error| matches!(error, OpenError::Fingerprint(_)),
        ),
        (
            "ALTER TABLE relay_messages ALTER COLUMN message SET STORAGE PLAIN",
            |error| matches!(error, OpenError::Fingerprint(_)),
        ),
        (
            "CREATE SUBSCRIPTION copy CONNECTION 'dbname=none'
             PUBLICATION everything WITH (connect = false)",
            |error| matches!(error, OpenError::Fingerprint(_)),
        ),
        (
            "CREATE FUNCTION unnest(bytea[]) RETURNS SETOF bytea LANGUAGE sql
                 AS 'SELECT NULL::bytea WHERE false'",
            |error| matches!(error, OpenError::Fingerprint(_)),
        ),
        ("REVOKE INSERT, UPDATE ON records FROM hub", |error| {
            matches!(error, OpenError::Fingerprint(_))
        }),
        (
            "ALTER TABLE grants DROP CONSTRAINT grants_service_key_check",
            |error| matches!(error, OpenError::Fingerprint(_)),
        ),
        (
            "UPDATE hub SET origin = 'https://other.example.com'",
            |error| matches!(error, OpenError::Origin(bound) if bound == "https://other.example.com"),
        ),
        (
            "INSERT INTO restore_latch (object, ciphertext_sha256) VALUES ('snapshot', sha256('x'))",
            |error| matches!(error, OpenError::Restored),
        ),
    ];
    for (change, expected) in cases {
        let name = cluster.database();
        let url = cluster.url(&name);
        drop(serve(&url));
        let mut admin = cluster.admin(&name);
        admin.batch_execute(change).unwrap();
        let before = snapshot(&mut admin);
        let error = refused(&url);
        assert!(expected(&error), "{change}: {error}");
        if !matches!(error, OpenError::Origin(_)) {
            let existing = PgStorage::open_existing(&url, Limits::default());
            let error = existing.err().unwrap();
            assert!(expected(&error), "{change}: {error}");
        }
        assert_eq!(snapshot(&mut admin), before, "{change}");
    }
}

// The serving Hub holds the instance lock for its session. A second
// instance is refused while a local tool can still open the database.
#[test]
fn a_second_instance_is_refused_while_the_first_serves() {
    let cluster = Cluster::start();
    let url = cluster.url(&cluster.database());
    let first = serve(&url);
    assert!(matches!(
        PgStorage::serve(&url, ORIGIN, Limits::default()),
        Err(OpenError::InstanceHeld)
    ));
    let (mut tool, _) = PgStorage::open_existing(&url, Limits::default()).unwrap();
    assert_eq!(tool.transaction(|tx| tx.collection_count()), Ok(0));
    drop(first);
    drop(serve(&url));
}

// Concurrent starts on an empty database: one serves, the others are
// refused, and a concurrent local open sees no database or the whole one.
#[test]
fn concurrent_starts_initialize_the_database_once() {
    let cluster = Cluster::start();
    let name = cluster.database();
    let url = cluster.url(&name);
    let start = Arc::new(Barrier::new(8));
    let starts: Vec<_> = (0..8)
        .map(|index| {
            let (url, start) = (url.clone(), Arc::clone(&start));
            thread::spawn(move || {
                start.wait();
                if index % 2 == 0 {
                    PgStorage::serve(&url, ORIGIN, Limits::default()).map(drop)
                } else {
                    PgStorage::open_existing(&url, Limits::default()).map(drop)
                }
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|start| start.join().unwrap())
        .collect();
    for (index, result) in starts.iter().enumerate() {
        assert!(
            matches!(
                result,
                Ok(()) | Err(OpenError::InstanceHeld | OpenError::Foreign)
            ),
            "{index}: {result:?}"
        );
    }
    assert!(starts.iter().step_by(2).any(Result::is_ok));
    let hubs: i64 = cluster
        .admin(&name)
        .query_one("SELECT count(*) FROM hub", &[])
        .unwrap()
        .get(0);
    assert_eq!(hubs, 1);
}

/// Set server parameters and wait until a new session sees all of them.
fn reload(cluster: &Cluster, settings: &[(&str, &str)]) {
    let mut admin = cluster.admin("postgres");
    for (name, value) in settings {
        admin
            .batch_execute(&format!("ALTER SYSTEM SET {name} = {value}"))
            .unwrap();
    }
    admin.batch_execute("SELECT pg_reload_conf()").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !settings.iter().all(|(name, value)| {
        let shown: String = cluster
            .admin("postgres")
            .query_one(&format!("SHOW {name}"), &[])
            .unwrap()
            .get(0);
        shown == *value
    }) {
        assert!(Instant::now() < deadline, "{settings:?} were not reloaded");
        thread::sleep(Duration::from_millis(50));
    }
}

// A server that could lose an acknowledged commit is refused at startup, and
// a serving Hub refuses every transaction once it could.
#[test]
fn a_server_without_durable_commits_is_refused() {
    let cluster = Cluster::with(&["fsync = off"]);
    let url = cluster.url(&cluster.database());
    assert!(matches!(refused(&url), OpenError::Durability("fsync")));
    reload(&cluster, &[("fsync", "on"), ("full_page_writes", "off")]);
    assert!(matches!(
        refused(&url),
        OpenError::Durability("full_page_writes")
    ));
    reload(&cluster, &[("full_page_writes", "on")]);
    let mut store = serve(&url);

    reload(&cluster, &[("fsync", "off")]);
    let saved = store.transaction(|tx| tx.save_record(COLLECTION, [5; 16], record(1)));
    assert_eq!(
        (saved, store.take_fault()),
        (Err(Error::Storage), Some(Fault::Durability))
    );
    reload(&cluster, &[("fsync", "on")]);
    assert_eq!(store.transaction(|tx| tx.record_count(&COLLECTION)), Ok(0));
}

// Role defaults cannot make the Hub's session commit asynchronously, refuse
// writes, or read its own catalog as drift.
#[test]
fn role_defaults_do_not_change_the_hub_session() {
    let cluster = Cluster::start();
    let name = cluster.database();
    let url = cluster.url(&name);
    cluster
        .admin("postgres")
        .batch_execute(
            "ALTER ROLE hub SET synchronous_commit = off;
             ALTER ROLE hub SET default_transaction_read_only = on;
             ALTER ROLE hub SET quote_all_identifiers = on",
        )
        .unwrap();
    drop(serve(&url));
    let mut store = serve(&url);
    // Added after startup, so the catalog check does not see it.
    cluster
        .admin(&name)
        .batch_execute(
            "ALTER TABLE records ADD CONSTRAINT sync
                 CHECK (current_setting('synchronous_commit') = 'on')",
        )
        .unwrap();
    let saved = store.transaction(|tx| tx.save_record(COLLECTION, [5; 16], record(1)));
    assert_eq!((saved, store.take_fault()), (Ok(()), None));
}

// The documented role split: the owner migrates, and a role with only
// table privileges serves. Without them that role is refused and changes
// nothing.
#[test]
fn an_app_role_serves_only_an_owner_migrated_database_it_was_granted() {
    let cluster = Cluster::start();
    let name = cluster.database();
    cluster
        .admin("postgres")
        .batch_execute("CREATE ROLE hub_app LOGIN")
        .unwrap();
    let app: postgres::Config = cluster.url_as("hub_app", &name).parse().unwrap();

    assert!(matches!(open(&app), Err(OpenError::Postgres(_))));
    assert_eq!(cluster.tables(&name), 0);

    drop(PgStorage::open(&cluster.url(&name), ORIGIN, Limits::default()).unwrap());
    let migrated = snapshot(&mut cluster.admin(&name));
    let refused = open(&app).err().unwrap().to_string();
    assert!(refused.contains("permission denied for table"), "{refused}");
    assert_eq!(snapshot(&mut cluster.admin(&name)), migrated);

    cluster
        .admin(&name)
        .batch_execute(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO hub_app",
        )
        .unwrap();
    let mut store = serve(&app);
    store
        .transaction(|tx| tx.save_record(COLLECTION, [5; 16], record(1)))
        .unwrap();
    assert_eq!(store.transaction(|tx| tx.record_count(&COLLECTION)), Ok(1));
}
