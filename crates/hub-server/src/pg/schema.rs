//! The embedded migrations and the startup checks.
//!
//! Startup is one transaction under the write lock, so a migration never
//! interleaves with a Hub transaction on another connection, such as a local
//! tool's. The instance lock already keeps two servers from migrating at once.
//! PostgreSQL DDL is transactional, so a refused or failed start leaves the
//! database as it was.

use newt_hub_protocol::crypto::sha256;
use postgres::Client;

use super::{OpenError, RestoreLatch, WRITE_KEY};

/// Migration `n` is `MIGRATIONS[n - 1]`. Applied migrations are never
/// edited: each database records the SHA-256 of every file it applied.
const MIGRATIONS: &[&str] = &[
    include_str!("migrations/0001_baseline.sql"),
    include_str!("migrations/0002_purged_ids.sql"),
];
pub const LATEST: i64 = MIGRATIONS.len() as i64;

/// What [`catalog`] reads from a database after every migration, one line
/// per object. A table, column, constraint, index or trigger that the
/// migrations did not create, or one they created that is missing or altered,
/// changes it. So do table properties that change what a statement reads or
/// keeps (an unlogged table, which PostgreSQL empties after a crash, row
/// security, policies, rules, column storage, missing table privileges),
/// tables in any schema that inherit from or reference a Hub table, and an
/// object of any other kind in any schema. Kept as text so a change, by a new
/// migration or by a PostgreSQL release that prints a definition differently,
/// shows which line moved.
const EXPECTED: &str = include_str!("catalog.txt");

const CATALOG: &str = r#"
SELECT line FROM (
    SELECT format('relation %s %s %s %s %s %s', c.relname, c.relkind, c.relpersistence,
        c.relrowsecurity, c.relforcerowsecurity,
        c.relkind <> 'r' OR (has_table_privilege(c.oid, 'SELECT')
            AND has_table_privilege(c.oid, 'INSERT') AND has_table_privilege(c.oid, 'UPDATE')
            AND has_table_privilege(c.oid, 'DELETE'))) AS line
    FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace
  UNION ALL
    SELECT concat_ws(' ', 'column', c.relname || '.' || a.attname,
        format_type(a.atttypid, a.atttypmod), a.attnotnull, a.attstorage,
        pg_get_expr(d.adbin, d.adrelid))
    FROM pg_attribute a
    JOIN pg_class c ON c.oid = a.attrelid
    LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
    WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'
      AND a.attnum > 0 AND NOT a.attisdropped
  UNION ALL
    SELECT format('constraint %s.%s %s', k.conrelid::regclass, k.conname,
        pg_get_constraintdef(k.oid))
    FROM pg_constraint k
    WHERE k.conrelid IN (SELECT oid FROM pg_class WHERE relnamespace = 'public'::regnamespace)
       OR k.confrelid IN (SELECT oid FROM pg_class WHERE relnamespace = 'public'::regnamespace)
  UNION ALL
    SELECT format('inherits %s %s', i.inhrelid::regclass, i.inhparent::regclass)
    FROM pg_inherits i
    WHERE i.inhrelid IN (SELECT oid FROM pg_class WHERE relnamespace = 'public'::regnamespace)
       OR i.inhparent IN (SELECT oid FROM pg_class WHERE relnamespace = 'public'::regnamespace)
  UNION ALL
    SELECT format('index %s', pg_get_indexdef(i.indexrelid))
    FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
    WHERE c.relnamespace = 'public'::regnamespace
  UNION ALL
    SELECT format('trigger %s %s', pg_get_triggerdef(t.oid), t.tgenabled)
    FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
    WHERE c.relnamespace = 'public'::regnamespace AND NOT t.tgisinternal
  UNION ALL
    SELECT format('policy %s.%s %s %s %s %s %s', c.relname, p.polname, p.polcmd,
        p.polpermissive, p.polroles::text, pg_get_expr(p.polqual, p.polrelid),
        pg_get_expr(p.polwithcheck, p.polrelid))
    FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
    WHERE c.relnamespace = 'public'::regnamespace

  UNION ALL
    SELECT format('rule %s', pg_get_ruledef(r.oid))
    FROM pg_rewrite r JOIN pg_class c ON c.oid = r.ev_class
    WHERE c.relnamespace = 'public'::regnamespace AND r.rulename <> '_RETURN'
) lines ORDER BY line COLLATE "C"
"#;

#[derive(Clone, Copy)]
pub(super) enum Startup {
    /// Initialize or migrate, then require a clear latch.
    Migrate,
    /// Require the current schema and a clear latch.
    Existing,
    /// Verify the current schema read-only and report the latch.
    Inspect,
}

pub(super) struct Inspection {
    pub origin: String,
    pub latch: RestoreLatch,
}

/// Check the database under the writer lock and verify `expected` when the
/// caller knows its origin. Report the stored origin and latch on success.
pub(super) fn startup(
    client: &mut Client,
    expected: Option<&str>,
    mode: Startup,
) -> Result<Inspection, OpenError> {
    let mut tx = client
        .build_transaction()
        .isolation_level(postgres::IsolationLevel::ReadCommitted)
        .read_only(matches!(mode, Startup::Inspect))
        .start()?;
    let inspection = check(&mut tx, expected, mode)?;
    tx.commit()?;
    Ok(inspection)
}

/// [`startup`] inside the caller's transaction, under the write lock, without
/// committing.
pub(super) fn check(
    tx: &mut postgres::Transaction<'_>,
    expected: Option<&str>,
    mode: Startup,
) -> Result<Inspection, OpenError> {
    let migrate = matches!(mode, Startup::Migrate);
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&WRITE_KEY])?;
    let Some(applied) = applied(tx)? else {
        let Some(origin) = expected.filter(|_| migrate) else {
            return Err(OpenError::Foreign);
        };
        return create(tx, origin);
    };
    let version = applied.len() as i64;
    if version > LATEST || (!migrate && version != LATEST) {
        return Err(OpenError::SchemaVersion(version));
    }
    for (number, (file, recorded)) in (1..).zip(MIGRATIONS.iter().zip(&applied)) {
        if sha256(file.as_bytes())[..] != recorded[..] {
            return Err(OpenError::Drift(number));
        }
    }
    apply(tx, applied.len())?;
    finish(tx, expected, mode)
}

/// Initialize an empty database for `origin` inside the caller's
/// transaction, refusing any database that is not empty.
pub(super) fn initialize(
    tx: &mut postgres::Transaction<'_>,
    origin: &str,
) -> Result<(), OpenError> {
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&WRITE_KEY])?;
    if applied(tx)?.is_some() {
        return Err(OpenError::NotEmpty);
    }
    create(tx, origin).map(drop)
}

/// Apply every migration to an empty database and bind it to `origin`.
fn create(tx: &mut postgres::Transaction<'_>, origin: &str) -> Result<Inspection, OpenError> {
    apply(tx, 0)?;
    tx.execute("INSERT INTO hub (origin) VALUES ($1)", &[&origin])?;
    finish(tx, Some(origin), Startup::Migrate)
}

/// A query for every object (`catalog`, `oid`) this database gained after
/// `initdb`: an OID from 16384 (`FirstNormalObjectId`) in any of its catalogs,
/// except the namespaces PostgreSQL creates for temporary tables. Reading the
/// catalog list covers every kind of object, not only known ones. Two kinds
/// fall outside that rule and are listed whole: large objects, which can take
/// any OID, and subscriptions, which live in a shared catalog. A catalog the
/// owner cannot read (`pg_user_mapping`) only holds rows that depend on a
/// listed object.
fn objects(tx: &mut postgres::Transaction<'_>) -> Result<String, OpenError> {
    let catalogs: String = tx
        .query_one(
            "SELECT string_agg(format('SELECT %L AS catalog, oid FROM pg_catalog.%I',
                 c.relname, c.relname), ' UNION ALL ')
             FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'oid'
             WHERE c.relnamespace = 'pg_catalog'::regnamespace AND c.relkind = 'r'
               AND NOT c.relisshared AND has_column_privilege(c.oid, a.attnum, 'SELECT')",
            &[],
        )?
        .try_get(0)?;
    Ok(format!(
        "SELECT catalog, oid FROM ({catalogs}) own WHERE oid >= 16384 AND oid NOT IN (
             SELECT oid FROM pg_namespace WHERE nspname ~ '^pg_(temp|toast_temp)_')
         UNION ALL SELECT 'pg_largeobject_metadata', oid FROM pg_largeobject_metadata
             WHERE oid < 16384
         UNION ALL SELECT 'pg_subscription', oid FROM pg_subscription
             WHERE subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())"
    ))
}

/// The recorded checksums of a Hub database, or `None` for an empty one
/// (without any [`objects`]). Anything else is refused.
fn applied(tx: &mut postgres::Transaction<'_>) -> Result<Option<Vec<Vec<u8>>>, OpenError> {
    let hub: bool = tx
        .query_one(
            "SELECT to_regclass('public.schema_migrations') IS NOT NULL",
            &[],
        )?
        .try_get(0)?;
    if !hub {
        let objects = objects(tx)?;
        let any: bool = tx
            .query_one(&format!("SELECT EXISTS ({objects})"), &[])?
            .try_get(0)?;
        return if any {
            Err(OpenError::Foreign)
        } else {
            Ok(None)
        };
    }
    let rows = tx.query(
        "SELECT version, sha256 FROM schema_migrations ORDER BY version",
        &[],
    )?;
    if rows.is_empty() {
        return Err(OpenError::Foreign);
    }
    let mut applied = Vec::with_capacity(rows.len());
    for (expected, row) in (1..).zip(rows) {
        // A gap means a hand-edited table, not a schema this build knows.
        if row.try_get::<_, i64>(0)? != expected {
            return Err(OpenError::Foreign);
        }
        applied.push(row.try_get(1)?);
    }
    Ok(Some(applied))
}

fn apply(tx: &mut postgres::Transaction<'_>, from: usize) -> Result<(), OpenError> {
    for (number, file) in (1_i64..).zip(MIGRATIONS).skip(from) {
        tx.batch_execute(file)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, sha256) VALUES ($1, $2)",
            &[&number, &&sha256(file.as_bytes())[..]],
        )?;
    }
    Ok(())
}

/// The checks that need the current schema.
fn finish(
    tx: &mut postgres::Transaction<'_>,
    expected: Option<&str>,
    mode: Startup,
) -> Result<Inspection, OpenError> {
    let actual = catalog(tx)?;
    if let Some(difference) = difference(EXPECTED, &actual) {
        return Err(OpenError::Fingerprint(difference));
    }
    let restored: bool = tx
        .query_one("SELECT EXISTS (SELECT 1 FROM restore_latch)", &[])?
        .try_get(0)?;
    if restored && !matches!(mode, Startup::Inspect) {
        return Err(OpenError::Restored);
    }
    let origin: String = tx.query_one("SELECT origin FROM hub", &[])?.try_get(0)?;
    if expected.is_some_and(|expected| expected != origin) {
        return Err(OpenError::Origin(origin));
    }
    let latch = if restored {
        RestoreLatch::Closed
    } else {
        RestoreLatch::Clear
    };
    Ok(Inspection { origin, latch })
}

/// The schema's description, and how many objects of each kind the database
/// holds, so an object the description does not name (a function in any
/// schema, a cast, an extension, a subscription) is drift too.
fn catalog(tx: &mut postgres::Transaction<'_>) -> Result<String, OpenError> {
    let counts = format!(
        "SELECT format('objects %s %s', catalog, count(*)) FROM ({}) objects
         GROUP BY catalog ORDER BY catalog COLLATE \"C\"",
        objects(tx)?
    );
    let mut catalog = String::new();
    for row in tx
        .query(CATALOG, &[])?
        .into_iter()
        .chain(tx.query(&counts, &[])?)
    {
        catalog.push_str(row.try_get(0)?);
        catalog.push('\n');
    }
    Ok(catalog)
}

/// The first line where `actual` differs from `expected`, if any.
fn difference(expected: &str, actual: &str) -> Option<String> {
    let (mut expected, mut actual) = (expected.lines(), actual.lines());
    loop {
        match (expected.next(), actual.next()) {
            (None, None) => return None,
            (want, have) if want == have => {}
            (want, have) => {
                let line = |line: Option<&str>| {
                    line.map_or("nothing".to_owned(), |line| format!("`{line}`"))
                };
                return Some(format!("expected {}, found {}", line(want), line(have)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    // Editing an applied migration would strand every database that ran it:
    // startup refuses the changed checksum. Add a new migration instead.
    #[test]
    fn applied_migrations_are_unchanged() {
        let pinned = [
            "ad94791f857729c5722539879a43ba3635cae9497923e791b7867606c269c45f",
            "1929d7c42f7e51dc6cdbab0fabd32c4f4262eaadf38732b413bfa948bb1f0cbf",
        ];
        let actual: Vec<_> = MIGRATIONS
            .iter()
            .map(|file| hex(&sha256(file.as_bytes())))
            .collect();
        assert_eq!(actual, pinned);
    }
}
