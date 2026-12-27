//! The move from SQLite to PostgreSQL and back, on private PostgreSQL 17
//! clusters: a round trip keeps every table byte for byte, and each refusal
//! leaves both stores as they were.

mod support;

use std::{
    ffi::OsStr,
    fs,
    os::unix::{
        ffi::OsStrExt as _,
        fs::{PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    process::{Command, Output},
};

use newt_hub_migrate::{
    Copy, Error, copy, digest_postgres, digest_sqlite, preflight, reverse, sqlite,
    tables::{Kind, TABLES},
    verify,
};
use newt_hub_protocol::{
    hub::{AuditError, Hub, MAX_RECORDS, Operation, client},
    wire::MAX_WRAP_V1,
};
use newt_hub_server::pg::{INSTANCE_KEY, Limits, OpenError, PgStorage};
use rusqlite::{Connection, OpenFlags};
use support::{
    BOOK, Direct, ORIGIN, Scratch, Seeded,
    pg::{Cluster, snapshot},
    populate,
    seed::{Counter, reader_client},
};

/// Later than every expiry the seed wrote.
const NOW: u64 = 1_000;
const OTHER: &str = "https://other.example.com";

/// A cluster with a seeded Hub database `a`, and `sqlite`, a SQLite file
/// reversed from it, with its Hub's empty `control` directory.
struct World {
    cluster: Cluster,
    dir: Scratch,
    control: PathBuf,
    a: String,
    sqlite: PathBuf,
    seeded: Seeded,
}

fn world() -> World {
    let cluster = Cluster::start();
    let a = cluster.database();
    let seeded = populate(&cluster, &a);
    let dir = Scratch::new();
    let sqlite = dir.0.join("hub.sqlite3");
    reverse(&cluster.url(&a), &sqlite, ORIGIN, NOW, MAX_RECORDS).unwrap();
    let control = dir.0.join("control");
    fs::create_dir(&control).unwrap();
    World {
        cluster,
        dir,
        control,
        a,
        sqlite,
        seeded,
    }
}

impl World {
    fn copy_to(&self, from: &Path, to: &str, manifest_out: Option<&Path>) -> Result<String, Error> {
        copy(&Copy {
            sqlite: from,
            control: &self.control,
            database: &self.cluster.url(to),
            origin: ORIGIN,
            now: NOW,
            max_records: MAX_RECORDS,
            manifest_out,
        })
    }

    fn copy(&self, from: &Path, to: &str, origin: &str, max_records: u32) -> Result<String, Error> {
        copy(&Copy {
            sqlite: from,
            control: &self.control,
            database: &self.cluster.url(to),
            origin,
            now: NOW,
            max_records,
            manifest_out: None,
        })
    }

    fn preflight(&self, from: &Path, origin: &str) -> Result<String, Error> {
        preflight(from, &self.control, origin, NOW, MAX_RECORDS)
    }

    fn verify(&self, from: &Path, to: &str) -> Result<String, Error> {
        verify(
            from,
            &self.control,
            &self.cluster.url(to),
            ORIGIN,
            NOW,
            MAX_RECORDS,
        )
    }

    /// A copy of the SQLite file after `change`.
    fn variant(&self, name: &str, change: &str) -> PathBuf {
        let path = self.dir.0.join(name);
        fs::copy(&self.sqlite, &path).unwrap();
        Connection::open(&path)
            .unwrap()
            .execute_batch(change)
            .unwrap();
        path
    }

    /// A copy of the SQLite file whose joiner's X-Wing wrap has its last byte
    /// changed: present, but no longer verifying.
    fn corrupted(&self) -> PathBuf {
        let joiner = support::hex_text(&self.seeded.joiner.device);
        self.variant(
            "corrupted.sqlite3",
            &format!(
                "UPDATE wraps SET bytes = CAST(substr(bytes, 1, length(bytes) - 1)
                   || CASE WHEN substr(bytes, -1) = x'00' THEN x'01' ELSE x'00' END AS BLOB)
                 WHERE recipient = x'{joiner}'"
            ),
        )
    }

    /// Read what the seed wrote through a Hub serving database `name`.
    fn serve(&self, name: &str) {
        let storage = PgStorage::serve(&self.cluster.url(name), ORIGIN, Limits::default()).unwrap();
        let mut hub = Hub::new(ORIGIN, storage, Counter(1 << 56)).unwrap();
        let suite1 = &self.seeded.suite1;
        let read = reader_client(ORIGIN, suite1.head.collection, &suite1.readers[0])
            .unwrap()
            .call(
                &mut Direct(&mut hub),
                Operation::RecordRead,
                &client::record_read(&BOOK),
            );
        assert_eq!(read, Ok(self.seeded.envelope.clone()));
        let (suite2, joiner) = (&self.seeded.suite2, &self.seeded.joiner);
        let reply = reader_client(ORIGIN, suite2.collection, joiner)
            .unwrap()
            .call(
                &mut Direct(&mut hub),
                Operation::WrapRead,
                &client::wrap_read(&suite2.head, &joiner.device),
            )
            .unwrap();
        // Larger than any Suite 1 wrap: the X-Wing wrap the copy carried.
        assert!(client::wrap(&reply).unwrap().unwrap().len() > MAX_WRAP_V1);
    }
}

/// The origin and the digests of a manifest, without the fields that say
/// where it came from.
fn digests(json: &str) -> String {
    json.lines()
        .filter(|line| {
            line.starts_with("    \"")
                || line.starts_with("  \"origin\"")
                || line.starts_with("  \"total_sha256\"")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn cli(args: &[&str], env: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_newt-hub-migrate"))
        .args(args)
        .env_remove("HUB_DATABASE_URL")
        .envs(env.iter().copied())
        .output()
        .unwrap()
}

#[test]
fn a_round_trip_keeps_every_table_byte_for_byte() {
    let w = world();
    let (a, b) = (w.cluster.url(&w.a), w.cluster.database());
    let original = digests(&digest_postgres(&a).unwrap());
    // Every table but the cutover tables, which a move refuses, holds rows.
    for line in original.lines().filter(|line| line.contains("\"rows\": 0")) {
        assert!(
            line.contains("\"cutovers\"") || line.contains("\"staged_records\""),
            "{line}"
        );
    }
    assert_eq!(digests(&w.preflight(&w.sqlite, ORIGIN).unwrap()), original);

    let manifest = w.dir.0.join("manifest.json");
    let copied = w.copy_to(&w.sqlite, &b, Some(&manifest)).unwrap();
    assert_eq!(digests(&copied), original);
    assert_eq!(fs::read_to_string(&manifest).unwrap(), copied);
    assert_eq!(mode(&manifest), 0o600);
    assert!(copied.contains("\"suite\": 1") && copied.contains("\"suite\": 2"));
    assert_eq!(digests(&w.verify(&w.sqlite, &b).unwrap()), original);
    assert_eq!(
        digests(&digest_postgres(&w.cluster.url(&b)).unwrap()),
        original
    );

    w.serve(&b);
    let back = w.dir.0.join("back.sqlite3");
    let reversed = reverse(&w.cluster.url(&b), &back, ORIGIN, NOW, MAX_RECORDS).unwrap();
    // The published file alone, with nothing beside it, and nothing beside
    // the source the tool only read.
    let mut names: Vec<_> = fs::read_dir(&w.dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["back.sqlite3", "control", "hub.sqlite3", "manifest.json"]
    );
    assert_eq!(digests(&w.verify(&back, &b).unwrap()), digests(&reversed));
    assert_eq!(
        digests(&digest_postgres(&w.cluster.url(&b)).unwrap()),
        digests(&reversed)
    );

    assert_eq!(mode(&back), 0o600);
    let connection = Connection::open_with_flags(&back, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let pragma = |name: &str| -> String {
        connection
            .query_row(&format!("PRAGMA {name}"), [], |row| {
                row.get::<_, rusqlite::types::Value>(0)
            })
            .map(|value| format!("{value:?}"))
            .unwrap()
    };
    assert_eq!(
        [
            pragma("application_id"),
            pragma("user_version"),
            pragma("journal_mode")
        ],
        [
            format!("Integer({})", sqlite::APPLICATION_ID),
            format!("Integer({})", sqlite::VERSION),
            "Text(\"wal\")".into(),
        ]
    );
    drop(connection);

    let printed = cli(&["digest", "--sqlite", back.to_str().unwrap()], &[]);
    assert_eq!(printed.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(printed.stdout).unwrap(),
        digest_sqlite(&back).unwrap()
    );
}

/// Whether an error is the one a case expects.
type Expected = fn(&Error) -> bool;

#[test]
fn preflight_refuses_a_database_it_cannot_move() {
    let w = world();
    let refused = |path: &Path| w.preflight(path, ORIGIN).unwrap_err();
    let cases: [(&str, Expected); 12] = [
        ("PRAGMA application_id = 1", |e| {
            matches!(e, Error::ApplicationId(1))
        }),
        ("PRAGMA user_version = 7", |e| {
            matches!(e, Error::UserVersion(7))
        }),
        ("PRAGMA user_version = 9", |e| {
            matches!(e, Error::UserVersion(9))
        }),
        // Data the copy would never read.
        ("ALTER TABLE relays ADD COLUMN extra BLOB", |e| {
            matches!(e, Error::Schema)
        }),
        ("CREATE TABLE extra (data BLOB) STRICT", |e| {
            matches!(e, Error::Schema)
        }),
        ("UPDATE pairing_rendezvous SET expires = 1001", |e| {
            matches!(e, Error::Busy(_))
        }),
        ("UPDATE pending_join SET expires = 1001", |e| {
            matches!(e, Error::Busy(_))
        }),
        ("UPDATE relays SET expires = 1001", |e| {
            matches!(e, Error::Busy(_))
        }),
        (
            "INSERT INTO cutovers VALUES
             (zeroblob(32), zeroblob(32), zeroblob(32), zeroblob(32), NULL, NULL)",
            |e| matches!(e, Error::Busy(_)),
        ),
        (
            "INSERT INTO staged_records VALUES
             (zeroblob(32), zeroblob(16), 1, zeroblob(32), x'00')",
            |e| matches!(e, Error::Busy(_)),
        ),
        ("UPDATE collections SET fenced = 1", |e| {
            matches!(e, Error::Busy(_))
        }),
        // A value PostgreSQL would refuse.
        ("UPDATE relays SET expires = -1", |e| {
            matches!(
                e,
                Error::Invalid {
                    table: "relays",
                    ..
                }
            )
        }),
    ];
    for (index, (change, expected)) in cases.into_iter().enumerate() {
        let error = refused(&w.variant(&format!("case{index}.sqlite3"), change));
        assert!(expected(&error), "{change}: {error:?}");
    }
    assert!(matches!(
        w.preflight(&w.sqlite, OTHER),
        Err(Error::Origin(origin)) if origin == ORIGIN
    ));
    // Data the copy's audit would refuse is refused up front.
    assert!(matches!(
        w.preflight(&w.corrupted(), ORIGIN),
        Err(Error::Audit(_, AuditError::Wrap(_)))
    ));
    assert!(matches!(
        preflight(&w.sqlite, &w.control, ORIGIN, NOW, 0),
        Err(Error::Records(_, 1))
    ));
    // The SQLite build's restore latches: a marker beside the restored file,
    // and one in the control directory. A missing directory is refused too.
    let marked = w.variant("marked.sqlite3", "");
    let beside = w.dir.0.join("marked.sqlite3.restored-closed");
    let control = w.control.join("restored-closed");
    for marker in [&beside, &control] {
        fs::write(marker, "restored-closed\n").unwrap();
        let error = refused(&marked);
        assert!(
            matches!(&error, Error::Restored(at) if at == marker),
            "{error:?}"
        );
        fs::remove_file(marker).unwrap();
    }
    assert!(matches!(
        preflight(&marked, &w.dir.0.join("absent"), ORIGIN, NOW, MAX_RECORDS),
        Err(Error::Io(..))
    ));
    let link = w.dir.0.join("link.sqlite3");
    symlink(&w.sqlite, &link).unwrap();
    assert!(matches!(refused(&link), Error::NotFile(_)));

    // Commits still in the WAL of an open session are not in the file.
    let session = Connection::open(&w.sqlite).unwrap();
    session
        .execute_batch("UPDATE relays SET expires = 6")
        .unwrap();
    assert!(matches!(refused(&w.sqlite), Error::Journal(_)));
    drop(session);
    w.preflight(&w.sqlite, ORIGIN).unwrap();

    // A snapshot in a read-only directory is read without writing beside it.
    let snapshot = w.dir.0.join("snapshot");
    fs::create_dir(&snapshot).unwrap();
    fs::copy(&w.sqlite, snapshot.join("hub.sqlite3")).unwrap();
    fs::set_permissions(&snapshot, fs::Permissions::from_mode(0o555)).unwrap();
    let read = w.preflight(&snapshot.join("hub.sqlite3"), ORIGIN);
    let entries = fs::read_dir(&snapshot).unwrap().count();
    fs::set_permissions(&snapshot, fs::Permissions::from_mode(0o755)).unwrap();
    read.unwrap();
    assert_eq!(entries, 1);
}

#[test]
fn a_refused_copy_leaves_postgresql_unchanged() {
    let w = world();
    let b = w.cluster.database();
    let empty = |name: &str| assert_eq!(w.cluster.tables(name), 0);

    let before = snapshot(&mut w.cluster.admin(&w.a));
    let refused = w.copy(&w.sqlite, &w.a, ORIGIN, MAX_RECORDS);
    assert!(
        matches!(refused, Err(Error::Postgres(OpenError::NotEmpty))),
        "{refused:?}"
    );
    assert_eq!(snapshot(&mut w.cluster.admin(&w.a)), before);

    let refused = w.copy(&w.sqlite, &b, OTHER, MAX_RECORDS);
    assert!(matches!(refused, Err(Error::Origin(_))), "{refused:?}");
    let refused = w.copy(&w.sqlite, &b, ORIGIN, 0);
    assert!(matches!(refused, Err(Error::Records(_, 1))), "{refused:?}");
    empty(&b);

    // The joiner's X-Wing wrap is missing: the Suite 2 head does not verify.
    let joiner = support::hex_text(&w.seeded.joiner.device);
    let unwrapped = w.variant(
        "unwrapped.sqlite3",
        &format!("DELETE FROM wraps WHERE recipient = x'{joiner}'"),
    );
    let refused = w.copy(&unwrapped, &b, ORIGIN, MAX_RECORDS);
    assert!(
        matches!(refused, Err(Error::Audit(_, AuditError::Wrap(_)))),
        "{refused:?}"
    );
    empty(&b);
    let refused = w.copy(&w.corrupted(), &b, ORIGIN, MAX_RECORDS);
    assert!(
        matches!(refused, Err(Error::Audit(_, AuditError::Wrap(_)))),
        "{refused:?}"
    );
    empty(&b);

    let mut holder = w.cluster.admin(&b);
    holder
        .execute("SELECT pg_advisory_lock($1)", &[&INSTANCE_KEY])
        .unwrap();
    let refused = w.copy(&w.sqlite, &b, ORIGIN, MAX_RECORDS);
    assert!(
        matches!(refused, Err(Error::Postgres(OpenError::InstanceHeld))),
        "{refused:?}"
    );
    drop(holder);
    empty(&b);

    let manifest = w.dir.0.join("taken.json");
    fs::write(&manifest, "kept").unwrap();
    let refused = w.copy_to(&w.sqlite, &b, Some(&manifest));
    assert!(matches!(refused, Err(Error::Exists(_))), "{refused:?}");
    assert_eq!(fs::read_to_string(&manifest).unwrap(), "kept");
    // A manifest that could not be written is refused before the commit.
    let unwritable = w.dir.0.join("absent").join("manifest.json");
    let refused = w.copy_to(&w.sqlite, &b, Some(&unwritable));
    assert!(matches!(refused, Err(Error::Io(..))), "{refused:?}");
    empty(&b);
}

#[test]
fn verify_finds_one_changed_byte_in_any_table() {
    let w = world();
    let b = w.cluster.database();
    w.copy(&w.sqlite, &b, ORIGIN, MAX_RECORDS).unwrap();
    let mut admin = w.cluster.admin(&b);
    for table in &TABLES {
        let Some(column) = table
            .columns
            .iter()
            .find(|column| matches!(column.kind, Kind::Bytes(_)))
        else {
            continue;
        };
        let (name, column) = (table.name, column.name);
        let first = admin
            .query_opt(&format!("SELECT {column} FROM {name} LIMIT 1"), &[])
            .unwrap();
        let Some(original) = first.map(|row| row.get::<_, Vec<u8>>(0)) else {
            assert!(["cutovers", "staged_records"].contains(&name), "{name}");
            continue;
        };
        let mut flipped = original.clone();
        flipped[0] ^= 1;
        // Every row holding the value changes, and changes back.
        let set = format!("UPDATE {name} SET {column} = $1 WHERE {column} = $2");
        admin.execute(&set, &[&flipped, &original]).unwrap();
        let refused = w.verify(&w.sqlite, &b);
        assert!(
            matches!(refused, Err(Error::Mismatch(found)) if found == name),
            "{name}: {refused:?}"
        );
        admin.execute(&set, &[&original, &flipped]).unwrap();
    }
    w.verify(&w.sqlite, &b).unwrap();

    admin
        .batch_execute(&format!("UPDATE hub SET origin = '{OTHER}'"))
        .unwrap();
    assert!(
        matches!(w.verify(&w.sqlite, &b), Err(Error::Postgres(OpenError::Origin(origin))) if origin == OTHER)
    );
}

// SQLite v8 has no table for purge markers. With all 19 tables equal, a
// marker still refuses verify, reverse and digest, and reverse writes no file.
#[test]
fn a_purge_marker_refuses_every_read_of_postgresql() {
    let w = world();
    let url = w.cluster.url(&w.a);
    w.verify(&w.sqlite, &w.a).unwrap();
    w.cluster
        .admin(&w.a)
        .batch_execute("INSERT INTO purged_ids VALUES ('collection', sha256('gone'))")
        .unwrap();
    let purged = |result: Result<String, Error>| matches!(result, Err(Error::Purged));
    assert!(purged(w.verify(&w.sqlite, &w.a)));
    let out = w.dir.0.join("purged.sqlite3");
    assert!(purged(reverse(&url, &out, ORIGIN, NOW, MAX_RECORDS)));
    assert!(!out.exists());
    assert!(purged(digest_postgres(&url)));
}

#[test]
fn a_restored_snapshot_is_only_inspected() {
    let w = world();
    let url = w.cluster.url(&w.a);
    w.cluster
        .admin(&w.a)
        .batch_execute(
            "INSERT INTO restore_latch VALUES (true, 'snapshot', decode(repeat('00', 32), 'hex'))",
        )
        .unwrap();
    let latched =
        |result: Result<String, Error>| matches!(result, Err(Error::Postgres(OpenError::Restored)));
    assert!(latched(w.verify(&w.sqlite, &w.a)));
    let out = w.dir.0.join("latched.sqlite3");
    assert!(latched(reverse(&url, &out, ORIGIN, NOW, MAX_RECORDS)));
    assert!(!out.exists());
    assert!(
        digest_postgres(&url)
            .unwrap()
            .contains("\"restore_latched\": true")
    );
}

#[test]
fn reverse_never_replaces_a_file() {
    let w = world();
    let url = w.cluster.url(&w.a);
    let taken = w.dir.0.join("taken.sqlite3");
    fs::write(&taken, "kept").unwrap();
    assert!(matches!(
        reverse(&url, &taken, ORIGIN, NOW, MAX_RECORDS),
        Err(Error::Exists(_))
    ));
    assert_eq!(fs::read_to_string(&taken).unwrap(), "kept");

    let dangling = w.dir.0.join("dangling.sqlite3");
    symlink(w.dir.0.join("absent"), &dangling).unwrap();
    assert!(matches!(
        reverse(&url, &dangling, ORIGIN, NOW, MAX_RECORDS),
        Err(Error::Exists(_))
    ));
    assert!(!w.dir.0.join("absent").exists());

    // SQLite would read a stale WAL beside the new file as part of it.
    let stale = w.dir.0.join("stale.sqlite3");
    fs::write(w.dir.0.join("stale.sqlite3-wal"), "old").unwrap();
    assert!(matches!(
        reverse(&url, &stale, ORIGIN, NOW, MAX_RECORDS),
        Err(Error::Exists(_))
    ));
    assert!(!stale.exists());

    let out = w.dir.0.join("other.sqlite3");
    assert!(matches!(
        reverse(&url, &out, OTHER, NOW, MAX_RECORDS),
        Err(Error::Postgres(OpenError::Origin(_)))
    ));
    let mut holder = w.cluster.admin(&w.a);
    holder
        .execute("SELECT pg_advisory_lock($1)", &[&INSTANCE_KEY])
        .unwrap();
    assert!(matches!(
        reverse(&url, &out, ORIGIN, NOW, MAX_RECORDS),
        Err(Error::Postgres(OpenError::InstanceHeld))
    ));
    drop(holder);
    assert!(!out.exists());
}

/// Verify and reverse refuse what a copy would: a busy database, and for
/// reverse a collection over the record cap. A refused reverse publishes
/// nothing.
#[test]
fn verify_and_reverse_refuse_what_a_copy_would() {
    let w = world();
    let busy = w.variant("busy.sqlite3", "UPDATE relays SET expires = 1001");
    assert!(matches!(w.verify(&busy, &w.a), Err(Error::Busy(_))));

    let url = w.cluster.url(&w.a);
    let out = w.dir.0.join("out.sqlite3");
    let names = || {
        let mut names: Vec<_> = fs::read_dir(&w.dir.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let before = names();
    let published = |result: Result<String, Error>| {
        assert_eq!(names(), before, "{result:?}");
        result
    };
    assert!(matches!(
        published(reverse(&url, &out, ORIGIN, NOW, 0)),
        Err(Error::Records(_, 1))
    ));
    let missing_parent = w.dir.0.join("no-such-dir").join("out.sqlite3");
    assert!(matches!(
        published(reverse(&url, &missing_parent, ORIGIN, NOW, 0)),
        Err(Error::Records(_, 1))
    ));
    let mut admin = w.cluster.admin(&w.a);
    for (change, undo) in [
        (
            "UPDATE relays SET expires = expires + 1001",
            "UPDATE relays SET expires = expires - 1001",
        ),
        (
            "UPDATE collections SET fenced = true",
            "UPDATE collections SET fenced = false",
        ),
    ] {
        admin.batch_execute(change).unwrap();
        let refused = published(reverse(&url, &out, ORIGIN, NOW, MAX_RECORDS));
        assert!(
            matches!(refused, Err(Error::Busy(_))),
            "{change}: {refused:?}"
        );
        admin.batch_execute(undo).unwrap();
    }
}

/// A source replaced or touched while the tool ran fails as changed, even
/// with the same bytes.
#[test]
fn a_changed_source_is_refused() {
    let w = world();
    let open = |path: &Path| sqlite::Source::open(path, Some(ORIGIN)).unwrap();
    let path = w.variant("touched.sqlite3", "");
    type Change = (&'static str, fn(&Path));
    let changes: [Change; 3] = [
        ("mtime", |path| {
            let modified = fs::metadata(path).unwrap().modified().unwrap();
            fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(modified + std::time::Duration::from_secs(1))
                .unwrap();
        }),
        ("ctime", |path| {
            fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
        }),
        ("identity", |path| {
            let copy = path.with_extension("copy");
            fs::copy(path, &copy).unwrap();
            fs::rename(&copy, path).unwrap();
        }),
    ];
    for (name, change) in changes {
        let source = open(&path);
        source.unchanged().unwrap();
        change(&path);
        assert!(matches!(source.unchanged(), Err(Error::Changed)), "{name}");
    }
}

/// The canonical description is PostgreSQL's schema: every Hub table but the
/// three a move never carries, with the same columns, types and keys. A move
/// refuses a nonempty `purged_ids` (see below) rather than drop it.
#[test]
fn the_table_description_matches_postgresql() {
    const PG_ONLY: [&str; 3] = ["purged_ids", "restore_latch", "schema_migrations"];
    let cluster = Cluster::start();
    let name = cluster.database();
    drop(PgStorage::open(&cluster.url(&name), ORIGIN, Limits::default()).unwrap());
    let mut admin = cluster.admin(&name);
    let (mut tables, mut kept): (Vec<String>, Vec<String>) = admin
        .query(
            "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public'",
            &[],
        )
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .partition(|table: &String| !PG_ONLY.contains(&table.as_str()));
    kept.sort();
    assert_eq!(kept, PG_ONLY);
    tables.sort();
    let mut described: Vec<_> = TABLES.iter().map(|table| table.name).collect();
    described.sort_unstable();
    assert_eq!(tables, described);
    for table in &TABLES {
        let columns: Vec<(String, String, bool)> = admin
            .query(
                "SELECT column_name::text, data_type::text, is_nullable = 'YES'
                 FROM information_schema.columns
                 WHERE table_schema = 'public' AND table_name = $1 AND column_name <> 'singleton'
                 ORDER BY ordinal_position",
                &[&table.name],
            )
            .unwrap()
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect();
        let expected: Vec<_> = table
            .columns
            .iter()
            .map(|column| {
                let kind = match column.kind {
                    Kind::Int(_) => "bigint",
                    Kind::Bool => "boolean",
                    Kind::Bytes(_) => "bytea",
                    Kind::Text => "text",
                };
                (column.name.to_owned(), kind.to_owned(), column.nullable)
            })
            .collect();
        assert_eq!(columns, expected, "{}", table.name);
        if table.name == "hub" {
            continue;
        }
        let key: Vec<String> = admin
            .query(
                "SELECT a.attname::text FROM pg_index i
                 JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
                 WHERE i.indrelid = $1::text::regclass AND i.indisprimary
                 ORDER BY array_position(i.indkey::int2[], a.attnum)",
                &[&table.name],
            )
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(key, table.key, "{}", table.name);
    }
}

#[test]
fn the_connection_string_stays_off_the_command_line_and_out_of_errors() {
    let secret = "canary-secret-7";
    let url = format!("host=/nonexistent-newt-hub port=5432 user=hub password={secret} dbname=hub");
    let failed = cli(
        &["digest", "--postgres-url-env", "MIGRATE_TEST_URL"],
        &[("MIGRATE_TEST_URL", &url)],
    );
    assert_eq!(failed.status.code(), Some(1));
    assert!(failed.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&failed.stderr).contains(secret));

    let raw = Command::new(env!("CARGO_BIN_EXE_newt-hub-migrate"))
        .args(["digest", "--sqlite"])
        .arg(OsStr::from_bytes(&[b"\xff", secret.as_bytes()].concat()))
        .output()
        .unwrap();
    assert_eq!(raw.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&raw.stderr).contains(secret));

    // Misplaced, a secret is not repeated in the usage error.
    for args in [
        &["digest", "--postgres-url", &url][..],
        &["digest", "--postgres-url-env", &url],
        &["digest", "--postgres-url-env", secret],
        &["digest", "--sqlite", "hub.sqlite3", &url],
        &["digest", &format!("--{secret}")],
        &[&url],
        &[secret],
    ] {
        let refused = cli(args, &[]);
        assert_eq!(refused.status.code(), Some(2), "{args:?}");
        assert!(!String::from_utf8_lossy(&refused.stderr).contains(secret));
    }
}

#[test]
fn the_command_line_refuses_a_clock_and_hides_credentials() {
    let refused = cli(&["preflight", "--now", "1"], &[]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("unknown flag"));

    // Trust authentication admits any existing role: a missing one is
    // refused with SQLSTATE 28000, and the role it named is not repeated.
    let cluster = Cluster::start();
    let role = "canary-role-7";
    let url = cluster.url_as(role, &cluster.database());
    let failed = cli(
        &["digest", "--postgres-url-env", "MIGRATE_TEST_URL"],
        &[("MIGRATE_TEST_URL", &url)],
    );
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert_eq!(failed.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("credentials (SQLSTATE 28000)"), "{stderr}");
    assert!(!stderr.contains(role), "{stderr}");
}

/// With stderr closed, a failure still exits with its status, not a panic.
#[test]
fn a_closed_stderr_keeps_the_exit_status() {
    for (args, code) in [
        (&["unknown"][..], 2),
        (&["digest", "--sqlite", "/nonexistent"], 1),
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let status = Command::new(env!("CARGO_BIN_EXE_newt-hub-migrate"))
            .args(args)
            .stderr(writer)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(code), "{args:?}");
    }
}
