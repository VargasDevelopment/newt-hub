//! Contention, failure and a lost commit reply: a purge waits for writers
//! and leaves either the whole retired collection or none of it.

use super::*;

/// Install and wholly retire one collection per Genesis.
fn retired(database: &postgres::Config, ids: &[u8]) -> Vec<String> {
    provision(database, HUB.0, |hub| {
        ids.iter()
            .map(|&id| {
                let collection = hub.install_collection(&enrollment_genesis(id)).unwrap();
                hub.issue_grant(collection, [id; 16]).unwrap();
                assert_eq!(hub.retire_collection(collection), Ok(true));
                hex(&collection)
            })
            .collect()
    })
}

/// A second after it started, a purge that waits still runs and has deleted
/// nothing. An unblocked purge finishes well within that second.
fn waits(child: &mut Child, database: &Database, collection: &str) {
    thread::sleep(Duration::from_secs(1));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the purge did not wait"
    );
    assert!(holds(database, collection));
}

/// Wait up to five seconds for a child.
fn finish(mut child: Child) -> Output {
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "the purge never finished");
        thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

fn spawn(url: &str, collection: &str, directory: &str) -> Child {
    command(url, &purge_args(collection, directory, collection))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn holds(database: &Database, collection: &str) -> bool {
    database
        .admin()
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM collections WHERE encode(id, 'hex') = $1)",
            &[&collection],
        )
        .unwrap()
        .get(0)
}

fn marked(database: &Database, collection: &str) -> bool {
    database
        .admin()
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM purged_ids
                 WHERE kind = 'collection' AND digest = sha256(decode($1, 'hex')))",
            &[&collection],
        )
        .unwrap()
        .get(0)
}

// A purge waits for in-flight requests and for another writer, and a failure
// or a lost connection leaves either the retired collection or none of it.
#[test]
fn purge_collection_waits_for_writers_and_never_commits_part_of_a_purge() {
    let dir = Scratch::new();
    let database = Database::new();
    let directory = dir.0.to_str().unwrap();
    let url = database.url_text();
    let ids = retired(&database.url(), &[0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67]);

    // A request in flight holds the control directory shared.
    let request = File::open(&dir.0).unwrap();
    request.lock_shared().unwrap();
    let mut child = spawn(&url, &ids[0], directory);
    waits(&mut child, &database, &ids[0]);
    request.unlock().unwrap();
    let output = finish(child);
    assert_eq!(output.stdout, b"purged\n", "{}", stderr(&output));
    assert!(!holds(&database, &ids[0]));

    // Another writer holds the write lock and adds a grant while the purge
    // waits. The purge must see it, so it reads only after taking the lock.
    let mut writer = database.admin();
    let mut transaction = writer.transaction().unwrap();
    transaction
        .execute("SELECT pg_advisory_xact_lock($1)", &[&WRITE_KEY])
        .unwrap();
    let mut child = spawn(&url, &ids[1], directory);
    waits(&mut child, &database, &ids[1]);
    let late: &[u8] = &[0x6f; 16];
    transaction
        .execute(
            "INSERT INTO grants (id, collection, service_key, scope, expires)
             SELECT $1, collection, service_key, scope, expires FROM grants
             WHERE encode(collection, 'hex') = $2 LIMIT 1",
            &[&late, &ids[1]],
        )
        .unwrap();
    transaction.commit().unwrap();
    let output = finish(child);
    assert_eq!(output.stdout, b"purged\n", "{}", stderr(&output));
    assert!(!holds(&database, &ids[1]));
    let late_marked: bool = database
        .admin()
        .query_one(
            "SELECT NOT EXISTS (SELECT 1 FROM grants WHERE id = $1)
                 AND EXISTS (SELECT 1 FROM purged_ids
                     WHERE kind = 'grant' AND digest = sha256($1))",
            &[&late],
        )
        .unwrap()
        .get(0);
    assert!(late_marked);

    // A failure after the purge deleted rows: the collection's own row is
    // locked, and its backend ends while it waits.
    let before = snapshot(&mut database.admin());
    let mut locker = database.admin();
    let mut transaction = locker.transaction().unwrap();
    transaction
        .execute(
            "SELECT 1 FROM collections WHERE encode(id, 'hex') = $1 FOR UPDATE",
            &[&ids[2]],
        )
        .unwrap();
    let child = spawn(&url, &ids[2], directory);
    let deadline = Instant::now() + Duration::from_secs(5);
    while database
        .admin()
        .query_one(
            "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
             WHERE usename = 'hub' AND wait_event_type = 'Lock'",
            &[],
        )
        .unwrap()
        .get::<_, i64>(0)
        == 0
    {
        assert!(
            Instant::now() < deadline,
            "the purge never reached the lock"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        stderr(&output).contains("storage error"),
        "{}",
        stderr(&output)
    );
    transaction.rollback().unwrap();
    database.cluster.settle();
    assert_eq!(snapshot(&mut database.admin()), before);

    // A row the store's deletes missed: one committed while the purge waits
    // on the collection's own row. The final check refuses the purge whole.
    let mut locker = database.admin();
    let mut transaction = locker.transaction().unwrap();
    transaction
        .execute(
            "SELECT 1 FROM collections WHERE encode(id, 'hex') = $1 FOR UPDATE",
            &[&ids[5]],
        )
        .unwrap();
    let child = spawn(&url, &ids[5], directory);
    let deadline = Instant::now() + Duration::from_secs(5);
    while database
        .admin()
        .query_one(
            "SELECT count(*) FROM pg_stat_activity
             WHERE usename = 'hub' AND wait_event_type = 'Lock'",
            &[],
        )
        .unwrap()
        .get::<_, i64>(0)
        == 0
    {
        assert!(
            Instant::now() < deadline,
            "the purge never reached the lock"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let stray = "INSERT INTO records VALUES (decode($1, 'hex'), decode(repeat('5f', 16), 'hex'),
                 1, decode(repeat('5f', 32), 'hex'), decode('00', 'hex'))";
    database.admin().execute(stray, &[&ids[5]]).unwrap();
    let before = snapshot(&mut database.admin());
    transaction.rollback().unwrap();
    let output = finish(child);
    assert!(output.stdout.is_empty(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("inconsistent; nothing was deleted"),
        "{}",
        stderr(&output)
    );
    assert_eq!(snapshot(&mut database.admin()), before);

    // A receipt that ties the collection's grant to another collection: the
    // store refuses the purge and the operator sees why, with nothing
    // deleted.
    database
        .admin()
        .execute(
            "INSERT INTO receipts SELECT id, 8, decode(repeat('77', 32), 'hex'),
                 decode(repeat('77', 32), 'hex'), 1, 1, NULL, 9000
             FROM grants WHERE encode(collection, 'hex') = $1",
            &[&ids[6]],
        )
        .unwrap();
    refused(
        &database,
        &url,
        &purge_args(&ids[6], directory, &ids[6]),
        "inconsistent; nothing was deleted",
    );

    // A cut before the commit reaches the server leaves the collection. After
    // the commit was sent the outcome is unknown, but never partial. Either
    // way the command cannot confirm, and the same command then reports the
    // purge.
    let proxy = Proxy::start(database.cluster.socket(), Duration::ZERO);
    let proxied = format!(
        "host=127.0.0.1 port={} user=hub dbname={}",
        proxy.port, database.name
    );
    for (cut, id) in [(Cut::BeforeCommit, &ids[3]), (Cut::AfterCommit, &ids[4])] {
        let before = snapshot(&mut database.admin());
        proxy.arm(cut);
        let output = control(&proxied, &purge_args(id, directory, id));
        assert!(!proxy.armed(), "{cut:?}");
        assert!(output.stdout.is_empty(), "{cut:?}");
        assert!(
            stderr(&output).contains("commit unconfirmed"),
            "{cut:?}: {}",
            stderr(&output)
        );
        proxy.settle();
        let after = snapshot(&mut database.admin());
        let whole = !after.iter().any(|line| line.contains(id.as_str())) && marked(&database, id);
        assert!((after == before) != whole, "{cut:?}");
        assert!(cut == Cut::AfterCommit || after == before);
        let retry = control(&url, &purge_args(id, directory, id));
        assert_eq!(retry.stdout, b"purged\n", "{cut:?}: {}", stderr(&retry));
        assert!(!holds(&database, id));
        assert!(marked(&database, id));
    }
}
