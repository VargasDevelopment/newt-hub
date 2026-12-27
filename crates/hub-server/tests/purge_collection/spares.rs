//! What a purge keeps: other collections' rows, shared singletons and
//! device IDs, earlier markers and the operator mode.

use super::*;

// Another collection's invite and pending join, an unbound first-setup invite
// and a device ID that another collection shares all survive a purge.
#[test]
fn purge_collection_spares_other_singletons_and_shared_device_ids() {
    let dir = Scratch::new();
    let database = Database::new();
    let directory = dir.0.to_str().unwrap();
    let url = database.url_text();
    // Only the wrap key, the Genesis's last 32 bytes, differs between these.
    let genesis = |wrap: u8| {
        let mut bytes = enrollment_genesis(0x71);
        let end = bytes.len();
        bytes[end - 32..].fill(wrap);
        bytes
    };
    let device = [0x71; 16];
    let (targets, other, other_grant) = provision(&database.url(), HUB.0, |hub| {
        let targets = [0x7a, 0x7b].map(|wrap| {
            let collection = hub.install_collection(&genesis(wrap)).unwrap();
            hub.issue_grant(collection, device).unwrap();
            assert_eq!(hub.retire_collection(collection), Ok(true));
            collection
        });
        let other = hub.install_collection(&genesis(0x7c)).unwrap();
        (targets, other, hub.issue_grant(other, device).unwrap())
    });
    assert!(!targets.contains(&other) && targets[0] != targets[1]);
    // A bystander with a row in every collection table, so a delete that
    // reaches past its collection shows in the snapshot.
    let (mut tool, _) = PgStorage::open_existing(&database.url(), Limits::default()).unwrap();
    tool.transaction(|tx| support::script::fill(tx, [0x5b; 32], [0x5c; 16], [0x5d; 16]))
        .unwrap();
    drop(tool);

    // A purge leaves the operator mode alone.
    assert_eq!(
        control(&url, &["suspend-sync", directory]).stdout,
        b"closed\n"
    );
    for (target, bound) in [(targets[0], Some(other)), (targets[1], None)] {
        let (mut tool, _) = PgStorage::open_existing(&database.url(), Limits::default()).unwrap();
        tool.transaction(|tx| {
            tx.set_invite(Some(Invite {
                digest: [9; 32],
                collection: bound,
                expires: 4_000_000_000,
            }))?;
            tx.set_pending_join(Some(PendingJoin {
                collection: other,
                grant: other_grant,
                expires: 4_000_000_000,
                descriptor: member_b(),
            }))
        })
        .unwrap();
        drop(tool);
        let grants: Vec<Vec<u8>> = database
            .admin()
            .query(
                "SELECT id FROM grants WHERE collection = $1",
                &[&&target[..]],
            )
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect();
        let id = hex(&target);
        let before = snapshot(&mut database.admin());
        let markers = |database: &Database| -> BTreeSet<(String, Vec<u8>)> {
            database
                .admin()
                .query("SELECT kind, digest FROM purged_ids", &[])
                .unwrap()
                .iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect()
        };
        let mut expected = markers(&database);
        let output = control(&url, &purge_args(&id, directory, &id));
        assert_eq!(output.stdout, b"purged\n", "{}", stderr(&output));
        // Earlier markers stay beside the new ones.
        expected.insert(("collection".into(), sha256(&target).to_vec()));
        expected.extend(
            grants
                .iter()
                .map(|grant| ("grant".into(), sha256(grant).to_vec())),
        );
        assert_eq!(markers(&database), expected, "{bound:?}");
        assert_eq!(control(&url, &["status", directory]).stdout, b"closed\n");
        // Markers aside, only the target's rows are gone.
        let gone = |line: &&String| {
            line.starts_with("public.purged_ids ")
                || line.contains(&id)
                || grants
                    .iter()
                    .any(|grant| line.contains(&format!("x{}", hex(grant))))
        };
        let after = snapshot(&mut database.admin());
        let kept: Vec<&String> = before.iter().filter(|line| !gone(line)).collect();
        let unchanged: Vec<&String> = after.iter().filter(|line| !gone(line)).collect();
        assert_eq!(unchanged, kept, "{bound:?}");
        assert!(!after.iter().any(|line| line.contains(&id)));
        for table in ["setup_invite", "pending_join"] {
            let count: i64 = database
                .admin()
                .query_one(&format!("SELECT count(*) FROM {table}"), &[])
                .unwrap()
                .get(0);
            assert_eq!(count, 1, "{table}");
        }
    }
}
