//! Operator deletion of a retired collection (`newt-hub control
//! purge-collection`): the guards that refuse it unchanged, the exact rows it
//! deletes and keeps, the 403 every old request then gets, and its behavior
//! under contention, failure and a lost commit reply.

mod support;

use std::{
    collections::BTreeSet,
    fs::{self, File},
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use hyper::StatusCode;
use newt_hub_protocol::{
    Encoder,
    client::pairing::{Opened, PairingRequest, Redeemed, redeem_code},
    crypto::sha256,
    hub::{
        Hash, Id, Operation,
        client::{self, Client, Outcome, Transport},
        storage::{
            Challenge, Cutover, Invite, ManifestEntry, PendingJoin, Record, Relay, Rendezvous,
            RendezvousJoiner, Source, Storage, Transaction,
        },
    },
    verify::p256_point,
    wire::{Codec, Form, Name, V1Bounds},
};
use newt_hub_server::{
    Config, DATABASE_URL, Deadlines, Instance,
    pg::{Limits, PgStorage, WRITE_KEY},
};
use postgres::types::Type;
use support::{
    Https, Key, Scratch, Unsent, ca_trust, certificates, enrollment_genesis, fixture,
    pg::{Cut, Database, Proxy, snapshot},
    provision, public_setup_request, seal, state, vector,
};

const HUB: (&str, &str) = ("https://hub-a.example.com", "hub-a.example.com");
const O: Id = [70; 16];

/// Every table a collection can own, and the predicate that selects its rows:
/// `$1` is the collection and `$2` the grants it held.
const OWNED: [(&str, &str); 18] = [
    ("cutovers", "collection = $1"),
    ("challenges", "grant_id = ANY($2)"),
    ("collections", "id = $1"),
    ("grants", "collection = $1"),
    ("manifest_rows", "collection = $1"),
    ("pairing_rendezvous", "collection = $1"),
    ("pending_join", "collection = $1"),
    ("receipts", "collection = $1"),
    ("records", "collection = $1"),
    ("relay_messages", "collection = $1"),
    ("relays", "collection = $1"),
    ("retired_devices", "collection = $1"),
    ("setup_invite", "collection = $1"),
    ("setup_joins", "collection = $1"),
    ("setup_managed", "collection = $1"),
    ("staged_records", "collection = $1"),
    ("successors", "collection = $1"),
    ("wraps", "collection = $1"),
];
/// Tables no collection owns. A purge only adds to `purged_ids`.
const GLOBAL: [&str; 4] = ["hub", "purged_ids", "restore_latch", "schema_migrations"];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn cbor(write: impl FnOnce(&mut Encoder<'_>) -> Result<(), newt_hub_protocol::Error>) -> Vec<u8> {
    let mut bytes = vec![0; 4096];
    let mut out = Encoder::new(&mut bytes);
    write(&mut out).unwrap();
    let len = out.finish().len();
    bytes.truncate(len);
    bytes
}

fn config(dir: &Path, database: &Database) -> Config {
    Config {
        control_directory: Some(dir.join("control")),
        trusted_proxy: None,
        log_device_key: None,
        enrollment_capacity: Some(2),
        origin: HUB.0.into(),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        certificate: dir.join(format!("{}.pem", HUB.1)),
        private_key: dir.join(format!("{}.key", HUB.1)),
        database: database.url(),
        instance_wait: Duration::from_secs(5),
        deadlines: Deadlines::default(),
        max_records: newt_hub_protocol::hub::MAX_RECORDS.try_into().unwrap(),
    }
}

fn command(database: &str, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_newt-hub"));
    command
        .env(DATABASE_URL, database)
        .arg("control")
        .args(args);
    command
}

fn control(database: &str, args: &[&str]) -> Output {
    command(database, args).output().unwrap()
}

/// The full purge command line for `collection`, confirmed with `confirm`.
fn purge_args<'a>(collection: &'a str, directory: &'a str, confirm: &'a str) -> Vec<&'a str> {
    vec![
        "purge-collection",
        collection,
        directory,
        "--confirm-collection",
        confirm,
        "--expected-origin",
        HUB.0,
    ]
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A purge that the command refused, leaving every row as it was.
fn refused(database: &Database, url: &str, args: &[&str], message: &str) {
    let before = snapshot(&mut database.admin());
    let output = control(url, args);
    assert!(!output.status.success(), "{args:?}");
    assert!(output.stdout.is_empty(), "{args:?}");
    assert!(
        stderr(&output).contains(message),
        "{args:?}: {}",
        stderr(&output)
    );
    assert_eq!(snapshot(&mut database.admin()), before, "{args:?}");
}

fn member_b() -> Vec<u8> {
    let codec = Codec::new(&V1Bounds, p256_point);
    let bytes = fixture("first-add");
    let signed = codec.decode(Form::SignedSuccessor, &bytes).unwrap();
    let body = codec
        .decode(Form::SignedBody, signed.field(0).unwrap().encoded())
        .unwrap();
    let core = codec
        .decode(Form::Core, body.field(0).unwrap().encoded())
        .unwrap();
    let devices = core.named(Name::Devices).unwrap();
    devices
        .items()
        .unwrap()
        .nth(1)
        .unwrap()
        .unwrap()
        .encoded()
        .to_vec()
}

fn open_pairing(net: &mut impl Transport, authority: &Client<Key>) -> Opened {
    let mut scratch = [0; 1];
    let request = PairingRequest::Open.encode(&mut scratch).unwrap();
    let reply = authority
        .call(net, Operation::PairingOpen, request)
        .unwrap();
    Opened::decode(&reply).unwrap()
}

/// Rows of `collection` (and its grants) per owned table.
fn owned_rows(database: &Database, collection: &Hash, grants: &[Vec<u8>]) -> Vec<(String, i64)> {
    let mut admin = database.admin();
    let id = &collection[..];
    OWNED
        .iter()
        .map(|(table, predicate)| {
            let sql = format!("SELECT count(*) FROM {table} WHERE {predicate}");
            let types = [Type::BYTEA, Type::BYTEA_ARRAY];
            let statement = admin.prepare_typed(&sql, &types).unwrap();
            let count = admin.query_one(&statement, &[&id, &grants]).unwrap().get(0);
            ((*table).to_owned(), count)
        })
        .collect()
}

/// A grant's challenge row: grant ID, nonce and expiry.
type Outstanding = (Vec<u8>, Vec<u8>, i64);

/// A request signed for `operation` with a live challenge, kept unsent, and
/// that challenge. A grant has one challenge, so the next request for the
/// same grant replaces it.
fn signed(
    net: &mut Https,
    database: &Database,
    (client, grant): (&Client<Key>, Id),
    operation: Operation,
    request: &[u8],
) -> (Vec<u8>, Outstanding) {
    let mut unsent = Unsent(net, None);
    assert!(client.call(&mut unsent, operation, request).is_err());
    let row = database
        .admin()
        .query_one(
            "SELECT grant_id, nonce, expires FROM challenges WHERE grant_id = $1",
            &[&&grant[..]],
        )
        .unwrap();
    (unsent.1.unwrap(), (row.get(0), row.get(1), row.get(2)))
}

/// Send `body` with its own challenge outstanding again, as though no later
/// request had replaced it, then remove that challenge.
fn replay(
    net: &mut Https,
    database: &Database,
    operation: Operation,
    body: &[u8],
    outstanding: Option<&Outstanding>,
) -> (StatusCode, Vec<u8>) {
    let mut admin = database.admin();
    if let Some((grant, nonce, expires)) = outstanding {
        admin
            .execute(
                "INSERT INTO challenges VALUES ($1, $2, $3) ON CONFLICT (grant_id)
                 DO UPDATE SET nonce = excluded.nonce, expires = excluded.expires",
                &[grant, nonce, expires],
            )
            .unwrap();
    }
    let reply = net
        .send(operation.suffix(), &["application/cbor"], body.to_vec())
        .unwrap();
    if let Some((grant, ..)) = outstanding {
        admin
            .execute("DELETE FROM challenges WHERE grant_id = $1", &[grant])
            .unwrap();
    }
    reply
}

#[test]
fn purge_collection_deletes_one_retired_collection_and_refuses_it_everywhere() {
    let dir = Scratch::new();
    let database = Database::new();
    certificates(&dir.0, &[HUB.1]);
    let cfg = config(&dir.0, &database);
    let control_dir = dir.0.join("control");
    fs::create_dir(&control_dir).unwrap();
    let directory = control_dir.to_str().unwrap();
    let url = database.url_text();

    let genesis_1 = fixture("genesis");
    let first_add = fixture("first-add");
    let added_1 = state(&genesis_1, &["first-add"]);
    let genesis_2 = fixture("other-genesis");
    let state_2 = state(&genesis_2, &[]);
    let (c2, grant_o) = provision(&cfg.database, HUB.0, |hub| {
        let c2 = hub.install_collection(&genesis_2).unwrap();
        (c2, hub.issue_grant(c2, O).unwrap())
    });

    let instance = Instance::start(&cfg).unwrap();
    let mut net = Https::new(instance.address(), HUB.1, &dir.0.join("ca.pem"));
    let trust = ca_trust(HUB.1);
    assert!(control(&url, &["open", directory]).status.success());
    let cbor_type = "application/cbor";
    let public_first = Operation::SetupPublicFirst.suffix();

    // Collection 1 enrolls through public first enrollment, which fills the
    // Hub's capacity of two.
    let grant_a = [0x11; 16];
    let enroll_1 = public_setup_request(HUB.0, 0x11, &genesis_1, 2);
    let (status, reply) = net
        .send(public_first, &[cbor_type], enroll_1.clone())
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    let c1: Hash = reply[reply.len() - 32..].try_into().unwrap();
    assert_eq!(c1, sha256(&genesis_1));
    let genesis_3 = enrollment_genesis(0x33);
    let enroll_3 = public_setup_request(HUB.0, 0x33, &genesis_3, 2);
    let full = net
        .send(public_first, &[cbor_type], enroll_3.clone())
        .unwrap();
    assert_eq!(full.0, StatusCode::SERVICE_UNAVAILABLE);

    // Collection 1 adds B, writes a record, and pairs a joiner. A public
    // enrollment is setup-managed, so the add needs B's redeemed setup join.
    let (mut tool, _) = PgStorage::open_existing(&cfg.database, Limits::default()).unwrap();
    tool.transaction(|tx| tx.record_setup_join(c1, member_b()))
        .unwrap();
    drop(tool);
    let a = Client::new(HUB.0, &trust, grant_a, c1, Key::new(2)).unwrap();
    let commit = client::roster_commit(&first_add, &[fixture("first-wrap")]).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RosterCommit, &commit),
        Ok(Outcome::Committed(added_1.head))
    );
    let grant_b = provision(&cfg.database, HUB.0, |hub| {
        hub.issue_grant(c1, [2; 16]).unwrap()
    });
    let b = Client::new(HUB.0, &trust, grant_b, c1, Key::new(4)).unwrap();
    let book = [0x15; 16];
    let place = seal(added_1, book, 0x31);
    let write = client::record_cas(None, &place).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &write),
        Ok(Outcome::Committed(sha256(&place)))
    );
    let opened_1 = open_pairing(&mut net, &a);
    let redeem_1 = redeem_code(opened_1.code, &member_b(), &mut [0; 512])
        .unwrap()
        .to_vec();
    let redeemed =
        Redeemed::decode(&net.post(Operation::PairingRedeem, &redeem_1).unwrap()).unwrap();
    let joiner = Client::new(HUB.0, &trust, redeemed.grant, c1, Key::new(4)).unwrap();
    let relay_read = client::relay(&redeemed.attempt, 1, None).unwrap();
    assert!(joiner.call(&mut net, Operation::Relay, &relay_read).is_ok());

    // Collection 2 is unrelated, with an overlapping book ID.
    let o = Client::new(HUB.0, &trust, grant_o, c2, Key::new(72)).unwrap();
    let place_2 = seal(state_2, book, 0x41);
    let write_2 = client::record_cas(None, &place_2).unwrap();
    assert_eq!(
        o.mutate(&mut net, Operation::RecordCas, &write_2),
        Ok(Outcome::Committed(sha256(&place_2)))
    );
    let opened_2 = open_pairing(&mut net, &o);

    // A well-formed body for every signed route, each signed before the
    // purge with its own challenge. The Hub decodes a body before it looks up
    // the grant, so a 403 later also shows the body was well-formed.
    let hash = [7; 32];
    let intent = vector("CutoverIntent");
    let signed_requests: Vec<(Operation, Vec<u8>)> = vec![
        (Operation::RosterRead, client::roster_read(None)),
        (Operation::RosterCommit, commit.clone()),
        (
            Operation::WrapRead,
            client::wrap_read(&added_1.head, &[1; 16]),
        ),
        (Operation::RecordRead, client::record_read(&book)),
        (Operation::RecordCas, write.clone()),
        (
            Operation::CutoverBegin,
            cbor(|out| {
                out.array(2)?;
                out.raw(&intent)?;
                out.bytes(&[0; 64])
            }),
        ),
        (
            Operation::CutoverStage,
            client::cutover_stage(&hash, &place).unwrap(),
        ),
        (
            Operation::CutoverCommit,
            client::cutover_commit(&hash, &first_add, &[fixture("first-wrap")]).unwrap(),
        ),
        (
            Operation::MutationStatus,
            cbor(|out| {
                out.array(2)?;
                out.uint(Operation::RecordCas as u64)?;
                out.bytes(&sha256(&write))
            }),
        ),
        (Operation::RosterList, vec![0x80]),
        (Operation::PairingOpen, vec![0x80]),
        (Operation::PairingPending, vec![0x80]),
        (
            Operation::PairingCancel,
            cbor(|out| {
                out.array(1)?;
                out.bytes(&redeemed.attempt)
            }),
        ),
        (Operation::SetupReconcile, vec![0x80]),
        (
            Operation::CutoverAbort,
            cbor(|out| {
                out.array(3)?;
                out.bytes(&hash)?;
                out.bytes(&hash)?;
                out.bytes(&[0; 64])
            }),
        ),
        (
            Operation::CutoverBeginMerkle,
            cbor(|out| {
                out.array(2)?;
                out.raw(&intent)?;
                out.bytes(&[0; 64])
            }),
        ),
        (
            Operation::CutoverReadBatch,
            cbor(|out| {
                out.array(4)?;
                out.bytes(&hash)?;
                out.bytes(&hash)?;
                out.uint(0)?;
                out.uint(1)
            }),
        ),
        (
            Operation::CutoverStageBatch,
            cbor(|out| {
                out.array(3)?;
                out.bytes(&hash)?;
                out.bytes(&hash)?;
                out.array(1)?;
                out.raw(&place)
            }),
        ),
        (
            Operation::ManifestPage,
            cbor(|out| {
                out.array(3)?;
                out.bytes(&hash)?;
                out.uint(0)?;
                out.uint(1)
            }),
        ),
        (
            Operation::ManifestProof,
            cbor(|out| {
                out.array(2)?;
                out.bytes(&hash)?;
                out.bytes(&book)
            }),
        ),
    ];
    let mut old: Vec<(Operation, Vec<u8>, Option<Outstanding>)> = signed_requests
        .iter()
        .map(|(operation, request)| {
            let (body, outstanding) =
                signed(&mut net, &database, (&a, grant_a), *operation, request);
            (*operation, body, Some(outstanding))
        })
        .collect();
    for (client, operation, request) in [
        (
            (&b, grant_b),
            Operation::RecordRead,
            client::record_read(&book),
        ),
        (
            (&joiner, redeemed.grant),
            Operation::Relay,
            relay_read.clone(),
        ),
    ] {
        let (body, outstanding) = signed(&mut net, &database, client, operation, &request);
        old.push((operation, body, Some(outstanding)));
    }
    for grant in [grant_a, grant_b, redeemed.grant] {
        let challenge = [0x81, 0x50].into_iter().chain(grant).collect();
        old.push((Operation::Challenge, challenge, None));
    }
    old.push((Operation::PairingRedeem, redeem_1.clone(), None));
    // An exact retry, the same Genesis under a new grant, and the purged grant
    // with a new Genesis.
    let enrollments = [
        enroll_1.clone(),
        public_setup_request(HUB.0, 0x99, &genesis_1, 2),
        public_setup_request(HUB.0, 0x11, &enrollment_genesis(0x44), 2),
    ];
    for body in &enrollments {
        old.push((Operation::SetupPublicFirst, body.clone(), None));
    }
    // No invite is outstanding: setup routes refuse a well-formed body.
    let token = [0x5a; 32];
    let first =
        newt_hub_protocol::client::setup_request(&token, &[0x12; 16], &genesis_1, &mut [0; 512])
            .unwrap()
            .to_vec();
    let join =
        newt_hub_protocol::client::setup_request(&token, &[0x13; 16], &member_b(), &mut [0; 512])
            .unwrap()
            .to_vec();
    old.push((Operation::SetupFirst, first, None));
    old.push((Operation::SetupJoin, join, None));
    let routes: std::collections::BTreeSet<_> = old
        .iter()
        .map(|(operation, ..)| *operation as u64)
        .collect();
    assert_eq!(routes.len(), 26);
    // Before retirement, each saved read is served with its challenge, the
    // mutation status included: the bodies and their nonces are live.
    for (operation, body, outstanding) in &old {
        if matches!(
            operation,
            Operation::RosterRead
                | Operation::RosterList
                | Operation::RecordRead
                | Operation::MutationStatus
        ) {
            let reply = replay(&mut net, &database, *operation, body, outstanding.as_ref());
            assert_eq!(reply.0, StatusCode::OK, "{operation:?}");
        }
    }

    // Refusals before retirement change nothing.
    let c1_hex = hex(&c1);
    let full_args = purge_args(&c1_hex, directory, &c1_hex);
    assert_eq!(control(&url, &full_args[..3]).status.code(), Some(2));
    assert_eq!(control(&url, &full_args[..5]).status.code(), Some(2));
    let no_confirm = [&full_args[..3], &full_args[5..]].concat();
    assert_eq!(control(&url, &no_confirm).status.code(), Some(2));
    let other_hex = hex(&c2);
    refused(
        &database,
        &url,
        &purge_args(&c1_hex, directory, &other_hex),
        "does not match",
    );
    refused(
        &database,
        &url,
        &purge_args(&c1_hex[..62], directory, &c1_hex[..62]),
        "64 hex",
    );
    let mut wrong_origin = full_args.clone();
    wrong_origin[6] = "https://other.example.com";
    refused(&database, &url, &wrong_origin, "the database belongs to");
    wrong_origin[6] = "http://hub-a.example.com";
    refused(&database, &url, &wrong_origin, "canonical HTTPS origin");
    let unknown = "aa".repeat(32);
    refused(
        &database,
        &url,
        &purge_args(&unknown, directory, &unknown),
        "unknown collection",
    );
    refused(&database, &url, &full_args, "not wholly retired");
    let retire_b = control(&url, &["retire", &c1_hex, &hex(&[2; 16]), directory]);
    assert!(retire_b.status.success(), "{}", stderr(&retire_b));
    refused(&database, &url, &full_args, "not wholly retired");

    // A database that is empty, older, drifted or restored is refused, as is
    // a control directory latched closed by a restore.
    let empty = database.cluster.database();
    let empty_url = database.cluster.url_text(&empty);
    refused(&database, &empty_url, &full_args, "database:");
    assert_eq!(database.cluster.tables(&empty), 0);
    for (change, undo) in [
        (
            "DELETE FROM schema_migrations WHERE version = 2",
            "INSERT INTO schema_migrations VALUES (2, sha256(convert_to('', 'UTF8')))",
        ),
        (
            "UPDATE schema_migrations SET sha256 = sha256('edited') WHERE version = 2",
            "",
        ),
        (
            "INSERT INTO restore_latch (object, ciphertext_sha256) VALUES ('snapshot', sha256('x'))",
            "DELETE FROM restore_latch",
        ),
    ] {
        let mut admin = database.admin();
        let saved: Vec<u8> = admin
            .query_one(
                "SELECT sha256 FROM schema_migrations WHERE version = 2",
                &[],
            )
            .unwrap()
            .get(0);
        admin.batch_execute(change).unwrap();
        refused(&database, &url, &full_args, "database:");
        if !undo.is_empty() {
            admin.batch_execute(undo).unwrap();
        }
        admin
            .execute(
                "UPDATE schema_migrations SET sha256 = $1 WHERE version = 2",
                &[&saved],
            )
            .unwrap();
    }
    let restored = dir.0.join("restored");
    fs::create_dir(&restored).unwrap();
    let restored_dir = restored.to_str().unwrap();
    assert!(
        control(&url, &["mark-restored-closed", restored_dir])
            .status
            .success()
    );
    refused(
        &database,
        &url,
        &purge_args(&c1_hex, restored_dir, &c1_hex),
        "latched closed",
    );

    // Retire the whole collection, then seed the rows retirement clears or
    // never makes, so every owned table holds a row of it.
    let retire = control(&url, &["retire-collection", &c1_hex, directory]);
    assert!(retire.status.success(), "{}", stderr(&retire));
    let (mut tool, _) = PgStorage::open_existing(&cfg.database, Limits::default()).unwrap();
    let cutover = Cutover {
        intent: hash,
        core: hash,
        fence: hash,
        inventory: None,
    };
    tool.transaction(|tx| tx.save_cutover(c1, Some(cutover)))
        .unwrap();
    refused(&database, &url, &full_args, "not wholly retired");
    let expires = 4_000_000_000;
    let code = (opened_2.code + 1) % 1_000_000;
    tool.transaction(|tx| {
        tx.save_cutover(c1, None)?;
        tx.set_invite(Some(Invite {
            digest: hash,
            collection: Some(c1),
            expires,
        }))?;
        tx.set_pending_join(Some(PendingJoin {
            collection: c1,
            grant: redeemed.grant,
            expires,
            descriptor: member_b(),
        }))?;
        tx.save_rendezvous(Rendezvous {
            collection: c1,
            attempt: redeemed.attempt,
            expires,
            code,
            joiner: Some(RendezvousJoiner {
                grant: redeemed.grant,
                descriptor: member_b(),
            }),
        })?;
        tx.save_relay(
            c1,
            Relay {
                attempt: redeemed.attempt,
                expires,
                messages: vec![vec![1; 4]],
            },
        )?;
        let record = Record {
            revision: 1,
            digest: sha256(&place),
            envelope: place.clone(),
        };
        tx.stage_record(c1, book, record)?;
        let source = Source {
            book,
            revision: 1,
            digest: sha256(&place),
        };
        tx.save_manifest(
            c1,
            1,
            vec![ManifestEntry {
                source,
                replacement: hash,
            }],
        )?;
        tx.record_setup_join(c1, member_b())?;
        tx.manage_setup(c1)?;
        tx.save_challenge(
            grant_b,
            Some(Challenge {
                nonce: hash,
                expires,
            }),
        )
    })
    .unwrap();
    drop(tool);

    let grants: Vec<Vec<u8>> = database
        .admin()
        .query("SELECT id FROM grants WHERE collection = $1", &[&&c1[..]])
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(grants.len(), 3);
    let mut tables: Vec<String> = database
        .admin()
        .query(
            "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public' ORDER BY 1",
            &[],
        )
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    let mut classified: Vec<&str> = OWNED
        .iter()
        .map(|(table, _)| *table)
        .chain(GLOBAL)
        .collect();
    classified.sort_unstable();
    tables.sort_unstable();
    assert_eq!(tables, classified, "a new table must be classified");
    // An open cutover refuses the purge, so only `cutovers` is empty here.
    for (table, count) in owned_rows(&database, &c1, &grants) {
        assert_eq!(count > 0, table != "cutovers", "{table}");
    }
    let before = snapshot(&mut database.admin());

    // The confirmation may differ in case: IDs compare as bytes.
    let upper = c1_hex.to_uppercase();
    let purged = control(&url, &purge_args(&c1_hex, directory, &upper));
    assert!(purged.status.success(), "{}", stderr(&purged));
    assert_eq!(purged.stdout, b"purged\n");
    assert!(purged.stderr.is_empty());
    for (table, count) in owned_rows(&database, &c1, &grants) {
        assert_eq!(count, 0, "{table}");
    }
    let mut markers: Vec<(String, Vec<u8>)> = database
        .admin()
        .query("SELECT kind, digest FROM purged_ids", &[])
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    let mut expected: Vec<(String, Vec<u8>)> = grants
        .iter()
        .map(|grant| ("grant".to_owned(), sha256(grant).to_vec()))
        .chain([("collection".to_owned(), sha256(&c1).to_vec())])
        .collect();
    markers.sort();
    expected.sort();
    assert_eq!(markers, expected);
    // Every other row, the global ones included, is byte-identical.
    let gone = |line: &String| {
        line.contains(&c1_hex)
            || grants
                .iter()
                .any(|grant| line.contains(&format!("x{}", hex(grant))))
    };
    let kept: Vec<&String> = before.iter().filter(|line| !gone(line)).collect();
    let after = snapshot(&mut database.admin());
    let unchanged: Vec<&String> = after
        .iter()
        .filter(|line| !line.starts_with("public.purged_ids "))
        .collect();
    assert_eq!(unchanged, kept);
    assert!(!after.iter().any(|line| line.contains(&c1_hex)));

    // A retry reconciles a lost reply and changes nothing.
    let again = control(&url, &full_args);
    assert_eq!(again.stdout, b"purged\n", "{}", stderr(&again));
    assert_eq!(snapshot(&mut database.admin()), after);
    assert_eq!(control(&url, &["status", directory]).stdout, b"open\n");
    // A row beside the marker fails the retry, unchanged. The store refuses
    // to write these, so only damage leaves them; the parity script seeds
    // the other tables.
    for (table, column, row) in [
        (
            "collections",
            "id",
            "decode($1, 'hex'), decode('00', 'hex'), true",
        ),
        (
            "grants",
            "collection",
            "decode(repeat('5e', 16), 'hex'), decode($1, 'hex'),
             decode(repeat('04', 65), 'hex'), decode(repeat('03', 16), 'hex'), NULL",
        ),
        (
            "successors",
            "collection",
            "decode($1, 'hex'), 0, decode('00', 'hex')",
        ),
        (
            "relay_messages",
            "collection",
            "decode($1, 'hex'), 0, decode('00', 'hex')",
        ),
    ] {
        let mut admin = database.admin();
        admin
            .execute(&format!("INSERT INTO {table} VALUES ({row})"), &[&c1_hex])
            .unwrap();
        refused(
            &database,
            &url,
            &full_args,
            "inconsistent; nothing was deleted",
        );
        admin
            .execute(
                &format!("DELETE FROM {table} WHERE {column} = decode($1, 'hex')"),
                &[&c1_hex],
            )
            .unwrap();
    }
    assert_eq!(snapshot(&mut database.admin()), after);

    // Every route refuses every old request with an empty 403, even with its
    // challenge outstanding again.
    let forbidden = (StatusCode::FORBIDDEN, Vec::new());
    for (operation, body, outstanding) in &old {
        let reply = replay(&mut net, &database, *operation, body, outstanding.as_ref());
        assert_eq!(reply, forbidden, "{operation:?}");
    }
    let install = provision(&cfg.database, HUB.0, |hub| {
        hub.install_collection(&genesis_1)
    });
    assert_eq!(install, Err(newt_hub_protocol::hub::Error::Refused));
    assert_eq!(snapshot(&mut database.admin()), after);

    // Collection 2 keeps syncing and pairing.
    let read = client::record_read(&book);
    assert_eq!(o.call(&mut net, Operation::RecordRead, &read), Ok(place_2));
    let redeem_2 = redeem_code(opened_2.code, &member_b(), &mut [0; 512])
        .unwrap()
        .to_vec();
    assert!(net.post(Operation::PairingRedeem, &redeem_2).is_ok());

    // The purge freed capacity for a fresh collection, which fills it again.
    // At capacity each enrollment with a purged ID still gets 403, not 503.
    let fresh = net.send(public_first, &[cbor_type], enroll_3).unwrap();
    assert_eq!(fresh.0, StatusCode::OK);
    for body in enrollments {
        let reply = net.send(public_first, &[cbor_type], body).unwrap();
        assert_eq!(reply, forbidden);
    }
    let fourth = public_setup_request(HUB.0, 0x45, &enrollment_genesis(0x45), 2);
    let full = net.send(public_first, &[cbor_type], fourth).unwrap();
    assert_eq!(full.0, StatusCode::SERVICE_UNAVAILABLE);

    // Other statuses keep their meaning: unknown routes, malformed bodies,
    // and redemption throttling.
    assert_eq!(
        net.send("purge", &[cbor_type], vec![0x80]).unwrap().0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        net.send("record/read", &[cbor_type], vec![0xff]).unwrap(),
        (StatusCode::BAD_REQUEST, Vec::new())
    );
    let statuses: Vec<StatusCode> = (0..4)
        .map(|_| {
            net.send("pairing/redeem", &[cbor_type], redeem_1.clone())
                .unwrap()
                .0
        })
        .collect();
    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "{statuses:?}"
    );
    assert!(
        statuses
            .iter()
            .all(|status| [StatusCode::FORBIDDEN, StatusCode::TOO_MANY_REQUESTS].contains(status)),
        "{statuses:?}"
    );
}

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
