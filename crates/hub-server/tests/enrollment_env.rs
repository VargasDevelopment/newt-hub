//! Process-level `HUB_ENROLLMENT_CAPACITY` environment parsing against the
//! compiled `newt-hub` binary.

mod support;

use std::{
    ffi::OsStr,
    io::{BufRead, BufReader},
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

use hyper::StatusCode;
use newt_hub_protocol::hub::{
    Operation,
    storage::{Storage, Transaction},
};
use newt_hub_server::{
    DATABASE_URL,
    pg::{Limits, PgStorage},
};
use support::{
    Https, Scratch, certificates, enrollment_genesis, pg::Database, public_setup_request,
};

const HOST: &str = "hub.example.com";
const ORIGIN: &str = "https://hub.example.com";
const PUBLIC: Operation = Operation::SetupPublicFirst;
const EXPECTED_ERROR: &str = "newt-hub: HUB_ENROLLMENT_CAPACITY must be an unsigned integer\n";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

struct RunningHub {
    child: Child,
    stderr_drain: Option<thread::JoinHandle<()>>,
}

impl Drop for RunningHub {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(drain) = self.stderr_drain.take() {
            let _ = drain.join();
        }
    }
}

fn base_command(dir: &Path, database: &Database) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_newt-hub"));
    command
        .args(["--origin", ORIGIN, "--bind", "127.0.0.1:0"])
        .env(DATABASE_URL, database.url_text())
        .arg("--cert")
        .arg(dir.join(format!("{HOST}.pem")))
        .arg("--key")
        .arg(dir.join(format!("{HOST}.key")))
        .env_remove("HUB_LOG_DEVICE_KEY")
        .env_remove("HUB_ENROLLMENT_CAPACITY");
    command
}

fn spawn_hub(
    dir: &Path,
    database: &Database,
    enrollment_capacity: Option<&str>,
) -> (RunningHub, SocketAddr) {
    let mut command = base_command(dir, database);
    if let Some(value) = enrollment_capacity {
        command.env("HUB_ENROLLMENT_CAPACITY", value);
    }
    command.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let drain = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        let mut collected = String::new();
        let mut announced = false;
        while let Ok(read) = reader.read_line(&mut line) {
            if read == 0 {
                break;
            }
            if !announced {
                if let Some(addr) = line.trim_end().strip_prefix("newt-hub: serving on ") {
                    let parsed = addr
                        .parse::<SocketAddr>()
                        .map_err(|e| format!("{addr}: {e}"));
                    let _ = ready_tx.send(parsed);
                    announced = true;
                } else {
                    collected.push_str(&line);
                }
            }
            line.clear();
        }
        if !announced {
            let _ = ready_tx.send(Err(format!(
                "newt-hub exited before serving; stderr: {collected:?}"
            )));
        }
    });
    let running = RunningHub {
        child,
        stderr_drain: Some(drain),
    };
    let address = ready_rx
        .recv_timeout(STARTUP_TIMEOUT)
        .expect("newt-hub did not announce its listening address in time")
        .expect("newt-hub failed to start");
    (running, address)
}

fn collection_count(database: &Database) -> usize {
    let mut store = PgStorage::open(&database.url(), ORIGIN, Limits::default()).unwrap();
    store.transaction(|tx| tx.collection_count()).unwrap()
}

fn assert_invalid_rejected(dir: &Path, database: &Database, value: &OsStr, label: &str) {
    let output = base_command(dir, database)
        .env("HUB_ENROLLMENT_CAPACITY", value)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{label}: {output:?}");
    assert!(output.stdout.is_empty(), "{label}: {output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(stderr, EXPECTED_ERROR, "{label}");
    assert_eq!(
        database.tables(),
        0,
        "{label}: server must not initialize database"
    );
}

#[test]
fn invalid_enrollment_capacity_exits_with_code_2_without_starting_or_echoing() {
    let dir = Scratch::new();
    let database = Database::new();
    for value in [
        "",
        " ",
        " 1",
        "1 ",
        "\t0",
        "abc",
        "-1",
        "+1",
        "1_000",
        "1.5",
        "999999999999999999999999999999999999999",
        "canary-secret-enrollment-value",
    ] {
        assert_invalid_rejected(&dir.0, &database, OsStr::new(value), value);
    }

    #[cfg(unix)]
    {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};
        let non_utf8 = OsString::from_vec(vec![b'1', 0xff]);
        assert_invalid_rejected(&dir.0, &database, &non_utf8, "non-utf8");
    }
}

#[test]
fn unset_enrollment_capacity_leaves_public_enrollment_disabled() {
    let dir = Scratch::new();
    let database = Database::new();
    certificates(&dir.0, &[HOST]);
    let (hub, address) = spawn_hub(&dir.0, &database, None);
    let mut net = Https::new(address, HOST, &dir.0.join("ca.pem"));

    let req = public_setup_request(ORIGIN, 10, &enrollment_genesis(1), 2);
    assert_eq!(
        net.send(PUBLIC.suffix(), &["application/cbor"], req)
            .unwrap(),
        (StatusCode::SERVICE_UNAVAILABLE, vec![0x81, 2])
    );
    // Unset disables enrollment before body validation as well.
    assert_eq!(
        net.send(PUBLIC.suffix(), &["application/cbor"], vec![0xf6])
            .unwrap(),
        (StatusCode::SERVICE_UNAVAILABLE, vec![0x81, 2])
    );

    drop((net, hub));
    assert_eq!(collection_count(&database), 0);
}

#[test]
fn zero_enrollment_capacity_starts_refuses_new_collections_and_allows_exact_retry() {
    let dir = Scratch::new();
    let database = Database::new();
    certificates(&dir.0, &[HOST]);
    let ca = dir.0.join("ca.pem");
    let first = public_setup_request(ORIGIN, 10, &enrollment_genesis(1), 2);
    let second = public_setup_request(ORIGIN, 11, &enrollment_genesis(2), 2);

    // Capacity 0 enables the endpoint (distinct from unset/paused) but admits
    // zero new collections: valid new requests receive EnrollmentCapacity
    // ([0x81, 1]) and malformed requests fail body validation (400).
    let (hub, address) = spawn_hub(&dir.0, &database, Some("0"));
    let mut net = Https::new(address, HOST, &ca);
    assert_eq!(
        net.send(PUBLIC.suffix(), &["application/cbor"], first.clone())
            .unwrap(),
        (StatusCode::SERVICE_UNAVAILABLE, vec![0x81, 1])
    );
    assert_eq!(
        net.send(PUBLIC.suffix(), &["application/cbor"], vec![0xf6])
            .unwrap()
            .0,
        StatusCode::BAD_REQUEST
    );
    drop((net, hub));
    assert_eq!(collection_count(&database), 0);

    // Admit one collection with capacity 1, confirming the 2nd hits capacity.
    let (hub, address) = spawn_hub(&dir.0, &database, Some("1"));
    let mut net = Https::new(address, HOST, &ca);
    let (status, reply) = net
        .send(PUBLIC.suffix(), &["application/cbor"], first.clone())
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        net.send(PUBLIC.suffix(), &["application/cbor"], second.clone())
            .unwrap(),
        (StatusCode::SERVICE_UNAVAILABLE, vec![0x81, 1])
    );
    drop((net, hub));
    assert_eq!(collection_count(&database), 1);

    // Restarting at capacity 0 still allows exact retries of the already
    // enrolled collection while rejecting any new collection.
    let (hub, address) = spawn_hub(&dir.0, &database, Some("0"));
    let mut net = Https::new(address, HOST, &ca);
    assert_eq!(
        net.send(PUBLIC.suffix(), &["application/cbor"], first)
            .unwrap(),
        (StatusCode::OK, reply)
    );
    assert_eq!(
        net.send(PUBLIC.suffix(), &["application/cbor"], second)
            .unwrap(),
        (StatusCode::SERVICE_UNAVAILABLE, vec![0x81, 1])
    );
    drop((net, hub));
    assert_eq!(collection_count(&database), 1);
}
