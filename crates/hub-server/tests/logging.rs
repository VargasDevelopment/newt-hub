mod support;

use std::{
    collections::HashSet,
    fs::{self, File},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};

use hyper::StatusCode;
use newt_hub_protocol::{
    crypto::sha256,
    hub::{
        Operation,
        client::{self, Client, Error, Outcome},
    },
};
use newt_hub_server::DATABASE_URL;
use support::{
    Https, Key, Scratch, Unsent, ca_trust, certificates, fixture, pg::Database, provision, seal,
    state,
};

const HOST: &str = "hub.example.com";
const ORIGIN: &str = "https://hub.example.com";
const TEST_KEY: &str = "4e9b78f03a32d79c434cb3778aec799238e1119fd772894c34f4290ea498e094";

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn server_command(dir: &Scratch, database: &str, address: SocketAddr) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_newt-hub"));
    command
        .args(["--origin", ORIGIN, "--bind", &address.to_string()])
        .env(DATABASE_URL, database)
        .arg("--cert")
        .arg(dir.0.join("hub.example.com.pem"))
        .arg("--key")
        .arg(dir.0.join("hub.example.com.key"))
        .args([
            "--proxy-host",
            "127.0.0.2",
            "--proxy-ip-header",
            "CF-Connecting-IP",
        ])
        .env_remove("HUB_LOG_DEVICE_KEY");
    command
}

fn server(dir: &Scratch, database: &Database, key: Option<&str>) -> (Server, SocketAddr) {
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let mut command = server_command(dir, &database.url_text(), address);
    if let Some(key) = key {
        command.env("HUB_LOG_DEVICE_KEY", key);
    }
    command.stdout(Stdio::from(File::create(dir.0.join("stdout")).unwrap()));
    drop(reservation);
    let server = Server(command.spawn().unwrap());
    assert!((0..100).any(|_| {
        thread::sleep(Duration::from_millis(10));
        TcpStream::connect(address).is_ok()
    }));
    (server, address)
}

#[test]
fn request_logs_keep_only_allowlisted_fields_from_verified_ingress() {
    let dir = Scratch::new();
    let database = Database::new();
    certificates(&dir.0, &[HOST]);
    let (_server, address) = server(&dir, &database, None);

    for (peer, path, client_ip, status) in [
        ("127.0.0.1", "record/read", "192.0.2.78", "400"),
        ("127.0.0.2", "record/read", "192.0.2.79", "400"),
        ("127.0.0.2", "challenge", "192.0.2.81", "400"),
        ("127.0.0.2", "record/cas", "192.0.2.82", "400"),
        ("127.0.0.2", "roster/read", "192.0.2.83", "400"),
        ("127.0.0.2", "pairing/redeem", "192.0.2.84", "400"),
        (
            "127.0.0.2",
            "canary-routing-id",
            "canary-malformed-ip",
            "404",
        ),
    ] {
        let output = Command::new("curl")
            .args([
                "--disable",
                "--silent",
                "--show-error",
                "--noproxy",
                "*",
                "--interface",
                peer,
                "--max-time",
                "3",
                "--resolve",
            ])
            .arg(format!("{HOST}:{}:127.0.0.1", address.port()))
            .arg("--cacert")
            .arg(dir.0.join("ca.pem"))
            .args([
                "--header",
                "Content-Type: application/cbor",
                "--header",
                "Authorization: Bearer canary-grant",
                "--header",
                "X-Pairing: canary-proof",
                "--header",
                "X-Request-ID: canary-client-request-id",
                "--header",
                "X-Forwarded-For: 192.0.2.80",
            ])
            .arg("--header")
            .arg(format!("CF-Connecting-IP: {client_ip}"))
            .args([
                "--data-binary",
                "canary-book-data",
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}",
            ])
            .arg(format!(
                "https://{HOST}:{}/v1/{path}?canary-token",
                address.port()
            ))
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, status.as_bytes());
    }

    let logs = fs::read_to_string(dir.0.join("stdout")).unwrap();
    let lines: Vec<_> = logs.lines().collect();
    assert_eq!(lines.len(), 7);
    assert!(!logs.contains("canary-"), "{logs}");
    for forbidden in [
        "client_ip",
        "127.0.0.1",
        "127.0.0.2",
        "192.0.2.78",
        "192.0.2.79",
        "192.0.2.80",
        "192.0.2.81",
        "192.0.2.82",
        "192.0.2.83",
        "192.0.2.84",
    ] {
        assert!(
            !logs.contains(forbidden),
            "unexpected {forbidden} in {logs}"
        );
    }
    assert!(lines[1].contains(r#""operation":"record/read","status":400"#));
    assert!(lines[1].contains(r#""request_bytes":16,"response_bytes":0,"event":"invalid""#));
    assert!(lines[2].contains(r#""operation":"challenge","status":400"#));
    assert!(lines[3].contains(r#""operation":"record/cas","status":400"#));
    assert!(lines[4].contains(r#""operation":"roster/read","status":400"#));
    assert!(lines[5].contains(r#""operation":"pairing/redeem","status":400"#));
    assert!(lines[6].contains(r#""operation":"other","status":404"#));
    for line in lines {
        hex_field(line, "request_id");
        assert_eq!(field(line, "device_pseudonym"), "null", "{line}");
        assert_eq!(field(line, "record_outcome"), "null", "{line}");
    }
}

#[test]
fn signed_record_requests_log_typed_outcomes_with_only_daily_device_attribution() {
    let dir = Scratch::new();
    certificates(&dir.0, &[HOST]);
    let genesis = fixture("genesis");
    let device = [1; 16];
    let database = Database::new();
    let (collection, grant) = provision(&database.url(), ORIGIN, |hub| {
        let collection = hub.install_collection(&genesis).unwrap();
        (collection, hub.issue_grant(collection, device).unwrap())
    });

    let (_server, address) = server(&dir, &database, Some(TEST_KEY));
    let mut net = Https::new(address, HOST, &dir.0.join("ca.pem"));
    let trust = ca_trust(HOST);
    let reader = Client::new(ORIGIN, &trust, grant, collection, Key::new(2)).unwrap();
    let wrong_key = Client::new(ORIGIN, &trust, grant, collection, Key::new(4)).unwrap();
    let book = [0xa7; 16];
    let read = client::record_read(&book);
    assert_eq!(
        reader.call(&mut net, Operation::RecordRead, &read),
        Ok(vec![0xf6]),
    );
    let checkpoint = state(&genesis, &[]);
    let written = seal(checkpoint, book, 0x5a);
    let cas = client::record_cas(None, &written).unwrap();
    for _ in 0..2 {
        assert_eq!(
            reader.mutate(&mut net, Operation::RecordCas, &cas),
            Ok(Outcome::Committed(sha256(&written))),
        );
    }
    let competing = seal(checkpoint, book, 0x5b);
    let conflict = client::record_cas(None, &competing).unwrap();
    assert_eq!(
        reader.mutate(&mut net, Operation::RecordCas, &conflict),
        Ok(Outcome::Conflict),
    );
    assert_eq!(
        reader.call(&mut net, Operation::RecordRead, &read),
        Ok(written.clone()),
    );
    assert_eq!(
        wrong_key.call(&mut net, Operation::RecordRead, &read),
        Err(Error::Refused),
    );

    database
        .admin()
        .batch_execute(
            "CREATE FUNCTION fail() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN RAISE EXCEPTION 'canary-storage-detail'; END $$;
             CREATE TRIGGER fail_record BEFORE INSERT ON records
               FOR EACH ROW EXECUTE FUNCTION fail();",
        )
        .unwrap();
    let staged = seal(checkpoint, [0xa8; 16], 0x5c);
    let cas = client::record_cas(None, &staged).unwrap();
    let mut unsent = Unsent(&mut net, None);
    assert_eq!(
        reader.mutate(&mut unsent, Operation::RecordCas, &cas),
        Err(Error::Refused),
    );
    let signed = unsent.1.take().unwrap();
    assert_eq!(
        net.send("record/cas", &["application/cbor"], signed)
            .unwrap(),
        (StatusCode::SERVICE_UNAVAILABLE, Vec::new()),
    );

    let logs = fs::read_to_string(dir.0.join("stdout")).unwrap();
    for canary in [
        &collection[..],
        &grant,
        &device,
        &book,
        &written,
        &sha256(&written),
    ] {
        assert!(!logs.contains(&lower_hex(canary)), "{logs}");
    }
    assert!(!logs.contains(TEST_KEY), "{logs}");
    assert!(!logs.contains("canary-storage-detail"), "{logs}");

    let mut request_ids = HashSet::new();
    let mut records = Vec::new();
    for line in logs.lines() {
        assert!(request_ids.insert(hex_field(line, "request_id")), "{line}");
        if field(line, "operation") == r#""challenge""# {
            assert_eq!(field(line, "device_pseudonym"), "null", "{line}");
            assert_eq!(field(line, "record_outcome"), "null", "{line}");
        } else {
            records.push(line);
        }
    }
    assert_eq!(records.len(), 7, "{logs}");
    let mut daily = std::collections::HashMap::new();
    for (line, outcome) in records[..5].iter().zip([
        "absent",
        "committed",
        "receipt_replayed",
        "conflict",
        "found",
    ]) {
        assert_eq!(field(line, "status"), "200", "{line}");
        assert_eq!(
            field(line, "record_outcome"),
            format!(r#""{outcome}""#),
            "{line}",
        );
        let pseudonym = hex_field(line, "device_pseudonym");
        let timestamp: u64 = field(line, "timestamp_unix_ms").parse().unwrap();
        let day = timestamp / 86_400_000;
        assert_eq!(*daily.entry(day).or_insert(pseudonym), pseudonym, "{line}");
    }
    let rejected = records[5];
    assert_eq!(field(rejected, "status"), "403", "{rejected}");
    assert_eq!(
        field(rejected, "event"),
        r#""proof_rejected""#,
        "{rejected}"
    );
    assert_eq!(field(rejected, "device_pseudonym"), "null", "{rejected}");
    assert_eq!(field(rejected, "record_outcome"), "null", "{rejected}");
    let failed = records[6];
    assert_eq!(field(failed, "status"), "503", "{failed}");
    assert_eq!(
        field(failed, "event"),
        r#""storage_unavailable""#,
        "{failed}"
    );
    assert_eq!(field(failed, "device_pseudonym"), "null", "{failed}");
    assert_eq!(field(failed, "record_outcome"), "null", "{failed}");
}

#[test]
fn malformed_device_log_keys_fail_startup_without_echoing_the_value() {
    let dir = Scratch::new();
    let output = server_command(&dir, UNREACHABLE, "127.0.0.1:0".parse().unwrap())
        .env("HUB_LOG_DEVICE_KEY", "canary-invalid-key")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(
        stderr,
        "newt-hub: HUB_LOG_DEVICE_KEY must be 64 hex characters\n",
    );
}

// A password-bearing URL for a port nothing listens on.
const UNREACHABLE: &str = "postgres://hub:canary-db-password@127.0.0.1:1/hub";

#[test]
fn database_failures_never_echo_the_connection_string() {
    let dir = Scratch::new();
    certificates(&dir.0, &[HOST]);
    let control = dir.0.join("control");
    fs::create_dir(&control).unwrap();
    let control = control.to_str().unwrap();
    let (collection, device) = ("aa".repeat(32), "bb".repeat(16));
    let cert = dir.0.join("hub.example.com.pem");
    let key = dir.0.join("hub.example.com.key");
    let tls = [
        "--cert",
        cert.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
    ];
    // The first URL fails to connect; the second fails to parse.
    for url in [UNREACHABLE, "canary-db-password=x host"] {
        let serve = server_command(&dir, url, "127.0.0.1:0".parse().unwrap()).output();
        let tool = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_newt-hub"))
                .current_dir(&dir.0)
                .env(DATABASE_URL, url)
                .args(args)
                .output()
        };
        let add = [&["add-a-newt", "--origin", ORIGIN][..], &tls].concat();
        for output in [
            serve,
            tool(&["migrate", ORIGIN]),
            tool(&add),
            tool(&["control", "retire", &collection, &device, control]),
            tool(&["control", "retire-collection", &collection, control]),
        ] {
            let output = output.unwrap();
            let text =
                String::from_utf8_lossy(&output.stderr) + String::from_utf8_lossy(&output.stdout);
            assert!(!output.status.success(), "{text}");
            assert!(
                text.contains("database") || text.contains("DATABASE"),
                "{text}"
            );
            assert!(!text.contains("canary-db-password"), "{text}");
        }
    }
    // A connection string typed where a flag or its value belongs, as with
    // the removed --db flag.
    let pasted = format!("--db={UNREACHABLE}");
    for args in [
        &["--origin", ORIGIN, &pasted][..],
        &["--origin", ORIGIN, &pasted, "x"],
        &["--origin", ORIGIN, UNREACHABLE, "x"],
        &["--bind", UNREACHABLE, "--origin", ORIGIN],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_newt-hub"))
            .env(DATABASE_URL, UNREACHABLE)
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{text}");
        assert!(!text.contains("canary-db-password"), "{text}");
    }
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    line.split_once(&format!(r#""{key}":"#))
        .unwrap_or_else(|| panic!("missing {key}: {line}"))
        .1
        .split([',', '}'])
        .next()
        .unwrap()
}

fn hex_field<'a>(line: &'a str, key: &str) -> &'a str {
    let value = field(line, key).trim_matches('"');
    assert_eq!(value.len(), 32, "{line}");
    assert!(value.bytes().all(|byte| byte.is_ascii_hexdigit()), "{line}");
    value
}

fn lower_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}
