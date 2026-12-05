//! A proof-bound sync probe for the disposable dev-seed collection.
//! An independent pinned CA file verifies the TLS peer before any body is sent.

// The provisioner also uses the display fields for device setup.
#[allow(dead_code)]
#[path = "../dev-seed/seed.rs"]
mod seed;

use std::{
    io::Write,
    path::Path,
    process::{Command, ExitCode, Stdio},
};

use newt_hub_protocol::{
    crypto::{NetworkEntropy, sha256},
    hub::{
        Hub, MAX_BODY, Operation,
        client::{self, Binding, Failure, Outcome, Position, Transport},
        storage::MemoryStorage,
        valid_origin,
    },
};

struct Https<'a> {
    origin: &'a str,
    ca: &'a Path,
}

impl Https<'_> {
    fn command(&self, suffix: &str) -> Command {
        let mut curl = Command::new("curl");
        curl.args([
            "--disable",
            "--silent",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--tls-max",
            "1.2",
            "--connect-timeout",
            "5",
            "--max-time",
            "10",
            "--capath",
            "/dev/null",
        ])
        .arg("--max-filesize")
        .arg(MAX_BODY.to_string())
        .arg("--cacert")
        .arg(self.ca)
        .args([
            "--header",
            "Content-Type: application/cbor",
            "--data-binary",
            "@-",
        ])
        .arg(format!("{}/v1/{suffix}", self.origin));
        curl
    }

    fn request(&self, suffix: &str, body: &[u8]) -> Option<Vec<u8>> {
        let mut request = self
            .command(suffix)
            .arg("--fail")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let written = request.stdin.take()?.write_all(body);
        let response = request.wait_with_output().ok()?;
        (written.is_ok() && response.status.success()).then_some(response.stdout)
    }
}

impl Transport for Https<'_> {
    fn post(&mut self, operation: Operation, body: &[u8]) -> Result<Vec<u8>, Failure> {
        self.request(operation.suffix(), body)
            .ok_or(Failure::Invalid)
    }

    fn pause(&mut self, _seconds: u64) {}
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [mode, origin, ca] = &args[..] else {
        eprintln!("usage: synthetic-probe tls|sync https://HOST[:PORT] CA.pem");
        return ExitCode::from(2);
    };
    if !valid_origin(origin) || !matches!(mode.as_str(), "tls" | "sync") {
        return ExitCode::from(2);
    }
    let mut https = Https {
        origin,
        ca: Path::new(ca),
    };
    let passed = if mode == "tls" {
        // An empty challenge is rejected with 400. Check the status without
        // confusing an HTTP denial with a failed TLS handshake.
        check_tls(&https)
    } else {
        check_sync(&mut https)
    };
    if passed {
        println!("PASS {mode}");
        ExitCode::SUCCESS
    } else {
        eprintln!("FAIL {mode}");
        ExitCode::FAILURE
    }
}

fn check_sync(https: &mut Https<'_>) -> bool {
    let Ok(mut hub) = Hub::new(https.origin, MemoryStorage::default(), seed::Counter(0)) else {
        return false;
    };
    let Ok(seeded) = seed::seed(&mut hub, https.origin, 1) else {
        return false;
    };
    let Ok(reader) = seed::reader_client(https.origin, seeded.head.collection, &seeded.readers[0])
    else {
        return false;
    };
    const BOOK: [u8; 16] = [0x55; 16];
    // Generated Locator wire vector; this position belongs only to the probe.
    const LOCATOR: &[u8] = b"\x88\x17\x01\x01\x00\x6dchapter.xhtml\x03\x18\x64\x65caf\xc3\xa9";
    let position = Position {
        book: BOOK,
        revision: 1,
        predecessor: None,
        binding: Binding::Writer(seeded.head),
        locator: LOCATOR,
    };
    // Repeat the exact sealed bytes on later probes of the same dataset.
    let mut entropy = NetworkEntropy::from_ready_source(seed::Counter(0));
    let Ok(envelope) = client::seal_position(&mut entropy, &seed::CONTENT_KEY, &position) else {
        return false;
    };
    let read = |transport: &mut Https<'_>| {
        reader.call(
            transport,
            Operation::RecordRead,
            &client::record_read(&BOOK),
        )
    };
    match read(https) {
        Ok(reply) if reply == envelope => true,
        Ok(reply) if reply == [0xf6] => {
            let Ok(request) = client::record_cas(None, &envelope) else {
                return false;
            };
            reader.mutate(https, Operation::RecordCas, &request)
                == Ok(Outcome::Committed(sha256(&envelope)))
                && read(https) == Ok(envelope)
        }
        _ => false,
    }
}

fn check_tls(https: &Https<'_>) -> bool {
    let result = https
        .command("challenge")
        .args(["--output", "/dev/null", "--write-out", "%{http_code}"])
        .stdin(Stdio::null())
        .output();
    result.is_ok_and(|reply| reply.status.success() && reply.stdout == b"400")
}
