mod support;

use std::{
    fs::{self, File},
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};

use support::{Scratch, certificates};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn request_logs_keep_only_allowlisted_fields_from_verified_ingress() {
    let dir = Scratch::new();
    let host = "hub.example.com";
    certificates(&dir.0, &[host]);
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let log = dir.0.join("stdout");
    let _server = Server(
        Command::new(env!("CARGO_BIN_EXE_newt-hub"))
            .args([
                "--origin",
                "https://hub.example.com",
                "--bind",
                &address.to_string(),
            ])
            .arg("--db")
            .arg(dir.0.join("logs.sqlite"))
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
            .stdout(Stdio::from(File::create(&log).unwrap()))
            .spawn()
            .unwrap(),
    );
    assert!((0..100).any(|_| {
        thread::sleep(Duration::from_millis(10));
        TcpStream::connect(address).is_ok()
    }));

    for (peer, path, client_ip, status) in [
        ("127.0.0.1", "record/read", "192.0.2.78", "400"),
        ("127.0.0.2", "record/read", "192.0.2.79", "400"),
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
            .arg(format!("{host}:{}:127.0.0.1", address.port()))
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
                "https://{host}:{}/v1/{path}?canary-token",
                address.port()
            ))
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, status.as_bytes());
    }

    let logs = fs::read_to_string(log).unwrap();
    let lines: Vec<_> = logs.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(!logs.contains("canary-"), "{logs}");
    assert!(!logs.contains("192.0.2.78") && !logs.contains("192.0.2.80"));
    assert!(lines[0].contains(r#""client_ip":null"#));
    assert!(lines[1].contains(r#""client_ip":"192.0.2.79""#));
    assert!(lines[1].contains(r#""operation":"record/read","status":400"#));
    assert!(lines[1].contains(r#""request_bytes":16,"response_bytes":0,"event":"invalid""#));
    assert!(lines[2].contains(r#""operation":"other","status":404"#));
}
