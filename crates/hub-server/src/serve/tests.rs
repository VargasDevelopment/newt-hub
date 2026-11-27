//! Connection deadlines over real TLS on loopback, with short injected values.

use std::{
    fs,
    future::poll_fn,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

use axum::routing::get;
use tokio::net::TcpSocket;
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

use super::*;

const DEADLINE: Duration = Duration::from_millis(200);
const HOST: &str = "hub.example.com";
const BIG: usize = 4 << 20;
// Socket buffers are fixed this small on both ends, so the response waits on
// the reader instead of filling the kernel.
const BUFFER: u32 = 16 << 10;
const GET_BIG: &[u8] = b"GET /big HTTP/1.1\r\nHost: hub.example.com\r\nConnection: close\r\n\r\n";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Server {
    address: SocketAddr,
    connector: TlsConnector,
    _dir: Scratch,
}

/// The production app and accept loop, plus a 4 MiB route, with every
/// deadline at `DEADLINE`.
fn server() -> Server {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = Scratch(std::env::temp_dir().join(format!(
        "newt-hub-serve-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    fs::create_dir(&dir.0).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/dev-tls.sh");
    let made = Command::new("sh")
        .arg(script)
        .arg(&dir.0)
        .arg(HOST)
        .status();
    assert!(
        made.unwrap().success(),
        "tools/dev-tls.sh needs the openssl CLI"
    );

    let deadlines = Deadlines {
        handshake: DEADLINE,
        header: DEADLINE,
        body: DEADLINE,
        write_idle: DEADLINE,
    };
    let config = Config {
        origin: format!("https://{HOST}"),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        certificate: dir.0.join(format!("{HOST}.pem")),
        private_key: dir.0.join(format!("{HOST}.key")),
        database: dir.0.join("unused.sqlite"),
        deadlines,
    };
    let acceptor = TlsAcceptor::from(Arc::new(tls(&config).unwrap()));
    // Accepted sockets inherit the listener's send buffer.
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_send_buffer_size(BUFFER).unwrap();
    socket.bind(config.bind).unwrap();
    let listener = socket.listen(16).unwrap();
    let address = listener.local_addr().unwrap();
    // No job is ever taken: these requests end before the queue.
    let (queue, _) = mpsc::channel(1);
    let routes = Routes {
        queue,
        body: deadlines.body,
    };
    let app = app(routes).route("/big", get(|| async { vec![7u8; BIG] }));
    tokio::spawn(accept(listener, acceptor, app, deadlines));

    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(dir.0.join("ca.pem")).unwrap() {
        roots.add(certificate.unwrap()).unwrap();
    }
    let client = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Server {
        address,
        connector: TlsConnector::from(Arc::new(client)),
        _dir: dir,
    }
}

impl Server {
    async fn tcp(&self) -> TcpStream {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(BUFFER).unwrap();
        socket.connect(self.address).await.unwrap()
    }

    async fn tls(&self) -> tokio_rustls::client::TlsStream<TcpStream> {
        let name = ServerName::try_from(HOST).unwrap();
        self.connector
            .connect(name, self.tcp().await)
            .await
            .unwrap()
    }
}

// tokio's io-util extension traits are not enabled, so poll directly.
async fn write_all(stream: &mut (impl AsyncWrite + Unpin), mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let written = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, bytes)).await;
        bytes = &bytes[written.unwrap()..];
    }
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx))
        .await
        .unwrap();
}

async fn read(stream: &mut (impl AsyncRead + Unpin), buffer: &mut [u8]) -> io::Result<usize> {
    let mut buffer = ReadBuf::new(buffer);
    poll_fn(|cx| Pin::new(&mut *stream).poll_read(cx, &mut buffer)).await?;
    Ok(buffer.filled().len())
}

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(test);
}

/// Everything the server sends until it closes, reading at once or, with a
/// `pace`, one small read per pause once `fast` bytes have arrived.
async fn until_closed(
    stream: &mut (impl AsyncRead + Unpin),
    fast: usize,
    pace: Duration,
) -> Vec<u8> {
    let mut seen = Vec::new();
    let mut buffer = vec![0; 2 << 10];
    let read = async {
        // A close without close_notify reads as an error.
        while let Ok(got @ 1..) = read(stream, &mut buffer).await {
            seen.extend_from_slice(&buffer[..got]);
            if seen.len() >= fast {
                sleep(pace).await;
            }
        }
    };
    timeout(Duration::from_secs(30), read)
        .await
        .expect("the server closes the connection");
    seen
}

// A peer that stalls in the handshake, the request head or the body is cut
// off after that phase's deadline; a stalled body gets 408.
#[test]
fn each_stalled_phase_expires() {
    run(async {
        let server = server();
        let half_head = b"POST /v1/challenge HTTP/1.1\r\nHost: hub.example.com\r\n".as_slice();
        let short_body = b"POST /v1/challenge HTTP/1.1\r\nHost: hub.example.com\r\n\
            Content-Type: application/cbor\r\nContent-Length: 10\r\n\r\nabc"
            .as_slice();
        for (phase, sent) in [
            ("handshake", None),
            ("head", Some(half_head)),
            ("body", Some(short_body)),
        ] {
            let start = Instant::now();
            let seen = match sent {
                None => until_closed(&mut server.tcp().await, 0, Duration::ZERO).await,
                Some(sent) => {
                    let mut tls = server.tls().await;
                    write_all(&mut tls, sent).await;
                    until_closed(&mut tls, 0, Duration::ZERO).await
                }
            };
            let elapsed = start.elapsed();
            assert!(elapsed >= DEADLINE, "{phase} closed after {elapsed:?}");
            assert!(elapsed < DEADLINE * 5, "{phase} closed after {elapsed:?}");
            if phase == "body" {
                assert!(seen.starts_with(b"HTTP/1.1 408 "), "{phase}");
            } else {
                assert!(seen.is_empty(), "{phase}");
            }
        }
    });
}

// A client that stops reading loses the connection once a socket write has
// waited a deadline; it never gets the whole response.
#[test]
fn a_reader_that_stops_is_cut_off() {
    run(async {
        let server = server();
        let mut tls = server.tls().await;
        write_all(&mut tls, GET_BIG).await;
        sleep(DEADLINE * 5).await;
        let seen = until_closed(&mut tls, 0, Duration::ZERO).await;
        assert!(seen.len() < BIG, "{}", seen.len());
    });
}

// A slow reader holds every write back for many deadlines but reads within
// each one, so the 4 MiB response completes. The slowest part is the end,
// where TLS flushes its last buffered records: it stays pending for longer
// than a deadline while the socket still makes progress.
#[test]
fn a_slow_steady_reader_gets_the_whole_response() {
    run(async {
        let server = server();
        let mut tls = server.tls().await;
        let start = Instant::now();
        write_all(&mut tls, GET_BIG).await;
        let seen = until_closed(&mut tls, BIG - (256 << 10), Duration::from_millis(10)).await;
        let elapsed = start.elapsed();
        let head = seen
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()
            + 4;
        assert!(seen.starts_with(b"HTTP/1.1 200 "));
        assert_eq!(seen.len() - head, BIG);
        assert!(elapsed > DEADLINE * 3, "{elapsed:?}");
    });
}
