//! Connection deadlines with short injected values. An in-memory socket on
//! paused time makes the phase and pacing checks exact; one loopback
//! transfer checks the real socket path end to end.

use std::{
    collections::VecDeque,
    fs,
    future::poll_fn,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Command,
    sync::{Mutex, atomic::AtomicUsize},
    task::Waker,
};

use axum::routing::get;
use tokio::{
    net::{TcpSocket, TcpStream},
    time::Instant,
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

use super::*;
use crate::pg::INSTANCE_KEY;

// The integration tests' PostgreSQL cluster, for the tests that need storage.
#[allow(dead_code)]
#[path = "../../tests/support/pg.rs"]
mod pg;

const DEADLINE: Duration = Duration::from_millis(200);
const HOST: &str = "hub.example.com";
const BIG: usize = 4 << 20;
const GET_BIG: &[u8] = b"GET /big HTTP/1.1\r\nHost: hub.example.com\r\nConnection: close\r\n\r\n";
// What each direction of the in-memory socket holds, far below TLS's own
// 64 KiB send buffer.
const PIPE: usize = 4 << 10;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = Self(std::env::temp_dir().join(format!(
            "newt-hub-serve-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&dir.0).unwrap();
        dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A synthetic CA, a server certificate for `HOST` and both TLS ends.
struct Tls {
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    _dir: Scratch,
}

fn tls_pair() -> Tls {
    let dir = Scratch::new();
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
    let config = Config {
        control_directory: None,
        trusted_proxy: None,
        log_device_key: None,
        enrollment_capacity: None,
        origin: format!("https://{HOST}"),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        certificate: dir.0.join(format!("{HOST}.pem")),
        private_key: dir.0.join(format!("{HOST}.key")),
        database: "host=/nonexistent/newt-hub".parse().unwrap(),
        instance_wait: Duration::ZERO,
        deadlines: Deadlines::default(),
        max_records: newt_hub_protocol::hub::MAX_RECORDS.try_into().unwrap(),
    };
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(dir.0.join("ca.pem")).unwrap() {
        roots.add(certificate.unwrap()).unwrap();
    }
    let client = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Tls {
        acceptor: TlsAcceptor::from(Arc::new(tls(&config).unwrap().0)),
        connector: TlsConnector::from(Arc::new(client)),
        _dir: dir,
    }
}

impl Tls {
    async fn connect<S: AsyncRead + AsyncWrite + Unpin>(&self, socket: S) -> TlsStream<S> {
        let name = ServerName::try_from(HOST).unwrap();
        self.connector.connect(name, socket).await.unwrap()
    }
}

fn every(deadline: Duration) -> Deadlines {
    Deadlines {
        handshake: deadline,
        header: deadline,
        body: deadline,
        write_idle: deadline,
    }
}

/// The production app plus a 4 MiB route. No job is ever taken from the
/// queue: these requests end before it.
fn big_app(deadlines: Deadlines) -> Router {
    let (queue, _) = mpsc::channel(1);
    let routes = Routes {
        queue,
        body: deadlines.body,
    };
    app(routes).route("/big", get(|| async { vec![7u8; BIG] }))
}

/// One direction of the in-memory socket.
#[derive(Default)]
struct Lane {
    bytes: VecDeque<u8>,
    closed: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

/// One end of an in-memory socket that holds at most `PIPE` bytes each way.
struct End {
    inbound: Arc<Mutex<Lane>>,
    outbound: Arc<Mutex<Lane>>,
}

fn pipe() -> (End, End) {
    let (a, b) = (Arc::default(), Arc::default());
    let one = End {
        inbound: Arc::clone(&a),
        outbound: Arc::clone(&b),
    };
    (
        one,
        End {
            inbound: b,
            outbound: a,
        },
    )
}

impl AsyncRead for End {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut lane = self.inbound.lock().unwrap();
        if lane.bytes.is_empty() {
            if !lane.closed {
                lane.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            return Poll::Ready(Ok(()));
        }
        let take = lane.bytes.len().min(buf.remaining());
        let bytes: Vec<u8> = lane.bytes.drain(..take).collect();
        buf.put_slice(&bytes);
        if let Some(writer) = lane.writer.take() {
            writer.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for End {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut lane = self.outbound.lock().unwrap();
        if lane.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let room = PIPE - lane.bytes.len();
        if room == 0 {
            lane.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let put = room.min(buf.len());
        lane.bytes.extend(&buf[..put]);
        if let Some(reader) = lane.reader.take() {
            reader.wake();
        }
        Poll::Ready(Ok(put))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for End {
    // Closing shows the peer end of stream and fails its later writes.
    fn drop(&mut self) {
        for lane in [&self.outbound, &self.inbound] {
            let mut lane = lane.lock().unwrap();
            lane.closed = true;
            for waker in [lane.reader.take(), lane.writer.take()]
                .into_iter()
                .flatten()
            {
                waker.wake();
            }
        }
    }
}

/// Run on paused time: the clock jumps to the next timer whenever every
/// task waits, so timings are exact and cost no wall time.
fn paused(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(test);
}

/// Serve one in-memory connection with every deadline at `DEADLINE`.
fn serve_pipe(tls: &Tls) -> End {
    let (client, server) = pipe();
    let deadlines = every(DEADLINE);
    let app = big_app(deadlines);
    tokio::spawn(connection(server, tls.acceptor.clone(), app, deadlines));
    client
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

/// Everything the server sends until it closes, pausing `pace` after each
/// read of at most 16 KiB.
async fn until_closed(stream: &mut (impl AsyncRead + Unpin), pace: Duration) -> Vec<u8> {
    let mut seen = Vec::new();
    let mut buffer = vec![0; 16 << 10];
    let read = async {
        // A close without close_notify reads as an error.
        while let Ok(got @ 1..) = read(stream, &mut buffer).await {
            seen.extend_from_slice(&buffer[..got]);
            sleep(pace).await;
        }
    };
    timeout(Duration::from_secs(3600), read)
        .await
        .expect("the server closes the connection");
    seen
}

fn body(response: &[u8]) -> &[u8] {
    assert!(response.starts_with(b"HTTP/1.1 200 "));
    let head = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    &response[head + 4..]
}

// A peer that stalls in the handshake, the request head or the body is cut
// off one deadline later; a stalled body gets 408.
#[test]
fn each_stalled_phase_expires() {
    let tls = tls_pair();
    let half_head = b"POST /v1/challenge HTTP/1.1\r\nHost: hub.example.com\r\n".as_slice();
    let short_body = b"POST /v1/challenge HTTP/1.1\r\nHost: hub.example.com\r\n\
        Content-Type: application/cbor\r\nContent-Length: 10\r\n\r\nabc"
        .as_slice();
    paused(async {
        for (phase, sent) in [
            ("handshake", None),
            ("head", Some(half_head)),
            ("body", Some(short_body)),
        ] {
            let start = Instant::now();
            let mut socket = serve_pipe(&tls);
            let seen = match sent {
                None => until_closed(&mut socket, Duration::ZERO).await,
                Some(sent) => {
                    let mut stream = tls.connect(socket).await;
                    write_all(&mut stream, sent).await;
                    until_closed(&mut stream, Duration::ZERO).await
                }
            };
            assert_eq!(start.elapsed(), DEADLINE, "{phase}");
            if phase == "body" {
                assert!(seen.starts_with(b"HTTP/1.1 408 "), "{phase}");
            } else {
                assert!(seen.is_empty(), "{phase}");
            }
        }
    });
}

/// One whole reply without a body, and nothing after it.
async fn empty_reply(stream: &mut (impl AsyncRead + Unpin)) -> String {
    let mut seen = Vec::new();
    while !seen.ends_with(b"\r\n\r\n") {
        let mut buffer = [0; 1024];
        let got = read(stream, &mut buffer).await.unwrap();
        assert!(got > 0, "closed inside a reply");
        seen.extend_from_slice(&buffer[..got]);
    }
    String::from_utf8(seen).unwrap().to_ascii_lowercase()
}

// One connection serves requests up to its limit. The last reply says so,
// and then the server closes.
#[test]
fn a_kept_connection_ends_at_its_request_limit() {
    let tls = tls_pair();
    let request = b"POST /v1/none HTTP/1.1\r\nHost: hub.example.com\r\nContent-Length: 0\r\n\r\n";
    paused(async {
        let start = Instant::now();
        let mut stream = tls.connect(serve_pipe(&tls)).await;
        for at in 1..=MAX_REQUESTS {
            write_all(&mut stream, request).await;
            let reply = empty_reply(&mut stream).await;
            assert!(reply.starts_with("http/1.1 404 "), "{at}: {reply}");
            let closes = reply.contains("\r\nconnection: close\r\n");
            assert_eq!(closes, at == MAX_REQUESTS, "{at}");
        }
        assert!(until_closed(&mut stream, Duration::ZERO).await.is_empty());
        assert_eq!(start.elapsed(), Duration::ZERO, "not the idle limit");
    });
}

/// Serve one in-memory connection that counts its `GET /small` requests.
fn serve_small(tls: &Tls) -> (End, Arc<AtomicUsize>) {
    let (client, server) = pipe();
    let deadlines = every(DEADLINE);
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&hits);
    let app = big_app(deadlines).route(
        "/small",
        get(move || {
            counted.fetch_add(1, Ordering::Relaxed);
            async { "small" }
        }),
    );
    tokio::spawn(connection(server, tls.acceptor.clone(), app, deadlines));
    (client, hits)
}

const GET_SMALL: &[u8] = b"GET /small HTTP/1.1\r\nHost: hub.example.com\r\n\r\n";

// The last reply arrives whole, and a request already sent after it is not
// served.
#[test]
fn nothing_is_served_after_the_last_reply() {
    let tls = tls_pair();
    let request = b"POST /v1/none HTTP/1.1\r\nHost: hub.example.com\r\nContent-Length: 0\r\n\r\n";
    paused(async {
        let (socket, hits) = serve_small(&tls);
        let mut stream = tls.connect(socket).await;
        for _ in 1..MAX_REQUESTS {
            write_all(&mut stream, request).await;
            empty_reply(&mut stream).await;
        }
        write_all(&mut stream, &[GET_SMALL, GET_SMALL].concat()).await;
        let seen = until_closed(&mut stream, Duration::ZERO).await;
        assert_eq!(body(&seen), b"small");
        let seen = String::from_utf8(seen).unwrap().to_ascii_lowercase();
        assert!(seen.contains("\r\nconnection: close\r\n"), "{seen}");
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    });
}

// A request refused before its body was read: the body is never taken for a
// request. A body that came whole is skipped and the connection kept;
// otherwise it is closed at once.
#[test]
fn a_refused_requests_body_is_never_a_request() {
    let tls = tls_pair();
    paused(async {
        for (path, kind, read, status) in [
            ("none", "application/cbor", 0, "404"),
            ("challenge", "text/plain", 0, "415"),
            ("challenge", "application/cbor", MAX_BODY + 1, "413"),
        ] {
            let length = read + GET_SMALL.len();
            let head = format!(
                "POST /v1/{path} HTTP/1.1\r\nHost: {HOST}\r\n\
                 Content-Type: {kind}\r\nContent-Length: {length}\r\n\r\n"
            );
            for whole in [true, false] {
                let (socket, hits) = serve_small(&tls);
                let mut stream = tls.connect(socket).await;
                let mut sent = head.clone().into_bytes();
                sent.resize(sent.len() + read, 0);
                if whole {
                    // The body, then a request.
                    sent.extend_from_slice(&[GET_SMALL, GET_SMALL].concat());
                }
                let start = Instant::now();
                write_all(&mut stream, &sent).await;
                let seen = until_closed(&mut stream, Duration::ZERO).await;
                let seen = String::from_utf8(seen).unwrap();
                assert!(seen.starts_with(&format!("HTTP/1.1 {status} ")), "{seen}");
                let served = usize::from(whole);
                assert_eq!(seen.matches("HTTP/1.1 ").count(), 1 + served, "{seen}");
                assert_eq!(hits.load(Ordering::Relaxed), served, "{status}");
                if !whole {
                    assert_eq!(start.elapsed(), Duration::ZERO, "{status}");
                }
            }
        }
    });
}

// A kept connection waits one deadline for its next request, counted from
// the reply before it.
#[test]
fn an_idle_kept_connection_is_closed() {
    let tls = tls_pair();
    let request = b"POST /v1/none HTTP/1.1\r\nHost: hub.example.com\r\nContent-Length: 0\r\n\r\n";
    paused(async {
        let mut stream = tls.connect(serve_pipe(&tls)).await;
        for _ in 0..3 {
            sleep(DEADLINE * 3 / 4).await;
            write_all(&mut stream, request).await;
            empty_reply(&mut stream).await;
        }
        let start = Instant::now();
        assert!(until_closed(&mut stream, Duration::ZERO).await.is_empty());
        assert_eq!(start.elapsed(), DEADLINE);
    });
}

// A client that stops reading loses the connection once a socket write has
// waited a deadline; it never gets the whole response.
#[test]
fn a_reader_that_stops_is_cut_off() {
    let tls = tls_pair();
    paused(async {
        let mut stream = tls.connect(serve_pipe(&tls)).await;
        write_all(&mut stream, GET_BIG).await;
        sleep(DEADLINE * 5).await;
        let seen = until_closed(&mut stream, Duration::ZERO).await;
        assert!(seen.len() < BIG, "{}", seen.len());
    });
}

// The reader takes at most 16 KiB every three quarters of a deadline, so
// every socket write waits most of a deadline and the response takes
// hundreds of them. The last TLS flush drains a 64 KiB buffer over several
// deadlines while the socket keeps moving, so a timer above TLS fails here.
#[test]
fn write_progress_is_timed_at_the_socket() {
    let tls = tls_pair();
    paused(async {
        let start = Instant::now();
        let mut stream = tls.connect(serve_pipe(&tls)).await;
        write_all(&mut stream, GET_BIG).await;
        let seen = until_closed(&mut stream, DEADLINE * 3 / 4).await;
        assert_eq!(body(&seen).len(), BIG);
        assert!(start.elapsed() > DEADLINE * 100, "{:?}", start.elapsed());
    });
}

// End to end over loopback: small fixed socket buffers on both ends make
// the server wait on a reader that pauses after every read. The deadline is
// far longer than any pause, so wall-clock jitter cannot fail it.
#[test]
fn a_loopback_reader_gets_the_whole_response() {
    const BUFFER: u32 = 16 << 10;
    let tls = tls_pair();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            // Accepted sockets inherit the listener's send buffer.
            let socket = TcpSocket::new_v4().unwrap();
            socket.set_send_buffer_size(BUFFER).unwrap();
            socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let listener = socket.listen(16).unwrap();
            let address = listener.local_addr().unwrap();
            let deadlines = every(Duration::from_secs(5));
            let app = big_app(deadlines);
            tokio::spawn(accept(listener, tls.acceptor.clone(), app, deadlines, None));

            let socket = TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(BUFFER).unwrap();
            let tcp: TcpStream = socket.connect(address).await.unwrap();
            let mut stream = tls.connect(tcp).await;
            write_all(&mut stream, GET_BIG).await;
            let seen = until_closed(&mut stream, Duration::from_millis(1)).await;
            assert_eq!(body(&seen).len(), BIG);
        });
}

// A worker thread panic stops Instance::wait promptly and closes the listener
// instead of leaving the accept loop alive serving 503 forever.
#[test]
fn a_worker_panic_stops_instance_wait() {
    let tls = tls_pair();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = runtime
        .block_on(TcpListener::bind(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            0,
        ))))
        .unwrap();
    let (queue, worker, worker_stopped) =
        start_worker(None, |_, _| panic!("synthetic worker failure")).unwrap();
    let instance = Instance::spawn(
        runtime,
        listener,
        tls.acceptor.clone(),
        queue,
        worker,
        worker_stopped,
        every(Duration::from_secs(5)),
        None,
    )
    .unwrap();
    let address = instance.address();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let waiter = thread::spawn(move || {
        instance.wait();
        let _ = done_tx.send(());
    });

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            timeout(Duration::from_secs(2), async {
                let tcp = TcpStream::connect(address).await.unwrap();
                let mut stream = tls.connect(tcp).await;
                let request = b"POST /v1/challenge HTTP/1.1\r\nHost: hub.example.com\r\n\
                    Content-Type: application/cbor\r\nContent-Length: 1\r\n\r\n\xf6";
                write_all(&mut stream, request).await;
                let _ = until_closed(&mut stream, Duration::ZERO).await;
            })
            .await
            .expect("worker panic request must finish within 2s");
        });

    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    done_rx
        .recv_timeout(remaining)
        .expect("Instance::wait must return after a worker panic");
    waiter.join().unwrap();
    assert!(
        std::net::TcpStream::connect(address).is_err(),
        "listener must close once Instance::wait stops"
    );
}

#[test]
fn challenge_limit_preserves_the_live_nonce_and_other_grants() {
    use hub::storage::{Grant, Scope, Storage, Transaction};

    let cluster = pg::Cluster::start();
    let database = cluster.database();
    let origin = "https://hub.example.com";
    let mut storage = PgStorage::serve(&cluster.url(&database), origin, Limits::default()).unwrap();
    let first = [1; 16];
    let second = [2; 16];
    storage
        .transaction(|tx| {
            for (grant, device) in [(first, [3; 16]), (second, [4; 16])] {
                tx.save_grant(
                    grant,
                    Grant {
                        collection: [5; 32],
                        service_key: [0; 65],
                        scope: Scope::Device(device),
                    },
                )?;
            }
            Ok(())
        })
        .unwrap();

    let mut hub = Hub::new(origin, storage, SystemEntropy).unwrap();
    let mut limits = ChallengeLimits::default();
    let now = std::time::Instant::now();
    let burst = super::challenges::BURST;
    let refill = super::challenges::REFILL_EVERY;
    let body = |grant: hub::Id| [&[0x81, 0x50][..], &grant[..]].concat();
    let first_body = body(first);
    let second_body = body(second);
    let mut nonce = Vec::new();
    for _ in 0..burst {
        nonce = limits.issue(&mut hub, &first_body, 1, now).unwrap();
    }

    let mut observer = cluster.admin(&database);
    reject(&mut observer, "INSERT OR UPDATE");
    assert_eq!(
        limits.issue(&mut hub, &first_body, 2, now),
        Err(hub::Error::Overloaded),
    );
    observer
        .batch_execute("DROP TRIGGER reject ON challenges")
        .unwrap();
    let row = observer
        .query_one(
            "SELECT nonce, expires FROM challenges WHERE grant_id = $1",
            &[&&first[..]],
        )
        .unwrap();
    let saved: (Vec<u8>, i64) = (row.get(0), row.get(1));
    assert_eq!(saved, (nonce[3..].to_vec(), 1 + hub::CHALLENGE_TTL as i64));
    assert!(limits.issue(&mut hub, &second_body, 2, now).is_ok());
    assert_eq!(
        limits.issue(
            &mut hub,
            &first_body,
            2,
            now + refill - Duration::from_nanos(1)
        ),
        Err(hub::Error::Overloaded),
    );
    assert!(limits.issue(&mut hub, &first_body, 2, now + refill).is_ok());
    assert_eq!(
        limits.issue(&mut hub, &first_body, 2, now + refill),
        Err(hub::Error::Overloaded),
    );
}

#[test]
fn a_failed_proof_spends_a_grant_token_without_writing() {
    use hub::storage::{Grant, Scope, Storage, Transaction};
    use newt_hub_protocol::client::{Body, Challenge, Request, Service};

    let cluster = pg::Cluster::start();
    let database = cluster.database();
    let origin = "https://hub.example.com";
    let mut storage = PgStorage::serve(&cluster.url(&database), origin, Limits::default()).unwrap();
    let collection = [5; 32];
    let grant = [6; 16];
    storage
        .transaction(|tx| {
            tx.save_grant(
                grant,
                Grant {
                    collection,
                    service_key: [0; 65],
                    scope: Scope::Device([7; 16]),
                },
            )
        })
        .unwrap();
    let mut hub = Hub::new(origin, storage, SystemEntropy).unwrap();
    let mut limits = ChallengeLimits::default();
    let now = std::time::Instant::now();
    let body = [&[0x81, 0x50][..], &grant].concat();
    let mut reply = Vec::new();
    for _ in 1..super::challenges::BURST {
        reply = limits.issue(&mut hub, &body, 1, now).unwrap();
    }

    let mut observer = cluster.admin(&database);
    reject(&mut observer, "DELETE");

    let mut buffer = [0; 192];
    let mut read = Body::new(&Request::RosterRead { after: None }, &mut buffer).unwrap();
    let service = Service {
        origin,
        grant: &grant,
        collection: &collection,
    };
    let invalid = read
        .sign(
            &service,
            Challenge::decode(&reply).unwrap(),
            |_| Ok([1; 64]),
        )
        .unwrap();
    let mut report = RequestReport::default();
    assert_eq!(
        limits.handle(
            &mut hub,
            Operation::RosterRead,
            invalid,
            1,
            now,
            &mut report
        ),
        Err(hub::Error::Refused),
    );
    assert!(report.proof_rejected);
    assert!(report.authenticated_device.is_none());
    assert_eq!(
        limits.issue(&mut hub, &body, 1, now),
        Err(hub::Error::Overloaded),
    );
    let saved: Vec<u8> = observer
        .query_one(
            "SELECT nonce FROM challenges WHERE grant_id = $1",
            &[&&grant[..]],
        )
        .unwrap()
        .get(0);
    assert_eq!(saved, reply[3..]);
}

/// Fail every `events` statement on `challenges`, so a test sees whether the
/// Hub tried to write one.
fn reject(admin: &mut postgres::Client, events: &str) {
    admin
        .batch_execute(&format!(
            "CREATE FUNCTION reject() RETURNS trigger LANGUAGE plpgsql
                 AS $$BEGIN RAISE EXCEPTION 'challenge write attempted'; END$$;
             CREATE TRIGGER reject BEFORE {events} ON challenges
                 FOR EACH ROW EXECUTE FUNCTION reject();"
        ))
        .unwrap();
}

#[test]
fn device_pseudonyms_rotate_at_utc_midnight_and_are_scoped() {
    let log = DeviceLog {
        key: LogDeviceKey([0x5a; 32]),
        origin: "https://first.example".into(),
    };
    let other_origin = DeviceLog {
        key: log.key.clone(),
        origin: "https://second.example".into(),
    };
    let day = |seconds| LogDay::from_time(Some(Duration::from_secs(seconds)));
    let device = |collection, device, day, log| {
        observe(
            RequestReport {
                authenticated_device: Some((collection, device)),
                ..RequestReport::default()
            },
            day,
            log,
        )
        .device
    };
    let collection = [0x61; 32];
    let reader = [0x72; 16];
    let midnight = SECONDS_PER_DAY;
    let before = device(collection, reader, day(midnight - 1), Some(&log));
    let after = device(collection, reader, day(midnight), Some(&log));
    assert!(before.is_some() && after.is_some());
    assert_ne!(before, after);
    assert_eq!(
        after,
        device(collection, reader, day(midnight + 1), Some(&log)),
    );
    assert_ne!(after, device([0x62; 32], reader, day(midnight), Some(&log)));
    assert_ne!(
        after,
        device(collection, [0x73; 16], day(midnight), Some(&log)),
    );
    assert_eq!(None, device(collection, reader, day(midnight), None));
    assert_ne!(
        after,
        device(collection, reader, day(midnight), Some(&other_origin)),
    );
}

// When the single worker is busy and all MAX_QUEUED slots are occupied,
// additional requests are rejected immediately with 503 (Event::Overloaded)
// without entering the queue, and normal traffic succeeds once the queue
// drains.
#[test]
fn full_worker_queue_returns_503_immediately_and_recovers_after_drain() {
    use axum::body::Body;
    use http_body_util::BodyExt;
    use hyper::service::Service;
    use std::sync::mpsc as std_mpsc;

    let (entered_tx, entered_rx) = oneshot::channel();
    let entered_tx = Mutex::new(Some(entered_tx));
    let (release_tx, release_rx) = std_mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let handled = Arc::new(AtomicUsize::new(0));
    let handled_in_worker = Arc::clone(&handled);

    let (queue, worker, worker_stopped) = start_worker(None, move |job, _| {
        let count = handled_in_worker.fetch_add(1, Ordering::SeqCst);
        if count == 0 {
            if let Some(tx) = entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = release_rx.lock().unwrap().recv();
        }
        JobResult::Hub(Ok(job.body.to_vec()))
    })
    .unwrap();

    let send_challenge = |router: Router, payload: Vec<u8>| async move {
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/challenge")
            .header(header::CONTENT_TYPE, "application/cbor")
            .body(Body::from(payload))
            .unwrap();
        let response = TowerToHyperService::new(router)
            .call(request)
            .await
            .unwrap();
        let status = response.status();
        let metrics = response
            .extensions()
            .get::<RequestMetrics>()
            .copied()
            .expect("route must attach RequestMetrics");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, metrics, body)
    };

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let routes = Routes {
                queue: queue.clone(),
                body: Duration::from_secs(5),
            };
            let router = app(routes);

            // 1. Occupy the single worker thread and wait until it blocks.
            let blocking = tokio::spawn(send_challenge(router.clone(), vec![0xf6, 0x00]));
            timeout(Duration::from_secs(5), entered_rx)
                .await
                .expect("worker must start handling the blocking request")
                .unwrap();

            // 2. Fill every slot of the bounded worker queue (MAX_QUEUED).
            let mut queued = Vec::with_capacity(MAX_QUEUED);
            for idx in 1..=MAX_QUEUED {
                let payload = vec![0xf6, idx as u8];
                queued.push((
                    payload.clone(),
                    tokio::spawn(send_challenge(router.clone(), payload)),
                ));
            }
            timeout(Duration::from_secs(5), async {
                while queue.capacity() > 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("bounded worker queue must fill to MAX_QUEUED");
            assert_eq!(queue.capacity(), 0);
            assert_eq!(handled.load(Ordering::SeqCst), 1);

            // 3. While saturated, extra requests fail immediately with 503 and
            //    Event::Overloaded without queuing or touching the worker.
            for overflow_tag in [0xfe_u8, 0xff_u8] {
                let (status, metrics, body) = timeout(
                    Duration::from_secs(2),
                    send_challenge(router.clone(), vec![0xf6, overflow_tag]),
                )
                .await
                .expect("saturated queue must reject immediately without waiting");
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert!(body.is_empty(), "503 overload reply must have empty body");
                assert!(matches!(metrics.event, Some(Event::Overloaded)));
            }
            assert_eq!(handled.load(Ordering::SeqCst), 1);

            // 4. Release the blocked worker; every admitted request completes.
            release_tx.send(()).unwrap();
            let (status, _, body) = timeout(Duration::from_secs(5), blocking)
                .await
                .expect("blocking request must complete after release")
                .unwrap();
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body.as_ref(), &[0xf6, 0x00]);
            for (expected, task) in queued {
                let (status, _, body) = timeout(Duration::from_secs(5), task)
                    .await
                    .expect("queued request must drain after release")
                    .unwrap();
                assert_eq!(status, StatusCode::OK);
                assert_eq!(body.as_ref(), expected.as_slice());
            }
            assert_eq!(handled.load(Ordering::SeqCst), 1 + MAX_QUEUED);
            assert_eq!(queue.capacity(), MAX_QUEUED);

            // 5. After draining, new normal requests succeed.
            let (status, _, body) = timeout(
                Duration::from_secs(5),
                send_challenge(router.clone(), vec![0xf6, 0xaa]),
            )
            .await
            .expect("post-drain request must succeed");
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body.as_ref(), &[0xf6, 0xaa]);
            assert_eq!(handled.load(Ordering::SeqCst), 2 + MAX_QUEUED);

            drop(router);
            drop(queue);
            timeout(Duration::from_secs(5), worker_stopped)
                .await
                .expect("worker must stop once all senders drop")
                .unwrap_err();
        });

    worker.join().unwrap();
}
