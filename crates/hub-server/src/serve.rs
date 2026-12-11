mod challenges;
mod rendezvous;

use std::{
    fmt,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll, ready},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Path as Suffix, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::{Next, from_fn, map_response},
    response::{IntoResponse, Response},
    routing::post,
};
use hyper::{body::Body as _, server::conn::http1};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use newt_hub_protocol::{
    crypto::hmac_sha256,
    hub::{self, Hash, Hub, Id, MAX_BODY, Operation, RequestReport, valid_origin},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, lookup_host},
    runtime::Runtime,
    sync::{Semaphore, mpsc, oneshot},
    time::{Sleep, sleep, timeout},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

use crate::{
    Config, Deadlines, LogDeviceKey, SystemEntropy, control,
    operational_log::{self, DevicePseudonym, Event, Observation, RequestId, RequestMetrics},
    pg::{Limits, OpenError, PgStorage},
};

use challenges::ChallengeLimits;

const CBOR: HeaderValue = HeaderValue::from_static("application/cbor");
const MAX_CONNECTIONS: usize = 64;
// A kept connection carries a device's whole pass; the last reply closes it.
const MAX_REQUESTS: u32 = 2 * challenges::BURST;
// Requests waiting for the single storage worker; more get 503 at once.
const MAX_QUEUED: usize = 32;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
// How often a start retries while another instance holds the database.
const INSTANCE_RETRY: Duration = Duration::from_millis(500);
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;

#[derive(Debug)]
pub enum StartError {
    Origin,
    Database(OpenError),
    Tls(String),
    Io(io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Origin => f.write_str("the origin is not a canonical https://host[:port]"),
            Self::Database(error) => write!(f, "database: {error}"),
            Self::Tls(message) => write!(f, "TLS: {message}"),
            Self::Io(error) => write!(f, "listener: {error}"),
        }
    }
}

impl std::error::Error for StartError {}

#[derive(Clone)]
struct Routes {
    queue: mpsc::Sender<Job>,
    body: Duration,
}

struct Job {
    operation: Operation,
    body: Bytes,
    log_day: LogDay,
    client_ip: Option<IpAddr>,
    reply: oneshot::Sender<JobReply>,
}

enum JobResult {
    Hub(hub::Result<Vec<u8>>),
    Fenced,
    RendezvousRateLimited,
}

struct JobReply {
    result: JobResult,
    observation: Observation,
}

#[derive(Clone, Copy, Default)]
struct LogDay(Option<u64>);

impl LogDay {
    fn from_time(time: Option<Duration>) -> Self {
        Self(time.map(|time| time.as_secs() / SECONDS_PER_DAY))
    }
}

struct DeviceLog {
    key: LogDeviceKey,
    origin: String,
}

impl DeviceLog {
    fn pseudonym(&self, day: u64, collection: Hash, device: Id) -> DevicePseudonym {
        // The fields after the deployment origin have fixed widths.
        let input = [
            b"newt-hub/log-device/v1\0",
            self.origin.as_bytes(),
            &day.to_be_bytes(),
            &collection,
            &device,
        ]
        .concat();
        DevicePseudonym::from_mac(hmac_sha256(&self.key.0, &input))
    }
}

fn observe(report: RequestReport, log_day: LogDay, device_log: Option<&DeviceLog>) -> Observation {
    let device = match (report.authenticated_device, log_day.0, device_log) {
        (Some((collection, device)), Some(day), Some(log)) => {
            Some(log.pseudonym(day, collection, device))
        }
        _ => None,
    };
    Observation {
        device,
        record_outcome: report.record_outcome,
        proof_rejected: report.proof_rejected,
    }
}

/// A running Hub: an HTTPS accept loop on its own runtime and one thread that
/// owns the database connection and runs each request's transaction in turn.
pub struct Instance {
    address: SocketAddr,
    runtime: Option<Runtime>,
    accept: Option<tokio::task::JoinHandle<()>>,
    worker: Option<thread::JoinHandle<()>>,
    worker_stopped: Option<oneshot::Receiver<()>>,
}

impl Instance {
    /// Every check that can fail runs before the database is opened, so a
    /// bad origin, certificate or address never initializes or changes it.
    pub fn start(config: &Config) -> Result<Self, StartError> {
        if !valid_origin(&config.origin) {
            return Err(StartError::Origin);
        }
        let acceptor = TlsAcceptor::from(Arc::new(tls(config)?.0));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(StartError::Io)?;
        let listener = runtime
            .block_on(TcpListener::bind(config.bind))
            .map_err(StartError::Io)?;
        let storage = open(config).map_err(StartError::Database)?;
        let mut hub = Hub::new(&config.origin, storage, SystemEntropy)
            .map_err(|_| StartError::Origin)?
            .with_max_records(config.max_records);
        hub.set_enrollment_capacity(config.enrollment_capacity);
        let device_log = config.log_device_key.clone().map(|key| DeviceLog {
            key,
            origin: config.origin.clone(),
        });
        let (queue, worker, worker_stopped) =
            worker(hub, config.control_directory.clone(), device_log).map_err(StartError::Io)?;
        Self::spawn(
            runtime,
            listener,
            acceptor,
            queue,
            worker,
            worker_stopped,
            config.deadlines,
            config.trusted_proxy.clone(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn(
        runtime: Runtime,
        listener: TcpListener,
        acceptor: TlsAcceptor,
        queue: mpsc::Sender<Job>,
        worker: thread::JoinHandle<()>,
        worker_stopped: oneshot::Receiver<()>,
        deadlines: Deadlines,
        trusted_proxy: Option<(String, HeaderName)>,
    ) -> Result<Self, StartError> {
        let address = listener.local_addr().map_err(StartError::Io)?;
        let routes = Routes {
            queue,
            body: deadlines.body,
        };
        let accept = runtime.spawn(accept(
            listener,
            acceptor,
            app(routes),
            deadlines,
            trusted_proxy,
        ));
        Ok(Self {
            address,
            runtime: Some(runtime),
            accept: Some(accept),
            worker: Some(worker),
            worker_stopped: Some(worker_stopped),
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Serve until the process stops. Returns if the accept loop or storage
    /// worker stops so the supervisor can restart the service.
    pub fn wait(mut self) {
        if let (Some(runtime), Some(mut accept), Some(mut worker_stopped)) = (
            &self.runtime,
            self.accept.take(),
            self.worker_stopped.take(),
        ) {
            runtime.block_on(std::future::poll_fn(|cx| {
                if Pin::new(&mut accept).poll(cx).is_ready()
                    || Pin::new(&mut worker_stopped).poll(cx).is_ready()
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));
        }
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        // Stopping the runtime drops every queue sender, which ends the worker
        // after its current transaction and closes the database.
        drop(self.runtime.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Open the database to serve it. A deployment starts the new instance
/// before the old one has released the database, so wait for that, up to
/// `config.instance_wait`.
fn open(config: &Config) -> Result<PgStorage, OpenError> {
    let deadline = Instant::now() + config.instance_wait;
    let mut waiting = false;
    loop {
        match PgStorage::serve(&config.database, &config.origin, Limits::default()) {
            Err(OpenError::InstanceHeld) if Instant::now() < deadline => {
                if !waiting {
                    waiting = true;
                    eprintln!("newt-hub: waiting for another instance to release the database");
                }
                thread::sleep(INSTANCE_RETRY);
            }
            result => return result,
        }
    }
}

pub(crate) fn tls(config: &Config) -> Result<(ServerConfig, hub::Hash), StartError> {
    let failed = |path: &Path, error: &dyn fmt::Display| {
        StartError::Tls(format!("{}: {error}", path.display()))
    };
    let chain = CertificateDer::pem_file_iter(&config.certificate)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|error| failed(&config.certificate, &error))?;
    use tokio_rustls::rustls::server::ParsedCertificate;
    let leaf = chain
        .first()
        .ok_or_else(|| StartError::Tls("certificate chain is empty".into()))?;
    let leaf =
        ParsedCertificate::try_from(leaf).map_err(|error| failed(&config.certificate, &error))?;
    let pin = newt_hub_protocol::crypto::sha256(leaf.subject_public_key_info().as_ref());
    let key = PrivateKeyDer::from_pem_file(&config.private_key)
        .map_err(|error| failed(&config.private_key, &error))?;
    let mut server = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .and_then(|builder| builder.with_no_client_auth().with_single_cert(chain, key))
        .map_err(|error| failed(&config.certificate, &error))?;
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((server, pin))
}

fn worker(
    mut hub: Hub<PgStorage, SystemEntropy>,
    control_directory: Option<PathBuf>,
    device_log: Option<DeviceLog>,
) -> io::Result<(
    mpsc::Sender<Job>,
    thread::JoinHandle<()>,
    oneshot::Receiver<()>,
)> {
    let mut challenges = ChallengeLimits::default();
    let mut rendezvous = rendezvous::Limits::default();
    start_worker(device_log, move |job, report| {
        let operation = job.operation;
        let access = match operation {
            Operation::SetupFirst | Operation::SetupPublicFirst => control::Access::Enroll,
            Operation::SetupJoin | Operation::PairingOpen | Operation::PairingRedeem => {
                control::Access::Pair
            }
            _ => control::Access::Sync,
        };
        let result = control::guarded(control_directory.as_deref(), access, || {
            let monotonic = Instant::now();
            if operation == Operation::PairingRedeem && !rendezvous.admit(job.client_ip, monotonic)
            {
                return JobResult::RendezvousRateLimited;
            }
            JobResult::Hub(match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(now) => challenges.handle(
                    &mut hub,
                    operation,
                    &job.body,
                    now.as_secs(),
                    monotonic,
                    report,
                ),
                Err(_) => Err(hub::Error::Storage),
            })
        });
        result.unwrap_or(match operation {
            Operation::SetupPublicFirst => JobResult::Hub(Err(hub::Error::EnrollmentPaused)),
            _ => JobResult::Fenced,
        })
    })
}

fn start_worker<F>(
    device_log: Option<DeviceLog>,
    mut handle: F,
) -> io::Result<(
    mpsc::Sender<Job>,
    thread::JoinHandle<()>,
    oneshot::Receiver<()>,
)>
where
    F: FnMut(&Job, &mut RequestReport) -> JobResult + Send + 'static,
{
    let (queue, mut jobs) = mpsc::channel::<Job>(MAX_QUEUED);
    let (alive, stopped) = oneshot::channel::<()>();
    let worker = thread::Builder::new()
        .name("newt-hub-storage".into())
        .spawn(move || {
            let _alive = alive;
            while let Some(job) = jobs.blocking_recv() {
                let mut report = RequestReport::default();
                let result = handle(&job, &mut report);
                let observation = observe(report, job.log_day, device_log.as_ref());
                let _ = job.reply.send(JobReply {
                    result,
                    observation,
                });
            }
        })?;
    Ok((queue, worker, stopped))
}

fn app(routes: Routes) -> Router {
    Router::new()
        .route("/v1/{*suffix}", post(route))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(routes)
        .layer(from_fn(log_request))
}

#[derive(Clone)]
struct Peer {
    ip: IpAddr,
    proxy_header: Option<HeaderName>,
}

impl Peer {
    fn forwarded_ip(&self, headers: &HeaderMap) -> Option<IpAddr> {
        operational_log::client_ip(headers, self.proxy_header.as_ref())
    }

    fn client_ip(&self, headers: &HeaderMap) -> IpAddr {
        self.forwarded_ip(headers).unwrap_or(self.ip)
    }
}

async fn accept(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    deadlines: Deadlines,
    trusted_proxy: Option<(String, HeaderName)>,
) {
    let trusted_proxy = trusted_proxy.map(Arc::new);
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(connection) => connection,
            // Running out of descriptors is transient; keep serving.
            Err(_) => {
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        // A kept connection's small reply must not wait for an acknowledgement.
        let _ = stream.set_nodelay(true);
        // At the connection bound, close new connections at once.
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let (acceptor, app, proxy) = (acceptor.clone(), app.clone(), trusted_proxy.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let proxy_header = if let Some(proxy) = proxy {
                let (host, header) = proxy.as_ref();
                match timeout(deadlines.handshake, lookup_host((host.as_str(), 0))).await {
                    Ok(Ok(mut addresses)) => addresses
                        .any(|address| address.ip().to_canonical() == peer.ip().to_canonical())
                        .then(|| header.clone()),
                    _ => None,
                }
            } else {
                None
            };
            let app = app.layer(Extension(Peer {
                ip: peer.ip(),
                proxy_header,
            }));
            connection(stream, acceptor, app, deadlines).await;
        });
    }
}

/// One connection from its TLS handshake on. Generic over the socket so
/// tests can drive it through an in-memory one on paused time.
async fn connection<S>(socket: S, acceptor: TlsAcceptor, app: Router, deadlines: Deadlines)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Write progress is measured at the socket, below TLS: a TLS flush can
    // stay pending for a whole buffer while its ciphertext still drains.
    let socket = WriteIdle::new(socket, deadlines.write_idle);
    let Ok(Ok(tls)) = timeout(deadlines.handshake, acceptor.accept(socket)).await else {
        return;
    };
    let served = Arc::new(AtomicU32::new(0));
    let app = app.layer(map_response(move |mut response: Response| {
        if served.fetch_add(1, Ordering::Relaxed) + 1 >= MAX_REQUESTS {
            let close = HeaderValue::from_static("close");
            response.headers_mut().insert(header::CONNECTION, close);
        }
        std::future::ready(response)
    }));
    let _ = http1::Builder::new()
        .timer(TokioTimer::new())
        // Also bounds how long a kept connection waits for its next request.
        .header_read_timeout(deadlines.header)
        .serve_connection(TokioIo::new(tls), TowerToHyperService::new(app))
        .await;
}

/// Fails a write that makes no progress for `idle`, so a client that stops
/// reading cannot hold a connection while a slow one can finish.
struct WriteIdle<T> {
    inner: T,
    idle: Duration,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl<T> WriteIdle<T> {
    fn new(inner: T, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            stalled: None,
        }
    }

    fn progress<R>(
        &mut self,
        cx: &mut Context<'_>,
        poll: Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        if poll.is_ready() {
            self.stalled = None;
            return poll;
        }
        let idle = self.idle;
        let stalled = self.stalled.get_or_insert_with(|| Box::pin(sleep(idle)));
        ready!(stalled.as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for WriteIdle<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WriteIdle<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.progress(cx, poll)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        self.progress(cx, poll)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.progress(cx, poll)
    }
}

/// One `application/cbor` media type, compared case-insensitively with any
/// parameters ignored. Conflicting repeated headers are refused.
fn cbor(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(first) = values.next() else {
        return false;
    };
    let is_cbor = first.to_str().is_ok_and(|value| {
        let media = value.split(';').next().unwrap_or_default().trim();
        media.eq_ignore_ascii_case("application/cbor")
    });
    is_cbor && values.all(|value| value == first)
}

async fn log_request(mut request: Request, next: Next) -> Response {
    let start = Instant::now();
    let time = SystemTime::now().duration_since(UNIX_EPOCH).ok();
    let day = LogDay::from_time(time);
    request.extensions_mut().insert(day);
    let request_id = RequestId::generate();
    let response = next.run(request).await;
    let metrics = response
        .extensions()
        .get::<RequestMetrics>()
        .copied()
        .unwrap_or_default();
    operational_log::emit(&metrics.line(
        response.status(),
        start,
        time.unwrap_or_default().as_millis(),
        request_id,
        response.body().size_hint().exact(),
    ));
    response
}

/// Map each core outcome to one status code. Refused stays 403 for every
/// unknown, forbidden, expired or replayed request.
async fn route(
    State(Routes { queue, body }): State<Routes>,
    suffix: Result<Suffix<String>, axum::extract::rejection::PathRejection>,
    request: Request,
) -> Response {
    let Ok(Suffix(suffix)) = suffix else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let operation = Operation::from_suffix(&suffix);
    let mut metrics = RequestMetrics {
        operation,
        ..RequestMetrics::default()
    };
    let mut response = match operation {
        Some(operation) => dispatch(operation, queue, body, request, &mut metrics).await,
        None => StatusCode::NOT_FOUND.into_response(),
    };
    response.extensions_mut().insert(metrics);
    response
}

async fn dispatch(
    operation: Operation,
    queue: mpsc::Sender<Job>,
    deadline: Duration,
    request: Request,
    metrics: &mut RequestMetrics,
) -> Response {
    if !cbor(request.headers()) {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let log_day = request
        .extensions()
        .get::<LogDay>()
        .copied()
        .unwrap_or_default();
    let client_ip = request
        .extensions()
        .get::<Peer>()
        .map(|peer| peer.client_ip(request.headers()));
    // Rejected or partial bodies have no complete byte count.
    let body = match timeout(deadline, Bytes::from_request(request, &())).await {
        Ok(Ok(body)) => body,
        Ok(Err(rejection)) => return rejection.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    metrics.request_bytes = Some(body.len());
    let (reply, result) = oneshot::channel();
    if let Err(error) = queue.try_send(Job {
        operation,
        body,
        log_day,
        client_ip,
        reply,
    }) {
        metrics.event = Some(match error {
            mpsc::error::TrySendError::Full(_) => Event::Overloaded,
            mpsc::error::TrySendError::Closed(_) => Event::Unavailable,
        });
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let Ok(reply) = result.await else {
        metrics.event = Some(Event::Unavailable);
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    metrics.observation = reply.observation;
    match reply.result {
        JobResult::Hub(Ok(body)) => ([(header::CONTENT_TYPE, CBOR)], body).into_response(),
        JobResult::Hub(Err(hub::Error::EnrollmentCapacity)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, CBOR)],
            vec![0x81, 1],
        )
            .into_response(),
        JobResult::Hub(Err(hub::Error::EnrollmentPaused)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, CBOR)],
            vec![0x81, 2],
        )
            .into_response(),
        JobResult::Hub(Err(hub::Error::Invalid)) => StatusCode::BAD_REQUEST.into_response(),
        JobResult::Hub(Err(hub::Error::Refused)) => StatusCode::FORBIDDEN.into_response(),
        JobResult::RendezvousRateLimited => {
            metrics.event = Some(Event::RendezvousRateLimited);
            StatusCode::TOO_MANY_REQUESTS.into_response()
        }
        JobResult::Hub(Err(hub::Error::Overloaded)) => {
            metrics.event = Some(Event::GrantRateLimited);
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        JobResult::Fenced => {
            metrics.event = Some(Event::Fenced);
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        JobResult::Hub(Err(hub::Error::Storage)) => {
            metrics.event = Some(Event::StorageUnavailable);
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        JobResult::Hub(Err(hub::Error::Entropy)) => {
            metrics.event = Some(Event::EntropyUnavailable);
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

#[cfg(test)]
mod tests;
