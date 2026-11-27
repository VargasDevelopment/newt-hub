use std::{
    fmt, io,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path as Suffix, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use newt_hub_protocol::hub::{self, Hub, MAX_BODY, Operation};
use tokio::{
    net::TcpListener,
    runtime::Runtime,
    sync::{Semaphore, mpsc, oneshot},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::ring,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

use crate::{Config, SystemEntropy, sqlite::SqliteStorage};

const CBOR: HeaderValue = HeaderValue::from_static("application/cbor");
const MAX_CONNECTIONS: usize = 64;
// Requests waiting for the single SQLite worker; more get 503 at once.
const MAX_QUEUED: usize = 32;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub enum StartError {
    Origin,
    Database(rusqlite::Error),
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

struct Job {
    operation: Operation,
    body: Bytes,
    reply: oneshot::Sender<hub::Result<Vec<u8>>>,
}

/// A running Hub: an HTTPS accept loop on its own runtime and one thread that
/// owns the SQLite connection and runs each request's transaction in turn.
pub struct Instance {
    address: SocketAddr,
    runtime: Option<Runtime>,
    accept: Option<tokio::task::JoinHandle<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Instance {
    pub fn start(config: &Config) -> Result<Self, StartError> {
        let acceptor = TlsAcceptor::from(Arc::new(tls(config)?));
        let storage = SqliteStorage::open(&config.database).map_err(StartError::Database)?;
        let hub =
            Hub::new(&config.origin, storage, SystemEntropy).map_err(|_| StartError::Origin)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(StartError::Io)?;
        let listener = runtime
            .block_on(TcpListener::bind(config.bind))
            .map_err(StartError::Io)?;
        let address = listener.local_addr().map_err(StartError::Io)?;
        let (queue, worker) = worker(hub).map_err(StartError::Io)?;
        let app = Router::new()
            .route("/v1/{*suffix}", post(route))
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .with_state(queue);
        let accept = runtime.spawn(accept(listener, acceptor, app));
        Ok(Self {
            address,
            runtime: Some(runtime),
            accept: Some(accept),
            worker: Some(worker),
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Serve until the process stops. Returns only if the accept loop panicked.
    pub fn wait(mut self) {
        if let (Some(runtime), Some(accept)) = (&self.runtime, self.accept.take()) {
            let _ = runtime.block_on(accept);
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

fn tls(config: &Config) -> Result<ServerConfig, StartError> {
    let failed = |path: &Path, error: &dyn fmt::Display| {
        StartError::Tls(format!("{}: {error}", path.display()))
    };
    let chain = CertificateDer::pem_file_iter(&config.certificate)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|error| failed(&config.certificate, &error))?;
    let key = PrivateKeyDer::from_pem_file(&config.private_key)
        .map_err(|error| failed(&config.private_key, &error))?;
    let mut server = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .and_then(|builder| builder.with_no_client_auth().with_single_cert(chain, key))
        .map_err(|error| failed(&config.certificate, &error))?;
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(server)
}

fn worker(
    mut hub: Hub<SqliteStorage, SystemEntropy>,
) -> io::Result<(mpsc::Sender<Job>, thread::JoinHandle<()>)> {
    let (queue, mut jobs) = mpsc::channel::<Job>(MAX_QUEUED);
    let worker = thread::Builder::new()
        .name("newt-hub-sqlite".into())
        .spawn(move || {
            while let Some(job) = jobs.blocking_recv() {
                let result = match SystemTime::now().duration_since(UNIX_EPOCH) {
                    Ok(now) => hub.handle(job.operation, &job.body, now.as_secs()),
                    Err(_) => Err(hub::Error::Storage),
                };
                let _ = job.reply.send(result);
            }
        })?;
    Ok((queue, worker))
}

async fn accept(listener: TcpListener, acceptor: TlsAcceptor, app: Router) {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            // Running out of descriptors is transient; keep serving.
            Err(_) => {
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        // At the connection bound, close new connections at once.
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let acceptor = acceptor.clone();
        let service = TowerToHyperService::new(app.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(CONNECTION_TIMEOUT, async {
                let tls = acceptor.accept(stream).await?;
                http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT)
                    .serve_connection(TokioIo::new(tls), service)
                    .await
                    .map_err(io::Error::other)
            })
            .await;
        });
    }
}

/// Map each core outcome to one status code. Refused stays 403 for every
/// unknown, forbidden, expired or replayed request.
async fn route(
    State(queue): State<mpsc::Sender<Job>>,
    Suffix(suffix): Suffix<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(operation) = Operation::from_suffix(&suffix) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if headers.get(header::CONTENT_TYPE) != Some(&CBOR) {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let (reply, result) = oneshot::channel();
    let job = Job {
        operation,
        body,
        reply,
    };
    if queue.try_send(job).is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    match result.await {
        Ok(Ok(body)) => ([(header::CONTENT_TYPE, CBOR)], body).into_response(),
        Ok(Err(hub::Error::Invalid)) => StatusCode::BAD_REQUEST.into_response(),
        Ok(Err(hub::Error::Refused)) => StatusCode::FORBIDDEN.into_response(),
        Ok(Err(hub::Error::Entropy | hub::Error::Storage)) | Err(_) => {
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
