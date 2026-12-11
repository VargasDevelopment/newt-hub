#![allow(dead_code)]

use std::{
    fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
};

use axum::body::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use newt_hub_protocol::{
    Encoder,
    crypto::{NetworkEntropy, TryCryptoRng, TryRng, sha256},
    hub::{
        Hash, Hub, Operation,
        client::{self, Binding, Failure, Position, Signer, Transport},
    },
    roster::{Checkpoint, P256, VerifiedRoster},
};
use newt_hub_server::{SystemEntropy, sqlite::SqliteStorage};
use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use tokio::{net::TcpStream, runtime::Runtime};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, DEFAULT_VERSIONS, NamedGroup, ProtocolVersion, RootCertStore,
        SupportedProtocolVersion,
        crypto::{CryptoProvider, aws_lc_rs},
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};

pub mod cutover;
pub mod pg;
pub mod script;

pub fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// A synthetic roster object from the protocol crate's generated fixtures.
pub fn fixture(name: &str) -> Vec<u8> {
    hex(
        include_str!("../../../hub-protocol/tests/fixtures/roster.txt")
            .lines()
            .find_map(|line| line.split_once(' ').filter(|(label, _)| *label == name))
            .unwrap()
            .1,
    )
}

/// The first independent wire vector of a form.
pub fn vector(form: &str) -> Vec<u8> {
    hex(
        include_str!("../../../hub-protocol/tests/fixtures/wire.txt")
            .lines()
            .find_map(|line| line.split_once(' ').filter(|(name, _)| *name == form))
            .and_then(|(_, rest)| rest.split_once(' '))
            .unwrap()
            .0,
    )
}

/// The verified checkpoint after the named successors.
pub fn state(genesis: &[u8], successors: &[&str]) -> Checkpoint {
    successors
        .iter()
        .fold(
            VerifiedRoster::genesis(P256::HOST, &sha256(genesis), genesis).unwrap(),
            |state, name| state.advance(&fixture(name)).unwrap(),
        )
        .checkpoint()
}

/// A fixture device key. Fixture scalars are small integers.
pub struct Key(SigningKey);

impl Key {
    pub fn new(scalar: u8) -> Self {
        let mut bytes = [0; 32];
        bytes[31] = scalar;
        Self(SigningKey::from_slice(&bytes).unwrap())
    }
}

impl Signer for Key {
    fn sign_prehash(&self, digest: &Hash) -> [u8; 64] {
        let signature: Signature = self.0.sign_prehash(digest).unwrap();
        signature
            .normalize_s()
            .to_bytes()
            .as_slice()
            .try_into()
            .unwrap()
    }
}

/// Fixed nonce bytes, so sealing is repeatable.
struct Fixed(u8);

impl TryRng for Fixed {
    type Error = io::Error;

    fn try_next_u32(&mut self) -> Result<u32, io::Error> {
        unreachable!("sealing draws bytes")
    }

    fn try_next_u64(&mut self) -> Result<u64, io::Error> {
        unreachable!("sealing draws bytes")
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), io::Error> {
        output.fill(self.0);
        Ok(())
    }
}

impl TryCryptoRng for Fixed {}

pub fn entropy(seed: u8) -> NetworkEntropy<impl TryCryptoRng> {
    NetworkEntropy::from_ready_source(Fixed(seed))
}

/// A first-revision envelope around the vector locator. Each nonce byte
/// gives different envelope bytes for the same position.
pub fn seal(writer: Checkpoint, book: [u8; 16], nonce: u8) -> Vec<u8> {
    client::seal_position(
        &mut entropy(nonce),
        &[2; 32],
        &Position {
            book,
            revision: 1,
            predecessor: None,
            binding: Binding::Writer(writer),
            locator: &vector("Locator"),
        },
    )
    .unwrap()
}

/// A CA trust descriptor naming `host`.
pub fn ca_trust(host: &str) -> Vec<u8> {
    let mut bytes = vec![0; 300];
    let mut out = Encoder::new(&mut bytes);
    out.array(2).unwrap();
    out.uint(26).unwrap();
    out.text(host).unwrap();
    let len = out.finish().len();
    bytes.truncate(len);
    bytes
}

/// A distinct synthetic genesis document keyed by `id`.
pub fn enrollment_genesis(id: u8) -> Vec<u8> {
    let mut bytes = fixture("genesis");
    assert_eq!(&bytes[6..22], &[1; 16]);
    bytes[6..22].fill(id);
    bytes
}

/// A signed `SetupPublicFirst` request bound to `origin`.
pub fn public_setup_request(origin: &str, grant: u8, genesis: &[u8], key: u8) -> Vec<u8> {
    let mut payload = [0; 512];
    let payload =
        newt_hub_protocol::client::public_setup_payload(&[grant; 16], genesis, &mut payload)
            .unwrap();
    let mut proof = [0; 512];
    let collection = sha256(genesis);
    let service = newt_hub_protocol::client::Service {
        origin,
        grant: &[grant; 16],
        collection: &collection,
    };
    let proof = newt_hub_protocol::client::service_proof(
        &service,
        Operation::SetupPublicFirst,
        &[0; 32],
        &sha256(payload),
        &mut proof,
    )
    .unwrap();
    let signature = Key::new(key).sign_prehash(&sha256(proof));
    newt_hub_protocol::client::public_setup_request(payload, &signature, &mut [0; 1024])
        .unwrap()
        .to_vec()
}

pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Self {
        Self::under(&std::env::temp_dir())
    }

    pub fn under(directory: &Path) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = directory.join(format!(
            "newt-hub-server-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A fresh synthetic CA in `dir` with one server certificate per host.
pub fn certificates(dir: &Path, hosts: &[&str]) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/dev-tls.sh");
    let status = Command::new("sh")
        .arg(script)
        .arg(dir)
        .args(hosts)
        .status()
        .unwrap();
    assert!(status.success(), "tools/dev-tls.sh needs the openssl CLI");
}

/// Local provisioning through a second connection to the Hub's database.
pub fn provision<T>(
    database: &Path,
    origin: &str,
    run: impl FnOnce(&mut Hub<SqliteStorage, SystemEntropy>) -> T,
) -> T {
    let storage = SqliteStorage::open(database, origin).unwrap();
    run(&mut Hub::new(origin, storage, SystemEntropy).unwrap())
}

/// The device side of HTTPS: a fresh TLS connection per request, or one for
/// all of them, that trusts only `ca` and checks the certificate names
/// `host`. Status codes map back to the client's failure kinds; a rejected
/// certificate fails closed.
pub struct Https {
    runtime: Runtime,
    address: SocketAddr,
    host: ServerName<'static>,
    connector: TlsConnector,
    pub pauses: Vec<u64>,
    pub sent: Vec<Vec<u8>>,
    /// One connection for every request, until one fails.
    pub keep: bool,
    pub opened: u32,
    pub negotiated: Option<(ProtocolVersion, NamedGroup)>,
    kept: Option<http1::SendRequest<Full<Bytes>>>,
    /// Holds each proof-bound request until every racer is ready.
    pub gate: Option<Arc<Barrier>>,
}

impl Https {
    pub fn new(address: SocketAddr, host: &str, ca: &Path) -> Self {
        Self::with_tls(
            address,
            host,
            ca,
            aws_lc_rs::default_provider(),
            DEFAULT_VERSIONS,
        )
    }

    pub fn with_tls(
        address: SocketAddr,
        host: &str,
        ca: &Path,
        provider: CryptoProvider,
        versions: &[&'static SupportedProtocolVersion],
    ) -> Self {
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_file_iter(ca).unwrap() {
            roots.add(certificate.unwrap()).unwrap();
        }
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
            address,
            host: ServerName::try_from(host.to_owned()).unwrap(),
            connector: TlsConnector::from(Arc::new(config)),
            pauses: Vec::new(),
            sent: Vec::new(),
            keep: false,
            opened: 0,
            negotiated: None,
            kept: None,
            gate: None,
        }
    }

    /// POST with one Content-Type header per entry.
    pub fn send(
        &mut self,
        suffix: &str,
        content_types: &[&str],
        body: Vec<u8>,
    ) -> io::Result<(StatusCode, Vec<u8>)> {
        self.send_with_headers(suffix, content_types, &[], body)
    }

    pub fn send_with_headers(
        &mut self,
        suffix: &str,
        content_types: &[&str],
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> io::Result<(StatusCode, Vec<u8>)> {
        let request = headers.iter().fold(
            Request::post(format!("/v1/{suffix}"))
                .header(header::HOST, self.host.to_str().as_ref()),
            |request, (name, value)| request.header(*name, *value),
        );
        let request = content_types
            .iter()
            .fold(request, |request, value| {
                request.header(header::CONTENT_TYPE, *value)
            })
            .body(Full::new(Bytes::from(body)))
            .map_err(io::Error::other)?;
        self.runtime.block_on(async {
            let mut sender = match self.kept.take() {
                Some(sender) => sender,
                None => {
                    let tcp = TcpStream::connect(self.address).await?;
                    let tls = self.connector.connect(self.host.clone(), tcp).await?;
                    let (_, connection_info) = tls.get_ref();
                    self.negotiated = connection_info.protocol_version().zip(
                        connection_info
                            .negotiated_key_exchange_group()
                            .map(|group| group.name()),
                    );
                    let (sender, connection) = http1::handshake(TokioIo::new(tls))
                        .await
                        .map_err(io::Error::other)?;
                    tokio::spawn(connection);
                    self.opened += 1;
                    sender
                }
            };
            sender.ready().await.map_err(io::Error::other)?;
            let response = sender
                .send_request(request)
                .await
                .map_err(io::Error::other)?;
            let status = response.status();
            let body = response
                .into_body()
                .collect()
                .await
                .map_err(io::Error::other)?;
            if self.keep {
                self.kept = Some(sender);
            }
            Ok((status, body.to_bytes().to_vec()))
        })
    }
}

impl Transport for Https {
    fn post(&mut self, operation: Operation, body: &[u8]) -> Result<Vec<u8>, Failure> {
        if operation != Operation::Challenge {
            self.sent.push(body.to_vec());
            if let Some(gate) = &self.gate {
                gate.wait();
            }
        }
        match self.send(operation.suffix(), &["application/cbor"], body.to_vec()) {
            Ok((StatusCode::OK, reply)) => Ok(reply),
            Ok((StatusCode::FORBIDDEN, _)) => Err(Failure::Refused),
            Ok((status, _)) if status.is_server_error() => Err(Failure::Retryable),
            Ok(_) => Err(Failure::Invalid),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => Err(Failure::Invalid),
            Err(_) => Err(Failure::Retryable),
        }
    }

    fn pause(&mut self, seconds: u64) {
        self.pauses.push(seconds);
    }
}

/// Takes a real challenge but keeps the signed request unsent, so a test can
/// send the same proof more than once.
pub struct Unsent<'a>(pub &'a mut Https, pub Option<Vec<u8>>);

impl Transport for Unsent<'_> {
    fn post(&mut self, operation: Operation, body: &[u8]) -> Result<Vec<u8>, Failure> {
        if operation == Operation::Challenge {
            return self.0.post(operation, body);
        }
        self.1 = Some(body.to_vec());
        Err(Failure::Refused)
    }

    fn pause(&mut self, _: u64) {}
}
