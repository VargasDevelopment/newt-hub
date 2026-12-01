//! The synthetic collection `dev-seed` installs. Every key here is a public
//! test value, and nothing here is in the `newt-hub` binary.

use std::fmt::Debug;

use newt_hub_protocol::{
    Encoder,
    crypto::{NetworkEntropy, PairingSecret, TryCryptoRng, TryRng, sha256},
    hub::{
        self, Entropy, Hash, Hub, Id, Operation,
        client::{self, Client, Failure, Outcome, Signer, Transport},
        storage::Storage,
    },
    roster::{Checkpoint, P256, VerifiedRoster, signed_successor},
};
use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};

pub const MAX_READERS: u8 = 2;
pub const ID_KEY: [u8; 32] = [1; 32];
pub const CONTENT_KEY: [u8; 32] = [2; 32];
// The seeding calls' own clock: each takes its challenge and spends it.
const NOW: u64 = 1;
const MAX_BODY: usize = 4096;
const MAX_WRAP: usize = 512;

/// Reader n of the collection; reader 1 is its authority.
pub struct Reader {
    pub device: Id,
    pub signing: [u8; 32],
    pub service: [u8; 32],
    pub wrap: [u8; 32],
    /// This reader's own grant: one grant holds one live challenge.
    pub grant: Id,
}

impl Reader {
    /// P-256 scalars 2n-1 and 2n, as the protocol fixtures number them.
    fn new(n: u8) -> Self {
        let mut wrap = [0; 32];
        wrap_source(n).draw(&mut wrap);
        Self {
            device: [n; 16],
            signing: scalar(2 * n - 1),
            service: scalar(2 * n),
            wrap,
            grant: [0; 16],
        }
    }

    fn descriptor(&self, role: u64) -> Result<Vec<u8>, String> {
        // The crate derives an X25519 public key only from a drawn secret.
        let source = wrap_source(self.device[0]);
        let wrap = PairingSecret::generate(&mut NetworkEntropy::from_ready_source(source))
            .map_err(text)?
            .public_key();
        cbor(|out| {
            out.array(5)?;
            out.bytes(&self.device)?;
            out.uint(role)?;
            out.bytes(&Key::new(&self.signing).public())?;
            out.bytes(&Key::new(&self.service).public())?;
            out.bytes(&wrap)
        })
    }
}

pub struct Seeded {
    pub head: Checkpoint,
    /// The chain the Hub serves, so a tool can give a device the roster it
    /// would have adopted: its genesis, then each signed successor.
    pub genesis: Vec<u8>,
    pub successors: Vec<Vec<u8>>,
    pub readers: Vec<Reader>,
}

/// Install the collection with reader 1 as its authority, then add each
/// further reader with the signed roster commit a pairing would publish.
pub fn seed<S: Storage, E: Entropy>(
    hub: &mut Hub<S, E>,
    origin: &str,
    readers: u8,
) -> Result<Seeded, String> {
    let mut authority = Reader::new(1);
    let descriptor = authority.descriptor(1)?;
    let genesis = cbor(|out| {
        out.array(4)?;
        for value in [1, 1, 1] {
            out.uint(value)?;
        }
        out.raw(&descriptor)
    })?;
    let collection = hub.install_collection(&genesis).map_err(text)?;
    let mut roster = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).map_err(text)?;
    authority.grant = hub
        .issue_grant(collection, authority.device)
        .map_err(text)?;
    let signing = Key::new(&authority.signing);
    // Reader numbers are small, so this is apart from every other draw.
    let mut entropy = NetworkEntropy::from_ready_source(wrap_source(u8::MAX));
    let mut all = vec![authority];
    let mut successors = Vec::new();
    for n in 2..=readers {
        let mut joiner = Reader::new(n);
        let (mut body, mut wrap) = (vec![0; MAX_BODY], vec![0; MAX_WRAP]);
        let add = roster
            .add_device(
                &joiner.descriptor(2)?,
                &mut entropy,
                &ID_KEY,
                &CONTENT_KEY,
                &mut body,
                &mut wrap,
            )
            .map_err(text)?;
        let mut signed = vec![0; MAX_BODY];
        let signed = signed_successor(
            add.body,
            &signing.sign_prehash(&sha256(add.body)),
            &mut signed,
        )
        .map_err(text)?;
        roster = roster.advance(signed).map_err(text)?;
        let request = client::roster_commit(signed, &[add.wrap]).map_err(text)?;
        let committed = reader_client(origin, collection, &all[0])?
            .mutate(&mut Direct(hub), Operation::RosterCommit, &request)
            .map_err(text)?;
        if committed != Outcome::Committed(roster.checkpoint().head) {
            return Err(format!("the roster commit gave {committed:?}"));
        }
        successors.push(signed.to_vec());
        joiner.grant = hub.issue_grant(collection, joiner.device).map_err(text)?;
        all.push(joiner);
    }
    Ok(Seeded {
        head: roster.checkpoint(),
        genesis,
        successors,
        readers: all,
    })
}

/// A client with this reader's own grant and service key.
pub fn reader_client(
    origin: &str,
    collection: Hash,
    reader: &Reader,
) -> Result<Client<Key>, String> {
    // In-process calls dial no endpoint, so the pin only has to name the origin.
    let trust = cbor(|out| {
        out.array(3)?;
        out.uint(27)?;
        out.text(origin)?;
        out.bytes(&[0; 32])
    })?;
    Client::new(
        origin,
        &trust,
        reader.grant,
        collection,
        Key::new(&reader.service),
    )
    .map_err(text)
}

/// Each draw is a hash of a counter, so a seed repeats byte for byte.
pub struct Counter(pub u64);

impl Counter {
    fn draw(&mut self, output: &mut [u8]) {
        for part in output.chunks_mut(32) {
            self.0 += 1;
            part.copy_from_slice(&sha256(&self.0.to_be_bytes())[..part.len()]);
        }
    }
}

impl Entropy for Counter {
    fn fill(&mut self, output: &mut [u8]) -> hub::Result<()> {
        self.draw(output);
        Ok(())
    }
}

impl TryRng for Counter {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        self.draw(&mut bytes);
        Ok(u32::from_be_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.draw(&mut bytes);
        Ok(u64::from_be_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), Self::Error> {
        self.draw(output);
        Ok(())
    }
}

impl TryCryptoRng for Counter {}

/// Where reader n's wrap secret is drawn from.
fn wrap_source(n: u8) -> Counter {
    Counter(u64::from(n) << 32)
}

/// Serves the seeding calls in process.
struct Direct<'a, S, E>(&'a mut Hub<S, E>);

impl<S: Storage, E: Entropy> Transport for Direct<'_, S, E> {
    fn post(&mut self, operation: Operation, body: &[u8]) -> Result<Vec<u8>, Failure> {
        self.0
            .handle(operation, body, NOW)
            .map_err(|_| Failure::Refused)
    }

    fn pause(&mut self, _seconds: u64) {}
}

pub struct Key(SigningKey);

impl Key {
    fn new(scalar: &[u8; 32]) -> Self {
        Self(SigningKey::from_slice(scalar).expect("a small nonzero scalar"))
    }

    fn public(&self) -> [u8; 65] {
        let point = self.0.verifying_key().to_sec1_point(false);
        point.as_bytes().try_into().expect("an uncompressed point")
    }
}

impl Signer for Key {
    fn sign_prehash(&self, digest: &Hash) -> [u8; 64] {
        let signature: Signature = self.0.sign_prehash(digest).expect("a 32-byte digest");
        signature.normalize_s().to_bytes().into()
    }
}

fn scalar(value: u8) -> [u8; 32] {
    let mut scalar = [0; 32];
    scalar[31] = value;
    scalar
}

fn cbor(
    write: impl FnOnce(&mut Encoder<'_>) -> Result<(), newt_hub_protocol::Error>,
) -> Result<Vec<u8>, String> {
    let mut bytes = vec![0; MAX_BODY];
    let mut out = Encoder::new(&mut bytes);
    write(&mut out).map_err(text)?;
    Ok(out.finish().to_vec())
}

fn text(error: impl Debug) -> String {
    format!("{error:?}")
}
