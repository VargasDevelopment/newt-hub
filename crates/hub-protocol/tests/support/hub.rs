//! The simulated Hub, device keys and clock shared by the Hub, pairing and
//! record tests.
#![allow(dead_code)]

use std::{
    cell::RefCell,
    collections::VecDeque,
    fs,
    path::PathBuf,
    rc::Rc,
    sync::atomic::{AtomicUsize, Ordering},
};

use newt_hub_protocol::{
    Encoder,
    crypto::{NetworkEntropy, TryCryptoRng, TryRng, sha256},
    hub::{
        self, Entropy, Error, Hash, Hub, Id, Operation,
        client::{self, Client, Failure, Signer, Transport},
        storage::{Collection, MemoryStorage, Storage, Transaction},
    },
    roster::{Checkpoint, P256, VerifiedRoster},
    verify::p256_point,
    wire::{Codec, V1Bounds},
};
use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};

pub const ORIGIN: &str = "https://example.com";
pub const A: Id = [1; 16];
pub const B: Id = [2; 16];
pub const X: Id = [6; 16];
// RFC 9180 Appendix A.1.1 recipient, B's synthetic wrap secret.
pub const B_WRAP: &str = "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8";

pub fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

pub fn fixture(name: &str) -> Vec<u8> {
    hex(include_str!("../fixtures/roster.txt")
        .lines()
        .find_map(|line| line.split_once(' ').filter(|(label, _)| *label == name))
        .unwrap()
        .1)
}

pub fn vector(form: &str, index: usize) -> Vec<u8> {
    hex(include_str!("../fixtures/wire.txt")
        .lines()
        .filter_map(|line| line.split_once(' ').filter(|(name, _)| *name == form))
        .nth(index)
        .unwrap()
        .1
        .split_once(' ')
        .unwrap()
        .0)
}

pub fn codec() -> Codec<'static> {
    Codec::new(&V1Bounds, p256_point)
}

pub fn ca() -> Vec<u8> {
    vector("CaTrust", 0)
}

pub fn pin(origin: &str) -> Vec<u8> {
    cbor(|out| {
        out.array(3)?;
        out.uint(27)?;
        out.text(origin)?;
        out.bytes(&[9; 32])
    })
}

pub fn cbor(
    write: impl FnOnce(&mut Encoder<'_>) -> Result<(), newt_hub_protocol::Error>,
) -> Vec<u8> {
    let mut bytes = vec![0; 64 * 1024];
    let mut out = Encoder::new(&mut bytes);
    write(&mut out).unwrap();
    let len = out.finish().len();
    bytes.truncate(len);
    bytes
}

/// A fixture device key. Fixture scalars are small integers.
pub struct Key(pub SigningKey);

impl Key {
    pub fn new(scalar: u8) -> Self {
        let mut bytes = [0; 32];
        bytes[31] = scalar;
        Self(SigningKey::from_slice(&bytes).unwrap())
    }

    pub fn public(&self) -> [u8; 65] {
        self.0
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .try_into()
            .unwrap()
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

/// Scripted draws first, then distinct counter-derived bytes.
#[derive(Default)]
pub struct Draws {
    pub script: VecDeque<Vec<u8>>,
    pub count: u64,
}

impl Entropy for Draws {
    fn fill(&mut self, output: &mut [u8]) -> hub::Result<()> {
        if let Some(bytes) = self.script.pop_front() {
            output.copy_from_slice(&bytes);
        } else {
            self.count += 1;
            output.copy_from_slice(&sha256(&self.count.to_be_bytes())[..output.len()]);
        }
        Ok(())
    }
}

/// Lets a test reach the Hub's store to stage state the routes cannot make
/// yet, such as a rotation or a fence.
#[derive(Clone, Default)]
pub struct Shared(pub Rc<RefCell<MemoryStorage>>);

impl Storage for Shared {
    type Tx<'a> = MemoryStorage;

    fn transaction<T>(
        &mut self,
        operation: impl FnOnce(&mut MemoryStorage) -> hub::Result<T>,
    ) -> hub::Result<T> {
        self.0.borrow_mut().transaction(operation)
    }
}

/// Direct-call transport with a simulated clock and injected faults.
pub struct Net {
    pub hub: Hub<Shared, Draws>,
    pub store: Shared,
    pub now: u64,
    pub pauses: Vec<u64>,
    pub challenges: Vec<Hash>,
    pub requests: Vec<Vec<u8>>,
    pub replies: Vec<Vec<u8>>,
    // Drop this many requests before they reach the Hub.
    pub fail_before: usize,
    // Drop this many replies after the Hub served the request.
    pub lose_replies: usize,
    // Answer with these bytes instead of the Hub's reply.
    pub forged: Option<Vec<u8>>,
}

impl Net {
    pub fn new(origin: &str) -> Self {
        Self::scripted(origin, Vec::new())
    }

    pub fn scripted(origin: &str, script: Vec<Vec<u8>>) -> Self {
        let store = Shared::default();
        let draws = Draws {
            script: script.into(),
            count: 0,
        };
        Self {
            hub: Hub::new(origin, store.clone(), draws).unwrap(),
            store,
            now: 1_000_000,
            pauses: Vec::new(),
            challenges: Vec::new(),
            requests: Vec::new(),
            replies: Vec::new(),
            fail_before: 0,
            lose_replies: 0,
            forged: None,
        }
    }

    pub fn store<T>(&self, operation: impl FnOnce(&mut MemoryStorage) -> hub::Result<T>) -> T {
        self.store.clone().transaction(operation).unwrap()
    }

    /// Stage a collection's stored chain directly.
    pub fn preload(&self, genesis: &[u8], successors: Vec<Vec<u8>>, fenced: bool) -> Hash {
        let collection = sha256(genesis);
        let value = Collection {
            genesis: genesis.into(),
            successors,
            fenced,
        };
        self.store(|tx| tx.save_collection(collection, value));
        collection
    }

    pub fn device(&mut self, collection: Hash, device: Id, scalar: u8) -> Client<Key> {
        let grant = self.hub.issue_grant(collection, device).unwrap();
        Client::new(ORIGIN, &ca(), grant, collection, Key::new(scalar)).unwrap()
    }

    pub fn challenge(&mut self, grant: &Id) -> Hash {
        let reply = self
            .hub
            .handle(
                Operation::Challenge,
                &[&[0x81, 0x50][..], grant].concat(),
                self.now,
            )
            .unwrap();
        reply[3..].try_into().unwrap()
    }
}

impl Transport for Net {
    fn post(&mut self, operation: Operation, body: &[u8]) -> Result<Vec<u8>, Failure> {
        let challenge = operation == Operation::Challenge;
        if !challenge {
            // Grant (17 B), challenge (34 B) and signature (66 B) wrap the request.
            self.requests
                .push(body[1 + 17 + 34..body.len() - 66].to_vec());
            if self.fail_before > 0 {
                self.fail_before -= 1;
                return Err(Failure::Retryable);
            }
        }
        let reply = self
            .hub
            .handle(operation, body, self.now)
            .map_err(|error| match error {
                Error::Refused => Failure::Refused,
                Error::Invalid => Failure::Invalid,
                Error::Entropy | Error::Storage => Failure::Retryable,
            })?;
        if challenge {
            self.challenges.push(reply[3..].try_into().unwrap());
            return Ok(reply);
        }
        self.replies.push(reply.clone());
        if self.lose_replies > 0 {
            self.lose_replies -= 1;
            return Err(Failure::Retryable);
        }
        Ok(self.forged.clone().unwrap_or(reply))
    }

    fn pause(&mut self, seconds: u64) {
        self.pauses.push(seconds);
        self.now += seconds;
    }
}

pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "newt-hub-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

pub fn named(names: &[&str]) -> Vec<Vec<u8>> {
    names.iter().map(|name| fixture(name)).collect()
}

/// A roster/commit request for a named successor with the wraps it issues.
pub fn commit_request(name: &str) -> Vec<u8> {
    let wraps: &[&str] = match name {
        "first-add" => &["first-wrap"],
        "transfer" => &["transfer-wrap-a", "transfer-wrap-z"],
        _ => &[],
    };
    client::roster_commit(&fixture(name), &named(wraps)).unwrap()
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

/// Distinct counter-derived bytes for each draw, so every key, challenge and
/// nonce in a simulated ceremony differs.
pub struct Counter(pub u64);

impl TryRng for Counter {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("wrappers use byte draws")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("wrappers use byte draws")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(32) {
            self.0 += 1;
            let block = sha256(&self.0.to_be_bytes());
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for Counter {}

pub fn fresh(seed: u64) -> NetworkEntropy<Counter> {
    NetworkEntropy::from_ready_source(Counter(seed << 32))
}
