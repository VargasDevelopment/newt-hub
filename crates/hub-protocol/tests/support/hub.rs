//! The simulated Hub, device keys and clock shared by the Hub, pairing and
//! record tests.
#![allow(dead_code)]

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    fs,
    path::PathBuf,
    rc::Rc,
    sync::atomic::{AtomicUsize, Ordering},
};

use newt_hub_protocol::{
    Encoder,
    crypto::{NetworkEntropy, TryCryptoRng, TryRng, seal_wrap, sha256},
    hub::{
        self, Entropy, Error, Hash, Hub, Id, Operation,
        client::{self, Client, Failure, Signer, Transport},
        storage::{Collection, MemoryStorage, Storage, Transaction},
    },
    roster::{Checkpoint, P256, VerifiedRoster},
    verify::p256_point,
    wire::{Codec, Form, V1Bounds},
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
pub struct Shared(pub Rc<RefCell<MemoryStorage>>, Rc<Cell<bool>>);

impl Shared {
    pub fn fail_next_commit(&self) {
        self.1.set(true);
    }
}

impl Storage for Shared {
    type Tx<'a> = MemoryStorage;

    fn transaction<T>(
        &mut self,
        operation: impl FnOnce(&mut MemoryStorage) -> hub::Result<T>,
    ) -> hub::Result<T> {
        self.0.borrow_mut().transaction(|tx| {
            let result = operation(tx)?;
            if self.1.replace(false) {
                return Err(Error::Storage);
            }
            Ok(result)
        })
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
    // Serve this many replies honestly before forging.
    pub forge_after: usize,
    // When set, the faults above apply only to this operation.
    pub faulty: Option<Operation>,
    // Each replaces the Hub's store right after the next request of its
    // operation is served, in order: a change landing between two of a
    // reader's requests.
    pub hooks: VecDeque<(Operation, MemoryStorage)>,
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
            forge_after: 0,
            faulty: None,
            hooks: VecDeque::new(),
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
        let targeted = self.faulty.is_none_or(|faulty| faulty == operation);
        if !challenge {
            // Grant (17 B), challenge (34 B) and signature (66 B) wrap the request.
            self.requests
                .push(body[1 + 17 + 34..body.len() - 66].to_vec());
            if targeted && self.fail_before > 0 {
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
                Error::Entropy
                | Error::Storage
                | Error::Overloaded
                | Error::EnrollmentCapacity
                | Error::EnrollmentPaused => Failure::Retryable,
            })?;
        if challenge {
            self.challenges.push(reply[3..].try_into().unwrap());
            return Ok(reply);
        }
        if self
            .hooks
            .front()
            .is_some_and(|(after, _)| *after == operation)
            && let Some((_, next)) = self.hooks.pop_front()
        {
            *self.store.0.borrow_mut() = next;
        }
        self.replies.push(reply.clone());
        if targeted && self.lose_replies > 0 {
            self.lose_replies -= 1;
            return Err(Failure::Retryable);
        }
        if targeted && self.forge_after > 0 {
            self.forge_after -= 1;
            return Ok(reply);
        }
        Ok(self.forged.clone().filter(|_| targeted).unwrap_or(reply))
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

/// Test-only roster evidence: the core of a `kind` successor of `parent`
/// over canonical device and recovery descriptors.
pub fn core(parent: &Checkpoint, kind: u64, devices: &[&[u8]], recovery: Option<&[u8]>) -> Vec<u8> {
    let rotates = newt_hub_protocol::roster::is_rotation_kind(kind);
    cbor(|out| {
        out.array(10)?;
        for value in [2, 1, 1] {
            out.uint(value)?;
        }
        out.bytes(&parent.collection)?;
        out.bytes(&parent.head)?;
        out.uint(kind)?;
        out.uint(parent.version + 1)?;
        out.uint(parent.epoch + u64::from(rotates))?;
        out.array(devices.len())?;
        devices.iter().try_for_each(|device| out.raw(device))?;
        match recovery {
            Some(recovery) => out.raw(recovery),
            None => out.null(),
        }
    })
}

/// Sign [core, commitments, manifest] as a successor.
pub fn sign(
    core: &[u8],
    commitments: &[(Id, u64, Hash)],
    manifest: Option<&[u8]>,
    signer: &Key,
) -> Vec<u8> {
    let body = cbor(|out| {
        out.array(4)?;
        out.uint(3)?;
        out.raw(core)?;
        out.array(commitments.len())?;
        for (id, version, digest) in commitments {
            out.array(3)?;
            out.bytes(id)?;
            out.uint(*version)?;
            out.bytes(digest)?;
        }
        match manifest {
            Some(manifest) => out.raw(manifest),
            None => out.null(),
        }
    });
    let signature = signer.sign_prehash(&sha256(&body));
    cbor(|out| {
        out.array(3)?;
        out.uint(4)?;
        out.raw(&body)?;
        out.bytes(&signature)
    })
}

/// The wrap of (id key, content key) that the state built from `core`
/// issues to member `id` with `role` and wrap key `member`, sealed to
/// `seal_to`. A different `seal_to` gives a wrap only that key opens.
pub fn issue_wrap(
    core: &[u8],
    id: &Id,
    role: u64,
    member: &[u8; 32],
    seal_to: &[u8; 32],
    keys: (&[u8; 32], &[u8; 32]),
) -> Vec<u8> {
    let fields = codec().decode(Form::Core, core).unwrap();
    let header = cbor(|out| {
        out.array(9)?;
        out.uint(5)?;
        out.bytes(&sha256(core))?;
        out.uint(fields.field(5)?.uint()?)?;
        out.uint(fields.field(6)?.uint()?)?;
        out.bytes(fields.field(2)?.bytes()?)?;
        out.uint(1)?;
        out.bytes(id)?;
        out.uint(role)?;
        out.bytes(member)
    });
    // Wrap info is the header under its own tag, the second byte.
    let mut info = header.clone();
    info[1] = Form::WrapInfo as u8;
    let mut payload = cbor(|out| {
        out.array(3)?;
        out.uint(8)?;
        out.bytes(keys.0)?;
        out.bytes(keys.1)
    });
    let sealed = seal_wrap(&mut fresh(77), seal_to, &info, &header, &mut payload).unwrap();
    payload.extend_from_slice(&sealed.tag);
    cbor(|out| {
        out.array(4)?;
        out.uint(7)?;
        out.raw(&header)?;
        out.bytes(&sealed.encapsulation)?;
        out.bytes(&payload)
    })
}

pub fn descriptor(id: Id, signing: &Key, service: &Key, wrap: &str) -> Vec<u8> {
    member(id, 2, signing, service, wrap)
}

pub fn member(id: Id, role: u64, signing: &Key, service: &Key, wrap: &str) -> Vec<u8> {
    cbor(|out| {
        out.array(5)?;
        out.bytes(&id)?;
        out.uint(role)?;
        out.bytes(&signing.public())?;
        out.bytes(&service.public())?;
        out.bytes(&hex(wrap))
    })
}

pub fn redeem(
    net: &mut Net,
    first: bool,
    token: &Hash,
    grant: Id,
    payload: &[u8],
) -> newt_hub_protocol::hub::Result<Vec<u8>> {
    let mut request = [0; 512];
    let bytes =
        newt_hub_protocol::client::setup_request(token, &grant, payload, &mut request).unwrap();
    let op = if first {
        Operation::SetupFirst
    } else {
        Operation::SetupJoin
    };
    net.hub.handle(op, bytes, net.now)
}
