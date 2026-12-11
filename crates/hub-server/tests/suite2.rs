//! End-to-end HTTPS + PostgreSQL integration tests for Suite 2 (`X-Wing 0x647a` +
//! `AES-256-GCM`), paginated `RosterRead`, large Suite 2 8-device+recovery
//! cutover removal, atomic `kind = 8` Suite 1 -> Suite 2 upgrade rotation, and
//! server-side `min_suite` downgrade refusals.

mod support;

use std::{num::NonZeroU32, time::Duration};

use hyper::header::HeaderName;
use newt_hub_protocol::{
    Encoder,
    backup::Backup,
    client::{
        self as wire_client, Service, cutover,
        pairing::{self as wire_pairing, MAX_MESSAGE as MAX_RELAY_MESSAGE},
        roster as wire_roster,
    },
    crypto::{NetworkEntropy, TryCryptoRng, TryRng, sha256, wrap_public, xwing},
    device::pairing::{
        Endpoint, EnrollmentWrap, Evidence, Peer, Possession, PossessionKey, Role, ShareSecret,
        enrollment_matches_agile, join_start_agile, write_attestation, write_start_agile,
    },
    hub::{
        Hash, Id, MAX_RECORDS, Operation,
        client::{
            self as host_client, Binding, Client, Error as ClientError, Outcome, Position, Signer,
        },
    },
    roster::{
        Checkpoint, MAX_ROTATION_WRAP_V2, P256, UpgradePlan, VerifiedRoster, encode_device,
        encode_genesis, encode_recovery, signed_successor,
    },
    verify::p256_point,
    wire::{Codec, Form, MAX_WRAP_V1, MAX_WRAP_V2, Suite, SupportedSuites, V1Bounds},
};
use newt_hub_server::{Config, Deadlines, Instance};
use p256::{
    SecretKey,
    ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner},
    elliptic_curve::sec1::ToSec1Point,
};
use support::{Https, Scratch, ca_trust, certificates, pg::Database};

/// Maximum firmware `hub_loan::REPLY` buffer size (`24 KiB`).
const FIRMWARE_REPLY_LIMIT: usize = 24_576;

struct StreamRng(u64);

impl TryRng for StreamRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(32) {
            self.0 = self.0.wrapping_add(1);
            let digest = sha256(&self.0.to_le_bytes());
            chunk.copy_from_slice(&digest[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for StreamRng {}

fn entropy(seed: u64) -> NetworkEntropy<StreamRng> {
    NetworkEntropy::from_ready_source(StreamRng(seed))
}

#[derive(Clone)]
struct DeviceKeys {
    id: Id,
    signing_secret: [u8; 32],
    signing_pub: [u8; 65],
    service_secret: [u8; 32],
    service_pub: [u8; 65],
    x25519_pub: [u8; 32],
    xwing_seed: [u8; 32],
    xwing_pub: [u8; 1216],
}

#[derive(Clone)]
struct SecretSigner([u8; 32]);

impl Signer for SecretSigner {
    fn sign_prehash(&self, digest: &Hash) -> [u8; 64] {
        let key = SigningKey::from_slice(&self.0).unwrap();
        let sig: Signature = key.sign_prehash(digest).unwrap();
        sig.normalize_s().to_bytes().as_slice().try_into().unwrap()
    }
}

fn p256_pub(secret: &[u8; 32]) -> [u8; 65] {
    let key = SecretKey::from_slice(secret).unwrap();
    key.public_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

fn post_raw(net: &mut Https, op: Operation, body: &[u8]) -> (u16, Vec<u8>) {
    let (status, reply) = net
        .send(op.suffix(), &["application/cbor"], body.to_vec())
        .unwrap();
    (status.as_u16(), reply)
}

fn post_raw_ip(net: &mut Https, op: Operation, ip: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let (status, reply) = net
        .send_with_headers(
            op.suffix(),
            &["application/cbor"],
            &[("CF-Connecting-IP", ip)],
            body.to_vec(),
        )
        .unwrap();
    (status.as_u16(), reply)
}

impl DeviceKeys {
    fn new(tag: u8) -> Self {
        let mut id = [0u8; 16];
        id[0] = tag;
        id[15] = tag.wrapping_mul(7).wrapping_add(1);
        let signing_secret = sha256(&[b'S', tag, 1]);
        let service_secret = sha256(&[b'V', tag, 2]);
        let x25519_secret = sha256(&[b'X', tag, 3]);
        let xwing_seed = sha256(&[b'Q', tag, 4]);
        let x25519_pub = wrap_public(&x25519_secret);
        let mut scratch = vec![0u8; 20_480];
        let xwing_pub = xwing::public_key(&xwing_seed, &mut scratch).unwrap();
        Self {
            id,
            signing_pub: p256_pub(&signing_secret),
            signing_secret,
            service_pub: p256_pub(&service_secret),
            service_secret,
            x25519_pub,
            xwing_seed,
            xwing_pub,
        }
    }

    fn signing(&self) -> SecretSigner {
        SecretSigner(self.signing_secret)
    }

    fn service(&self) -> SecretSigner {
        SecretSigner(self.service_secret)
    }

    fn wrap_pk(&self, suite: Suite) -> &[u8] {
        match suite {
            Suite::V1 => &self.x25519_pub,
            Suite::V2 => &self.xwing_pub,
        }
    }

    fn descriptor(&self, suite: Suite, role: u8) -> Vec<u8> {
        let codec = Codec::new(&V1Bounds, p256_point);
        let mut out = vec![0u8; 2048];
        let encoded = encode_device(
            &codec,
            &self.id,
            role,
            &self.signing_pub,
            &self.service_pub,
            self.wrap_pk(suite),
            &mut out,
        )
        .unwrap();
        encoded.to_vec()
    }

    fn recovery_descriptor(&self, suite: Suite) -> Vec<u8> {
        let codec = Codec::new(&V1Bounds, p256_point);
        let mut out = vec![0u8; 2048];
        let encoded = encode_recovery(
            &codec,
            &self.id,
            &self.signing_pub,
            &self.service_pub,
            self.wrap_pk(suite),
            &mut out,
        )
        .unwrap();
        encoded.to_vec()
    }
}

fn make_genesis(authority: &DeviceKeys, suite: Suite, min_suite: Suite) -> Vec<u8> {
    let codec = Codec::new(&V1Bounds, p256_point);
    let initial = authority.descriptor(suite, 1);
    let mut out = vec![0u8; 2048];
    encode_genesis(&codec, suite, min_suite, &initial, &mut out)
        .unwrap()
        .to_vec()
}

fn empty_manifest() -> Vec<u8> {
    let mut buf = [0u8; 8];
    let mut enc = Encoder::new(&mut buf);
    enc.array(2).unwrap();
    enc.uint(Form::RotationManifest as u64).unwrap();
    enc.array(0).unwrap();
    enc.finish().to_vec()
}

fn single_row_manifest(source: cutover::Source, replacement: &Hash) -> Vec<u8> {
    let mut buf = [0u8; 160];
    let mut enc = Encoder::new(&mut buf);
    enc.array(2).unwrap();
    enc.uint(Form::RotationManifest as u64).unwrap();
    enc.array(1).unwrap();
    cutover::replacement(&mut enc, &source, replacement).unwrap();
    enc.finish().to_vec()
}

fn public_setup_request_for(
    origin: &str,
    grant: Id,
    genesis: &[u8],
    authority: &DeviceKeys,
) -> Vec<u8> {
    let mut payload = vec![0u8; 2048];
    let payload = wire_client::public_setup_payload(&grant, genesis, &mut payload).unwrap();
    let collection = sha256(genesis);
    let service = Service {
        origin,
        grant: &grant,
        collection: &collection,
    };
    let mut proof = [0u8; 512];
    let proof = wire_client::service_proof(
        &service,
        Operation::SetupPublicFirst,
        &[0u8; 32],
        &sha256(payload),
        &mut proof,
    )
    .unwrap();
    let sig = authority.service().sign_prehash(&sha256(proof));
    let mut req = vec![0u8; 2560];
    wire_client::public_setup_request(payload, &sig, &mut req)
        .unwrap()
        .to_vec()
}

struct LiveHub {
    _dir: Scratch,
    origin: String,
    trust: Vec<u8>,
    instance: Instance,
    ca: std::path::PathBuf,
    // Last, so the instance stops before its database does.
    _database: Database,
}

impl LiveHub {
    fn start(capacity: Option<usize>) -> Self {
        let dir = Scratch::new();
        let certs = dir.0.join("certs");
        certificates(&certs, &["localhost"]);
        let database = Database::new();
        let config = Config {
            origin: "https://localhost".into(),
            enrollment_capacity: capacity,
            bind: "127.0.0.1:0".parse().unwrap(),
            certificate: certs.join("localhost.pem"),
            private_key: certs.join("localhost.key"),
            database: database.url(),
            instance_wait: Duration::ZERO,
            deadlines: Deadlines::default(),
            max_records: NonZeroU32::new(MAX_RECORDS).unwrap(),
            control_directory: None,
            trusted_proxy: Some((
                "127.0.0.1".into(),
                HeaderName::from_static("cf-connecting-ip"),
            )),
            log_device_key: None,
        };
        let instance = Instance::start(&config).unwrap();
        Self {
            origin: "https://localhost".into(),
            trust: ca_trust("localhost"),
            ca: certs.join("ca.pem"),
            instance,
            _dir: dir,
            _database: database,
        }
    }

    fn https(&self) -> Https {
        let mut net = Https::new(self.instance.address(), "localhost", &self.ca);
        net.keep = true;
        net
    }

    fn client(&self, grant: Id, collection: Hash, dev: &DeviceKeys) -> Client<SecretSigner> {
        Client::new(&self.origin, &self.trust, grant, collection, dev.service()).unwrap()
    }
}

/// Complete all 11 pairing relay steps over HTTPS (using agile 17-element
/// `PairStart` for Suite 2) and build the signed `kind = 1` add + wrap without
/// committing yet, returning `(grant, successor, wrap, core_hash, main_desc, joiner_desc)`.
#[allow(clippy::too_many_arguments)]
fn pair_relay_and_build_commit(
    hub: &LiveHub,
    net: &mut Https,
    main_client: &Client<SecretSigner>,
    main_dev: &DeviceKeys,
    joiner_dev: &DeviceKeys,
    parent: &VerifiedRoster,
    parent_cbor: &[u8],
    keys: (&[u8; 32], &[u8; 32]),
    seed: u64,
) -> (Id, Vec<u8>, Vec<u8>, Hash, Vec<u8>, Vec<u8>) {
    let suite = parent.suite();
    let codec = Codec::new(&V1Bounds, p256_point);
    let mut rng = entropy(seed);

    let open_reply = main_client
        .call(net, Operation::PairingOpen, &[0x80])
        .unwrap();
    let opened = wire_pairing::Opened::decode(&open_reply).unwrap();

    let joiner_desc = joiner_dev.descriptor(suite, 2);
    let mut redeem_buf = vec![0u8; 2048];
    let redeem_req = wire_pairing::redeem_code(opened.code, &joiner_desc, &mut redeem_buf).unwrap();
    let joiner_ip = format!("192.0.2.{}", joiner_dev.id[0]);
    let (status, redeem_reply) = post_raw_ip(net, Operation::PairingRedeem, &joiner_ip, redeem_req);
    assert_eq!(status, 200);
    let redeemed = wire_pairing::Redeemed::decode(&redeem_reply).unwrap();
    assert_eq!(redeemed.collection, parent.checkpoint().collection);
    assert_eq!(redeemed.attempt, opened.attempt);

    let joiner_client = hub.client(redeemed.grant, redeemed.collection, joiner_dev);
    let endpoint = Endpoint {
        origin: &hub.origin,
        trust: &hub.trust,
    };

    let main_desc = main_dev.descriptor(suite, 1);
    let chal_a = *rng.key().unwrap();
    let chal_b = *rng.key().unwrap();
    let peer_a = Peer {
        challenge: &chal_a,
        descriptor: &main_desc,
    };
    let peer_b = Peer {
        challenge: &chal_b,
        descriptor: &joiner_desc,
    };

    let write_step = |who: &Client<SecretSigner>, net: &mut Https, step: usize, msg: &[u8]| {
        let req = host_client::relay(&opened.attempt, step, Some(msg)).unwrap();
        let reply = who.call(net, Operation::Relay, &req).unwrap();
        assert_eq!(reply, [0xf6]);
    };
    let read_step = |who: &Client<SecretSigner>, net: &mut Https, step: usize| -> Vec<u8> {
        let req = host_client::relay(&opened.attempt, step, None).unwrap();
        let reply = who.call(net, Operation::Relay, &req).unwrap();
        host_client::relay_message(&reply)
            .unwrap()
            .unwrap()
            .to_vec()
    };

    // Steps 1 & 2: PairingHello A and B
    let mut hello_a_buf = vec![0u8; 2048];
    let hello_a = peer_a
        .write_hello(Role::Inviter, &codec, &mut hello_a_buf)
        .unwrap();
    write_step(main_client, net, 1, hello_a);
    let got_hello_a = read_step(&joiner_client, net, 1);
    assert_eq!(got_hello_a, hello_a);

    let mut hello_b_buf = vec![0u8; 2048];
    let hello_b = peer_b
        .write_hello(Role::Joiner, &codec, &mut hello_b_buf)
        .unwrap();
    write_step(&joiner_client, net, 2, hello_b);
    let got_hello_b = read_step(main_client, net, 2);
    assert_eq!(got_hello_b, hello_b);

    // Step 3: Agile 17-element PairStart
    let mut start_buf = vec![0u8; MAX_RELAY_MESSAGE];
    let supported = if suite == Suite::V2 {
        (SupportedSuites::V1_AND_V2, SupportedSuites::V1_AND_V2)
    } else {
        (SupportedSuites::V1_ONLY, SupportedSuites::V1_ONLY)
    };
    let start = write_start_agile(
        &codec,
        peer_a,
        peer_b,
        &endpoint,
        &parent.checkpoint(),
        supported,
        &mut start_buf,
    )
    .unwrap();
    write_step(main_client, net, 3, start);
    let got_start = read_step(&joiner_client, net, 3);
    let joined =
        join_start_agile(&codec, &got_start, peer_a, peer_b, &endpoint, supported.1).unwrap();
    assert_eq!(joined.selected_suite, suite);

    // Steps 4, 5, 6: Commitment & ephemeral X25519 shares
    let secret_a = ShareSecret::generate(&mut rng).unwrap();
    let secret_b = ShareSecret::generate(&mut rng).unwrap();
    let mut commit_scratch = vec![0u8; got_start.len() + 64];
    let (committed_b, commit_digest) = secret_b.commit(&got_start, &mut commit_scratch).unwrap();
    let b32 = |val: &[u8; 32]| {
        let mut buf = [0u8; 34];
        let mut enc = Encoder::new(&mut buf);
        enc.bytes(val).unwrap();
        enc.finish().to_vec()
    };
    write_step(&joiner_client, net, 4, &b32(&commit_digest));
    let _ = read_step(main_client, net, 4);

    let (committed_a, share_a) = secret_a.answer(start, commit_digest);
    write_step(main_client, net, 5, &b32(&share_a));
    let _ = read_step(&joiner_client, net, 5);

    let mut tr_b = vec![0u8; got_start.len() + 128];
    let (comp_b, transcript_b, share_b) = committed_b
        .compare(&codec, &got_start, &share_a, &mut tr_b)
        .unwrap();
    let transcript_b = transcript_b.to_vec();
    write_step(&joiner_client, net, 6, &b32(&share_b));
    let _ = read_step(main_client, net, 6);

    let mut tr_a = vec![0u8; start.len() + 128];
    let (comp_a, transcript_a, _) = committed_a
        .compare(&codec, start, &share_b, &mut tr_a)
        .unwrap();
    let transcript_a = transcript_a.to_vec();
    assert_eq!(transcript_a, transcript_b);
    assert_eq!(comp_a.digits(), comp_b.digits());

    // Steps 7 & 8: Confirmation MACs
    let mut mac_scratch = vec![0u8; transcript_a.len() + 32];
    let confirm_a = comp_a
        .confirm(Role::Inviter, &transcript_a, &mut mac_scratch)
        .unwrap();
    write_step(main_client, net, 7, &b32(&confirm_a));
    let _ = read_step(&joiner_client, net, 7);
    assert!(
        comp_b
            .matches(Role::Inviter, &transcript_b, &confirm_a, &mut mac_scratch)
            .unwrap()
    );

    let confirm_b = comp_b
        .confirm(Role::Joiner, &transcript_b, &mut mac_scratch)
        .unwrap();
    write_step(&joiner_client, net, 8, &b32(&confirm_b));
    let _ = read_step(main_client, net, 8);
    assert!(
        comp_a
            .matches(Role::Joiner, &transcript_a, &confirm_b, &mut mac_scratch)
            .unwrap()
    );

    // Steps 9 & 10: Possession proofs
    let poss_a = Possession {
        signing: main_dev.signing().sign_prehash(
            &PossessionKey::Signing
                .prehash(Role::Inviter, &transcript_a, &mut mac_scratch)
                .unwrap(),
        ),
        service: main_dev.service().sign_prehash(
            &PossessionKey::Service
                .prehash(Role::Inviter, &transcript_a, &mut mac_scratch)
                .unwrap(),
        ),
    };
    let mut poss_buf = [0u8; 133];
    write_step(main_client, net, 9, poss_a.encode(&mut poss_buf).unwrap());
    let _ = read_step(&joiner_client, net, 9);

    let poss_b = Possession {
        signing: joiner_dev.signing().sign_prehash(
            &PossessionKey::Signing
                .prehash(Role::Joiner, &transcript_b, &mut mac_scratch)
                .unwrap(),
        ),
        service: joiner_dev.service().sign_prehash(
            &PossessionKey::Service
                .prehash(Role::Joiner, &transcript_b, &mut mac_scratch)
                .unwrap(),
        ),
    };
    write_step(
        &joiner_client,
        net,
        10,
        poss_b.encode(&mut poss_buf).unwrap(),
    );
    let _ = read_step(main_client, net, 10);

    // Build add_device_with_parent body + wrap
    let mut body_buf = vec![0u8; 20_480];
    let mut wrap_buf = vec![0u8; MAX_WRAP_V2];
    let mut xwing_scratch = vec![0u8; 20_480];
    let add = parent
        .add_device_with_parent(
            parent_cbor,
            &joiner_desc,
            &mut rng,
            keys,
            &mut xwing_scratch,
            (&mut body_buf, &mut wrap_buf),
        )
        .unwrap();
    let core_bytes = codec
        .decode(Form::SignedBody, add.body)
        .unwrap()
        .field(0)
        .unwrap()
        .encoded()
        .to_vec();
    let core_hash = sha256(&core_bytes);

    // Step 11: Enrollment attestation + Evidence (~4 KiB in Suite 2!)
    let mut att_buf = vec![0u8; transcript_a.len() + 512];
    let attestation = write_attestation(
        &codec,
        &transcript_a,
        [&confirm_a, &confirm_b],
        [&poss_a, &poss_b],
        &mut att_buf,
    )
    .unwrap();
    let mut ev_buf = vec![0u8; attestation.len() + 256];
    let evidence = Evidence::write(
        &codec,
        attestation,
        &core_hash,
        |digest| Ok(main_dev.signing().sign_prehash(digest)),
        &mut ev_buf,
    )
    .unwrap();
    if suite == Suite::V2 {
        assert!(
            evidence.len() > 2048 && evidence.len() <= MAX_RELAY_MESSAGE,
            "Suite 2 Step 11 Evidence ({} B) must exceed v1 2048 B cap and fit MAX_RELAY_MESSAGE",
            evidence.len()
        );
    }
    write_step(main_client, net, 11, evidence);
    let got_ev = read_step(&joiner_client, net, 11);
    assert_eq!(got_ev, evidence);

    // Sign successor and commit via RosterCommit
    let sig = main_dev.signing().sign_prehash(&sha256(add.body));
    let mut succ_buf = vec![0u8; add.body.len() + 80];
    let successor = signed_successor(add.body, &sig, &mut succ_buf)
        .unwrap()
        .to_vec();
    let wrap = add.wrap.to_vec();
    (
        redeemed.grant,
        successor,
        wrap,
        core_hash,
        main_desc,
        joiner_desc,
    )
}

/// Complete all 11 pairing relay steps over HTTPS and commit the `kind = 1` add.
#[allow(clippy::too_many_arguments)]
fn pair_and_enroll_device(
    hub: &LiveHub,
    net: &mut Https,
    main_client: &Client<SecretSigner>,
    main_dev: &DeviceKeys,
    joiner_dev: &DeviceKeys,
    parent: &VerifiedRoster,
    parent_cbor: &[u8],
    keys: (&[u8; 32], &[u8; 32]),
    seed: u64,
) -> (Id, VerifiedRoster, Vec<u8>, Vec<u8>) {
    let suite = parent.suite();
    let (grant, successor, wrap, core_hash, main_desc, joiner_desc) = pair_relay_and_build_commit(
        hub,
        net,
        main_client,
        main_dev,
        joiner_dev,
        parent,
        parent_cbor,
        keys,
        seed,
    );
    let commit_req = host_client::roster_commit(&successor, &[wrap.as_slice()]).unwrap();
    let next_state = parent.advance(&successor).unwrap();
    assert_eq!(
        main_client.mutate(net, Operation::RosterCommit, &commit_req),
        Ok(Outcome::Committed(next_state.checkpoint().head))
    );

    // Verify joiner bootstrap check passes for agile pairing
    let mut match_scratch = vec![0u8; 16_384];
    assert!(
        enrollment_matches_agile(
            parent,
            parent_cbor,
            &next_state,
            (&main_desc, &joiner_desc),
            suite,
            Some(&core_hash),
            &mut match_scratch,
        )
        .unwrap()
    );

    (grant, next_state, successor, wrap)
}

#[test]
fn suite2_genesis_pairing_relay_and_paginated_roster_read() {
    let hub = LiveHub::start(Some(4));
    let mut net = hub.https();

    let d1 = DeviceKeys::new(1);
    let genesis = make_genesis(&d1, Suite::V2, Suite::V2);
    let collection = sha256(&genesis);
    let grant1 = [0x11u8; 16];
    let setup_req = public_setup_request_for(&hub.origin, grant1, &genesis, &d1);
    let (status, reply) = post_raw(&mut net, Operation::SetupPublicFirst, &setup_req);
    assert_eq!(status, 200);
    assert_eq!(wire_client::setup_collection(&reply).unwrap(), collection);

    let main_client = hub.client(grant1, collection, &d1);
    let id_key = [0xAAu8; 32];
    let content_key = [0xBBu8; 32];

    let mut state = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).unwrap();
    let mut last_cbor = genesis.clone();
    let mut joiner_grants = Vec::new();
    let mut joiner_devs = Vec::new();

    // Enroll 5 Suite 2 joiners (versions 1..=5, total chain > 24 KiB REPLY!)
    for i in 2u8..=6 {
        let dev = DeviceKeys::new(i);
        let (grant, next_state, succ, _wrap) = pair_and_enroll_device(
            &hub,
            &mut net,
            &main_client,
            &d1,
            &dev,
            &state,
            &last_cbor,
            (&id_key, &content_key),
            100 + u64::from(i),
        );
        state = next_state;
        last_cbor = succ;
        joiner_grants.push(grant);
        joiner_devs.push(dev);
    }

    // Verify joiner #1 opens its Suite 2 X-Wing wrap fetched via WrapRead
    let joiner_client = hub.client(joiner_grants[0], collection, &joiner_devs[0]);
    let head = state.checkpoint().head;
    let wrap_reply = joiner_client
        .call(
            &mut net,
            Operation::WrapRead,
            &host_client::wrap_read(&head, &joiner_devs[0].id),
        )
        .unwrap();
    let raw_wrap = host_client::wrap(&wrap_reply).unwrap().unwrap();
    assert!(raw_wrap.len() > MAX_WRAP_V1 && raw_wrap.len() <= MAX_WRAP_V2);

    // Unpaginated RosterRead exceeds 24 KiB firmware REPLY!
    let full_reply = joiner_client
        .call(
            &mut net,
            Operation::RosterRead,
            &host_client::roster_read(None),
        )
        .unwrap();
    assert!(
        full_reply.len() > FIRMWARE_REPLY_LIMIT,
        "Expected full Suite 2 chain ({} B) to exceed 24 KiB firmware REPLY",
        full_reply.len()
    );

    // Walk the entire chain via paginated RosterRead (limit = 1) using BOTH
    // no_std `wire_roster` and host `host_client` helpers!
    let mut cursor: Option<Hash> = None;
    let mut walked: Option<VerifiedRoster> = None;
    let mut all_states: Vec<VerifiedRoster> = Vec::new();
    let mut pages = 0usize;
    loop {
        let req = host_client::roster_read_page(cursor.as_ref(), 1).unwrap();
        // Verify no_std Body writer encodes the exact same inner request bytes
        let mut body_buf = [0u8; 256];
        let nostd_body = wire_roster::read_page(cursor.as_ref(), 1, &mut body_buf).unwrap();
        assert_eq!(nostd_body.request(), req.as_slice());

        let reply = joiner_client
            .call(&mut net, Operation::RosterRead, &req)
            .unwrap();
        assert!(
            reply.len() <= FIRMWARE_REPLY_LIMIT,
            "Page {pages} ({} B) exceeded 24 KiB firmware REPLY",
            reply.len()
        );

        let page = host_client::chain_page(&reply).unwrap();
        // Also verify no_std streaming ChainPage decoder matches identically
        let mut nostd_page = wire_roster::chain_page(P256::HOST, &reply).unwrap();
        assert_eq!(nostd_page.genesis, page.genesis);
        assert_eq!(nostd_page.has_more, page.has_more);
        assert_eq!(nostd_page.remaining(), page.successors.len());

        if cursor.is_none() {
            let g = page.genesis.unwrap();
            assert_eq!(g, genesis.as_slice());
            let r0 = VerifiedRoster::genesis(P256::HOST, &collection, g).unwrap();
            all_states.push(r0.clone());
            walked = Some(r0);
        } else {
            assert!(page.genesis.is_none());
        }
        assert_eq!(page.successors.len(), 1);
        let succ = page.successors[0];
        assert_eq!(nostd_page.next().unwrap().unwrap().encoded(), succ);
        assert!(nostd_page.next().is_none());

        let next = walked.as_ref().unwrap().advance(succ).unwrap();
        cursor = Some(next.checkpoint().head);
        all_states.push(next.clone());
        walked = Some(next);
        pages += 1;

        if !page.has_more {
            break;
        }
    }
    assert_eq!(pages, 5);
    let walked_head = walked.unwrap();
    assert_eq!(walked_head.checkpoint(), state.checkpoint());

    // Caught-up paginated read returns empty list + has_more = false
    let tail_req = host_client::roster_read_page(cursor.as_ref(), 1).unwrap();
    let tail_reply = joiner_client
        .call(&mut net, Operation::RosterRead, &tail_req)
        .unwrap();
    let tail_page = host_client::chain_page(&tail_reply).unwrap();
    assert!(tail_page.genesis.is_none());
    assert!(tail_page.successors.is_empty());
    assert!(!tail_page.has_more);

    // Open joiner's Suite 2 wrap against walked issuing state
    let issuing = &all_states[1];
    let verified_wrap =
        EnrollmentWrap::verify(&walked_head, issuing, &joiner_devs[0].id, raw_wrap).unwrap();
    let mut open_scratch = vec![0u8; 20_480];
    let opened = verified_wrap
        .open_with_scratch(&joiner_devs[0].xwing_seed, &mut open_scratch)
        .unwrap();
    assert_eq!(*opened.id, id_key);
    assert_eq!(*opened.content, content_key);

    // Server-side limit validation: reject limit = 0 and limit = 65 with HTTP 400 (Invalid)
    for bad_limit in [0u64, 65] {
        let mut buf = [0u8; 16];
        let mut enc = Encoder::new(&mut buf);
        enc.array(2).unwrap();
        enc.null().unwrap();
        enc.uint(bad_limit).unwrap();
        let bad_req = enc.finish();
        assert_eq!(
            joiner_client.call(&mut net, Operation::RosterRead, bad_req),
            Err(ClientError::Invalid),
            "limit={bad_limit} must be rejected as Invalid (HTTP 400)"
        );
    }

    // Reject unknown suite 0 and 3 Genesis at SetupPublicFirst
    for bad_suite in [0u8, 3u8] {
        let mut bad_g = genesis.clone();
        bad_g[3] = bad_suite;
        let bad_req = public_setup_request_for(&hub.origin, [0x99; 16], &bad_g, &d1);
        let (st, _) = post_raw(&mut net, Operation::SetupPublicFirst, &bad_req);
        assert_eq!(
            st, 400,
            "Genesis with suite={bad_suite} must return HTTP 400"
        );
    }

    // Verify PairingRedeem refuses a Suite 1 descriptor against a Suite 2 collection
    // without burning the rendezvous code or polluting setup_joins.
    let d_weak = DeviceKeys::new(90);
    let d_join = DeviceKeys::new(91);
    let weak_genesis = make_genesis(&d_weak, Suite::V2, Suite::V1);
    let weak_col = sha256(&weak_genesis);
    let weak_grant = [0x90u8; 16];
    let (st, _) = post_raw(
        &mut net,
        Operation::SetupPublicFirst,
        &public_setup_request_for(&hub.origin, weak_grant, &weak_genesis, &d_weak),
    );
    assert_eq!(st, 200);
    let weak_client = hub.client(weak_grant, weak_col, &d_weak);
    let weak_roster = VerifiedRoster::genesis(P256::HOST, &weak_col, &weak_genesis).unwrap();

    let probe_open = wire_pairing::Opened::decode(
        &weak_client
            .call(&mut net, Operation::PairingOpen, &[0x80])
            .unwrap(),
    )
    .unwrap();
    let wrong_v1_desc = d_join.descriptor(Suite::V1, 2);
    let mut rbuf = vec![0u8; 2048];
    let (st, _) = post_raw_ip(
        &mut net,
        Operation::PairingRedeem,
        "192.0.2.92",
        wire_pairing::redeem_code(probe_open.code, &wrong_v1_desc, &mut rbuf).unwrap(),
    );
    assert_eq!(
        st, 403,
        "PairingRedeem must refuse Suite 1 joiner descriptor on a Suite 2 collection"
    );
    let mut cancel_buf = [0u8; 24];
    let cancel_req = {
        let mut enc = Encoder::new(&mut cancel_buf);
        enc.array(1).unwrap();
        enc.bytes(&probe_open.attempt).unwrap();
        enc.finish()
    };
    weak_client
        .call(&mut net, Operation::PairingCancel, cancel_req)
        .unwrap();

    // Pair with agile selected_suite = 2 over the relay, then commit: Hub must
    // refuse promotion because previous.min_suite (1) < selected_suite (2)!
    let (_, succ, wrap, _, _, _) = pair_relay_and_build_commit(
        &hub,
        &mut net,
        &weak_client,
        &d_weak,
        &d_join,
        &weak_roster,
        &weak_genesis,
        (&id_key, &content_key),
        777,
    );
    let creq = host_client::roster_commit(&succ, &[wrap.as_slice()]).unwrap();
    assert_eq!(
        weak_client.mutate(&mut net, Operation::RosterCommit, &creq),
        Err(ClientError::Refused),
        "Hub must refuse agile Suite 2 promotion when roster min_suite < selected_suite"
    );
}

#[test]
fn suite2_eight_device_plus_recovery_removal_over_https() {
    let hub = LiveHub::start(Some(2));
    let mut net = hub.https();
    let codec = Codec::new(&V1Bounds, p256_point);

    let d1 = DeviceKeys::new(10);
    let genesis = make_genesis(&d1, Suite::V2, Suite::V2);
    let collection = sha256(&genesis);
    let grant1 = [0x21u8; 16];
    let (status, _) = post_raw(
        &mut net,
        Operation::SetupPublicFirst,
        &public_setup_request_for(&hub.origin, grant1, &genesis, &d1),
    );
    assert_eq!(status, 200);

    let main_client = hub.client(grant1, collection, &d1);
    let id_key = [0x33u8; 32];
    let content_key = [0x44u8; 32];

    let mut state = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).unwrap();
    let mut last_cbor = genesis.clone();
    let mut members: Vec<(DeviceKeys, Id)> = vec![(d1.clone(), grant1)];

    // Grow to 8 Suite 2 devices
    for i in 11u8..=17 {
        let dev = DeviceKeys::new(i);
        let (grant, next_state, succ, _) = pair_and_enroll_device(
            &hub,
            &mut net,
            &main_client,
            &d1,
            &dev,
            &state,
            &last_cbor,
            (&id_key, &content_key),
            200 + u64::from(i),
        );
        state = next_state;
        last_cbor = succ;
        members.push((dev, grant));
    }

    // Provision Suite 2 Recovery Backup (kind = 4) -> 8 devices + 1 recovery!
    let rec = DeviceKeys::new(99);
    let rec_desc = rec.recovery_descriptor(Suite::V2);
    let (prov_succ, prov_wrap) = {
        let at = state.checkpoint();
        let next_ver = at.version + 1;
        let mut core_buf = vec![0u8; 16_384];
        let mut enc = Encoder::new(&mut core_buf);
        enc.array(11).unwrap();
        for v in [Form::Core as u64, 1, 2] {
            enc.uint(v).unwrap();
        }
        enc.bytes(&at.collection).unwrap();
        enc.bytes(&at.head).unwrap();
        for v in [4u64, next_ver, at.epoch] {
            enc.uint(v).unwrap();
        }
        let mut sorted_devs: Vec<&DeviceKeys> = members.iter().map(|(d, _)| d).collect();
        sorted_devs.sort_by_key(|d| d.id);
        enc.array(sorted_devs.len()).unwrap();
        for d in &sorted_devs {
            let role = if d.id == d1.id { 1 } else { 2 };
            enc.raw(&d.descriptor(Suite::V2, role)).unwrap();
        }
        enc.raw(&rec_desc).unwrap();
        enc.uint(2).unwrap();
        let core_bytes = codec.validate(Form::Core, enc.finish()).unwrap().to_vec();
        let core_hash = sha256(&core_bytes);

        let mut rng = entropy(299);
        let mut scratch = vec![0u8; 20_480];
        let wrap = build_wrap_v2(
            &codec,
            &core_hash,
            Checkpoint {
                version: next_ver,
                ..at
            },
            &rec.id,
            3,
            &rec.xwing_pub,
            (&id_key, &content_key),
            &mut rng,
            &mut scratch,
        );

        let last_body_bytes = codec
            .decode(Form::SignedSuccessor, &last_cbor)
            .unwrap()
            .field(0)
            .unwrap()
            .encoded();
        let last_body = codec.decode(Form::SignedBody, last_body_bytes).unwrap();
        let mut commits: Vec<(Id, u64, Hash)> = last_body
            .field(1)
            .unwrap()
            .items()
            .unwrap()
            .map(|item| {
                let c = codec
                    .decode(Form::Commitment, item.unwrap().encoded())
                    .unwrap();
                (
                    c.field(0).unwrap().bytes().unwrap().try_into().unwrap(),
                    c.field(1).unwrap().uint().unwrap(),
                    c.field(2).unwrap().bytes().unwrap().try_into().unwrap(),
                )
            })
            .collect();
        commits.push((rec.id, next_ver, sha256(&wrap)));
        commits.sort_by_key(|(id, _, _)| *id);

        let mut body_buf = vec![0u8; 20_480];
        let mut benc = Encoder::new(&mut body_buf);
        benc.array(4).unwrap();
        benc.uint(Form::SignedBody as u64).unwrap();
        benc.raw(&core_bytes).unwrap();
        benc.array(commits.len()).unwrap();
        for (id, ver, dig) in &commits {
            benc.array(3).unwrap();
            benc.bytes(id).unwrap();
            benc.uint(*ver).unwrap();
            benc.bytes(dig).unwrap();
        }
        benc.null().unwrap();
        let body = codec
            .validate(Form::SignedBody, benc.finish())
            .unwrap()
            .to_vec();
        let sig = d1.signing().sign_prehash(&sha256(&body));
        let mut sbuf = vec![0u8; body.len() + 80];
        let succ = signed_successor(&body, &sig, &mut sbuf).unwrap().to_vec();
        (succ, wrap)
    };
    let next_state = state.advance(&prov_succ).unwrap();
    let prov_req = host_client::roster_commit(&prov_succ, &[prov_wrap.as_slice()]).unwrap();
    assert_eq!(
        main_client.mutate(&mut net, Operation::RosterCommit, &prov_req),
        Ok(Outcome::Committed(next_state.checkpoint().head))
    );
    state = next_state;
    last_cbor = prov_succ;

    // Write one live book record before removal
    let book = [0x5Au8; 16];
    let locator = support::vector("Locator");
    let live_env = host_client::seal_position(
        &mut entropy(301),
        &content_key,
        &Position {
            book,
            revision: 1,
            predecessor: None,
            binding: Binding::Writer(state.checkpoint()),
            locator: &locator,
        },
    )
    .unwrap();
    assert_eq!(
        main_client.mutate(
            &mut net,
            Operation::RecordCas,
            &host_client::record_cas(None, &live_env).unwrap(),
        ),
        Ok(Outcome::Committed(sha256(&live_env)))
    );

    // Remove ordinary device #2 (members[1]) from the 8-device + recovery Suite 2 roster!
    let (removed_dev, removed_grant) = members[1].clone();
    let removed_client = hub.client(removed_grant, collection, &removed_dev);
    let (survivor_dev, survivor_grant) = members[2].clone();
    let survivor_client = hub.client(survivor_grant, collection, &survivor_dev);

    let mut core_work = vec![0u8; 16_384];
    let removal_core = state
        .remove_core_with_parent(&last_cbor, &removed_dev.id, &mut core_work)
        .unwrap();
    assert!(
        removal_core.len() > 10_000,
        "Expected 7-surviving+recovery Suite 2 removal Core > 10 KiB, got {} B",
        removal_core.len()
    );
    let removal_core_hash = sha256(removal_core);

    let mut intent_buf = [0u8; 128];
    let intent_bytes = cutover::intent(&state.checkpoint(), &removal_core_hash, &mut intent_buf)
        .unwrap()
        .to_vec();
    let intent_digest = sha256(&intent_bytes);
    let intent_sig = d1.signing().sign_prehash(&intent_digest);

    // CutoverBegin MUST succeed (proving hub/cutover.rs:162 2048 B bug is fixed!)
    let frozen = main_client
        .begin_cutover(&mut net, &intent_bytes, &intent_sig)
        .unwrap();
    assert_eq!(frozen.len(), 1);
    assert_eq!(frozen[0].book, book);
    assert_eq!(frozen[0].revision, 1);
    assert_eq!(frozen[0].digest, sha256(&live_env));

    // Removed device MUST be retired immediately upon CutoverBegin (before Commit!)
    assert_eq!(
        removed_client.call(
            &mut net,
            Operation::RecordRead,
            &host_client::record_read(&book)
        ),
        Err(ClientError::Refused),
        "Removed Suite 2 device must lose Hub access immediately upon CutoverBegin"
    );

    // Stage migrated replacement under fresh epoch content key
    let new_content_key = [0x77u8; 32];
    let target_cp = Checkpoint {
        collection,
        head: [0u8; 32],
        version: state.checkpoint().version + 1,
        epoch: state.checkpoint().epoch + 1,
    };
    let migrated_env = host_client::seal_position(
        &mut entropy(302),
        &new_content_key,
        &Position {
            book,
            revision: 2,
            predecessor: Some(frozen[0].digest),
            binding: Binding::Migration {
                parent: state.checkpoint(),
                target: target_cp,
                core: removal_core_hash,
            },
            locator: &locator,
        },
    )
    .unwrap();
    let migrated_digest = sha256(&migrated_env);
    assert_eq!(
        main_client.mutate(
            &mut net,
            Operation::CutoverStage,
            &host_client::cutover_stage(&intent_digest, &migrated_env).unwrap(),
        ),
        Ok(Outcome::Committed(migrated_digest))
    );

    // Build maximal Suite 2 removal SignedBody + 8 wraps (7 devices + recovery)
    let manifest = single_row_manifest(frozen[0], &migrated_digest);
    let mut rem_body = vec![0u8; 20_480];
    let mut rem_wraps = vec![[0u8; MAX_ROTATION_WRAP_V2]; 9];
    let mut xwing_scratch = vec![0u8; 20_480];
    let removal = state
        .remove_device_with_parent(
            &last_cbor,
            (&removed_dev.id, &manifest),
            &mut entropy(303),
            (&id_key, &new_content_key),
            &mut xwing_scratch,
            (&mut rem_body, &mut rem_wraps),
        )
        .unwrap();
    let rem_sig = d1.signing().sign_prehash(&sha256(removal.body));
    let mut succ_buf = vec![0u8; removal.body.len() + 80];
    let rem_succ = signed_successor(removal.body, &rem_sig, &mut succ_buf)
        .unwrap()
        .to_vec();
    let wraps_vec: Vec<Vec<u8>> = removal.issued().map(|w| w.to_vec()).collect();
    assert_eq!(wraps_vec.len(), 8);

    let commit_req = host_client::cutover_commit(&intent_digest, &rem_succ, &wraps_vec).unwrap();
    assert!(
        commit_req.len() > 20_000 && commit_req.len() < newt_hub_protocol::hub::MAX_BODY,
        "Maximal Suite 2 CutoverCommit ({} B) should be > 20 KiB and < 64 KiB MAX_BODY",
        commit_req.len()
    );
    let after_removal = state.advance(&rem_succ).unwrap();
    assert_eq!(
        main_client.mutate(&mut net, Operation::CutoverCommit, &commit_req),
        Ok(Outcome::Committed(after_removal.checkpoint().head))
    );

    // Surviving member walks the full 9-successor Suite 2 chain via paginated RosterRead (limit = 1)
    let mut cursor: Option<Hash> = None;
    let mut walked = None;
    let mut count = 0usize;
    loop {
        let req = host_client::roster_read_page(cursor.as_ref(), 1).unwrap();
        let reply = survivor_client
            .call(&mut net, Operation::RosterRead, &req)
            .unwrap();
        assert!(reply.len() <= FIRMWARE_REPLY_LIMIT);
        let page = host_client::chain_page(&reply).unwrap();
        if cursor.is_none() {
            walked = Some(
                VerifiedRoster::genesis(P256::HOST, &collection, page.genesis.unwrap()).unwrap(),
            );
        }
        let next = walked
            .as_ref()
            .unwrap()
            .advance(page.successors[0])
            .unwrap();
        cursor = Some(next.checkpoint().head);
        walked = Some(next);
        count += 1;
        if !page.has_more {
            break;
        }
    }
    assert_eq!(count, 9);
    let walked = walked.unwrap();
    assert_eq!(walked.checkpoint(), after_removal.checkpoint());

    // Surviving member opens its fresh Suite 2 wrap and reads the migrated book
    let wrap_reply = survivor_client
        .call(
            &mut net,
            Operation::WrapRead,
            &host_client::wrap_read(&walked.checkpoint().head, &survivor_dev.id),
        )
        .unwrap();
    let wrap = host_client::wrap(&wrap_reply).unwrap().unwrap();
    let opened = EnrollmentWrap::verify(&walked, &walked, &survivor_dev.id, wrap)
        .unwrap()
        .open_with_scratch(&survivor_dev.xwing_seed, &mut xwing_scratch)
        .unwrap();
    assert_eq!(*opened.id, id_key);
    assert_eq!(*opened.content, new_content_key);

    let rec_bytes = survivor_client
        .call(
            &mut net,
            Operation::RecordRead,
            &host_client::record_read(&book),
        )
        .unwrap();
    assert_eq!(sha256(&rec_bytes), migrated_digest);

    // Multi-device kind = 2 removal: verify CutoverBegin immediately retires ALL
    // targeted ordinary devices before CutoverCommit lands!
    let (drop_a_dev, drop_a_grant) = &members[5];
    let (drop_b_dev, drop_b_grant) = &members[6];
    let mut kept_devs: Vec<(Id, Vec<u8>)> = members
        .iter()
        .enumerate()
        .filter(|(idx, _)| !matches!(idx, 1 | 5 | 6))
        .map(|(idx, (d, _))| (d.id, d.descriptor(Suite::V2, if idx == 0 { 1 } else { 2 })))
        .collect();
    kept_devs.sort_by_key(|(id, _)| *id);
    let mut multi_core_buf = vec![0u8; 16_384];
    let multi_core = {
        let mut enc = Encoder::new(&mut multi_core_buf);
        enc.array(11).unwrap();
        for v in [Form::Core as u64, 1, 2] {
            enc.uint(v).unwrap();
        }
        enc.bytes(&collection).unwrap();
        enc.bytes(&walked.checkpoint().head).unwrap();
        enc.uint(2).unwrap();
        enc.uint(walked.checkpoint().version + 1).unwrap();
        enc.uint(walked.checkpoint().epoch + 1).unwrap();
        enc.array(kept_devs.len()).unwrap();
        for (_, d) in &kept_devs {
            enc.raw(d).unwrap();
        }
        enc.raw(&rec_desc).unwrap();
        enc.uint(2).unwrap();
        enc.finish().to_vec()
    };
    let multi_core_hash = sha256(&multi_core);
    let mut mi_buf = [0u8; 128];
    let multi_intent = cutover::intent(&walked.checkpoint(), &multi_core_hash, &mut mi_buf)
        .unwrap()
        .to_vec();
    let multi_sig = d1.signing().sign_prehash(&sha256(&multi_intent));
    let _ = main_client
        .begin_cutover(&mut net, &multi_intent, &multi_sig)
        .unwrap();
    for (dev, grant) in [(drop_a_dev, *drop_a_grant), (drop_b_dev, *drop_b_grant)] {
        let dropped_client = hub.client(grant, collection, dev);
        assert_eq!(
            dropped_client.call(
                &mut net,
                Operation::RecordRead,
                &host_client::record_read(&book)
            ),
            Err(ClientError::Refused),
            "CutoverBegin must immediately retire every ordinary device removed by multi-device kind = 2"
        );
    }
}

#[test]
fn suite1_to_suite2_atomic_upgrade_and_downgrade_refusals() {
    let hub = LiveHub::start(Some(4));
    let mut net = hub.https();
    let codec = Codec::new(&V1Bounds, p256_point);

    // 1. Bootstrap a Suite 1 collection with 2 devices + Suite 1 Recovery Backup
    let d1 = DeviceKeys::new(30);
    let d2 = DeviceKeys::new(31);
    let paper_secret = [0x55u8; 32];
    let rec_signing_secret = sha256(&[b'R', 1]);
    let rec_service_secret = sha256(&[b'R', 2]);
    let rec_x25519_secret = sha256(&[b'R', 3]);
    let rec_xwing_seed = *Backup::new(&paper_secret, &[0; 16])
        .xwing_wrap_seed()
        .unwrap();
    let mut scratch = vec![0u8; 20_480];
    let rec = DeviceKeys {
        id: [0xEEu8; 16],
        signing_pub: p256_pub(&rec_signing_secret),
        signing_secret: rec_signing_secret,
        service_pub: p256_pub(&rec_service_secret),
        service_secret: rec_service_secret,
        x25519_pub: wrap_public(&rec_x25519_secret),
        xwing_pub: xwing::public_key(&rec_xwing_seed, &mut scratch).unwrap(),
        xwing_seed: rec_xwing_seed,
    };

    let genesis = make_genesis(&d1, Suite::V1, Suite::V1);
    let collection = sha256(&genesis);
    let grant1 = [0x31u8; 16];
    let (st, _) = post_raw(
        &mut net,
        Operation::SetupPublicFirst,
        &public_setup_request_for(&hub.origin, grant1, &genesis, &d1),
    );
    assert_eq!(st, 200);
    let main_client = hub.client(grant1, collection, &d1);

    let id_key = [0x12u8; 32];
    let content_key_e0 = [0x34u8; 32];
    let r0 = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).unwrap();
    let (grant2, r1, succ1, _) = pair_and_enroll_device(
        &hub,
        &mut net,
        &main_client,
        &d1,
        &d2,
        &r0,
        &genesis,
        (&id_key, &content_key_e0),
        401,
    );
    let member_client = hub.client(grant2, collection, &d2);

    // Provision Suite 1 Recovery Backup (kind = 4)
    let r2 = {
        let at = r1.checkpoint();
        let next_ver = at.version + 1;
        let mut core_buf = vec![0u8; 4096];
        let mut enc = Encoder::new(&mut core_buf);
        enc.array(10).unwrap();
        for v in [Form::Core as u64, 1, 1] {
            enc.uint(v).unwrap();
        }
        enc.bytes(&at.collection).unwrap();
        enc.bytes(&at.head).unwrap();
        for v in [4u64, next_ver, at.epoch] {
            enc.uint(v).unwrap();
        }
        let mut devs = [(&d1, 1u8), (&d2, 2u8)];
        devs.sort_by_key(|(d, _)| d.id);
        enc.array(2).unwrap();
        for (d, role) in devs {
            enc.raw(&d.descriptor(Suite::V1, role)).unwrap();
        }
        enc.raw(&rec.recovery_descriptor(Suite::V1)).unwrap();
        let core_bytes = codec.validate(Form::Core, enc.finish()).unwrap().to_vec();
        let core_hash = sha256(&core_bytes);
        let rec_wrap = build_wrap_v1(
            &codec,
            &core_hash,
            Checkpoint {
                version: next_ver,
                ..at
            },
            &rec.id,
            3,
            &rec.x25519_pub,
            (&id_key, &content_key_e0),
            &mut entropy(402),
        );
        let succ1_body_bytes = codec
            .decode(Form::SignedSuccessor, &succ1)
            .unwrap()
            .field(0)
            .unwrap()
            .encoded();
        let succ1_body = codec.decode(Form::SignedBody, succ1_body_bytes).unwrap();
        let d2_commit_bytes = succ1_body
            .field(1)
            .unwrap()
            .items()
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .encoded();
        let d2_commit = codec.decode(Form::Commitment, d2_commit_bytes).unwrap();
        let mut commits: Vec<(Id, u64, Hash)> = vec![
            (
                d2_commit
                    .field(0)
                    .unwrap()
                    .bytes()
                    .unwrap()
                    .try_into()
                    .unwrap(),
                d2_commit.field(1).unwrap().uint().unwrap(),
                d2_commit
                    .field(2)
                    .unwrap()
                    .bytes()
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ),
            (rec.id, next_ver, sha256(&rec_wrap)),
        ];
        commits.sort_by_key(|(id, _, _)| *id);
        let mut body_buf = vec![0u8; 4096];
        let mut benc = Encoder::new(&mut body_buf);
        benc.array(4).unwrap();
        benc.uint(Form::SignedBody as u64).unwrap();
        benc.raw(&core_bytes).unwrap();
        benc.array(commits.len()).unwrap();
        for (id, ver, dig) in &commits {
            benc.array(3).unwrap();
            benc.bytes(id).unwrap();
            benc.uint(*ver).unwrap();
            benc.bytes(dig).unwrap();
        }
        benc.null().unwrap();
        let body = codec
            .validate(Form::SignedBody, benc.finish())
            .unwrap()
            .to_vec();
        let sig = d1.signing().sign_prehash(&sha256(&body));
        let mut sbuf = vec![0u8; body.len() + 80];
        let succ = signed_successor(&body, &sig, &mut sbuf).unwrap().to_vec();
        let next = r1.advance(&succ).unwrap();
        assert_eq!(
            main_client.mutate(
                &mut net,
                Operation::RosterCommit,
                &host_client::roster_commit(&succ, &[rec_wrap.as_slice()]).unwrap(),
            ),
            Ok(Outcome::Committed(next.checkpoint().head))
        );
        next
    };
    assert_eq!(r2.suite(), Suite::V1);
    assert_eq!(r2.min_suite(), Suite::V1);

    // Write a Suite 1 book record before upgrading
    let book = [0x7Bu8; 16];
    let locator = support::vector("Locator");
    let env_e0 = host_client::seal_position(
        &mut entropy(403),
        &content_key_e0,
        &Position {
            book,
            revision: 1,
            predecessor: None,
            binding: Binding::Writer(r2.checkpoint()),
            locator: &locator,
        },
    )
    .unwrap();
    assert_eq!(
        main_client.mutate(
            &mut net,
            Operation::RecordCas,
            &host_client::record_cas(None, &env_e0).unwrap(),
        ),
        Ok(Outcome::Committed(sha256(&env_e0)))
    );

    // 2. Perform live atomic `kind = 8` Suite 1 -> Suite 2 upgrade rotation!
    let upgrade_plan = UpgradePlan {
        new_suite: Suite::V2,
        new_min_suite: Suite::V2,
        devices: &[(&d1.id, &d1.xwing_pub), (&d2.id, &d2.xwing_pub)],
        recovery: Some(&rec.xwing_pub),
    };
    let mut up_core_buf = vec![0u8; 16_384];
    let up_core = r2
        .upgrade_suite_core(&upgrade_plan, &mut up_core_buf)
        .unwrap();
    let up_core_hash = sha256(up_core);

    let mut intent_buf = [0u8; 128];
    let intent_bytes = cutover::intent(&r2.checkpoint(), &up_core_hash, &mut intent_buf)
        .unwrap()
        .to_vec();
    let intent_digest = sha256(&intent_bytes);
    let intent_sig = d1.signing().sign_prehash(&intent_digest);

    let frozen = main_client
        .begin_cutover(&mut net, &intent_bytes, &intent_sig)
        .unwrap();
    assert_eq!(frozen.len(), 1);
    assert_eq!(frozen[0].book, book);

    let content_key_e1 = [0x88u8; 32];
    let target_cp = Checkpoint {
        collection,
        head: [0u8; 32],
        version: r2.checkpoint().version + 1,
        epoch: r2.checkpoint().epoch + 1,
    };
    let migrated_env = host_client::seal_position(
        &mut entropy(404),
        &content_key_e1,
        &Position {
            book,
            revision: 2,
            predecessor: Some(frozen[0].digest),
            binding: Binding::Migration {
                parent: r2.checkpoint(),
                target: target_cp,
                core: up_core_hash,
            },
            locator: &locator,
        },
    )
    .unwrap();
    let migrated_digest = sha256(&migrated_env);
    assert_eq!(
        main_client.mutate(
            &mut net,
            Operation::CutoverStage,
            &host_client::cutover_stage(&intent_digest, &migrated_env).unwrap(),
        ),
        Ok(Outcome::Committed(migrated_digest))
    );

    let manifest = single_row_manifest(frozen[0], &migrated_digest);
    let mut up_body = vec![0u8; 16_384];
    let mut up_wraps = vec![[0u8; MAX_ROTATION_WRAP_V2]; 9];
    let upgrade = r2
        .upgrade_suite(
            &upgrade_plan,
            &manifest,
            &mut entropy(405),
            (&id_key, &content_key_e1),
            &mut scratch,
            (&mut up_body, &mut up_wraps),
        )
        .unwrap();
    let up_sig = d1.signing().sign_prehash(&sha256(upgrade.body));
    let mut up_succ_buf = vec![0u8; upgrade.body.len() + 80];
    let up_succ = signed_successor(upgrade.body, &up_sig, &mut up_succ_buf)
        .unwrap()
        .to_vec();
    let up_wraps_vec: Vec<Vec<u8>> = upgrade.issued().map(|w| w.to_vec()).collect();
    assert_eq!(up_wraps_vec.len(), 3);

    let r3 = r2.advance(&up_succ).unwrap();
    assert_eq!(r3.suite(), Suite::V2);
    assert_eq!(r3.min_suite(), Suite::V2);
    assert_eq!(
        main_client.mutate(
            &mut net,
            Operation::CutoverCommit,
            &host_client::cutover_commit(&intent_digest, &up_succ, &up_wraps_vec).unwrap(),
        ),
        Ok(Outcome::Committed(r3.checkpoint().head))
    );

    // Member device reads its Suite 2 wrap and verifies the kind = 8 migrated record!
    let wrap_reply = member_client
        .call(
            &mut net,
            Operation::WrapRead,
            &host_client::wrap_read(&r3.checkpoint().head, &d2.id),
        )
        .unwrap();
    let member_wrap = host_client::wrap(&wrap_reply).unwrap().unwrap();
    let opened = EnrollmentWrap::verify(&r3, &r3, &d2.id, member_wrap)
        .unwrap()
        .open_with_scratch(&d2.xwing_seed, &mut scratch)
        .unwrap();
    assert_eq!(*opened.id, id_key);
    assert_eq!(*opened.content, content_key_e1);

    // Verify client Envelope::verify_migration accepts kind = 8 rotations!
    let read_migrated = member_client
        .call(
            &mut net,
            Operation::RecordRead,
            &host_client::record_read(&book),
        )
        .unwrap();
    let wire_client::Read::Record(env) =
        wire_client::Read::decode(P256::HOST, &read_migrated, &collection, &book).unwrap()
    else {
        panic!("expected migrated record");
    };
    let signed_up =
        newt_hub_protocol::roster::SignedSuccessor::decode(P256::HOST, &up_succ).unwrap();
    let proof = env
        .verify_migration(&r3.checkpoint(), &signed_up, |v| match v {
            2 => Some(r2.checkpoint().head),
            3 => Some(r3.checkpoint().head),
            _ => None,
        })
        .unwrap();
    let mut bucket = [0u8; 512];
    let opened_loc = env
        .admit_migration(&proof)
        .unwrap()
        .open(&content_key_e1, &mut bucket)
        .unwrap();
    assert_eq!(opened_loc, locator.as_slice());

    // 3. Post-upgrade Suite 1 downgrade refusals across RosterCommit and CutoverCommit
    //    (including kind = 1 add, kind = 2 removal, and kind = 7 recovery takeover!)
    let d3 = DeviceKeys::new(32);

    // (a) RosterCommit attempting Suite 1 kind = 1 add on a Suite 2 / min_suite = 2 collection
    let (downgrade_add_succ, downgrade_add_wrap) = build_downgraded_v1_successor(
        &codec,
        &r3,
        1,
        &[(&d1, 1), (&d2, 2), (&d3, 2)],
        Some(&rec),
        &d1.signing(),
        None,
        (&id_key, &content_key_e1),
        410,
    );
    assert_eq!(
        main_client.mutate(
            &mut net,
            Operation::RosterCommit,
            &host_client::roster_commit(&downgrade_add_succ, &[downgrade_add_wrap[0].as_slice()])
                .unwrap(),
        ),
        Err(ClientError::Refused),
        "RosterCommit must refuse Suite 1 downgrade after kind = 8 upgrade"
    );

    // (b) CutoverCommit attempting Suite 1 kind = 7 recovery takeover downgrade!
    let d_new_auth = DeviceKeys::new(33);
    let (k7_downgrade_succ, k7_downgrade_wraps, k7_core_hash) =
        build_downgraded_v1_rotation_with_core(
            &codec,
            &r3,
            7,
            &[(&d_new_auth, 1), (&d2, 2)],
            Some(&rec),
            &rec.signing(),
            &single_row_manifest(
                cutover::Source {
                    book,
                    revision: 2,
                    digest: migrated_digest,
                },
                &[0x99u8; 32],
            ),
            (&id_key, &[0x99u8; 32]),
            411,
        );
    let mut k7_intent_buf = [0u8; 128];
    let k7_intent = cutover::intent(&r3.checkpoint(), &k7_core_hash, &mut k7_intent_buf)
        .unwrap()
        .to_vec();
    let k7_intent_digest = sha256(&k7_intent);
    let k7_intent_sig = d1.signing().sign_prehash(&k7_intent_digest);
    let begin_req = {
        let mut b = [0u8; 512];
        cutover::begin(&k7_intent, &k7_intent_sig, &mut b)
            .unwrap()
            .request()
            .to_vec()
    };
    let begin_reply = main_client
        .call(&mut net, Operation::CutoverBegin, &begin_req)
        .unwrap();
    let service = Service {
        origin: &hub.origin,
        grant: &grant1,
        collection: &collection,
    };
    let fence = cutover::began(&service, &sha256(&begin_req), &k7_intent, &begin_reply)
        .unwrap()
        .fence()
        .unwrap();
    assert_eq!(
        main_client.mutate(
            &mut net,
            Operation::CutoverCommit,
            &host_client::cutover_commit(
                &k7_intent_digest,
                &k7_downgrade_succ,
                &k7_downgrade_wraps
            )
            .unwrap(),
        ),
        Err(ClientError::Refused),
        "CutoverCommit must refuse Suite 1 downgrade via kind = 7 recovery takeover"
    );

    // Abort the failed kind = 7 downgrade fence before testing the next kind = 7 variant.
    let abort_sig = d1
        .signing()
        .sign_prehash(&cutover::abort_digest(&k7_intent_digest, &fence).unwrap());
    let mut ab_buf = [0u8; 256];
    let abort_req = cutover::abort(&k7_intent_digest, &fence, &abort_sig, &mut ab_buf)
        .unwrap()
        .request()
        .to_vec();
    assert_eq!(
        main_client.mutate(&mut net, Operation::CutoverAbort, &abort_req),
        Ok(Outcome::Committed(fence))
    );

    // Also verify a Suite 2 kind = 7 recovery takeover that is completely valid
    // (staged replacement + manifest + wraps + recovery signature) EXCEPT for
    // lowering min_suite from 2 to 1 is refused by CutoverCommit!
    let (_, _, k7_min1_core_hash) = build_suite2_k7_with_min_suite(
        &codec,
        &r3,
        &[(&d_new_auth, 1), (&d2, 2)],
        &rec,
        Suite::V1,
        &empty_manifest(),
        (&id_key, &[0xABu8; 32]),
        412,
    );
    let mut min1_intent_buf = [0u8; 128];
    let min1_intent = cutover::intent(&r3.checkpoint(), &k7_min1_core_hash, &mut min1_intent_buf)
        .unwrap()
        .to_vec();
    let min1_intent_digest = sha256(&min1_intent);
    let min1_intent_sig = d1.signing().sign_prehash(&min1_intent_digest);
    let frozen_k7 = main_client
        .begin_cutover(&mut net, &min1_intent, &min1_intent_sig)
        .unwrap();
    assert_eq!(frozen_k7.len(), 1);
    let target_k7_cp = Checkpoint {
        collection,
        head: [0u8; 32],
        version: r3.checkpoint().version + 1,
        epoch: r3.checkpoint().epoch + 1,
    };
    let k7_migrated_env = host_client::seal_position(
        &mut entropy(414),
        &[0xABu8; 32],
        &Position {
            book,
            revision: 3,
            predecessor: Some(frozen_k7[0].digest),
            binding: Binding::Migration {
                parent: r3.checkpoint(),
                target: target_k7_cp,
                core: k7_min1_core_hash,
            },
            locator: &locator,
        },
    )
    .unwrap();
    let k7_migrated_digest = sha256(&k7_migrated_env);
    assert_eq!(
        main_client.mutate(
            &mut net,
            Operation::CutoverStage,
            &host_client::cutover_stage(&min1_intent_digest, &k7_migrated_env).unwrap(),
        ),
        Ok(Outcome::Committed(k7_migrated_digest))
    );
    let k7_min1_manifest = single_row_manifest(frozen_k7[0], &k7_migrated_digest);
    let (k7_min1_succ, k7_min1_wraps, k7_min1_core_hash_check) = build_suite2_k7_with_min_suite(
        &codec,
        &r3,
        &[(&d_new_auth, 1), (&d2, 2)],
        &rec,
        Suite::V1,
        &k7_min1_manifest,
        (&id_key, &[0xABu8; 32]),
        412,
    );
    assert_eq!(k7_min1_core_hash_check, k7_min1_core_hash);
    assert_eq!(
        main_client.mutate(
            &mut net,
            Operation::CutoverCommit,
            &host_client::cutover_commit(&min1_intent_digest, &k7_min1_succ, &k7_min1_wraps)
                .unwrap(),
        ),
        Err(ClientError::Refused),
        "CutoverCommit must refuse kind = 7 recovery lowering min_suite from 2 to 1"
    );

    // Verify normal Suite 2 kind = 7 keeping min_suite = 2 is accepted by VerifiedRoster::advance
    let (k7_valid_succ, _, _) = build_suite2_k7_with_min_suite(
        &codec,
        &r3,
        &[(&d_new_auth, 1), (&d2, 2)],
        &rec,
        Suite::V2,
        &empty_manifest(),
        (&id_key, &[0xACu8; 32]),
        413,
    );
    let r4_k7 = r3.advance(&k7_valid_succ).unwrap();
    assert_eq!(r4_k7.suite(), Suite::V2);
    assert_eq!(r4_k7.min_suite(), Suite::V2);
}

#[allow(clippy::too_many_arguments)]
fn build_wrap_v1(
    codec: &Codec<'_>,
    core_hash: &Hash,
    at: Checkpoint,
    recipient: &Id,
    role: u8,
    wrap_pk: &[u8; 32],
    keys: (&[u8; 32], &[u8; 32]),
    rng: &mut NetworkEntropy<StreamRng>,
) -> Vec<u8> {
    let mut header_buf = [0u8; 160];
    let mut enc = Encoder::new(&mut header_buf);
    enc.array(9).unwrap();
    enc.uint(Form::WrapHeader as u64).unwrap();
    enc.bytes(core_hash).unwrap();
    enc.uint(at.version).unwrap();
    enc.uint(at.epoch).unwrap();
    enc.bytes(&at.collection).unwrap();
    enc.uint(1).unwrap();
    enc.bytes(recipient).unwrap();
    enc.uint(u64::from(role)).unwrap();
    enc.bytes(wrap_pk).unwrap();
    let header = enc.finish();
    let mut info = header.to_vec();
    info[1] = Form::WrapInfo as u8;
    let mut payload = [0u8; 86];
    {
        let mut penc = Encoder::new(&mut payload[..70]);
        penc.array(3).unwrap();
        penc.uint(Form::WrapPayload as u64).unwrap();
        penc.bytes(keys.0).unwrap();
        penc.bytes(keys.1).unwrap();
    }
    let sealed =
        newt_hub_protocol::crypto::seal_wrap(rng, wrap_pk, &info, header, &mut payload[..70])
            .unwrap();
    payload[70..].copy_from_slice(&sealed.tag);
    let mut out = [0u8; MAX_WRAP_V1];
    let mut wenc = Encoder::new(&mut out);
    wenc.array(4).unwrap();
    wenc.uint(Form::Wrap as u64).unwrap();
    wenc.raw(header).unwrap();
    wenc.bytes(&sealed.encapsulation).unwrap();
    wenc.bytes(&payload).unwrap();
    codec.validate(Form::Wrap, wenc.finish()).unwrap().to_vec()
}

#[allow(clippy::too_many_arguments)]
fn build_wrap_v2(
    codec: &Codec<'_>,
    core_hash: &Hash,
    at: Checkpoint,
    recipient: &Id,
    role: u8,
    wrap_pk: &[u8; 1216],
    keys: (&[u8; 32], &[u8; 32]),
    rng: &mut NetworkEntropy<StreamRng>,
    scratch: &mut [u8],
) -> Vec<u8> {
    let pk_hash = newt_hub_protocol::crypto::wrap_pk_hash_v2(wrap_pk);
    let mut header_buf = [0u8; 160];
    let mut enc = Encoder::new(&mut header_buf);
    enc.array(9).unwrap();
    enc.uint(Form::WrapHeader as u64).unwrap();
    enc.bytes(core_hash).unwrap();
    enc.uint(at.version).unwrap();
    enc.uint(at.epoch).unwrap();
    enc.bytes(&at.collection).unwrap();
    enc.uint(2).unwrap();
    enc.bytes(recipient).unwrap();
    enc.uint(u64::from(role)).unwrap();
    enc.bytes(&pk_hash).unwrap();
    let header = enc.finish();
    let mut info = header.to_vec();
    info[1] = Form::WrapInfo as u8;
    let mut payload = [0u8; 86];
    {
        let mut penc = Encoder::new(&mut payload[..70]);
        penc.array(3).unwrap();
        penc.uint(Form::WrapPayload as u64).unwrap();
        penc.bytes(keys.0).unwrap();
        penc.bytes(keys.1).unwrap();
    }
    let sealed = newt_hub_protocol::crypto::seal_wrap_v2(
        rng,
        wrap_pk,
        &info,
        header,
        &mut payload[..70],
        scratch,
    )
    .unwrap();
    payload[70..].copy_from_slice(&sealed.tag);
    let mut out = vec![0u8; MAX_WRAP_V2];
    let mut wenc = Encoder::new(&mut out);
    wenc.array(4).unwrap();
    wenc.uint(Form::Wrap as u64).unwrap();
    wenc.raw(header).unwrap();
    wenc.bytes(&sealed.encapsulation).unwrap();
    wenc.bytes(&payload).unwrap();
    codec.validate(Form::Wrap, wenc.finish()).unwrap().to_vec()
}

#[allow(clippy::too_many_arguments)]
fn build_downgraded_v1_successor(
    codec: &Codec<'_>,
    parent: &VerifiedRoster,
    kind: u64,
    devices: &[(&DeviceKeys, u8)],
    recovery: Option<&DeviceKeys>,
    signer: &SecretSigner,
    manifest: Option<&[u8]>,
    keys: (&[u8; 32], &[u8; 32]),
    seed: u64,
) -> (Vec<u8>, Vec<Vec<u8>>) {
    let (succ, wraps, _) = build_downgraded_v1_inner(
        codec, parent, kind, devices, recovery, signer, manifest, keys, seed,
    );
    (succ, wraps)
}

#[allow(clippy::too_many_arguments)]
fn build_downgraded_v1_rotation_with_core(
    codec: &Codec<'_>,
    parent: &VerifiedRoster,
    kind: u64,
    devices: &[(&DeviceKeys, u8)],
    recovery: Option<&DeviceKeys>,
    signer: &SecretSigner,
    manifest: &[u8],
    keys: (&[u8; 32], &[u8; 32]),
    seed: u64,
) -> (Vec<u8>, Vec<Vec<u8>>, Hash) {
    build_downgraded_v1_inner(
        codec,
        parent,
        kind,
        devices,
        recovery,
        signer,
        Some(manifest),
        keys,
        seed,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_downgraded_v1_inner(
    codec: &Codec<'_>,
    parent: &VerifiedRoster,
    kind: u64,
    devices: &[(&DeviceKeys, u8)],
    recovery: Option<&DeviceKeys>,
    signer: &SecretSigner,
    manifest: Option<&[u8]>,
    keys: (&[u8; 32], &[u8; 32]),
    seed: u64,
) -> (Vec<u8>, Vec<Vec<u8>>, Hash) {
    let at = parent.checkpoint();
    let rotates = manifest.is_some();
    let next_ver = at.version + 1;
    let next_epoch = at.epoch + u64::from(rotates);

    let mut sorted = devices.to_vec();
    sorted.sort_by_key(|(d, _)| d.id);

    let mut core_buf = vec![0u8; 4096];
    let mut enc = Encoder::new(&mut core_buf);
    enc.array(10).unwrap();
    for v in [Form::Core as u64, 1, 1] {
        enc.uint(v).unwrap();
    }
    enc.bytes(&at.collection).unwrap();
    enc.bytes(&at.head).unwrap();
    for v in [kind, next_ver, next_epoch] {
        enc.uint(v).unwrap();
    }
    enc.array(sorted.len()).unwrap();
    for (d, role) in &sorted {
        enc.raw(&d.descriptor(Suite::V1, *role)).unwrap();
    }
    match recovery {
        Some(r) => enc.raw(&r.recovery_descriptor(Suite::V1)).unwrap(),
        None => enc.null().unwrap(),
    }
    let core_bytes = codec.validate(Form::Core, enc.finish()).unwrap().to_vec();
    let core_hash = sha256(&core_bytes);

    let mut recipients: Vec<(Id, u8, [u8; 32])> = sorted
        .iter()
        .map(|(d, r)| (d.id, *r, d.x25519_pub))
        .collect();
    if let Some(r) = recovery {
        recipients.push((r.id, 3, r.x25519_pub));
    }
    recipients.sort_by_key(|(id, _, _)| *id);

    let mut rng = entropy(seed);
    let mut wraps = Vec::new();
    let mut commits = Vec::new();
    for (id, role, pk) in &recipients {
        let w = build_wrap_v1(
            codec,
            &core_hash,
            Checkpoint {
                version: next_ver,
                epoch: next_epoch,
                ..at
            },
            id,
            *role,
            pk,
            keys,
            &mut rng,
        );
        commits.push((*id, next_ver, sha256(&w)));
        wraps.push(w);
    }

    let mut body_buf = vec![0u8; 8192];
    let mut benc = Encoder::new(&mut body_buf);
    benc.array(4).unwrap();
    benc.uint(Form::SignedBody as u64).unwrap();
    benc.raw(&core_bytes).unwrap();
    benc.array(commits.len()).unwrap();
    for (id, ver, dig) in &commits {
        benc.array(3).unwrap();
        benc.bytes(id).unwrap();
        benc.uint(*ver).unwrap();
        benc.bytes(dig).unwrap();
    }
    match manifest {
        Some(m) => benc.raw(m).unwrap(),
        None => benc.null().unwrap(),
    }
    let body = codec
        .validate(Form::SignedBody, benc.finish())
        .unwrap()
        .to_vec();
    let sig = signer.sign_prehash(&sha256(&body));
    let mut sbuf = vec![0u8; body.len() + 80];
    let succ = signed_successor(&body, &sig, &mut sbuf).unwrap().to_vec();
    (succ, wraps, core_hash)
}

#[allow(clippy::too_many_arguments)]
fn build_suite2_k7_with_min_suite(
    codec: &Codec<'_>,
    parent: &VerifiedRoster,
    devices: &[(&DeviceKeys, u8)],
    recovery: &DeviceKeys,
    min_suite: Suite,
    manifest: &[u8],
    keys: (&[u8; 32], &[u8; 32]),
    seed: u64,
) -> (Vec<u8>, Vec<Vec<u8>>, Hash) {
    let at = parent.checkpoint();
    let next_ver = at.version + 1;
    let next_epoch = at.epoch + 1;
    let mut sorted = devices.to_vec();
    sorted.sort_by_key(|(d, _)| d.id);

    let mut core_buf = vec![0u8; 16_384];
    let mut enc = Encoder::new(&mut core_buf);
    enc.array(11).unwrap();
    for v in [Form::Core as u64, 1, 2] {
        enc.uint(v).unwrap();
    }
    enc.bytes(&at.collection).unwrap();
    enc.bytes(&at.head).unwrap();
    for v in [7u64, next_ver, next_epoch] {
        enc.uint(v).unwrap();
    }
    enc.array(sorted.len()).unwrap();
    for (d, role) in &sorted {
        enc.raw(&d.descriptor(Suite::V2, *role)).unwrap();
    }
    enc.raw(&recovery.recovery_descriptor(Suite::V2)).unwrap();
    enc.uint(min_suite.as_u64()).unwrap();
    let core_bytes = codec.validate(Form::Core, enc.finish()).unwrap().to_vec();
    let core_hash = sha256(&core_bytes);

    let mut recipients: Vec<(Id, u8, &[u8; 1216])> = sorted
        .iter()
        .map(|(d, r)| (d.id, *r, &d.xwing_pub))
        .collect();
    recipients.push((recovery.id, 3, &recovery.xwing_pub));
    recipients.sort_by_key(|(id, _, _)| *id);

    let mut rng = entropy(seed);
    let mut scratch = vec![0u8; 20_480];
    let mut wraps = Vec::new();
    let mut commits = Vec::new();
    for (id, role, pk) in recipients {
        let w = build_wrap_v2(
            codec,
            &core_hash,
            Checkpoint {
                version: next_ver,
                epoch: next_epoch,
                ..at
            },
            &id,
            role,
            pk,
            keys,
            &mut rng,
            &mut scratch,
        );
        commits.push((id, next_ver, sha256(&w)));
        wraps.push(w);
    }

    let mut body_buf = vec![0u8; 20_480];
    let mut benc = Encoder::new(&mut body_buf);
    benc.array(4).unwrap();
    benc.uint(Form::SignedBody as u64).unwrap();
    benc.raw(&core_bytes).unwrap();
    benc.array(commits.len()).unwrap();
    for (id, ver, dig) in &commits {
        benc.array(3).unwrap();
        benc.bytes(id).unwrap();
        benc.uint(*ver).unwrap();
        benc.bytes(dig).unwrap();
    }
    benc.raw(manifest).unwrap();
    let body = codec
        .validate(Form::SignedBody, benc.finish())
        .unwrap()
        .to_vec();
    let sig = recovery.signing().sign_prehash(&sha256(&body));
    let mut sbuf = vec![0u8; body.len() + 80];
    let succ = signed_successor(&body, &sig, &mut sbuf).unwrap().to_vec();
    (succ, wraps, core_hash)
}
