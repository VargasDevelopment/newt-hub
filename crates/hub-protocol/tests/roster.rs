#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

#[allow(dead_code)]
mod support;

use std::cell::Cell;

use newt_hub_protocol::{
    crypto::sha256,
    ecdsa::{self, Blinding, Nonces, P256Port, Unavailable},
    roster::{Checkpoint, Error, P256, VerifiedRoster, signed_successor},
    verify::{HostPort, p256_point},
    wire::{Codec, Form, V1Bounds},
};

use support::hub::{Key, core, fresh, sign};

fn hex(line: &str) -> Vec<u8> {
    line.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn fixture(name: &str) -> Vec<u8> {
    hex(include_str!("fixtures/roster.txt")
        .lines()
        .find_map(|line| line.split_once(' ').filter(|(label, _)| *label == name))
        .unwrap()
        .1)
}

/// The legal chain, one successor per kind: 1, 3, 4, 5, 2, 7, 6.
const MAIN: [&str; 8] = [
    "genesis",
    "first-add",
    "transfer",
    "provision",
    "replace",
    "remove",
    "recover",
    "off",
];

fn main_chain() -> Vec<Vec<u8>> {
    MAIN.into_iter().map(fixture).collect()
}

/// Verify the given successors in order from genesis.
fn verify<'a>(genesis: &'a [u8], chain: impl IntoIterator<Item = &'a Vec<u8>>) -> VerifiedRoster {
    let anchor = VerifiedRoster::genesis(P256::HOST, &sha256(genesis), genesis).unwrap();
    chain
        .into_iter()
        .fold(anchor, |state, bytes| state.advance(bytes).unwrap())
}

/// The verified main-chain state at `label`.
fn state(chain: &[Vec<u8>], label: &str) -> VerifiedRoster {
    let end = MAIN.iter().position(|name| *name == label).unwrap();
    verify(&chain[0], &chain[1..=end])
}

#[test]
fn anchored_first_add_authenticates_the_wrap_and_rejects_another_child() {
    let genesis = fixture("genesis");
    let collection = sha256(&genesis);
    assert!(VerifiedRoster::genesis(P256::HOST, &[0; 32], &genesis).is_err());
    let genesis = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).unwrap();
    let first_add = fixture("first-add");
    let joined = genesis.advance(&first_add).unwrap();
    assert_eq!(joined.checkpoint().version, 1);
    assert_eq!(joined.checkpoint().epoch, 0);
    let wrap = fixture("first-wrap");
    assert!(joined.verify_wrap(&joined, &[2; 16], &wrap).is_ok());
    assert!(joined.verify_wrap(&joined, &[1; 16], &wrap).is_err());
    let mut changed = wrap.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(joined.verify_wrap(&joined, &[2; 16], &changed).is_err());
    assert!(joined.advance(&first_add).is_err());
    for (label, error) in [
        ("wrong-parent", Error::Parent),
        ("wrong-epoch", Error::Counter),
        ("wrong-signer", Error::Signature),
        ("missing-add-wrap", Error::Commitment),
        ("unexpected-genesis-wrap", Error::Commitment),
        ("orphan-commitment", Error::Commitment),
        ("add-with-manifest", Error::Manifest),
    ] {
        assert_eq!(
            genesis.advance(&fixture(label)).err(),
            Some(error),
            "{label}"
        );
    }
}

#[test]
fn carried_wrap_requires_the_original_issue_and_unchanged_commitment() {
    let genesis = fixture("genesis");
    let roster = VerifiedRoster::genesis(P256::HOST, &sha256(&genesis), &genesis).unwrap();
    let first_add = fixture("first-add");
    let issued = roster.advance(&first_add).unwrap();
    let provision = fixture("carry-provision");
    let head = issued.advance(&provision).unwrap();
    let wrap = fixture("first-wrap");
    assert!(head.verify_wrap(&issued, &[2; 16], &wrap).is_ok());
    assert_eq!(head.verify_wrap(&head, &[2; 16], &wrap), Err(Error::Wrap));
    assert_eq!(
        issued.advance(&fixture("carry-changed")).err(),
        Some(Error::Commitment)
    );
}

#[test]
fn verifies_each_transition_with_its_parent_signer_epoch_and_commitments() {
    let bytes: Vec<_> = [
        "genesis",
        "first-add",
        "transfer",
        "provision",
        "replace",
        "remove",
        "recover",
        "off",
    ]
    .into_iter()
    .map(fixture)
    .collect();
    let mut state = VerifiedRoster::genesis(P256::HOST, &sha256(&bytes[0]), &bytes[0]).unwrap();
    for (index, (bytes, epoch)) in bytes.iter().skip(1).zip([0, 0, 0, 1, 2, 3, 4]).enumerate() {
        for (parent, label, error) in [
            (1, "stale-transfer-wrap", Error::Commitment),
            (3, "retired-recovery-wrap", Error::Commitment),
            (4, "missing-manifest", Error::Manifest),
            (6, "stale-epoch-on-turn-off", Error::Counter),
        ] {
            if parent == index {
                assert_eq!(state.advance(&fixture(label)).err(), Some(error), "{label}");
            }
        }
        state = state.advance(bytes).unwrap();
        assert_eq!(state.checkpoint().version, index as u64 + 1);
        assert_eq!(state.checkpoint().epoch, epoch);
    }
}

// Each neighbor has legal counters and a valid signature from the parent's
// signer for its kind, so only the roster delta rule can reject it. MAIN holds
// the legal successor of every kind.
#[test]
fn every_transition_kind_rejects_an_illegal_neighbor() {
    let chain = main_chain();
    for (parent, label) in [
        ("first-add", "illegal-1-two-joiners"),
        ("replace", "illegal-2-nobody-leaves"),
        ("first-add", "illegal-3-new-wrap-key"),
        ("provision", "illegal-4-over-recovery"),
        ("provision", "illegal-5-reused-id"),
        ("transfer", "illegal-6-no-recovery"),
        ("remove", "illegal-7-reused-key"),
        ("first-add", "illegal-7-no-recovery"),
    ] {
        assert_eq!(
            state(&chain, parent).advance(&fixture(label)).err(),
            Some(Error::Transition),
            "{label}"
        );
    }
}

// Each forged successor has a legal twin signed by the right key.
#[test]
fn authority_signs_kinds_one_to_six_and_recovery_signs_only_kind_seven() {
    let chain = main_chain();
    let provision = state(&chain, "provision");
    for kind in [1, 2, 3, 6] {
        let legal = fixture(&format!("signer-{kind}-authority"));
        assert!(provision.advance(&legal).is_ok(), "{kind}");
        assert_eq!(
            provision
                .advance(&fixture(&format!("signer-{kind}-recovery")))
                .err(),
            Some(Error::Signature),
            "{kind}"
        );
    }
    let legal = fixture("signer-2-authority");
    let retiring = fixture("signer-2-retiring");
    assert_eq!(&legal[..legal.len() - 64], &retiring[..retiring.len() - 64]);
    assert!(
        newt_hub_protocol::verify::HostPort::verify(
            &support::hub::Key::new(1).public(),
            &sha256(&retiring[2..retiring.len() - 66]),
            retiring[retiring.len() - 64..].try_into().unwrap(),
        )
        .unwrap()
    );
    assert_eq!(provision.advance(&retiring).err(), Some(Error::Signature));
    // Kind 4 is signed by the recovery key it provisions. Kind 7 is signed by
    // the parent authority.
    for (parent, legal, forged) in [
        ("transfer", "provision", "signer-4-recovery"),
        ("provision", "replace", "signer-5-recovery"),
        ("remove", "recover", "wrong-recovery-signer"),
    ] {
        let parent = state(&chain, parent);
        assert!(parent.advance(&fixture(legal)).is_ok(), "{legal}");
        assert_eq!(
            parent.advance(&fixture(forged)).err(),
            Some(Error::Signature),
            "{forged}"
        );
    }
}

#[test]
fn the_chain_accepts_its_sixty_fourth_successor_and_refuses_the_next() {
    let genesis = fixture("genesis");
    let limit: Vec<_> = include_str!("fixtures/roster-limit.txt")
        .lines()
        .map(hex)
        .collect();
    assert_eq!(limit.len(), 65);
    let last = verify(&genesis, &limit[..64]);
    assert_eq!(last.checkpoint().version, 64);
    assert_eq!(last.advance(&limit[64]).err(), Some(Error::Counter));
}

thread_local! {
    static POINTS: Cell<usize> = const { Cell::new(0) };
    static VERIFIES: Cell<usize> = const { Cell::new(0) };
}

/// The host's port, counting what the roster asks of it.
struct Counted;

impl P256Port for Counted {
    fn point(encoded: &[u8; 65]) -> Result<bool, Unavailable> {
        POINTS.set(POINTS.get() + 1);
        HostPort::point(encoded)
    }

    fn verify(
        public: &[u8; 65],
        digest: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<bool, Unavailable> {
        VERIFIES.set(VERIFIES.get() + 1);
        HostPort::verify(public, digest, signature)
    }

    fn sign(
        secret: &[u8; 32],
        digest: &[u8; 32],
        nonces: &mut Nonces,
        blinding: &mut Blinding,
        signature: &mut [u8; 64],
    ) -> Result<(), Unavailable> {
        HostPort::sign(secret, digest, nonces, blinding, signature)
    }

    fn scrub() {}
}

/// (point checks, signature checks) that `work` asks for.
fn counts(work: impl FnOnce()) -> (usize, usize) {
    let before = (POINTS.get(), VERIFIES.get());
    work();
    (POINTS.get() - before.0, VERIFIES.get() - before.1)
}

fn signed_body(signed: &[u8]) -> Vec<u8> {
    let codec = Codec::new(&V1Bounds, p256_point);
    let signed = codec.decode(Form::SignedSuccessor, signed).unwrap();
    signed.field(0).unwrap().encoded().to_vec()
}

/// A successor over `body` by a fixture key, whose scalar is a small integer.
fn resign(body: &[u8], scalar: u8) -> Vec<u8> {
    let mut secret = [0; 32];
    secret[31] = scalar;
    let signature = ecdsa::sign::<HostPort>(&secret, &sha256(body), &mut fresh(1)).unwrap();
    let mut out = vec![0; body.len() + 68];
    signed_successor(body, &signature, &mut out)
        .unwrap()
        .to_vec()
}

// The device verifies a whole chain in one roster. A forged link is refused
// where it stands, and changes nothing: the true link still follows.
#[test]
fn a_whole_chain_verifies_in_place_and_a_forged_link_at_any_position_does_not() {
    const SIGNERS: [u8; 2] = [1, 3];
    let genesis = fixture("genesis");
    let chain: Vec<_> = include_str!("fixtures/roster-limit.txt")
        .lines()
        .map(hex)
        .take(64)
        .collect();
    let p256 = P256::of::<Counted>();
    let start = || VerifiedRoster::genesis(p256, &sha256(&genesis), &genesis).unwrap();

    let mut state = None;
    let of_genesis = counts(|| state = Some(start()));
    assert_eq!(of_genesis, (2, 0));
    let mut state = state.unwrap();
    for (index, link) in chain.iter().enumerate() {
        // Two devices, with two P-256 keys each, and one signature.
        let cost = counts(|| state.advance_in_place(link).unwrap());
        assert_eq!(cost, (4, 1), "{index}");
    }
    let head = state.checkpoint();
    assert_eq!(head.version, 64);

    let mut state = start();
    for (index, link) in chain.iter().enumerate() {
        let body = signed_body(link);
        // The first two links are the first authority's, then the two take turns.
        let signer = usize::from(index >= 2 && index % 2 == 0);
        assert_eq!(resign(&body, SIGNERS[signer]), *link, "{index}");

        let mut signature = link.clone();
        *signature.last_mut().unwrap() ^= 1;
        let other = resign(&body, SIGNERS[1 - signer]);
        let mut altered = link.clone();
        // The last commitment's digest ends the body, before its null manifest.
        let digest = link.len() - 66 - 2;
        altered[digest] ^= 1;
        for (forged, label) in [
            (signature, "signature"),
            (other, "signer"),
            (altered, "body"),
        ] {
            let before = state.checkpoint();
            assert_eq!(
                state.advance_in_place(&forged),
                Err(Error::Signature),
                "{label} at {index}"
            );
            assert_eq!(state.checkpoint(), before);
        }
        // Skipping, repeating or reordering a link finds another parent.
        for (at, other) in chain.iter().enumerate() {
            if at != index {
                let refused = state.advance_in_place(other);
                assert_eq!(refused, Err(Error::Parent), "{at} at {index}");
            }
        }
        state.advance_in_place(link).unwrap();
    }
    assert_eq!(state.checkpoint(), head);
}

#[test]
fn a_successor_of_a_full_roster_costs_eighteen_point_checks_and_one_signature() {
    let genesis = fixture("genesis");
    let chain: Vec<_> = include_str!("fixtures/roster-maximal.txt")
        .lines()
        .map(hex)
        .collect();
    let p256 = P256::of::<Counted>();
    let mut state = VerifiedRoster::genesis(p256, &sha256(&genesis), &genesis).unwrap();
    let mut cost = (0, 0);
    for link in &chain {
        cost = counts(|| state.advance_in_place(link).unwrap());
    }
    assert_eq!(cost, (18, 1));
}

#[test]
fn a_refused_successor_changes_nothing() {
    let chain = main_chain();
    let objects: Vec<_> = include_str!("fixtures/roster.txt")
        .lines()
        .map(|line| hex(line.split_once(' ').unwrap().1))
        .collect();
    let mut state = verify(&chain[0], []);
    let mut refused = 0;
    for link in &chain[1..] {
        for object in &objects {
            if state.advance(object).is_err() {
                let before = (state.checkpoint(), state.core_hash());
                assert!(state.advance_in_place(object).is_err());
                assert_eq!((state.checkpoint(), state.core_hash()), before);
                refused += 1;
            }
        }
        let next = state.advance(link).unwrap();
        state.advance_in_place(link).unwrap();
        assert_eq!(state.checkpoint(), next.checkpoint());
        assert_eq!(state.core_hash(), next.core_hash());
    }
    assert!(refused > 300, "{refused}");
}

// A stored body is the roster of its checkpoint, and of no other. The rebuilt
// state judges every successor as the verified one does.
#[test]
fn a_body_rebuilds_only_the_state_whose_head_it_is() {
    let chain = main_chain();
    let objects: Vec<_> = include_str!("fixtures/roster.txt")
        .lines()
        .map(|line| hex(line.split_once(' ').unwrap().1))
        .collect();
    let result = |state: &VerifiedRoster, object: &[u8]| {
        state
            .advance(object)
            .map(|next| (next.checkpoint(), next.core_hash()))
    };
    let mut state = verify(&chain[0], []);
    for link in &chain[1..] {
        state.advance_in_place(link).unwrap();
        let body = signed_body(link);
        let at = state.checkpoint();
        // The slot starts with a good state, which no error may leave behind.
        let load = |at: &Checkpoint, body: &[u8]| {
            let mut slot = Some(state.clone());
            let built = VerifiedRoster::from_body_into(&mut slot, P256::HOST, at, body);
            assert_eq!(slot.is_some(), built.is_ok());
            built.map(|()| slot.unwrap())
        };
        let rebuilt = load(&at, &body).unwrap();
        assert_eq!(rebuilt.checkpoint(), at);
        assert_eq!(rebuilt.core_hash(), state.core_hash());
        for object in &objects {
            assert_eq!(result(&rebuilt, object), result(&state, object));
        }

        for wrong in [
            Checkpoint {
                head: [0; 32],
                ..at
            },
            Checkpoint {
                collection: [0; 32],
                ..at
            },
            Checkpoint {
                version: at.version + 1,
                ..at
            },
            Checkpoint {
                epoch: at.epoch + 1,
                ..at
            },
        ] {
            assert_eq!(load(&wrong, &body).err(), Some(Error::Anchor));
        }
        for index in 0..body.len() {
            let mut altered = body.clone();
            altered[index] ^= 1;
            assert!(load(&at, &altered).is_err(), "{index}");
            assert!(load(&at, &body[..index]).is_err(), "{index}");
        }
        assert!(load(&at, &[&body[..], &[0]].concat()).is_err());
        assert!(load(&at, link).is_err(), "a successor is not a body");
    }
    let mut slot = Some(verify(&chain[0], []));
    let genesis = slot.as_ref().unwrap().checkpoint();
    assert!(VerifiedRoster::from_body_into(&mut slot, P256::HOST, &genesis, &chain[0]).is_err());
    slot = Some(state);
    let wrong = VerifiedRoster::genesis_into(&mut slot, P256::HOST, &[0; 32], &chain[0]);
    assert_eq!(wrong, Err(Error::Anchor));
    assert!(slot.is_none());
}

const NO: u8 = 0;
const YES: u8 = 1;

/// A port with fixed answers; any other number must not be asked for.
struct Says<const POINT: u8, const VERIFY: u8>;

impl<const POINT: u8, const VERIFY: u8> P256Port for Says<POINT, VERIFY> {
    fn point(_: &[u8; 65]) -> Result<bool, Unavailable> {
        assert!(POINT <= YES, "a point reached the port");
        Ok(POINT == YES)
    }

    fn verify(_: &[u8; 65], _: &[u8; 32], _: &[u8; 64]) -> Result<bool, Unavailable> {
        assert!(VERIFY <= YES, "a signature reached the port");
        Ok(VERIFY == YES)
    }

    fn sign(
        _: &[u8; 32],
        _: &[u8; 32],
        _: &mut Nonces,
        _: &mut Blinding,
        _: &mut [u8; 64],
    ) -> Result<(), Unavailable> {
        Err(Unavailable)
    }

    fn scrub() {}
}

// The device supplies its own P-256 port. The roster must consult it for both
// checks and still refuse high-s when the port accepts either s.
#[test]
fn injected_p256_port_decides_signatures_but_cannot_admit_high_s() {
    let genesis = fixture("genesis");
    let collection = sha256(&genesis);
    let high_s = fixture("high-s");
    let anchor = |port| VerifiedRoster::genesis(port, &collection, &genesis).unwrap();
    assert_eq!(
        VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
            .unwrap()
            .advance(&high_s)
            .err(),
        Some(Error::Signature)
    );
    let lenient = anchor(P256::of::<Says<YES, YES>>());
    assert!(lenient.advance(&fixture("wrong-signer")).is_ok());
    assert_eq!(lenient.advance(&high_s).err(), Some(Error::Signature));
    assert_eq!(
        anchor(P256::of::<Says<YES, NO>>())
            .advance(&fixture("first-add"))
            .err(),
        Some(Error::Signature)
    );
    let no_points = P256::of::<Says<NO, YES>>();
    assert_eq!(
        VerifiedRoster::genesis(no_points, &collection, &genesis).err(),
        Some(Error::Wire(newt_hub_protocol::Error::Key))
    );
}

const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// Add a small signed delta to a 32-byte big-endian scalar.
fn offset(base: [u8; 32], delta: i16) -> [u8; 32] {
    let mut out = base;
    let mut carry = delta;
    for byte in out.iter_mut().rev() {
        let sum = i16::from(*byte) + carry;
        *byte = u8::try_from(sum.rem_euclid(256)).unwrap();
        carry = sum.div_euclid(256);
    }
    out
}

/// floor(scalar / 2) for a 32-byte big-endian scalar.
fn halve(scalar: [u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let mut carry = 0;
    for (out, byte) in out.iter_mut().zip(scalar) {
        *out = carry << 7 | byte >> 1;
        carry = byte & 1;
    }
    out
}

// In-profile boundaries go to a port that accepts anything, so only the shared
// scalar checks decide. Out-of-profile scalars go to a port that panics if
// called. The signature is outside the signed body, so the head stays the same.
#[test]
fn scalars_outside_the_profile_never_reach_the_port() {
    let genesis = fixture("genesis");
    let anchor = |port| VerifiedRoster::genesis(port, &sha256(&genesis), &genesis).unwrap();
    let mut successor = fixture("first-add");
    let signature = successor.len() - 64;
    let zero = [0; 32];
    let half = halve(ORDER);
    for (r, s, accepted) in [
        (offset(zero, 1), offset(zero, 1), true),
        (offset(ORDER, -1), half, true),
        (zero, offset(zero, 1), false),
        (ORDER, offset(zero, 1), false),
        (offset(zero, 1), zero, false),
        (offset(zero, 1), offset(half, 1), false),
    ] {
        successor[signature..signature + 32].copy_from_slice(&r);
        successor[signature + 32..].copy_from_slice(&s);
        let port = if accepted {
            P256::of::<Says<YES, YES>>()
        } else {
            P256::of::<Says<YES, 2>>()
        };
        assert_eq!(
            anchor(port).advance(&successor).err(),
            (!accepted).then_some(Error::Signature),
            "r={r:02x?} s={s:02x?}"
        );
    }
}

// Each successor is copied into one buffer, which is overwritten after every
// step. The owned state must keep verifying, so it cannot depend on old input.
#[test]
fn two_maximal_rotations_verify_through_one_reused_buffer() {
    let genesis = fixture("genesis");
    let chain: Vec<_> = include_str!("fixtures/roster-maximal.txt")
        .lines()
        .map(hex)
        .collect();
    let mut buffer = vec![0; 64 * 1024];
    let mut state = VerifiedRoster::genesis(P256::HOST, &sha256(&genesis), &genesis).unwrap();
    for bytes in &chain {
        buffer[..bytes.len()].copy_from_slice(bytes);
        state = state.advance(&buffer[..bytes.len()]).unwrap();
        buffer.fill(0xa5);
    }
    let maximal = &chain[chain.len() - 2..];
    assert_eq!([maximal[0].len(), maximal[1].len()], [20_922; 2]);
    let codec = Codec::new(&V1Bounds, p256_point);
    let signed = codec.decode(Form::SignedSuccessor, &maximal[0]).unwrap();
    let old = codec
        .decode(Form::SignedBody, signed.field(0).unwrap().encoded())
        .unwrap();
    let mut compact = [0; 2_290];
    let mut out = newt_hub_protocol::Encoder::new(&mut compact);
    out.array(4).unwrap();
    out.uint(Form::SignedBody as u64).unwrap();
    out.raw(old.field(0).unwrap().encoded()).unwrap();
    out.raw(old.field(1).unwrap().encoded()).unwrap();
    newt_hub_protocol::merkle::Root {
        count: 4_096,
        hash: [5; 32],
    }
    .encode(&mut out)
    .unwrap();
    let compact = out.finish();
    assert_eq!(compact.len(), 2_290);
    codec.validate(Form::SignedBody, compact).unwrap();
    assert_eq!(state.checkpoint().version, 34);
    assert_eq!(state.checkpoint().epoch, 26);
}

#[test]
fn suite1_inline_successor_maxima_by_device_count() {
    use newt_hub_protocol::wire::MAX_DEVICES;

    let genesis = fixture("genesis");
    let chain: Vec<_> = include_str!("fixtures/roster-maximal.txt")
        .lines()
        .map(hex)
        .collect();
    let codec = Codec::new(&V1Bounds, p256_point);
    let body = signed_body(&chain[32]);
    let body = codec.decode(Form::SignedBody, &body).unwrap();
    let template = codec
        .decode(Form::Core, body.field(0).unwrap().encoded())
        .unwrap();
    let devices: Vec<_> = template
        .field(7)
        .unwrap()
        .items()
        .unwrap()
        .map(|device| device.unwrap().encoded())
        .collect();
    let recovery = template.field(8).unwrap().encoded();
    let manifest = body.field(2).unwrap().encoded();
    let mut parent = verify(&genesis, &chain[..25]);
    let sizes: [usize; MAX_DEVICES] = [
        19_235, 19_476, 19_717, 19_958, 20_199, 20_440, 20_681, 20_922,
    ];
    for (index, maximum) in sizes.into_iter().enumerate() {
        let count = index + 1;
        let checkpoint = parent.checkpoint();
        let devices = &devices[..count];
        let commitments: Vec<_> = devices
            .iter()
            .copied()
            .map(|device| (Form::Device, device))
            .chain([(Form::Recovery, recovery)])
            .map(|(form, descriptor)| {
                let descriptor = codec.decode(form, descriptor).unwrap();
                let id = descriptor
                    .field(0)
                    .unwrap()
                    .bytes()
                    .unwrap()
                    .try_into()
                    .unwrap();
                (id, checkpoint.version + 1, [3; 32])
            })
            .collect();
        // Both counters are already two bytes. The replacement keeps the
        // roster size and carries a new wrap commitment for every recipient.
        let core = core(&checkpoint, 5, devices, Some(recovery));
        let successor = sign(&core, &commitments, Some(manifest), &Key::new(1));
        parent.advance(&successor).unwrap();
        assert_eq!(successor.len(), maximum, "{count} devices");
        if count < MAX_DEVICES {
            parent.advance_in_place(&chain[24 + count]).unwrap();
        }
    }
}

// Each head commits to its mutated wrap, so only the named header field differs
// from the issuing state. The first test accepts the unmutated pair.
#[test]
fn a_wrap_header_must_match_every_issuing_field() {
    let genesis = fixture("genesis");
    let anchor = VerifiedRoster::genesis(P256::HOST, &sha256(&genesis), &genesis).unwrap();
    for field in [
        "core",
        "version",
        "epoch",
        "collection",
        "recipient",
        "role",
        "wrap-key",
    ] {
        let head = fixture(&format!("header-{field}-head"));
        let head = anchor.advance(&head).unwrap();
        assert_eq!(
            head.verify_wrap(&head, &[2; 16], &fixture(&format!("header-{field}-wrap"))),
            Err(Error::Wrap),
            "{field}"
        );
    }
}

// Two branches join the same member at version 3 with identical commitment
// rows, in epochs 1 and 0. Only the issuing epoch distinguishes them.
#[test]
fn a_wrap_from_a_same_version_state_in_another_epoch_is_rejected() {
    let genesis = fixture("genesis");
    let x = ["first-add", "epoch-x-remove", "epoch-x-join"].map(fixture);
    let y = ["first-add", "epoch-y-add", "epoch-y-join"].map(fixture);
    let (x, y) = (verify(&genesis, &x), verify(&genesis, &y));
    assert_eq!((x.checkpoint().epoch, y.checkpoint().epoch), (1, 0));
    let wrap = fixture("epoch-y-wrap");
    assert!(y.verify_wrap(&y, &[8; 16], &wrap).is_ok());
    assert_eq!(x.verify_wrap(&y, &[8; 16], &wrap), Err(Error::Wrap));
}

// A same-epoch sibling joins the member with another wrap key but commits the
// same row. The wrap must be sealed to the member the verifying state holds.
#[test]
fn a_wrap_for_a_sibling_member_with_other_keys_is_rejected() {
    let genesis = fixture("genesis");
    let y = ["first-add", "epoch-y-add", "epoch-y-join"].map(fixture);
    let other = ["first-add", "epoch-y-add", "sibling-y-join"].map(fixture);
    let (y, other) = (verify(&genesis, &y), verify(&genesis, &other));
    assert_eq!(y.checkpoint().epoch, other.checkpoint().epoch);
    let wrap = fixture("epoch-y-wrap");
    assert!(y.verify_wrap(&y, &[8; 16], &wrap).is_ok());
    assert_eq!(other.verify_wrap(&y, &[8; 16], &wrap), Err(Error::Wrap));
}

use newt_hub_protocol::roster::durable::{DurableRoster, Observation, Package, StoreError};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "newt-roster-{}-{}",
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

#[test]
fn adoption_requires_a_durable_checkpoint_and_rejects_rollback() {
    let dir = Scratch::new();
    let genesis = fixture("genesis");
    let collection = sha256(&genesis);
    let first = fixture("first-add");
    let mut roster = DurableRoster::initialize(&dir.0, &collection, &genesis).unwrap();
    let previous = roster.verified().unwrap().checkpoint();

    // Block the replacement before it can be synced or installed.
    fs::create_dir(dir.0.join("roster.next")).unwrap();
    assert!(matches!(roster.observe(&first), Err(StoreError::Io(_))));
    assert!(roster.verified().is_err());
    drop(roster);
    fs::remove_dir(dir.0.join("roster.next")).unwrap();

    let mut roster = DurableRoster::open(&dir.0, &collection).unwrap();
    assert_eq!(roster.verified().unwrap().checkpoint(), previous);
    assert_eq!(roster.observe(&first).unwrap(), Observation::Adopted);
    let current = roster.verified().unwrap().checkpoint();
    assert_eq!(current.version, 1);
    drop(roster);

    let mut roster = DurableRoster::open(&dir.0, &collection).unwrap();
    assert_eq!(roster.verified().unwrap().checkpoint(), current);
    assert_eq!(roster.observe(&first).unwrap(), Observation::Known);
    assert_eq!(roster.status(&previous.head).unwrap(), Observation::Known);
    assert_eq!(roster.verified().unwrap().checkpoint(), current);
    drop(roster);

    fs::remove_file(dir.0.join("roster.state")).unwrap();
    assert!(DurableRoster::open(&dir.0, &collection).is_err());
}

#[test]
fn a_lost_reply_retries_only_the_exact_durable_successor_after_reboot() {
    let dir = Scratch::new();
    let genesis = fixture("genesis");
    let collection = sha256(&genesis);
    let first = fixture("first-add");
    let package = Package {
        successor: first.clone(),
        wraps: vec![fixture("first-wrap")],
    };
    let mut roster = DurableRoster::initialize(&dir.0, &collection, &genesis).unwrap();
    assert!(DurableRoster::open(&dir.0, &collection).is_err());
    // The successor is staged only with exactly the wraps it issues.
    for wraps in [vec![], vec![fixture("first-wrap"); 2]] {
        assert!(matches!(
            roster.stage(|_| Ok(Package {
                successor: first.clone(),
                wraps,
            })),
            Err(StoreError::Protocol(Error::Wrap))
        ));
    }
    assert_eq!(roster.retry().unwrap(), None);
    roster
        .stage(|checkpoint| {
            assert_eq!(checkpoint.head, collection);
            Ok(package.clone())
        })
        .unwrap();
    assert_eq!(roster.verified().unwrap().checkpoint().version, 0);
    drop(roster);

    let mut roster = DurableRoster::open(&dir.0, &collection).unwrap();
    assert_eq!(roster.retry().unwrap(), Some(&package));
    assert!(matches!(
        roster.stage(|_| panic!("signed a competing child while pending")),
        Err(StoreError::Uncertain)
    ));
    assert_eq!(roster.retry().unwrap(), Some(&package));
    assert_eq!(roster.observe(&first).unwrap(), Observation::Adopted);
    assert_eq!(roster.retry().unwrap(), None);
    drop(roster);
    let roster = DurableRoster::open(&dir.0, &collection).unwrap();
    assert_eq!(roster.retry().unwrap(), None);
    assert_eq!(roster.verified().unwrap().checkpoint().version, 1);
}

#[test]
fn unknown_and_forged_heads_stay_pending_but_a_proven_fork_survives_reboot() {
    let dir = Scratch::new();
    let genesis = fixture("genesis");
    let collection = sha256(&genesis);
    let first = fixture("first-add");
    let mut roster = DurableRoster::initialize(&dir.0, &collection, &genesis).unwrap();
    roster.observe(&first).unwrap();
    roster.observe(&fixture("transfer")).unwrap();

    assert_eq!(roster.status(&[88; 32]).unwrap(), Observation::Pending);
    for label in ["wrong-parent", "wrong-signer"] {
        assert_eq!(
            roster.observe(&fixture(label)).unwrap(),
            Observation::Pending
        );
    }
    assert_eq!(roster.verified().unwrap().checkpoint().version, 2);
    assert_eq!(
        roster.observe(&fixture("first-alternative")).unwrap(),
        Observation::Frozen
    );
    drop(roster);

    let mut roster = DurableRoster::open(&dir.0, &collection).unwrap();
    assert!(matches!(roster.verified(), Err(StoreError::Frozen)));
    assert!(matches!(roster.retry(), Err(StoreError::Frozen)));
    assert!(matches!(
        roster.stage(|_| panic!("signed while frozen")),
        Err(StoreError::Frozen)
    ));
    assert_eq!(roster.observe(&first).unwrap(), Observation::Frozen);
}

// An oversized chain is refused on its sizes and count before anything is
// copied, locked or saved.
#[test]
fn install_refuses_an_oversized_chain_before_saving() {
    let genesis = fixture("genesis");
    let collection = sha256(&genesis);
    let first = fixture("first-add");
    let large = vec![0; 64 * 1024 + 1];
    let too_many = vec![first.as_slice(); 65];
    for (genesis, successors) in [
        (genesis.as_slice(), too_many.as_slice()),
        (large.as_slice(), &[][..]),
        (
            genesis.as_slice(),
            &[first.as_slice(), large.as_slice()][..],
        ),
    ] {
        let dir = Scratch::new();
        assert!(matches!(
            DurableRoster::install(&dir.0, &collection, genesis, successors),
            Err(StoreError::Protocol(Error::Wire(
                newt_hub_protocol::Error::Bound
            )))
        ));
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    }
}
