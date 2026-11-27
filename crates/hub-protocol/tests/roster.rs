#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

use newt_hub_protocol::{
    crypto::sha256,
    roster::{Error, P256, VerifiedRoster},
    verify::p256_point,
};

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
fn verify<'a>(
    genesis: &'a [u8],
    chain: impl IntoIterator<Item = &'a Vec<u8>>,
) -> VerifiedRoster<'a> {
    let anchor = VerifiedRoster::genesis(P256::HOST, &sha256(genesis), genesis).unwrap();
    chain
        .into_iter()
        .fold(anchor, |state, bytes| state.advance(bytes).unwrap())
}

/// The verified main-chain state at `label`.
fn state<'a>(chain: &'a [Vec<u8>], label: &str) -> VerifiedRoster<'a> {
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

fn accept_any(_: &[u8; 65], _: &[u8; 32], _: &[u8; 64]) -> bool {
    true
}

fn reject_any(_: &[u8; 65], _: &[u8; 32], _: &[u8; 64]) -> bool {
    false
}

fn reject_point(_: &[u8; 65]) -> bool {
    false
}

// The device supplies its own P-256 port. The roster must consult it for both
// checks and still refuse high-s when the port accepts either s.
#[test]
fn injected_p256_port_decides_signatures_but_cannot_admit_high_s() {
    let genesis = fixture("genesis");
    let collection = sha256(&genesis);
    let high_s = fixture("high-s");
    let anchor = |prehash| {
        VerifiedRoster::genesis(
            P256 {
                point: p256_point,
                prehash,
            },
            &collection,
            &genesis,
        )
        .unwrap()
    };
    assert_eq!(
        VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
            .unwrap()
            .advance(&high_s)
            .err(),
        Some(Error::Signature)
    );
    let lenient = anchor(accept_any);
    assert!(lenient.advance(&fixture("wrong-signer")).is_ok());
    assert_eq!(lenient.advance(&high_s).err(), Some(Error::Signature));
    assert_eq!(
        anchor(reject_any).advance(&fixture("first-add")).err(),
        Some(Error::Signature)
    );
    let no_points = P256 {
        point: reject_point,
        prehash: accept_any,
    };
    assert_eq!(
        VerifiedRoster::genesis(no_points, &collection, &genesis).err(),
        Some(Error::Wire(newt_hub_protocol::Error::Key))
    );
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

use newt_hub_protocol::roster::durable::{DurableRoster, Observation, StoreError};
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
    let mut roster = DurableRoster::initialize(&dir.0, &collection, &genesis).unwrap();
    assert!(DurableRoster::open(&dir.0, &collection).is_err());
    roster
        .stage(|checkpoint| {
            assert_eq!(checkpoint.head, collection);
            Ok(first.clone())
        })
        .unwrap();
    assert_eq!(roster.verified().unwrap().checkpoint().version, 0);
    drop(roster);

    let mut roster = DurableRoster::open(&dir.0, &collection).unwrap();
    assert_eq!(roster.retry().unwrap(), Some(first.as_slice()));
    assert!(matches!(
        roster.stage(|_| panic!("signed a competing child while pending")),
        Err(StoreError::Uncertain)
    ));
    assert_eq!(roster.retry().unwrap(), Some(first.as_slice()));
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
