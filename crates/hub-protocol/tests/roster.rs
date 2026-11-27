#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

use newt_hub_protocol::{
    crypto::sha256,
    roster::{Error, P256, VerifiedRoster},
};

fn fixture(name: &str) -> Vec<u8> {
    let line = include_str!("fixtures/roster.txt")
        .lines()
        .find_map(|line| line.split_once(' ').filter(|(label, _)| *label == name))
        .unwrap()
        .1;
    line.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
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
            (5, "wrong-recovery-signer", Error::Signature),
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
