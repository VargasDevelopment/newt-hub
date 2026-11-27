#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

use newt_hub_protocol::{
    crypto::sha256,
    roster::{Error, VerifiedRoster},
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
    assert!(VerifiedRoster::genesis(&[0; 32], &genesis).is_err());
    let genesis = VerifiedRoster::genesis(&collection, &genesis).unwrap();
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
    let roster = VerifiedRoster::genesis(&sha256(&genesis), &genesis).unwrap();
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
    let mut state = VerifiedRoster::genesis(&sha256(&bytes[0]), &bytes[0]).unwrap();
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
