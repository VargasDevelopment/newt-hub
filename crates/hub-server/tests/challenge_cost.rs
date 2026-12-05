//! Release benchmark for the SQLite transaction behind /v1/challenge.
//! cargo test --offline --locked --release -p newt-hub-server --test challenge_cost -- --ignored --nocapture
mod support;

use std::time::Instant;

use newt_hub_protocol::{
    crypto::sha256,
    hub::{
        Hub, Operation,
        storage::{Collection, Storage, Transaction},
    },
};
use newt_hub_server::{SystemEntropy, sqlite::SqliteStorage};
use support::{Scratch, fixture, hex};

#[test]
#[ignore = "timing benchmark"]
fn sqlite_challenge_cost_at_zero_and_sixty_four_successors() {
    const ORIGIN: &str = "https://hub.example.com";
    const SAMPLES: u32 = 256;
    let scratch = Scratch::new();
    let genesis = fixture("genesis");
    let id = sha256(&genesis);
    let chain: Vec<_> = include_str!("../../hub-protocol/tests/fixtures/roster-limit.txt")
        .lines()
        .take(64)
        .map(hex)
        .collect();
    assert_eq!(chain.len(), 64);

    for (successors, device) in [(&chain[..0], [1; 16]), (&chain[..], [2; 16])] {
        let mut storage = SqliteStorage::open(
            &scratch.0.join(format!("{}.sqlite", successors.len())),
            ORIGIN,
        )
        .unwrap();
        storage
            .transaction(|tx| {
                tx.save_collection(
                    id,
                    Collection {
                        genesis: genesis.clone(),
                        successors: successors.to_vec(),
                        fenced: false,
                    },
                )
            })
            .unwrap();
        let mut hub = Hub::new(ORIGIN, storage, SystemEntropy).unwrap();
        let grant = hub.issue_grant(id, device).unwrap();
        let body = [&[0x81, 0x50][..], &grant].concat();
        hub.handle(Operation::Challenge, &body, 1).unwrap();

        let started = Instant::now();
        for _ in 0..SAMPLES {
            hub.handle(Operation::Challenge, &body, 1).unwrap();
        }
        eprintln!(
            "{} successors, {} challenges: {:?}/challenge",
            successors.len(),
            SAMPLES,
            started.elapsed() / SAMPLES,
        );
    }
}
