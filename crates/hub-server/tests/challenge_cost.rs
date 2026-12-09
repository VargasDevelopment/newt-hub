//! Release benchmark for challenge issuance and a challenge followed by a signed read.
//! cargo test --offline --locked --release -p newt-hub-server --test challenge_cost -- --ignored --nocapture
mod support;

use std::time::Instant;

use newt_hub_protocol::{
    client::{Body, Challenge, Request, Service},
    crypto::sha256,
    hub::{
        Hub, Operation,
        client::Signer,
        storage::{Collection, Storage, Transaction},
    },
    roster::{P256, SignedSuccessor},
};
use newt_hub_server::{SystemEntropy, sqlite::SqliteStorage};
use support::{Key, Scratch, fixture, hex};

#[test]
#[ignore = "timing benchmark"]
fn sqlite_challenge_cost_at_zero_and_sixty_four_successors() {
    const ORIGIN: &str = "https://hub.example.com";
    const SAMPLES: u32 = 256;
    // Keep SQLite on the build filesystem even when the OS temp dir is tmpfs.
    let binary = std::env::current_exe().unwrap();
    let target = binary.parent().unwrap().parent().unwrap().parent().unwrap();
    let scratch = Scratch::under(target);
    let genesis = fixture("genesis");
    let id = sha256(&genesis);
    let chain: Vec<_> = include_str!("../../hub-protocol/tests/fixtures/roster-limit.txt")
        .lines()
        .take(64)
        .map(hex)
        .collect();
    assert_eq!(chain.len(), 64);

    for (successors, device, scalar) in [(&chain[..0], [1; 16], 2), (&chain[..], [2; 16], 4)] {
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

        let key = Key::new(scalar);
        let service = Service {
            origin: ORIGIN,
            grant: &grant,
            collection: &id,
        };
        let mut buffer = [0; 192];
        let head = successors.last().map_or(id, |signed| {
            SignedSuccessor::decode(P256::HOST, signed)
                .unwrap()
                .head()
                .unwrap()
        });
        let mut read = Body::new(&Request::RosterRead { after: Some(&head) }, &mut buffer).unwrap();
        let mut signed_read = || {
            let reply = hub.handle(Operation::Challenge, &body, 1).unwrap();
            let signed = read
                .sign(&service, Challenge::decode(&reply).unwrap(), |digest| {
                    Ok(key.sign_prehash(digest))
                })
                .unwrap();
            hub.handle(Operation::RosterRead, signed, 1).unwrap();
        };
        signed_read(); // Warm the roster cache.
        let started = Instant::now();
        for _ in 0..SAMPLES {
            signed_read();
        }
        eprintln!(
            "{} successors, {} challenge + signed read pairs: {:?}/pair",
            successors.len(),
            SAMPLES,
            started.elapsed() / SAMPLES,
        );
    }
}
