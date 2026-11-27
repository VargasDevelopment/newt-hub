//! Development only: seed a new Hub database with one synthetic collection
//! and one device grant, so a test device can make real proof-bound calls.
//! The collection is the protocol crate's generated genesis fixture and the
//! device key is its fixture key, a public test value. Never use it for a
//! real collection.
//!
//! cargo run --locked -p newt-hub-server --example dev-seed -- \
//!     --origin https://hub.example.com:8443 --db .dev-hub/hub.sqlite

use std::{fmt::Write, path::PathBuf, process::ExitCode};

use newt_hub_protocol::hub::{Hub, valid_origin};
use newt_hub_server::{SystemEntropy, sqlite::SqliteStorage};

const DEVICE: [u8; 16] = [1; 16];
// The fixture service key of DEVICE is the P-256 scalar 2.
const DEVICE_KEY: [u8; 32] = {
    let mut scalar = [0; 32];
    scalar[31] = 2;
    scalar
};

fn genesis() -> Vec<u8> {
    let line = include_str!("../../hub-protocol/tests/fixtures/roster.txt")
        .lines()
        .find_map(|line| line.strip_prefix("genesis "))
        .expect("the fixtures name a genesis roster");
    (0..line.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&line[at..at + 2], 16).expect("fixture hex"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn args() -> Option<(String, PathBuf)> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match &args[..] {
        [o, origin, d, database] if o == "--origin" && d == "--db" => {
            Some((origin.clone(), database.into()))
        }
        _ => None,
    }
}

fn main() -> ExitCode {
    let Some((origin, database)) = args().filter(|(origin, _)| valid_origin(origin)) else {
        eprintln!("usage: dev-seed --origin https://HOST[:PORT] --db NEW.sqlite");
        return ExitCode::from(2);
    };
    // Seed only a file that does not exist yet, so real data is never mixed
    // with the synthetic collection.
    if database.exists() {
        eprintln!(
            "dev-seed: {} exists; seed only a new database",
            database.display()
        );
        return ExitCode::FAILURE;
    }
    let seeded = SqliteStorage::open(&database, &origin)
        .map_err(|error| error.to_string())
        .and_then(|storage| {
            let mut hub = Hub::new(&origin, storage, SystemEntropy)
                .map_err(|_| "the origin is invalid".to_owned())?;
            let collection = hub
                .install_collection(&genesis())
                .map_err(|error| format!("{error:?}"))?;
            let grant = hub
                .issue_grant(collection, DEVICE)
                .map_err(|error| format!("{error:?}"))?;
            Ok((collection, grant))
        });
    match seeded {
        Ok((collection, grant)) => {
            println!("origin={origin}");
            println!("collection={}", hex(&collection));
            println!("grant={}", hex(&grant));
            println!("device={}", hex(&DEVICE));
            println!("device_key={}", hex(&DEVICE_KEY));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("dev-seed: {error}");
            ExitCode::FAILURE
        }
    }
}
