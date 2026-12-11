//! Development only: seed a new Hub database with one synthetic collection
//! of one or two readers, so test devices can make real proof-bound calls.
//! Every key it prints is a public test value, and the same arguments print
//! the same bytes. Never use it for a real collection.
//!
//! HUB_DATABASE_URL=... cargo run --locked -p newt-hub-server --example dev-seed -- \
//!     --origin https://hub.example.com:8443 [--readers 2]

mod seed;

use std::{fmt::Write, process::ExitCode};

use newt_hub_protocol::hub::{
    Hub,
    storage::{Storage, Transaction},
    valid_origin,
};
use newt_hub_server::{
    database_from_env,
    pg::{Limits, PgStorage},
};
use seed::{CONTENT_KEY, Counter, ID_KEY, MAX_READERS, Seeded, seed};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn args() -> Option<(String, u8)> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (origin, readers) = match &args[..] {
        ["--origin", origin] => (origin, 1),
        ["--origin", origin, "--readers", readers] => (origin, readers.parse().ok()?),
        _ => return None,
    };
    (valid_origin(origin) && (1..=MAX_READERS).contains(&readers))
        .then(|| (origin.to_string(), readers))
}

/// Reader 1's fields have no suffix; reader 2's end in 2.
fn print(origin: &str, seeded: &Seeded) {
    println!("origin={origin}");
    println!("collection={}", hex(&seeded.head.collection));
    println!("head={}", hex(&seeded.head.head));
    println!("version={}", seeded.head.version);
    println!("epoch={}", seeded.head.epoch);
    println!("genesis={}", hex(&seeded.genesis));
    // At most one, and none with one reader: the roster is still its genesis.
    println!("successor={}", hex(&seeded.successors.concat()));
    println!("id_key={}", hex(&ID_KEY));
    println!("content_key={}", hex(&CONTENT_KEY));
    for (reader, suffix) in seeded.readers.iter().zip(["", "2"]) {
        println!("grant{suffix}={}", hex(&reader.grant));
        println!("device{suffix}={}", hex(&reader.device));
        println!("device_key{suffix}={}", hex(&reader.service));
        println!("signing_key{suffix}={}", hex(&reader.signing));
        println!("wrap_key{suffix}={}", hex(&reader.wrap));
    }
}

fn main() -> ExitCode {
    let (Some((origin, readers)), Ok(database)) = (args(), database_from_env()) else {
        eprintln!(
            "usage: HUB_DATABASE_URL=... dev-seed --origin https://HOST[:PORT] [--readers 1|2]"
        );
        return ExitCode::from(2);
    };
    // Seed only a database without collections, so real data is never mixed
    // with the synthetic collection. The instance lock, held until the seed
    // commits, keeps a Hub from serving it or another seed from starting.
    let seeded = PgStorage::serve(&database, &origin, Limits::default())
        .map_err(|error| format!("database: {error}"))
        .and_then(
            |mut storage| match storage.transaction(|tx| tx.collection_count()) {
                Ok(0) => Ok(storage),
                Ok(_) => Err("the database already holds a collection".to_owned()),
                Err(_) => Err("database: could not count its collections".to_owned()),
            },
        )
        .and_then(|storage| {
            let mut hub = Hub::new(&origin, storage, Counter(0))
                .map_err(|_| "the origin is invalid".to_owned())?;
            seed(&mut hub, &origin, readers)
        });
    match seeded {
        Ok(seeded) => {
            print(&origin, &seeded);
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("dev-seed: {error}");
            ExitCode::FAILURE
        }
    }
}
