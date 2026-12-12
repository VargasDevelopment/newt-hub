//! The copy's own comparison, which no change to the target can reach: the
//! startup checks refuse a trigger, rule or any other object that could
//! alter a written row.

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

use newt_hub_server::pg::{INSTANCE_KEY, connect_tool};

use super::{LIMITS, begin, load};
use crate::{
    Error,
    canonical::{Dump, Manifest, Value},
    tables::TABLES,
};

// The server's PostgreSQL test cluster.
#[allow(dead_code)]
#[path = "../../../hub-server/tests/support/pg.rs"]
mod pg;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "newt-hub-migrate-unit-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn dump(origin: &str, managed: &[[u8; 32]]) -> Dump {
    let mut dump = Dump(vec![Vec::new(); TABLES.len()]);
    dump.0[0].push(vec![Value::Text(origin.into())]);
    let at = TABLES
        .iter()
        .position(|table| table.name == "setup_managed")
        .unwrap();
    dump.0[at] = managed
        .iter()
        .map(|id| vec![Value::Bytes(id.to_vec())])
        .collect();
    dump
}

#[test]
fn a_copy_that_differs_from_its_source_rolls_back() {
    let origin = "https://hub.example.com";
    let database = pg::Database::new();
    let expected = Manifest::of(&dump(origin, &[[7; 32]])).unwrap();
    let mut client = connect_tool(&database.url(), LIMITS, true).unwrap();
    let mut tx = begin(&mut client, false).unwrap();
    let loaded = load(&mut tx, origin, &dump(origin, &[]), &expected, 1);
    assert!(
        matches!(loaded, Err(Error::Mismatch("setup_managed"))),
        "{loaded:?}"
    );
    drop(tx);
    drop(client);
    assert_eq!(database.tables(), 0);
}
