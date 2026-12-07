#![cfg(feature = "client-crypto")]

use newt_hub_protocol::{
    Encoder,
    merkle::{EMPTY, Frontier, Hash, Inclusion, Root, Row},
};

fn hash(hex: &str) -> Hash {
    core::array::from_fn(|idx| u8::from_str_radix(&hex[2 * idx..2 * idx + 2], 16).unwrap())
}

fn inventory(book: u32) -> [u8; 53] {
    let mut bytes = [0; 53];
    let mut out = Encoder::new(&mut bytes);
    out.array(3).unwrap();
    let mut id = [0; 16];
    id[12..].copy_from_slice(&book.to_be_bytes());
    out.bytes(&id).unwrap();
    out.uint(1).unwrap();
    out.bytes(&[book as u8; 32]).unwrap();
    assert_eq!(out.finish().len(), bytes.len());
    bytes
}

#[test]
fn odd_tail_range_matches_independent_vectors() {
    let buffers = (1..=7).map(inventory).collect::<Vec<_>>();
    let rows = buffers
        .iter()
        .map(|bytes| Row::inventory(bytes).unwrap())
        .collect::<Vec<_>>();
    let mut frontier = Frontier::new();
    assert_eq!(
        frontier.root(),
        Root {
            count: 0,
            hash: EMPTY
        }
    );
    for row in &rows[..3] {
        frontier.push(*row).unwrap();
    }
    assert_eq!(
        frontier.root().hash,
        hash("3f376ad7ae4c604ceb6927688af811e51d45a7c903576946d7a71a953b7f0c5f")
    );
    for row in &rows[3..] {
        frontier.push(*row).unwrap();
    }
    let root = frontier.root();
    assert_eq!(
        root.hash,
        hash("7cbba2780f4ea85f24708b4e7367a8daf754b3dc3f467a129c43381b404b8697")
    );
    let siblings = [
        hash("fb462ce9cdaed5094972b058cf33aae40109dddf3b3f75b2c9a68b542ad8e8b2"),
        hash("f14d7afab6f92a28de0a896ffd5e3c2d0501a3a549ba3dd7e9942a7d362185a7"),
    ];
    assert!(root.verify_range(6, 1, [rows[6].hash()].into_iter(), siblings.into_iter()));
    assert!(!root.verify_range(6, 1, [rows[5].hash()].into_iter(), siblings.into_iter()));
    assert!(!root.verify_range(6, 1, [].into_iter(), siblings.into_iter()));
    assert!(!root.verify_range(
        6,
        1,
        [rows[6].hash()].into_iter(),
        siblings.into_iter().rev()
    ));
    assert!(!root.verify_range(
        6,
        1,
        [rows[6].hash()].into_iter(),
        [siblings[0]].into_iter()
    ));
    assert!(!root.verify_range(
        6,
        1,
        [rows[6].hash()].into_iter(),
        siblings.into_iter().chain([EMPTY])
    ));
    assert!(frontier.push(rows[1]).is_err());
    assert!(frontier.push(rows[6]).is_err());
    assert_eq!(frontier.root(), root);
}

#[test]
fn absence_requires_adjacent_rows_or_authenticated_endpoints() {
    let buffers = [2, 4, 6, 8].map(inventory);
    let rows = buffers
        .each_ref()
        .map(|bytes| Row::inventory(bytes).unwrap());
    let mut frontier = Frontier::new();
    for row in rows {
        frontier.push(row).unwrap();
    }
    let root = frontier.root();
    let left = {
        let mut frontier = Frontier::new();
        frontier.push(rows[0]).unwrap();
        frontier.push(rows[1]).unwrap();
        frontier.root().hash
    };
    let right = {
        let mut frontier = Frontier::new();
        frontier.push(rows[2]).unwrap();
        frontier.push(rows[3]).unwrap();
        frontier.root().hash
    };
    let siblings = [
        [rows[1].hash(), right],
        [rows[0].hash(), right],
        [left, rows[3].hash()],
        [left, rows[2].hash()],
    ];
    let witness = |index: usize| Inclusion {
        row: rows[index],
        index: index as u32,
        siblings: &siblings[index],
    };
    let absent = [1, 3, 5, 7, 9].map(inventory);
    let books = absent
        .each_ref()
        .map(|bytes| Row::inventory(bytes).unwrap().book());
    assert!(
        Root {
            count: 0,
            hash: EMPTY
        }
        .verify_absence(books[0], None, None)
    );
    assert!(!root.verify_absence(books[0], None, None));
    assert!(root.verify_absence(books[0], None, Some(witness(0))));
    assert!(root.verify_absence(books[4], Some(witness(3)), None));
    assert!(root.verify_absence(books[2], Some(witness(1)), Some(witness(2))));
    assert!(!root.verify_absence(rows[1].book(), Some(witness(0)), Some(witness(2))));
    assert!(!root.verify_absence(books[0], None, Some(witness(1))));
    assert!(!root.verify_absence(books[4], Some(witness(2)), None));
}

#[test]
fn frontier_and_wire_count_cross_the_16_bit_boundary() {
    let mut frontier = Frontier::new();
    for book in 0..=65_536 {
        frontier
            .push(Row::inventory(&inventory(book)).unwrap())
            .unwrap();
    }
    assert_eq!(frontier.root().count, 65_537);
    let mut bytes = [0; 43];
    let mut out = Encoder::new(&mut bytes);
    frontier.root().encode(&mut out).unwrap();
    let bytes = out.finish();
    assert_eq!(bytes.len(), 43);
    assert_eq!(Root::decode(bytes).unwrap(), frontier.root());
}
