//! One script over every storage method, logged so a store can be compared
//! with the reference store.

use newt_hub_protocol::{
    hub::{
        self, Hash, Id,
        storage::{
            Challenge, Collection, Cutover, Grant, Invite, ManifestEntry, PendingJoin, Purged,
            Receipt, ReceiptKey, Record, Relay, Rendezvous, RendezvousJoiner, Scope, Source,
            Storage, Transaction,
        },
    },
    merkle::Root,
};

/// The log of every step; only the expected refusals fail.
pub fn script<S: Storage>(store: &mut S) -> Vec<String> {
    let mut log = Vec::new();
    let mut step = |result: hub::Result<String>| log.push(format!("{result:?}"));
    let (c1, c2) = ([1; 32], [2; 32]);
    let collection = |successors: usize, fenced| Collection {
        genesis: vec![9; 40],
        successors: (0..successors).map(|index| vec![index as u8; 8]).collect(),
        fenced,
    };
    step(store.transaction(|tx| {
        tx.save_collection(c1, collection(3, false))?;
        tx.save_collection(c1, collection(1, true))?;
        Ok(format!(
            "{:?} {:?}",
            tx.collection(&c1)?,
            tx.collection(&c2)?
        ))
    }));

    let device = Grant {
        collection: c1,
        service_key: [4; 65],
        scope: Scope::Device([1; 16]),
    };
    let pairing = Grant {
        scope: Scope::Pairing {
            attempt: [2; 16],
            expires: 600,
        },
        ..device
    };
    step(store.transaction(|tx| {
        tx.save_grant([1; 16], device)?;
        tx.save_grant([2; 16], pairing)?;
        Ok(format!(
            "{:?} {:?} {} {} {} {}",
            tx.grant(&[1; 16])?,
            tx.grant(&[2; 16])?,
            tx.has_device_grant(&c1, &[1; 16], &[4; 65])?,
            tx.has_device_grant(&c1, &[2; 16], &[4; 65])?,
            tx.has_device_grant(&c1, &[1; 16], &[5; 65])?,
            tx.has_device_grant(&c2, &[1; 16], &[4; 65])?,
        ))
    }));
    step(store.transaction(|tx| tx.save_grant([1; 16], pairing).map(|()| String::new())));

    let challenge = Challenge {
        nonce: [5; 32],
        expires: 60,
    };
    step(store.transaction(|tx| {
        tx.save_challenge([1; 16], Some(challenge))?;
        let saved = tx.challenge(&[1; 16])?;
        tx.save_challenge([1; 16], None)?;
        Ok(format!("{saved:?} {:?}", tx.challenge(&[1; 16])?))
    }));

    let relay = |attempt, steps: u8| Relay {
        attempt,
        expires: 600,
        messages: (1..=steps).map(|step| vec![step; 4]).collect(),
    };
    step(store.transaction(|tx| {
        tx.save_relay(c1, relay([1; 16], 3))?;
        tx.save_relay(c1, relay([2; 16], 1))?;
        Ok(format!("{:?} {:?}", tx.relay(&c1)?, tx.relay(&c2)?))
    }));

    let record = |revision| Record {
        revision,
        digest: [revision as u8; 32],
        envelope: vec![revision as u8; 16],
    };
    step(store.transaction(|tx| {
        tx.save_record(c1, [1; 16], record(1))?;
        tx.save_record(c1, [1; 16], record(2))?;
        tx.save_record(c1, [2; 16], record(1))?;
        tx.save_record(c2, [1; 16], record(7))?;
        Ok(format!(
            "{:?} {:?} {} {}",
            tx.record(&c1, &[1; 16])?,
            tx.record(&c2, &[2; 16])?,
            tx.record_count(&c1)?,
            tx.record_count(&c2)?
        ))
    }));

    let (h1, h2, r) = ([5; 32], [6; 32], [1; 16]);
    step(store.transaction(|tx| {
        tx.save_wrap(c1, h1, r, vec![1; 8])?;
        tx.save_wrap(c1, h2, r, vec![2; 8])?;
        tx.save_wrap(c2, h1, r, vec![3; 8])?;
        tx.delete_wrap(&c1, &h1, &r)?;
        Ok(format!(
            "{:?} {:?} {:?}",
            tx.wrap(&c1, &h1, &r)?,
            tx.wrap(&c1, &h2, &r)?,
            tx.wrap(&c2, &h1, &r)?
        ))
    }));

    // 300 receipts with tied expiries in c1 and a few in c2, then a later
    // save that expires the oldest: eviction order and scope must agree.
    let key = |index: u16| ReceiptKey {
        grant: [(index % 7) as u8; 16],
        operation: 8,
        request: sha(index),
    };
    let receipt = |collection, expires| Receipt {
        collection,
        epoch: 1,
        outcome: 1,
        identity: Some([1; 32]),
        expires,
    };
    let all = |tx: &mut S::Tx<'_>| -> hub::Result<String> {
        let mut present = Vec::new();
        for index in 0..310 {
            if tx.receipt(&key(index))?.is_some() {
                present.push(index);
            }
        }
        Ok(format!("{} {present:?}", present.len()))
    };
    step(store.transaction(|tx| {
        for index in 0..300 {
            tx.save_receipt(key(index), receipt(c1, 2000 + u64::from(index % 150)), 0)?;
        }
        for index in 300..310 {
            tx.save_receipt(key(index), receipt(c2, 2000), 0)?;
        }
        tx.save_receipt(key(5), receipt(c1, 5000), 0)?;
        all(tx)
    }));
    step(store.transaction(|tx| {
        tx.save_receipt(key(400), receipt(c1, 9000), 2100)?;
        all(tx)
    }));
    setup_steps(store, &mut step, c1, c2);
    cutover_steps(store, &mut step, c1, c2);
    purge_steps(store, &mut step, c2);
    log
}

fn invite(invite: Option<Invite>) -> String {
    invite.map_or("-".into(), |row| {
        format!("{:?} {:?} {}", row.digest, row.collection, row.expires)
    })
}

fn pending(pending: Option<PendingJoin>) -> String {
    pending.map_or("-".into(), |row| {
        format!(
            "{:?} {:?} {} {:?}",
            row.collection, row.grant, row.expires, row.descriptor
        )
    })
}

fn rendezvous(row: Option<Rendezvous>) -> String {
    row.map_or("-".into(), |row| {
        let joiner = row
            .joiner
            .map(|joiner| format!("{:?} {:?}", joiner.grant, joiner.descriptor));
        format!(
            "{:?} {:?} {} {} {joiner:?}",
            row.collection, row.attempt, row.expires, row.code
        )
    })
}

fn manifest(rows: Vec<ManifestEntry>) -> String {
    rows.iter()
        .map(|row| format!("{:?} {:?}", row.source, row.replacement))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Setup, pairing and grant lifecycle methods.
fn setup_steps<S: Storage>(
    store: &mut S,
    step: &mut impl FnMut(hub::Result<String>),
    c1: Hash,
    c2: Hash,
) {
    step(store.transaction(|tx| {
        Ok(format!(
            "{} {:?}",
            tx.collection_count()?,
            tx.setup_collection()?
        ))
    }));
    // A second collection makes the setup collection ambiguous.
    step(store.transaction(|tx| {
        let genesis = Collection {
            genesis: vec![8; 40],
            successors: Vec::new(),
            fenced: false,
        };
        tx.save_collection(c2, genesis)?;
        tx.setup_collection().map(|_| String::new())
    }));
    step(store.transaction(|tx| {
        let mut seen = Vec::new();
        tx.set_invite(Some(Invite {
            digest: [1; 32],
            collection: None,
            expires: 10,
        }))?;
        seen.push(invite(tx.invite()?));
        tx.set_invite(Some(Invite {
            digest: [2; 32],
            collection: Some(c1),
            expires: 20,
        }))?;
        seen.push(invite(tx.invite()?));
        let join = |expires| PendingJoin {
            collection: c1,
            grant: [3; 16],
            expires,
            descriptor: vec![4; 9],
        };
        tx.set_pending_join(Some(join(30)))?;
        tx.set_pending_join(Some(join(40)))?;
        seen.push(pending(tx.pending_join()?));
        tx.set_invite(None)?;
        tx.set_pending_join(None)?;
        seen.push(invite(tx.invite()?));
        seen.push(pending(tx.pending_join()?));
        Ok(seen.join(" | "))
    }));
    step(store.transaction(|tx| {
        let row = |collection, code, expires, joiner| Rendezvous {
            collection,
            attempt: [code as u8; 16],
            expires,
            code,
            joiner,
        };
        tx.save_rendezvous(row(c1, 123_456, 100, None))?;
        let joiner = RendezvousJoiner {
            grant: [3; 16],
            descriptor: vec![4; 10],
        };
        tx.save_rendezvous(row(c2, 999_999, 300, Some(joiner)))?;
        tx.save_rendezvous(row(c1, 42, 100, None))?;
        let mut seen = vec![
            rendezvous(tx.rendezvous_by_code(123_456)?),
            rendezvous(tx.rendezvous_by_code(42)?),
            rendezvous(tx.rendezvous(&c2)?),
        ];
        tx.prune_rendezvous(100)?;
        seen.push(rendezvous(tx.rendezvous(&c1)?));
        seen.push(rendezvous(tx.rendezvous_by_code(999_999)?));
        tx.delete_rendezvous(&c2)?;
        seen.push(rendezvous(tx.rendezvous(&c2)?));
        Ok(seen.join(" | "))
    }));
    // Grant 1 is a device grant and grant 2 a pairing grant (see above).
    step(store.transaction(|tx| {
        tx.expire_pairing_grant(&[1; 16])?;
        tx.expire_pairing_grant(&[2; 16])?;
        let expired = format!("{:?} {:?}", tx.grant(&[1; 16])?, tx.grant(&[2; 16])?);
        tx.activate_join_grant(&[2; 16], [9; 16])?;
        Ok(format!(
            "{expired} {:?} {}",
            tx.grant(&[2; 16])?,
            tx.has_device_grant(&c1, &[9; 16], &[4; 65])?
        ))
    }));
    step(store.transaction(|tx| {
        tx.activate_join_grant(&[1; 16], [9; 16])
            .map(|()| String::new())
    }));
    step(store.transaction(|tx| {
        tx.record_setup_join(c1, vec![1, 2])?;
        tx.record_setup_join(c1, vec![1, 2])?;
        let joined = (
            tx.has_setup_join(&c1, &[1, 2])?,
            tx.has_setup_join(&c1, &[1])?,
            tx.has_setup_join(&c2, &[1, 2])?,
        );
        tx.clear_setup_join(&c1, &[1, 2])?;
        tx.manage_setup(c1)?;
        tx.manage_setup(c1)?;
        Ok(format!(
            "{joined:?} {} {} {}",
            tx.has_setup_join(&c1, &[1, 2])?,
            tx.setup_managed(&c1)?,
            tx.setup_managed(&c2)?
        ))
    }));
}

/// Inventory, cutover, staging, manifest and retirement methods.
fn cutover_steps<S: Storage>(
    store: &mut S,
    step: &mut impl FnMut(hub::Result<String>),
    c1: Hash,
    c2: Hash,
) {
    let record = |revision: u32, byte| Record {
        revision,
        digest: [byte; 32],
        envelope: vec![byte; 24],
    };
    step(store.transaction(|tx| {
        tx.save_record(c2, [3; 16], record(u32::MAX, 3))?;
        Ok(format!(
            "{:?} | {:?}",
            tx.inventory(&c1)?,
            tx.inventory(&c2)?
        ))
    }));
    step(store.transaction(|tx| {
        let merkle = Cutover {
            intent: [1; 32],
            core: [2; 32],
            fence: [3; 32],
            inventory: Some(Root {
                count: 2,
                hash: [4; 32],
            }),
        };
        tx.save_cutover(c1, Some(merkle))?;
        tx.save_cutover(
            c2,
            Some(Cutover {
                inventory: None,
                ..merkle
            }),
        )?;
        tx.stage_record(c1, [1; 16], record(5, 5))?;
        tx.stage_record(c1, [1; 16], record(6, 6))?;
        tx.stage_record(c2, [1; 16], record(7, 7))?;
        let staged = format!(
            "{:?} {:?} {:?} {:?}",
            tx.cutover(&c1)?,
            tx.cutover(&c2)?,
            tx.staged_record(&c1, &[1; 16])?,
            tx.staged_record(&c1, &[2; 16])?
        );
        tx.save_cutover(c1, None)?;
        Ok(format!(
            "{staged} {:?} {:?} {:?}",
            tx.cutover(&c1)?,
            tx.staged_record(&c1, &[1; 16])?,
            tx.staged_record(&c2, &[1; 16])?
        ))
    }));
    step(store.transaction(|tx| {
        let entry = |book: u8, revision| ManifestEntry {
            source: Source {
                book: [book; 16],
                revision,
                digest: [book; 32],
            },
            replacement: [book + 1; 32],
        };
        tx.save_manifest(c1, 3, vec![entry(9, u32::MAX), entry(2, 0), entry(5, 1)])?;
        tx.save_manifest(c1, 4, Vec::new())?;
        Ok(format!(
            "{} | {} | {}",
            manifest(tx.manifest(&c1, 3)?),
            manifest(tx.manifest(&c1, 4)?),
            manifest(tx.manifest(&c2, 3)?)
        ))
    }));
    step(store.transaction(|tx| {
        tx.retire(c1, [7; 16])?;
        tx.retire(c1, [7; 16])?;
        Ok(format!(
            "{} {} {}",
            tx.retired(&c1, &[7; 16])?,
            tx.retired(&c1, &[8; 16])?,
            tx.retired(&c2, &[7; 16])?
        ))
    }));
}

/// One row in every table a collection can own: every table but `hub`,
/// `restore_latch`, `schema_migrations` and `purged_ids`. `device` is a device
/// grant and `pairing` a pairing grant with a pending join.
pub fn fill<T: Transaction>(
    tx: &mut T,
    collection: Hash,
    device: Id,
    pairing: Id,
) -> hub::Result<()> {
    let grant = |scope| Grant {
        collection,
        service_key: [4; 65],
        scope,
    };
    let attempt = [0x33; 16];
    let record = Record {
        revision: 1,
        digest: [3; 32],
        envelope: vec![3; 16],
    };
    tx.save_collection(
        collection,
        Collection {
            genesis: vec![3; 40],
            successors: vec![vec![3; 8]],
            fenced: true,
        },
    )?;
    tx.save_grant(device, grant(Scope::Device([3; 16])))?;
    tx.save_grant(
        pairing,
        grant(Scope::Pairing {
            attempt,
            expires: 9_000,
        }),
    )?;
    let challenge = Challenge {
        nonce: [3; 32],
        expires: 9_000,
    };
    tx.save_challenge(device, Some(challenge))?;
    tx.save_challenge(pairing, Some(challenge))?;
    tx.save_relay(
        collection,
        Relay {
            attempt,
            expires: 9_000,
            messages: vec![vec![3; 4]],
        },
    )?;
    tx.save_record(collection, [3; 16], record.clone())?;
    tx.stage_record(collection, [3; 16], record)?;
    tx.save_wrap(collection, [3; 32], [3; 16], vec![3; 8])?;
    let (key, row) = receipt(device, collection, [3; 32]);
    tx.save_receipt(key, row, 0)?;
    tx.set_invite(Some(Invite {
        digest: [3; 32],
        collection: Some(collection),
        expires: 9_000,
    }))?;
    let descriptor = vec![3; 9];
    tx.set_pending_join(Some(PendingJoin {
        collection,
        grant: pairing,
        expires: 9_000,
        descriptor: descriptor.clone(),
    }))?;
    tx.save_rendezvous(Rendezvous {
        collection,
        attempt,
        expires: 9_000,
        code: 333_333,
        joiner: Some(RendezvousJoiner {
            grant: pairing,
            descriptor: descriptor.clone(),
        }),
    })?;
    tx.record_setup_join(collection, descriptor)?;
    tx.manage_setup(collection)?;
    tx.save_cutover(
        collection,
        Some(Cutover {
            intent: [3; 32],
            core: [3; 32],
            fence: [3; 32],
            inventory: None,
        }),
    )?;
    let source = Source {
        book: [3; 16],
        revision: 1,
        digest: [3; 32],
    };
    let replacement = [4; 32];
    tx.save_manifest(
        collection,
        1,
        vec![ManifestEntry {
            source,
            replacement,
        }],
    )?;
    tx.retire(collection, [3; 16])
}

fn receipt(grant: Id, collection: Hash, request: Hash) -> (ReceiptKey, Receipt) {
    let key = ReceiptKey {
        grant,
        operation: 8,
        request,
    };
    let receipt = Receipt {
        collection,
        epoch: 1,
        outcome: 1,
        identity: None,
        expires: 9_000,
    };
    (key, receipt)
}

/// Purge a collection that owns a row in every table, beside `other`.
fn purge_steps<S: Storage>(store: &mut S, step: &mut impl FnMut(hub::Result<String>), other: Hash) {
    let (c3, device, pairing) = ([3; 32], [0x31; 16], [0x32; 16]);
    let marks = |tx: &mut S::Tx<'_>| -> hub::Result<String> {
        Ok(format!(
            "{} {} {} {} {}",
            tx.holds(&c3)?,
            tx.purged(Purged::collection(&c3))?,
            tx.purged(Purged::grant(&device))?,
            tx.purged(Purged::grant(&pairing))?,
            tx.purged(Purged::grant(&[1; 16]))?,
        ))
    };
    step(store.transaction(|tx| {
        fill(tx, c3, device, pairing)?;
        marks(tx)
    }));
    // A receipt, pending join or rendezvous that ties one of its grants to
    // another collection, or another grant to it: refused and rolled back.
    // `foreign` is a grant of the other collection.
    let foreign = [0x3b; 16];
    step(store.transaction(|tx| {
        let grant = Grant {
            collection: other,
            service_key: [4; 65],
            scope: Scope::Device([3; 16]),
        };
        tx.save_grant(foreign, grant)?;
        let challenge = Challenge {
            nonce: [6; 32],
            expires: 9_000,
        };
        tx.save_challenge(foreign, Some(challenge))
            .map(|()| String::new())
    }));
    for (collection, grant) in [(other, device), (c3, foreign)] {
        step(store.transaction(|tx| {
            let (key, row) = receipt(grant, collection, [4; 32]);
            tx.save_receipt(key, row, 0)?;
            tx.purge(&c3).map(|()| String::new())
        }));
    }
    for (collection, grant) in [(other, pairing), (c3, foreign)] {
        step(store.transaction(|tx| {
            tx.set_pending_join(Some(PendingJoin {
                collection,
                grant,
                expires: 9_000,
                descriptor: vec![3; 9],
            }))?;
            tx.purge(&c3).map(|()| String::new())
        }));
    }
    for (collection, grant, code) in [(other, pairing, 444_444), (c3, foreign, 333_333)] {
        step(store.transaction(|tx| {
            tx.save_rendezvous(Rendezvous {
                collection,
                attempt: [0x33; 16],
                expires: 9_000,
                code,
                joiner: Some(RendezvousJoiner {
                    grant,
                    descriptor: vec![3; 9],
                }),
            })?;
            tx.purge(&c3).map(|()| String::new())
        }));
    }
    // A challenge whose grant is gone: refused, as no purge can attribute it.
    step(store.transaction(|tx| {
        let challenge = Challenge {
            nonce: [5; 32],
            expires: 9_000,
        };
        tx.save_challenge([0x39; 16], Some(challenge))?;
        tx.purge(&c3).map(|()| String::new())
    }));
    step(store.transaction(|tx| tx.purge(&[4; 32]).map(|()| String::new())));
    // A record buffered and a staged record read earlier in the purging
    // transaction go too.
    step(store.transaction(|tx| {
        let record = Record {
            revision: 1,
            digest: [7; 32],
            envelope: vec![7; 16],
        };
        tx.save_record(c3, [7; 16], record)?;
        tx.staged_record(&c3, &[3; 16])?;
        tx.purge(&c3)?;
        Ok(format!(
            "{} | {:?} {:?} {:?} {:?} {:?} {} {} {} {}",
            marks(tx)?,
            tx.record(&c3, &[7; 16])?,
            tx.staged_record(&c3, &[3; 16])?,
            tx.challenge(&device)?,
            tx.challenge(&pairing)?,
            tx.challenge(&foreign)?,
            invite(tx.invite()?),
            pending(tx.pending_join()?),
            tx.collection(&other)?.is_some(),
            tx.record_count(&other)?,
        ))
    }));
    // Any row of the purged collection beside its marker makes a retry
    // inconsistent; an empty manifest holds no row. Each probe rolls back.
    for table in 0..14 {
        let mut outcome = None;
        let _ = store.transaction(|tx| {
            let record = Record {
                revision: 1,
                digest: [3; 32],
                envelope: vec![3; 16],
            };
            match table {
                0 => tx.save_wrap(c3, [3; 32], [3; 16], vec![3; 8])?,
                1 => tx.save_relay(
                    c3,
                    Relay {
                        attempt: [0x33; 16],
                        expires: 9_000,
                        messages: Vec::new(),
                    },
                )?,
                2 => tx.save_record(c3, [3; 16], record)?,
                3 => {
                    let (key, row) = receipt(device, c3, [5; 32]);
                    tx.save_receipt(key, row, 0)?;
                }
                4 => tx.set_invite(Some(Invite {
                    digest: [3; 32],
                    collection: Some(c3),
                    expires: 9_000,
                }))?,
                5 => tx.set_pending_join(Some(PendingJoin {
                    collection: c3,
                    grant: pairing,
                    expires: 9_000,
                    descriptor: vec![3; 9],
                }))?,
                6 => tx.manage_setup(c3)?,
                7 => tx.record_setup_join(c3, vec![3; 9])?,
                8 => tx.save_cutover(
                    c3,
                    Some(Cutover {
                        intent: [3; 32],
                        core: [3; 32],
                        fence: [3; 32],
                        inventory: None,
                    }),
                )?,
                9 => tx.retire(c3, [3; 16])?,
                10 => tx.stage_record(c3, [3; 16], record)?,
                11 => {
                    let source = Source {
                        book: [3; 16],
                        revision: 1,
                        digest: [3; 32],
                    };
                    let replacement = [4; 32];
                    tx.save_manifest(
                        c3,
                        1,
                        vec![ManifestEntry {
                            source,
                            replacement,
                        }],
                    )?;
                }
                13 => tx.save_manifest(c3, 2, Vec::new())?,
                _ => tx.save_rendezvous(Rendezvous {
                    collection: c3,
                    attempt: [0x33; 16],
                    expires: 9_000,
                    code: 333_333,
                    joiner: None,
                })?,
            }
            outcome = Some(hub::purge_collection(tx, &c3));
            Err::<(), _>(hub::Error::Refused)
        });
        step(Ok(format!("{table} {outcome:?}")));
    }
    // A challenge that outlives its grant shows as a purge leftover.
    step(store.transaction(|tx| {
        let challenge = Challenge {
            nonce: [5; 32],
            expires: 9_000,
        };
        tx.save_challenge([0x39; 16], Some(challenge))?;
        let held = tx.holds(&c3)?;
        tx.save_challenge([0x39; 16], None)?;
        Ok(format!("{held} {}", tx.holds(&c3)?))
    }));
    step(store.transaction(|tx| {
        let genesis = Collection {
            genesis: vec![3; 40],
            successors: Vec::new(),
            fenced: false,
        };
        tx.save_collection(c3, genesis).map(|()| String::new())
    }));
    step(store.transaction(|tx| {
        let grant = Grant {
            collection: other,
            service_key: [4; 65],
            scope: Scope::Device([3; 16]),
        };
        tx.save_grant(device, grant).map(|()| String::new())
    }));
    // Nor can a fresh grant ID bring back the purged collection.
    step(store.transaction(|tx| {
        let grant = Grant {
            collection: c3,
            service_key: [4; 65],
            scope: Scope::Device([3; 16]),
        };
        tx.save_grant([0x3a; 16], grant).map(|()| String::new())
    }));
}

fn sha(index: u16) -> Hash {
    let mut bytes = [0; 32];
    bytes[..2].copy_from_slice(&index.to_be_bytes());
    bytes[31] = (index % 3) as u8;
    bytes
}
