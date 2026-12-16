#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

#[allow(dead_code)]
mod support;

use support::hub::*;

use newt_hub_protocol::{
    crypto::sha256,
    hub::{
        Error, Hash, PurgeError, purge_collection,
        storage::{
            Challenge, Cutover, Grant, MemoryStorage, Purged, Record, Scope, Storage, Transaction,
        },
    },
};

/// Run an operator purge as one transaction that commits only on success.
fn purge(net: &Net, collection: &Hash) -> Result<bool, PurgeError> {
    let mut outcome = None;
    let _ = net.store.clone().transaction(|tx| {
        let result = purge_collection(tx, collection);
        outcome = Some(result);
        result.map_err(|_| Error::Refused)
    });
    outcome.unwrap()
}

#[test]
fn purge_deletes_only_a_wholly_retired_collection_and_denies_its_ids_for_good() {
    let record = Record {
        revision: 1,
        digest: [1; 32],
        envelope: vec![1; 16],
    };
    let genesis = fixture("genesis");
    let other_genesis = fixture("other-genesis");
    // The third draw repeats the first, so the other collection's next grant
    // collides with a purged grant ID; the fourth is fresh.
    let draws = [0x41, 0x42, 0x41, 0x43].map(|byte| vec![byte; 16]);
    let mut net = Net::scripted(ORIGIN, draws.to_vec());
    let collection = net.preload(&genesis, vec![fixture("first-add")], false);
    let other = net.preload(&other_genesis, Vec::new(), false);
    let grant_a = net.hub.issue_grant(collection, A).unwrap();
    let grant_b = net.hub.issue_grant(collection, B).unwrap();
    assert_eq!((grant_a, grant_b), ([0x41; 16], [0x42; 16]));
    net.store(|tx| tx.save_record(other, [8; 16], record.clone()));
    let unrelated = net.store(|tx| Ok(tx.clone()));

    assert_eq!(purge(&net, &[0x99; 32]), Err(PurgeError::UnknownCollection));
    assert_eq!(purge(&net, &collection), Err(PurgeError::NotRetired));
    // Each probe below rolls back. A fenced collection whose authority is
    // retired still has an active member.
    let probe = |change: &dyn Fn(&mut MemoryStorage) -> Result<(), Error>| {
        let mut outcome = None;
        let _ = net.store.clone().transaction(|tx| {
            change(tx)?;
            outcome = Some(purge_collection(tx, &collection));
            Err::<(), _>(Error::Refused)
        });
        outcome.unwrap()
    };
    let fence = |tx: &mut MemoryStorage| {
        let mut stored = tx.collection(&collection)?.unwrap();
        stored.fenced = true;
        tx.save_collection(collection, stored)
    };
    let authority_only = |tx: &mut MemoryStorage| {
        fence(tx)?;
        tx.retire(collection, A)
    };
    assert_eq!(probe(&authority_only), Err(PurgeError::NotRetired));
    // A member-only retirement does not fence; a fence alone does not retire.
    assert_eq!(net.hub.retire_device(collection, B), Ok(true));
    assert_eq!(purge(&net, &collection), Err(PurgeError::NotRetired));
    // Nor does retiring every member, the authority included, without the
    // fence.
    let unfenced = |tx: &mut MemoryStorage| tx.retire(collection, A);
    assert_eq!(probe(&unfenced), Err(PurgeError::NotRetired));
    net.store(fence);
    assert_eq!(purge(&net, &collection), Err(PurgeError::NotRetired));
    assert_eq!(net.hub.retire_collection(collection), Ok(true));
    let cutover = Cutover {
        intent: [1; 32],
        core: [2; 32],
        fence: [3; 32],
        inventory: None,
    };
    net.store(|tx| tx.save_cutover(collection, Some(cutover)));
    assert_eq!(purge(&net, &collection), Err(PurgeError::NotRetired));
    net.store(|tx| tx.save_cutover(collection, None));
    // A damaged successor is not a chain a purge can trust.
    let damaged = |tx: &mut MemoryStorage| {
        let mut stored = tx.collection(&collection)?.unwrap();
        *stored.successors[0].last_mut().unwrap() ^= 1;
        tx.save_collection(collection, stored)
    };
    assert_eq!(probe(&damaged), Err(PurgeError::Inconsistent));
    assert!(net.store(|tx| tx.holds(&collection)));

    assert_eq!(purge(&net, &collection), Ok(true));
    assert!(!net.store(|tx| tx.holds(&collection)));
    for marker in [
        Purged::collection(&collection),
        Purged::grant(&grant_a),
        Purged::grant(&grant_b),
    ] {
        assert!(net.store(|tx| tx.purged(marker)));
    }
    assert!(!net.store(|tx| tx.purged(Purged::collection(&other))));
    // The other collection is untouched, and a purged group frees capacity.
    let mut kept = net.store(|tx| Ok(tx.clone()));
    assert_eq!(kept.collection_count(), Ok(1));
    assert_eq!(
        kept.record(&other, &[8; 16]),
        unrelated.clone().record(&other, &[8; 16])
    );
    assert_eq!(
        kept.collection(&other)
            .map(|row| row.map(|row| row.genesis)),
        Ok(Some(other_genesis))
    );

    // A retry after an unconfirmed commit is a safe success, unless a
    // challenge outlives its grant. That probe rolls back.
    assert_eq!(purge(&net, &collection), Ok(false));
    let mut orphaned = None;
    let _ = net.store.clone().transaction(|tx| {
        let challenge = Challenge {
            nonce: [5; 32],
            expires: 9_000,
        };
        tx.save_challenge([0x45; 16], Some(challenge))?;
        orphaned = Some(purge_collection(tx, &collection));
        Err::<(), _>(Error::Refused)
    });
    assert_eq!(orphaned, Some(Err(PurgeError::Inconsistent)));
    // A trusted install, or any write that would bring back a purged ID, is
    // refused; so is a generated grant that collides with one.
    assert_eq!(net.hub.install_collection(&genesis), Err(Error::Refused));
    // The other collection's only member is its Genesis device.
    let member = [70; 16];
    assert_eq!(net.hub.issue_grant(other, member), Err(Error::Refused));
    assert_eq!(net.hub.issue_grant(other, member), Ok([0x43; 16]));
    let save = |id, collection| {
        let grant = Grant {
            collection,
            service_key: [4; 65],
            scope: Scope::Device(X),
        };
        net.store.clone().transaction(|tx| tx.save_grant(id, grant))
    };
    assert_eq!(save(grant_b, other), Err(Error::Refused));
    // Nor can a fresh grant ID bring back the purged collection.
    assert_eq!(save([0x44; 16], collection), Err(Error::Refused));
    // A later purge keeps the earlier markers.
    assert_eq!(net.hub.retire_collection(other), Ok(true));
    assert_eq!(purge(&net, &other), Ok(true));
    for marker in [
        Purged::collection(&collection),
        Purged::grant(&grant_a),
        Purged::grant(&grant_b),
        Purged::collection(&other),
    ] {
        assert!(net.store(|tx| tx.purged(marker)));
    }
    // A marker beside live rows is not a finished purge.
    net.store(|tx| tx.save_record(collection, [8; 16], record.clone()));
    assert_eq!(purge(&net, &collection), Err(PurgeError::Inconsistent));
}

#[test]
fn a_purged_identity_cannot_return_through_a_setup_file() {
    let genesis = fixture("genesis");
    let other = fixture("other-genesis");
    let mut net = Net::new(ORIGIN);
    let mut first = [0; 32];
    assert_eq!(net.hub.new_invite(&mut first, net.now), Ok(true));
    let main = [8; 16];
    redeem(&mut net, true, &first, main, &genesis).unwrap();
    let collection = sha256(&genesis);
    assert_eq!(net.hub.retire_collection(collection), Ok(true));
    assert_eq!(purge(&net, &collection), Ok(true));

    // The Hub is empty again, so a first setup file is valid. It cannot bring
    // back the Genesis under a new grant, or the grant with a new Genesis.
    let mut token = [0; 32];
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(true));
    assert_eq!(
        redeem(&mut net, true, &token, [9; 16], &genesis),
        Err(Error::Refused)
    );
    assert_eq!(
        redeem(&mut net, true, &token, main, &other),
        Err(Error::Refused)
    );
    redeem(&mut net, true, &token, [9; 16], &other).unwrap();

    // A join to the new collection cannot reuse the purged grant ID either.
    let mut join = [0; 32];
    assert_eq!(net.hub.new_invite(&mut join, net.now), Ok(false));
    let public = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    let joiner = descriptor(X, &Key::new(9), &Key::new(10), public);
    assert_eq!(
        redeem(&mut net, false, &join, main, &joiner),
        Err(Error::Refused)
    );
    assert!(redeem(&mut net, false, &join, [10; 16], &joiner).is_ok());
}
