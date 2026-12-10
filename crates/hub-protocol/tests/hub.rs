#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

mod support;

use support::hub::*;

use newt_hub_protocol::{
    crypto::{hmac_sha256, open_wrap, sha256},
    hub::{
        CHALLENGE_TTL, Error, Hash, Id, MAX_BODY, MAX_RELAY_MESSAGE, Operation, RELAY_TTL,
        RecordOutcome, RequestReport,
        client::{self, Binding, Client, Outcome, Position, Signer},
        service_proof,
        storage::{Grant, Record, Scope, Transaction},
    },
    roster::{
        Checkpoint, P256, VerifiedRoster,
        durable::{DurableRoster, Observation, Package},
    },
    wire::Form,
};

fn book_id(id_key: &[u8; 32]) -> Id {
    hmac_sha256(id_key, &vector("BookId", 0))[..16]
        .try_into()
        .unwrap()
}

fn envelope(
    writer: Checkpoint,
    book: Id,
    revision: u32,
    predecessor: Option<Hash>,
    locator: usize,
) -> Vec<u8> {
    client::seal_position(
        &mut support::entropy(&[revision as u8; 12]),
        &[2; 32],
        &Position {
            book,
            revision,
            predecessor,
            binding: Binding::Writer(writer),
            locator: &vector("Locator", locator),
        },
    )
    .unwrap()
}

/// Open B's committed wrap as B would, after verifying it against B's head.
fn open_committed_wrap(roster: &DurableRoster, bytes: &[u8]) -> ([u8; 32], [u8; 32]) {
    let head = roster.verified().unwrap();
    head.verify_wrap(&head, &B, bytes).unwrap();
    let wrap = codec().decode(Form::Wrap, bytes).unwrap();
    let header = wrap.field(0).unwrap().encoded();
    let mut info = header.to_vec();
    info[1] = Form::WrapInfo as u8;
    let sealed = wrap.field(2).unwrap().bytes().unwrap();
    let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
    let mut payload = ciphertext.to_vec();
    open_wrap(
        &hex(B_WRAP).try_into().unwrap(),
        wrap.field(1).unwrap().bytes().unwrap().try_into().unwrap(),
        &info,
        header,
        tag.try_into().unwrap(),
        &mut payload,
    )
    .unwrap();
    let payload = codec().decode(Form::WrapPayload, &payload).unwrap();
    let key = |index| {
        payload
            .field(index)
            .unwrap()
            .bytes()
            .unwrap()
            .try_into()
            .unwrap()
    };
    (key(0), key(1))
}

// MILESTONE. Each device keeps its own durable roster. A commits B's add,
// B verifies the chain from the Hub and opens its committed wrap, and A's
// sealed position reaches B. A's first CAS reply is lost; the retry gets the
// saved receipt instead of writing twice.
#[test]
fn two_devices_exchange_one_reading_position_through_the_hub() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.hub.install_collection(&genesis).unwrap();
    let (dir_a, dir_b) = (Scratch::new(), Scratch::new());

    // A created the collection, so it holds the ID and content keys from setup.
    let mut roster_a = DurableRoster::initialize(&dir_a.0, &collection, &genesis).unwrap();
    let a = net.device(collection, A, 2);
    roster_a
        .stage(|_| {
            Ok(Package {
                successor: fixture("first-add"),
                wraps: named(&["first-wrap"]),
            })
        })
        .unwrap();
    let add = roster_a.retry().unwrap().unwrap().clone();
    let head = roster_a
        .verified()
        .unwrap()
        .advance(&add.successor)
        .unwrap()
        .checkpoint();
    assert_eq!(
        a.mutate(
            &mut net,
            Operation::RosterCommit,
            &client::roster_commit(&add.successor, &add.wraps).unwrap()
        ),
        Ok(Outcome::Committed(head.head))
    );
    assert_eq!(
        roster_a.observe(&add.successor).unwrap(),
        Observation::Adopted
    );

    // B pinned the genesis while pairing and adopts only verified successors.
    let b = net.device(collection, B, 4);
    let mut roster_b = DurableRoster::initialize(&dir_b.0, &collection, &genesis).unwrap();
    let reply = b
        .call(&mut net, Operation::RosterRead, &client::roster_read(None))
        .unwrap();
    let chain = client::chain(&reply).unwrap();
    assert_eq!(chain.genesis, Some(genesis.as_slice()));
    for successor in &chain.successors {
        assert_eq!(roster_b.observe(successor).unwrap(), Observation::Adopted);
    }
    let (id_key, content_key) = open_committed_wrap(&roster_b, &fixture("first-wrap"));

    let book = book_id(&[1; 32]);
    let locator = vector("Locator", 0);
    let sealed = client::seal_position(
        &mut support::entropy(&[9; 12]),
        &[2; 32],
        &Position {
            book,
            revision: 1,
            predecessor: None,
            binding: Binding::Writer(roster_a.verified().unwrap().checkpoint()),
            locator: &locator,
        },
    )
    .unwrap();
    let request = client::record_cas(None, &sealed).unwrap();
    net.lose_replies = 1;
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(sha256(&sealed)))
    );
    assert_eq!(net.pauses, [1]);

    // B reboots, derives the same book ID and opens A's position.
    drop(roster_b);
    let roster_b = DurableRoster::open(&dir_b.0, &collection).unwrap();
    assert_eq!(book_id(&id_key), book);
    let reply = b
        .call(&mut net, Operation::RecordRead, &client::record_read(&book))
        .unwrap();
    assert_eq!(reply, sealed);
    let opened = client::open_position(&roster_b, &content_key, &book, &reply).unwrap();
    assert_eq!(opened.locator, locator);
    assert_eq!((opened.revision, opened.predecessor), (1, None));
    assert_eq!(opened.binding, Binding::Writer(head));
}

// TEST-S4-01. Two independent Hub configurations, CA and pin trust, serve the
// same client calls. A client configured for one origin is refused by the other.
#[test]
fn one_client_serves_two_hub_configurations_and_both_trust_modes() {
    let genesis = fixture("genesis");
    let pinned = "https://hub.example.com:8443";
    for (origin, trust) in [(ORIGIN, ca()), (pinned, pin(pinned))] {
        let mut net = Net::new(origin);
        let collection = net.preload(&genesis, named(&["first-add"]), false);
        let grant = net.hub.issue_grant(collection, B).unwrap();
        let b = Client::new(origin, &trust, grant, collection, Key::new(4)).unwrap();
        let sealed = envelope(state(&genesis, &["first-add"]), [5; 16], 1, None, 0);
        let request = client::record_cas(None, &sealed).unwrap();
        assert_eq!(
            b.mutate(&mut net, Operation::RecordCas, &request),
            Ok(Outcome::Committed(sha256(&sealed)))
        );
        let receipt = codec().decode(Form::Receipt, &net.replies[0]).unwrap();
        assert_eq!(receipt.field(2).unwrap().text().unwrap(), origin);
        let other = if origin == ORIGIN { pinned } else { ORIGIN };
        let other_trust = if origin == ORIGIN { pin(pinned) } else { ca() };
        let elsewhere = Client::new(other, &other_trust, grant, collection, Key::new(4)).unwrap();
        assert_eq!(
            elsewhere.call(
                &mut net,
                Operation::RecordRead,
                &client::record_read(&[5; 16])
            ),
            Err(client::Error::Refused)
        );
    }
    // A CA descriptor names the hostname; a pin names the exact origin.
    for (origin, trust) in [(pinned, ca()), (ORIGIN, pin(pinned))] {
        assert!(Client::new(origin, &trust, B, [0; 32], Key::new(4)).is_err());
    }
}

fn signed_body(
    key: &Key,
    grant: &Id,
    collection: &Hash,
    challenge: &Hash,
    proof: (Operation, &[u8]),
    request: &[u8],
) -> Vec<u8> {
    let preimage = service_proof(
        ORIGIN,
        grant,
        collection,
        proof.0,
        challenge,
        &sha256(proof.1),
    )
    .unwrap();
    let signature = key.sign_prehash(&sha256(&preimage));
    let mut body = cbor(|out| {
        out.array(4)?;
        out.bytes(grant)?;
        out.bytes(challenge)
    });
    body.extend_from_slice(request);
    body.extend(cbor(|out| out.bytes(&signature)));
    body
}

#[test]
fn reports_verified_record_outcomes_without_changing_replies() {
    let mut net = Net::new(ORIGIN);
    let genesis = fixture("genesis");
    let collection = net.hub.install_collection(&genesis).unwrap();
    let grant = net.hub.issue_grant(collection, A).unwrap();
    let writer = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
        .unwrap()
        .checkpoint();
    let book = book_id(&[1; 32]);
    let read = client::record_read(&book);
    let first = client::record_cas(None, &envelope(writer, book, 1, None, 0)).unwrap();
    let rival = client::record_cas(None, &envelope(writer, book, 1, None, 1)).unwrap();

    let store = net.store.clone();
    let mut post = |operation, request: &[u8], key: &Key, fail_commit| {
        let challenge = net.challenge(&grant);
        let body = signed_body(
            key,
            &grant,
            &collection,
            &challenge,
            (operation, request),
            request,
        );
        let mut report = RequestReport::default();
        if fail_commit {
            store.fail_next_commit();
        }
        let result = net
            .hub
            .handle_reported(operation, &body, net.now, |_| {}, &mut report);
        (result, report)
    };

    let (result, report) = post(Operation::RecordRead, &read, &Key::new(4), false);
    assert_eq!(result, Err(Error::Refused));
    assert!(report.proof_rejected);
    assert!(report.authenticated_device.is_none());
    assert!(report.record_outcome.is_none());

    let key = Key::new(2);
    let (result, report) = post(Operation::RecordRead, &read, &key, false);
    assert_eq!(result, Ok(vec![0xf6]));
    assert_eq!(report.authenticated_device, Some((collection, A)));
    assert!(report.record_outcome == Some(RecordOutcome::Absent));

    let (result, report) = post(Operation::RecordCas, &first, &key, true);
    assert_eq!(result, Err(Error::Storage));
    assert!(report.authenticated_device.is_none());
    assert!(report.record_outcome.is_none());

    let (committed, report) = post(Operation::RecordCas, &first, &key, false);
    assert!(committed.is_ok());
    assert!(report.record_outcome == Some(RecordOutcome::Committed));

    let (replayed, report) = post(Operation::RecordCas, &first, &key, false);
    assert_eq!(replayed, committed);
    assert!(report.record_outcome == Some(RecordOutcome::ReceiptReplayed));

    let (result, report) = post(Operation::RecordCas, &rival, &key, false);
    assert!(result.is_ok());
    assert!(report.record_outcome == Some(RecordOutcome::Conflict));

    let (result, report) = post(Operation::RecordRead, &read, &key, false);
    assert!(result.is_ok_and(|body| body == envelope(writer, book, 1, None, 0)));
    assert!(report.record_outcome == Some(RecordOutcome::Found));
}

#[test]
fn a_published_successor_replaces_the_cached_roster() {
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&fixture("genesis"), Vec::new(), false);
    let a = net.device(collection, A, 2);

    // Only A is in the cached roster when this commit executes.
    assert!(matches!(
        a.mutate(
            &mut net,
            Operation::RosterCommit,
            &commit_request("first-add")
        ),
        Ok(Outcome::Committed(_))
    ));

    let b = net.device(collection, B, 4);
    assert_eq!(
        b.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&[0; 16])
        ),
        Ok(vec![0xf6]),
    );
}

#[test]
fn a_changed_stored_signature_cannot_reuse_a_cached_roster() {
    let mut net = Net::new(ORIGIN);
    let genesis = fixture("genesis");
    let mut first = fixture("first-add");
    let collection = net.preload(&genesis, vec![first.clone(), fixture("transfer")], false);
    let grant = net.hub.issue_grant(collection, A).unwrap();
    let read = client::record_read(&[0; 16]);
    let operation = Operation::RecordRead;
    let read_with_fresh_proof = |net: &mut Net| {
        let nonce = net.challenge(&grant);
        let signed = signed_body(
            &Key::new(2),
            &grant,
            &collection,
            &nonce,
            (operation, &read),
            &read,
        );
        net.hub.handle(operation, &signed, net.now)
    };
    assert_eq!(read_with_fresh_proof(&mut net), Ok(vec![0xf6]));

    // The stored head and all successor bodies still match. The cache must
    // check the bytes of the entire chain, including the earlier signature.
    *first.last_mut().unwrap() ^= 1;
    net.preload(&genesis, vec![first, fixture("transfer")], false);
    assert_eq!(read_with_fresh_proof(&mut net), Err(Error::Storage),);
}

#[test]
fn a_challenge_and_valid_proof_do_not_authorize_a_grant_missing_from_the_roster() {
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&fixture("genesis"), Vec::new(), false);
    let grant = [0x88; 16];
    let key = Key::new(4);
    net.store(|tx| {
        tx.save_grant(
            grant,
            Grant {
                collection,
                service_key: key.public(),
                scope: Scope::Device(B),
            },
        )
    });

    let nonce = net.challenge(&grant);
    let operation = Operation::SetupReconcile;
    let request = [0x80];
    let signed = signed_body(
        &key,
        &grant,
        &collection,
        &nonce,
        (operation, &request),
        &request,
    );
    assert_eq!(
        net.hub.handle(operation, &signed, net.now),
        Err(Error::Refused)
    );
    assert_eq!(net.store(|tx| tx.challenge(&grant)), None);
}

// TEST-S4-01. A proof covers the origin, operation and exact request, and its
// challenge is used once within 60 s.
#[test]
fn a_proof_binds_its_operation_body_and_one_fresh_challenge() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let grant = net.hub.issue_grant(collection, A).unwrap();
    let key = Key::new(2);
    let read = client::record_read(&[5; 16]);
    let other = client::record_read(&[6; 16]);
    let now = net.now;
    let send = |net: &mut Net, proof: (Operation, &[u8]), at: u64| {
        let challenge = net.challenge(&grant);
        let body = signed_body(&key, &grant, &collection, &challenge, proof, &read);
        let result = net.hub.handle(Operation::RecordRead, &body, now + at);
        (result, body)
    };
    let (accepted, body) = send(&mut net, (Operation::RecordRead, &read), CHALLENGE_TTL - 1);
    assert_eq!(accepted, Ok(vec![0xf6]));
    assert_eq!(
        net.hub.handle(Operation::RecordRead, &body, now),
        Err(Error::Refused),
        "replayed"
    );
    for (proof, at, label) in [
        (
            (Operation::RecordRead, read.as_slice()),
            CHALLENGE_TTL,
            "expired",
        ),
        (
            (Operation::RosterRead, read.as_slice()),
            0,
            "other operation",
        ),
        ((Operation::RecordRead, other.as_slice()), 0, "other body"),
    ] {
        assert_eq!(send(&mut net, proof, at).0, Err(Error::Refused), "{label}");
    }
    assert_eq!(
        net.hub.handle(
            Operation::Challenge,
            &[&[0x81, 0x50][..], &[9; 16]].concat(),
            now
        ),
        Err(Error::Refused),
        "unknown grant"
    );
    assert_eq!(
        net.hub
            .handle(Operation::RecordRead, &vec![0; MAX_BODY + 1], now),
        Err(Error::Invalid),
        "oversized"
    );
}

// TEST-S4-01. Two grants in two collections: a book, a head and a grant from
// the other scope look exactly like unknown ones.
#[test]
fn cross_collection_reads_lists_and_existence_refuse_uniformly() {
    let (genesis, other_genesis) = (fixture("genesis"), fixture("other-genesis"));
    let mut net = Net::new(ORIGIN);
    let mine = net.preload(&genesis, Vec::new(), false);
    let theirs = net.preload(&other_genesis, Vec::new(), false);
    let a = net.device(mine, A, 2);
    let o_grant = net.hub.issue_grant(theirs, [70; 16]).unwrap();
    let o = Client::new(ORIGIN, &ca(), o_grant, theirs, Key::new(72)).unwrap();
    let their_state = state(&other_genesis, &[]);
    let sealed = envelope(their_state, [5; 16], 1, None, 0);
    let request = client::record_cas(None, &sealed).unwrap();
    assert!(matches!(
        o.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(_))
    ));

    let read = |net: &mut Net, book| a.call(net, Operation::RecordRead, &client::record_read(book));
    assert_eq!(read(&mut net, &[5; 16]), Ok(vec![0xf6]));
    assert_eq!(read(&mut net, &[5; 16]), read(&mut net, &[6; 16]));
    let after =
        |net: &mut Net, head| a.call(net, Operation::RosterRead, &client::roster_read(Some(head)));
    assert_eq!(
        after(&mut net, &their_state.head),
        Err(client::Error::Refused)
    );
    assert_eq!(
        after(&mut net, &their_state.head),
        after(&mut net, &[7; 32])
    );
    assert_eq!(
        a.call(&mut net, Operation::RosterList, &[0x80]),
        Ok(genesis)
    );
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &request),
        Err(client::Error::Refused)
    );
    // Another collection's grant ID fails like an unknown one.
    for grant in [o_grant, [9; 16]] {
        let impostor = Client::new(ORIGIN, &ca(), grant, mine, Key::new(2)).unwrap();
        assert_eq!(
            impostor.call(
                &mut net,
                Operation::RecordRead,
                &client::record_read(&[5; 16])
            ),
            Err(client::Error::Refused)
        );
    }
}

// TEST-S4-01. roster/read returns the genesis and every successor for a null
// head, only the suffix after a known head, and refuses an unknown head. The
// chain holds its 64-successor bound, so the Hub refuses a 65th.
#[test]
fn roster_read_returns_the_full_chain_or_the_suffix_after_a_known_head() {
    let genesis = fixture("genesis");
    let limit: Vec<_> = include_str!("fixtures/roster-limit.txt")
        .lines()
        .map(hex)
        .collect();
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, limit[..64].to_vec(), false);
    // At version 64 B holds authority.
    let b = net.device(collection, B, 4);
    let reply = b
        .call(&mut net, Operation::RosterRead, &client::roster_read(None))
        .unwrap();
    let full = client::chain(&reply).unwrap();
    assert_eq!(full.genesis, Some(genesis.as_slice()));
    assert_eq!(
        full.successors,
        limit[..64].iter().map(Vec::as_slice).collect::<Vec<_>>()
    );
    let mut state = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).unwrap();
    let mut heads = vec![state.checkpoint().head];
    for signed in &limit[..64] {
        state = state.advance(signed).unwrap();
        heads.push(state.checkpoint().head);
    }
    for (after, expected) in [(&heads[63], &limit[63..64]), (&heads[64], &limit[..0])] {
        let reply = b
            .call(
                &mut net,
                Operation::RosterRead,
                &client::roster_read(Some(after)),
            )
            .unwrap();
        let suffix = client::chain(&reply).unwrap();
        assert_eq!(suffix.genesis, None);
        assert_eq!(
            suffix.successors,
            expected.iter().map(Vec::as_slice).collect::<Vec<_>>()
        );
    }
    assert_eq!(
        b.call(
            &mut net,
            Operation::RosterRead,
            &client::roster_read(Some(&[7; 32]))
        ),
        Err(client::Error::Refused)
    );
    assert_eq!(
        b.mutate(
            &mut net,
            Operation::RosterCommit,
            &client::roster_commit(&limit[64], &Vec::<Vec<u8>>::new()).unwrap()
        ),
        Err(client::Error::Refused)
    );
}

#[test]
fn suite1_roster_reads_return_maximal_inline_successors_in_both_formats() {
    let genesis = fixture("genesis");
    let successors: Vec<_> = include_str!("fixtures/roster-maximal.txt")
        .lines()
        .map(hex)
        .collect();
    let split = successors.len() - 2;
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, successors.clone(), false);
    let a = net.device(collection, A, 2);
    let mut roster = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).unwrap();
    for signed in &successors[..split] {
        roster.advance_in_place(signed).unwrap();
    }
    let cursor = roster.checkpoint().head;
    let legacy = a
        .call(
            &mut net,
            Operation::RosterRead,
            &client::roster_read(Some(&cursor)),
        )
        .unwrap();
    let legacy = client::chain(&legacy).unwrap();
    assert_eq!(legacy.genesis, None);
    assert_eq!(
        legacy.successors,
        [&successors[split][..], &successors[split + 1][..]]
    );

    let first = a
        .call(
            &mut net,
            Operation::RosterRead,
            &client::roster_read_page(None, 1).unwrap(),
        )
        .unwrap();
    let first = client::chain_page(&first).unwrap();
    assert_eq!(first.genesis, Some(genesis.as_slice()));
    assert_eq!(first.successors, [&successors[0][..]]);
    assert!(first.has_more);

    for (index, signed) in legacy.successors.into_iter().enumerate() {
        let request = client::roster_read_page(Some(&roster.checkpoint().head), 1).unwrap();
        let reply = a.call(&mut net, Operation::RosterRead, &request).unwrap();
        assert_eq!(reply.len(), 20_926);
        let page = client::chain_page(&reply).unwrap();
        assert_eq!(page.genesis, None);
        assert_eq!(page.successors, [signed]);
        assert_eq!(page.has_more, index == 0);
        roster.advance_in_place(signed).unwrap();
    }
}

fn relay(attempt: &Id, step: u64, message: Option<&[u8]>) -> Vec<u8> {
    cbor(|out| {
        out.array(3)?;
        out.bytes(attempt)?;
        out.uint(step)?;
        match message {
            Some(message) => out.bytes(message),
            None => out.null(),
        }
    })
}

// TEST-S4-01. A challenge lasts 60 s. A pairing relay and its temporary grant
// last 10 min from creation; A writes odd steps, B even steps, once and in
// order.
#[test]
fn challenges_expire_after_sixty_seconds_and_relays_after_ten_minutes() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let a = net.device(collection, A, 2);
    let grant = net.hub.issue_grant(collection, A).unwrap();
    let challenge = net.challenge(&grant);
    let body = |challenge| {
        let read = client::record_read(&[5; 16]);
        signed_body(
            &Key::new(2),
            &grant,
            &collection,
            &challenge,
            (Operation::RecordRead, &read),
            &read,
        )
    };
    let issued = net.now;
    assert_eq!(
        net.hub.handle(
            Operation::RecordRead,
            &body(challenge),
            issued + CHALLENGE_TTL
        ),
        Err(Error::Refused)
    );
    let challenge = net.challenge(&grant);
    assert!(
        net.hub
            .handle(
                Operation::RecordRead,
                &body(challenge),
                issued + CHALLENGE_TTL - 1
            )
            .is_ok()
    );

    let (attempt, hello) = ([40; 16], vec![0xa1; 8]);
    let call = |net: &mut Net, client: &Client<Key>, step, message: Option<&[u8]>| {
        client.call(net, Operation::Relay, &relay(&attempt, step, message))
    };
    let created = net.now;
    assert_eq!(call(&mut net, &a, 1, Some(&hello)), Ok(vec![0xf6]));
    assert_eq!(
        call(&mut net, &a, 1, Some(&hello)),
        Ok(vec![0xf6]),
        "exact duplicate"
    );
    assert_eq!(
        call(&mut net, &a, 1, Some(&[0; 8])),
        Err(client::Error::Refused)
    );
    assert_eq!(
        call(&mut net, &a, 3, Some(&[0; MAX_RELAY_MESSAGE + 1])),
        Err(client::Error::Invalid),
        "oversized message"
    );
    let joiner_key = Key::new(50);
    let joiner = net
        .hub
        .issue_pairing_grant(collection, attempt, joiner_key.public(), net.now)
        .unwrap();
    let b = Client::new(ORIGIN, &ca(), joiner, collection, joiner_key).unwrap();
    assert_eq!(
        call(&mut net, &b, 1, None),
        Ok(cbor(|out| out.bytes(&hello)))
    );
    assert_eq!(call(&mut net, &b, 2, Some(&[0xb2; 8])), Ok(vec![0xf6]));
    assert_eq!(
        call(&mut net, &b, 3, Some(&[0xb3; 8])),
        Err(client::Error::Refused),
        "A's step"
    );
    assert_eq!(
        call(&mut net, &a, 5, Some(&[0xa5; 8])),
        Err(client::Error::Refused),
        "out of order"
    );
    assert_eq!(call(&mut net, &a, 4, None), Ok(vec![0xf6]), "unwritten");
    assert_eq!(
        b.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&[5; 16])
        ),
        Err(client::Error::Refused),
        "ceremony only"
    );
    let other = client::Client::new(ORIGIN, &ca(), joiner, collection, Key::new(50)).unwrap();
    assert_eq!(
        other.call(&mut net, Operation::Relay, &relay(&[41; 16], 1, None)),
        Err(client::Error::Refused),
        "other attempt"
    );
    assert_eq!(
        a.call(
            &mut net,
            Operation::Relay,
            &relay(&[41; 16], 1, Some(&hello))
        ),
        Err(client::Error::Refused),
        "one live relay"
    );
    net.now = created + RELAY_TTL - 1;
    assert_eq!(
        call(&mut net, &b, 2, None),
        Ok(cbor(|out| out.bytes(&[0xb2; 8])))
    );
    net.now = created + RELAY_TTL;
    assert_eq!(call(&mut net, &b, 1, None), Err(client::Error::Refused));
    assert_eq!(call(&mut net, &a, 1, None), Err(client::Error::Refused));
    assert_eq!(
        call(&mut net, &a, 1, Some(&hello)),
        Ok(vec![0xf6]),
        "a new relay that reuses the attempt ID"
    );
    assert_eq!(
        call(&mut net, &b, 1, None),
        Err(client::Error::Refused),
        "the old pairing grant stays expired"
    );
}

// TEST-S4-01. Retries wait 1, 2 and 4 s, each with a fresh challenge and the
// identical request, then leave the call pending.
#[test]
fn retries_wait_one_two_and_four_seconds_with_fresh_challenges() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let a = net.device(collection, A, 2);
    let read = client::record_read(&[5; 16]);
    net.fail_before = 3;
    assert_eq!(
        a.call(&mut net, Operation::RecordRead, &read),
        Ok(vec![0xf6])
    );
    assert_eq!(net.pauses, [1, 2, 4]);
    net.fail_before = 4;
    assert_eq!(
        a.call(&mut net, Operation::RecordRead, &read),
        Err(client::Error::Pending)
    );
    assert_eq!(net.pauses, [1, 2, 4, 1, 2, 4]);
    let mut fresh = net.challenges.clone();
    fresh.sort();
    fresh.dedup();
    assert_eq!((net.challenges.len(), fresh.len()), (8, 8));
    assert!(net.requests.iter().all(|request| request == &read));
    assert_eq!(net.requests.len(), 8);
}

// TEST-S4-01. Route names, the proof preimage and the receipt are checked
// against the independent vectors. The client refuses a receipt that differs
// from its request in origin, grant, collection, operation or request digest.
#[test]
fn routes_proof_and_receipt_match_the_independent_vectors() {
    for (suffix, operation) in [
        ("challenge", Operation::Challenge),
        ("pairing/relay", Operation::Relay),
        ("roster/read", Operation::RosterRead),
        ("roster/commit", Operation::RosterCommit),
        ("record/read", Operation::RecordRead),
        ("record/cas", Operation::RecordCas),
        ("mutation/status", Operation::MutationStatus),
        ("roster/list", Operation::RosterList),
    ] {
        assert_eq!(Operation::from_suffix(suffix), Some(operation));
        assert_eq!(operation.suffix(), suffix);
    }
    assert_eq!(Operation::from_suffix("setup"), None);

    let genesis = fixture("genesis");
    let envelope = vector("Envelope", 0);
    let request = client::record_cas(None, &envelope).unwrap();
    let mut net = Net::scripted(ORIGIN, vec![vec![19; 16], vec![20; 32]]);
    let collection = net.preload(&genesis, named(&["first-add"]), false);
    assert_eq!(
        service_proof(
            ORIGIN,
            &[19; 16],
            &collection,
            Operation::RecordCas,
            &[20; 32],
            &sha256(&request)
        ),
        Ok(vector("ServiceProof", 0))
    );
    let grant = net.hub.issue_grant(collection, B).unwrap();
    assert_eq!(grant, [19; 16]);
    let b = Client::new(ORIGIN, &ca(), grant, collection, Key::new(4)).unwrap();
    assert_eq!(
        b.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(sha256(&envelope)))
    );
    assert_eq!(net.replies, [vector("Receipt", 0)]);

    let receipt = vector("Receipt", 0);
    net.forged = Some(receipt.clone());
    let a = net.device(collection, A, 2);
    // A valid request the Hub serves, with a different digest.
    let other = client::record_cas(Some(1), &envelope).unwrap();
    for (client, request, field) in [(&a, &request, "grant"), (&b, &other, "request")] {
        assert_eq!(
            client.mutate(&mut net, Operation::RecordCas, request),
            Err(client::Error::Invalid),
            "{field}"
        );
    }
    let find = |needle: &[u8]| {
        receipt
            .windows(needle.len())
            .position(|bytes| bytes == needle)
            .unwrap()
    };
    let (origin_end, collection_at) = (find(ORIGIN.as_bytes()) + ORIGIN.len(), find(&collection));
    for (field, at, replacement) in [
        ("origin", origin_end - 3, b"org".as_slice()),
        ("collection", collection_at, &[0xcc; 32]),
        // The operation uint follows the collection.
        (
            "operation",
            collection_at + 32,
            &[Operation::RosterCommit as u8],
        ),
    ] {
        let mut forged = receipt.clone();
        forged[at..at + replacement.len()].copy_from_slice(replacement);
        net.forged = Some(forged);
        assert_eq!(
            b.mutate(&mut net, Operation::RecordCas, &request),
            Err(client::Error::Invalid),
            "{field}"
        );
    }
}

// TEST-S4-02. A cutover fence stops enrollment: relay reads and writes from
// either side and new or existing pairing grants are refused until it lifts.
#[test]
fn a_fence_stops_pairing_relays_and_grants() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let a = net.device(collection, A, 2);
    let (attempt, hello) = ([40; 16], [0xa1; 8]);
    let call = |net: &mut Net, client: &Client<Key>, step, message: Option<&[u8]>| {
        client.call(net, Operation::Relay, &relay(&attempt, step, message))
    };
    assert_eq!(call(&mut net, &a, 1, Some(&hello)), Ok(vec![0xf6]));
    let joiner = net
        .hub
        .issue_pairing_grant(collection, attempt, Key::new(50).public(), net.now)
        .unwrap();
    let b = Client::new(ORIGIN, &ca(), joiner, collection, Key::new(50)).unwrap();
    let fence = |net: &mut Net, fenced: bool| {
        net.store(|tx| {
            let mut stored = tx.collection(&collection)?.unwrap();
            stored.fenced = fenced;
            tx.save_collection(collection, stored)
        })
    };
    fence(&mut net, true);
    for (client, step, message, who) in [
        (&a, 1, Some(hello.as_slice()), "enrolled write"),
        (&a, 1, None, "enrolled read"),
        (&b, 2, Some(&[0xb2; 8]), "joiner write"),
        (&b, 1, None, "joiner read"),
    ] {
        assert_eq!(
            call(&mut net, client, step, message),
            Err(client::Error::Refused),
            "{who}"
        );
    }
    assert_eq!(
        net.hub
            .issue_pairing_grant(collection, attempt, Key::new(51).public(), net.now),
        Err(Error::Refused)
    );
    fence(&mut net, false);
    assert_eq!(call(&mut net, &b, 2, Some(&[0xb2; 8])), Ok(vec![0xf6]));
}

// TEST-S4-02. A roster commit whose reply was lost reconciles by exact retry
// after its receipt expired, even once the commit handed authority away.
#[test]
fn roster_retries_reconcile_after_receipts_expire_and_a_transfer() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let a = net.device(collection, A, 2);
    let commit =
        |net: &mut Net, name| a.mutate(net, Operation::RosterCommit, &commit_request(name));
    let added = state(&genesis, &["first-add"]).head;
    let transferred = state(&genesis, &["first-add", "transfer"]).head;
    assert_eq!(commit(&mut net, "first-add"), Ok(Outcome::Committed(added)));
    let _b = net.device(collection, B, 4);
    net.lose_replies = 4;
    assert_eq!(commit(&mut net, "transfer"), Err(client::Error::Pending));
    net.now += 24 * 60 * 60;
    assert_eq!(
        commit(&mut net, "transfer"),
        Ok(Outcome::Committed(transferred))
    );
    assert_eq!(commit(&mut net, "first-add"), Ok(Outcome::Committed(added)));
    assert_eq!(
        commit(&mut net, "provision"),
        Err(client::Error::Refused),
        "no longer the authority"
    );
}

// TEST-S4-02. A stored successor answers an exact retry only for the device
// that was authority over its parent, within the current epoch: a replay by
// another member, of an older epoch's successor or of a rotation is refused.
#[test]
fn roster_replays_by_others_or_from_older_epochs_are_refused() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, named(&["first-add"]), false);
    let b = net.device(collection, B, 4);
    let replay = |net: &mut Net, client: &Client<Key>, name| {
        client.mutate(net, Operation::RosterCommit, &commit_request(name))
    };
    assert_eq!(
        replay(&mut net, &b, "first-add"),
        Err(client::Error::Refused),
        "not the authority over the parent"
    );

    // B is a member of the parent here, and the authority after it.
    let collection = net.preload(&genesis, named(&["first-add", "transfer"]), false);
    let b = net.device(collection, B, 4);
    assert_eq!(
        replay(&mut net, &b, "transfer"),
        Err(client::Error::Refused),
        "a member, not the authority, of the parent"
    );

    let chain = ["first-add", "transfer", "provision", "replace", "remove"];
    let collection = net.preload(&genesis, named(&chain), false);
    assert_ne!(
        state(&genesis, &chain[..4]).epoch,
        state(&genesis, &chain).epoch
    );
    let b = net.device(collection, B, 4);
    for name in ["provision", "remove"] {
        assert_eq!(
            replay(&mut net, &b, name),
            Err(client::Error::Refused),
            "{name} is from before this epoch"
        );
    }
}

// TEST-S4-02. Two writers race from one base: revision and digest CAS commits
// one and reports a conflict to the other, which rebases. Lost replies
// reconcile through the exact retry and mutation status without a second write.
#[test]
fn simultaneous_writers_converge_and_lost_replies_reconcile() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, named(&["first-add"]), false);
    let (a, b) = (net.device(collection, A, 2), net.device(collection, B, 4));
    let writer = state(&genesis, &["first-add"]);
    let book = [5; 16];
    let write = |net: &mut Net, client: &Client<Key>, base: Option<(u32, Hash)>, locator| {
        let revision = base.map_or(1, |(revision, _)| revision + 1);
        let sealed = envelope(
            writer,
            book,
            revision,
            base.map(|(_, digest)| digest),
            locator,
        );
        let request = client::record_cas(base.map(|(revision, _)| revision), &sealed).unwrap();
        (
            client.mutate(net, Operation::RecordCas, &request),
            sha256(&sealed),
            request,
        )
    };
    let (first, d1, _) = write(&mut net, &a, None, 0);
    assert_eq!(first, Ok(Outcome::Committed(d1)));
    let (won, d2, _) = write(&mut net, &a, Some((1, d1)), 0);
    let (lost, _, stale) = write(&mut net, &b, Some((1, d1)), 1);
    assert_eq!(
        (won, lost),
        (Ok(Outcome::Committed(d2)), Ok(Outcome::Conflict))
    );
    // A conflict leaves no receipt to crowd out commits; a retry re-evaluates.
    assert_eq!(
        b.status(&mut net, Operation::RecordCas, &stale),
        Ok(Outcome::Pending)
    );
    let live = b
        .call(&mut net, Operation::RecordRead, &client::record_read(&book))
        .unwrap();
    assert_eq!(sha256(&live), d2);
    let (rebased, d3, _) = write(&mut net, &b, Some((2, d2)), 1);
    assert_eq!(rebased, Ok(Outcome::Committed(d3)));

    net.lose_replies = 4;
    let (pending, d4, request) = write(&mut net, &a, Some((3, d3)), 0);
    assert_eq!(pending, Err(client::Error::Pending));
    assert_eq!(
        a.status(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(d4))
    );
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(d4))
    );
    assert_eq!(
        b.status(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Pending),
        "receipts belong to their grant"
    );
    // After receipts expire, the exact live envelope still answers its retry.
    net.now += 24 * 60 * 60;
    assert_eq!(
        a.status(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Pending)
    );
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(d4))
    );
    let rebased = client::record_cas(Some(99), &envelope(writer, book, 4, Some(d3), 0)).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &rebased),
        Ok(Outcome::Conflict),
        "the live envelope under another base"
    );
    let live = a
        .call(&mut net, Operation::RecordRead, &client::record_read(&book))
        .unwrap();
    assert_eq!(sha256(&live), d4);
}

// TEST-S4-02. After an add, a write that cites the earlier same-epoch head
// still commits. A forked head, a device the cited roster does not list, a
// wrong base digest or revision, and a nonauthority roster commit fail.
#[test]
fn cas_accepts_a_same_epoch_ancestor_and_refuses_unauthorized_writers() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, named(&["first-add", "epoch-y-add"]), false);
    let (b, x) = (net.device(collection, B, 4), net.device(collection, X, 14));
    let v1 = state(&genesis, &["first-add"]);
    let v2 = state(&genesis, &["first-add", "epoch-y-add"]);
    let fork = state(&genesis, &["first-alternative"]);
    let cas = |net: &mut Net, client: &Client<Key>, writer, book, base: Option<(u32, Hash)>| {
        let revision = base.map_or(1, |(revision, _)| revision + 1);
        let sealed = envelope(writer, book, revision, base.map(|(_, digest)| digest), 0);
        let request = client::record_cas(base.map(|(revision, _)| revision), &sealed).unwrap();
        client
            .mutate(net, Operation::RecordCas, &request)
            .map(|outcome| (outcome, sha256(&sealed)))
    };
    let (outcome, d1) = cas(&mut net, &b, v1, [5; 16], None).unwrap();
    assert_eq!(outcome, Outcome::Committed(d1), "ancestor after add");
    assert_eq!(
        cas(&mut net, &x, v1, [6; 16], None),
        Err(client::Error::Refused)
    );
    assert!(matches!(
        cas(&mut net, &x, v2, [6; 16], None),
        Ok((Outcome::Committed(_), _))
    ));
    assert_eq!(
        cas(&mut net, &b, fork, [7; 16], None),
        Err(client::Error::Refused)
    );
    for base in [(1, [0xee; 32]), (2, d1)] {
        assert!(matches!(
            cas(&mut net, &b, v2, [5; 16], Some(base)),
            Ok((Outcome::Conflict, _))
        ));
    }
    assert_eq!(
        b.mutate(
            &mut net,
            Operation::RosterCommit,
            &commit_request("epoch-y-join")
        ),
        Err(client::Error::Refused),
        "nonauthority"
    );
}

// TEST-S4-02. A grant whose device a rotation removed, a writer or header from
// an older epoch, any write into a fenced collection and a new book in a full
// collection are refused, and an older epoch's receipt no longer answers.
#[test]
fn cas_refuses_removed_grants_older_epochs_and_fenced_collections() {
    let genesis = fixture("genesis");
    let chain = ["first-add", "transfer", "provision", "replace", "remove"];
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, named(&chain), false);
    // A's grant predates the removal.
    let removed = [77; 16];
    let grant = Grant {
        collection,
        service_key: Key::new(2).public(),
        scope: Scope::Device(A),
    };
    net.store(|tx| tx.save_grant(removed, grant));
    let a = Client::new(ORIGIN, &ca(), removed, collection, Key::new(2)).unwrap();
    assert_eq!(
        a.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&[5; 16])
        ),
        Err(client::Error::Refused)
    );
    let b = net.device(collection, B, 4);
    let old = state(&genesis, &chain[..4]);
    let head = state(&genesis, &chain);
    let relabeled = Checkpoint {
        epoch: head.epoch,
        ..old
    };
    let stale_header = Checkpoint {
        epoch: old.epoch,
        ..head
    };
    for writer in [old, relabeled, stale_header] {
        let sealed = envelope(writer, [5; 16], 1, None, 0);
        assert_eq!(
            b.mutate(
                &mut net,
                Operation::RecordCas,
                &client::record_cas(None, &sealed).unwrap()
            ),
            Err(client::Error::Refused)
        );
    }
    let sealed = envelope(head, [5; 16], 1, None, 0);
    let request = client::record_cas(None, &sealed).unwrap();
    let fence = |net: &mut Net, fenced: bool| {
        net.store(|tx| {
            let mut stored = tx.collection(&collection)?.unwrap();
            stored.fenced = fenced;
            tx.save_collection(collection, stored)
        })
    };
    fence(&mut net, true);
    assert_eq!(
        b.mutate(&mut net, Operation::RecordCas, &request),
        Err(client::Error::Refused)
    );
    fence(&mut net, false);
    let committed = Ok(Outcome::Committed(sha256(&sealed)));
    assert_eq!(
        b.mutate(&mut net, Operation::RecordCas, &request),
        committed
    );
    // Status is a read: a fence must not block reconciliation.
    fence(&mut net, true);
    assert_eq!(
        b.status(&mut net, Operation::RecordCas, &request),
        committed
    );

    // A receipt from before a rotation does not answer in the new epoch.
    net.preload(&genesis, named(&chain[..4]), false);
    let sealed = envelope(old, [6; 16], 1, None, 0);
    let request = client::record_cas(None, &sealed).unwrap();
    assert_eq!(
        b.mutate(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Committed(sha256(&sealed)))
    );
    net.preload(&genesis, named(&chain), false);
    assert_eq!(
        b.status(&mut net, Operation::RecordCas, &request),
        Ok(Outcome::Pending)
    );

    // A full collection refuses a new book rather than report a conflict.
    net.store(|tx| {
        for index in
            0..newt_hub_protocol::hub::MAX_RECORDS as usize - tx.record_count(&collection)?
        {
            let record = Record {
                revision: 1,
                digest: [0; 32],
                envelope: vec![0xf6],
            };
            let mut book = [0xf0; 16];
            book[..4].copy_from_slice(&(index as u32).to_be_bytes());
            tx.save_record(collection, book, record)?;
        }
        Ok(())
    });
    let sealed = envelope(head, [0xee; 16], 1, None, 0);
    assert_eq!(
        b.mutate(
            &mut net,
            Operation::RecordCas,
            &client::record_cas(None, &sealed).unwrap()
        ),
        Err(client::Error::Refused)
    );
}

fn request(name: &str) -> Vec<u8> {
    hex(include_str!("fixtures/requests.txt")
        .lines()
        .find_map(|line| line.split_once(' ').filter(|(label, _)| *label == name))
        .unwrap()
        .1)
}

fn flip_last(mut bytes: Vec<u8>) -> Vec<u8> {
    *bytes.last_mut().unwrap() ^= 1;
    bytes
}

// TEST-S1-01. The commit and wrap/read request shapes match the independent
// encoder, and the largest cutover commit fits one POST with its wrapper.
// Over-long or old-shape roster/commit requests are malformed.
#[test]
fn commit_and_wrap_read_requests_match_the_independent_vectors() {
    let wrap = fixture("first-wrap");
    assert_eq!(
        client::roster_commit(&fixture("first-add"), &[&wrap]).unwrap(),
        request("roster-commit")
    );
    let added = state(&fixture("genesis"), &["first-add"]);
    assert_eq!(client::wrap_read(&added.head, &B), request("wrap-read"));

    // [intent digest, maximal successor, nine wraps at two-byte counters]
    let cutover = request("cutover-commit");
    let maximal = hex(include_str!("fixtures/roster-maximal.txt")
        .lines()
        .last()
        .unwrap());
    let rest = cutover
        .strip_prefix(&[0x83, 0x58, 0x20][..])
        .and_then(|rest| rest.strip_prefix(&sha256(&vector("CutoverIntent", 0))[..]))
        .and_then(|rest| rest.strip_prefix(maximal.as_slice()))
        .and_then(|rest| rest.strip_prefix(&[0x89][..]))
        .unwrap();
    let wraps: Vec<_> = rest.chunks(251).collect();
    assert_eq!(wraps.len(), 9);
    assert_eq!(wraps[0], request("wide-wrap"));
    for wrap in &wraps {
        codec().decode(Form::Wrap, wrap).unwrap();
    }
    let intent = sha256(&vector("CutoverIntent", 0));
    assert_eq!(
        client::cutover_commit(&intent, &maximal, &wraps).unwrap(),
        cutover
    );
    let body = cbor(|out| {
        out.array(4)?;
        out.bytes(&[0; 16])?;
        out.bytes(&[0; 32])?;
        out.raw(&cutover)?;
        out.bytes(&[0; 64])
    });
    assert_eq!(
        (maximal.len(), cutover.len(), body.len()),
        (20_922, 23_217, 23_335)
    );
    assert!(body.len() <= MAX_BODY);

    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&fixture("genesis"), Vec::new(), false);
    let a = net.device(collection, A, 2);
    for name in ["ten-wraps", "bare-successor"] {
        assert_eq!(
            a.mutate(&mut net, Operation::RosterCommit, &request(name)),
            Err(client::Error::Invalid),
            "{name}"
        );
    }
    assert_eq!(
        a.mutate(&mut net, Operation::RosterCommit, &request("roster-commit")),
        Ok(Outcome::Committed(added.head))
    );
}

// TEST-S5-01. A roster commit carries exactly the wraps its successor issues,
// in recipient order. The Hub stores them only with their head: a refused
// commit stores nothing, even though its transaction still commits.
#[test]
fn a_commit_stores_exactly_the_issued_wraps_with_its_head() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let a = net.device(collection, A, 2);
    let add = fixture("first-add");
    let wrap = fixture("first-wrap");
    let added = state(&genesis, &["first-add"]).head;
    let stored = |net: &Net, head: Hash, recipient: Id| {
        net.store(|tx| tx.wrap(&collection, &head, &recipient))
    };
    let commit = |net: &mut Net, client: &Client<Key>, signed: &[u8], wraps: &[Vec<u8>]| {
        let request = client::roster_commit(signed, wraps).unwrap();
        client.mutate(net, Operation::RosterCommit, &request)
    };
    for wraps in [
        vec![],
        vec![wrap.clone(), wrap.clone()],
        vec![flip_last(wrap.clone())],
        // A's wrap, then B's: no commitment for A, so out of order too.
        vec![fixture("transfer-wrap-a"), wrap.clone()],
        vec![fixture("transfer-wrap-z")],
    ] {
        assert_eq!(
            commit(&mut net, &a, &add, &wraps),
            Err(client::Error::Refused)
        );
    }
    assert_eq!(stored(&net, added, B), None);
    assert_eq!(
        commit(&mut net, &a, &add, std::slice::from_ref(&wrap)),
        Ok(Outcome::Committed(added))
    );
    assert_eq!(stored(&net, added, B), Some(wrap.clone()));

    // B is no authority: its replay of the transfer A signed, with the right
    // wraps, is refused and leaves no wrap behind.
    let b = net.device(collection, B, 4);
    let transfer = state(&genesis, &["first-add", "transfer"]).head;
    let transfer_wraps = named(&["transfer-wrap-a", "transfer-wrap-z"]);
    assert_eq!(
        commit(&mut net, &b, &fixture("transfer"), &transfer_wraps),
        Err(client::Error::Refused)
    );
    assert_eq!(stored(&net, transfer, A), None);
    assert_eq!(stored(&net, transfer, B), None);
    assert_eq!(
        commit(&mut net, &a, &fixture("transfer"), &transfer_wraps),
        Ok(Outcome::Committed(transfer))
    );
    assert_eq!(stored(&net, transfer, A), Some(transfer_wraps[0].clone()));
    assert_eq!(stored(&net, transfer, B), Some(transfer_wraps[1].clone()));
    // The transfer issued B a fresh wrap, so B's first one is released.
    assert_eq!(stored(&net, added, B), None);
}

// A commit keeps a carried wrap under the head that issued it and stores
// the one it issues. Recovery provisioning carries B's wrap.
#[test]
fn a_commit_keeps_carried_wraps_with_their_issuing_head() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let a = net.device(collection, A, 2);
    let recovery = [3; 16];
    let added = state(&genesis, &["first-add"]).head;
    let provisioned = state(&genesis, &["first-add", "carry-provision"]).head;
    for (name, wraps) in [
        ("first-add", named(&["first-wrap"])),
        ("carry-provision", named(&["carry-wrap"])),
    ] {
        let request = client::roster_commit(&fixture(name), &wraps).unwrap();
        assert!(matches!(
            a.mutate(&mut net, Operation::RosterCommit, &request),
            Ok(Outcome::Committed(_))
        ));
    }
    let stored = |net: &Net, head: Hash, recipient: Id| {
        net.store(|tx| tx.wrap(&collection, &head, &recipient))
    };
    assert_eq!(stored(&net, added, B), Some(fixture("first-wrap")));
    assert_eq!(
        stored(&net, provisioned, recovery),
        Some(fixture("carry-wrap"))
    );
}

// TEST-S5-01. A retry must resend the same wraps: once the receipt is gone,
// a stored successor with changed or missing wraps is refused, not reported
// as committed, and the stored wrap is unchanged.
#[test]
fn a_retried_commit_with_other_wraps_is_refused() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, Vec::new(), false);
    let a = net.device(collection, A, 2);
    let add = fixture("first-add");
    let wrap = fixture("first-wrap");
    let added = state(&genesis, &["first-add"]).head;
    let commit = |net: &mut Net, wraps: &[Vec<u8>]| {
        let request = client::roster_commit(&add, wraps).unwrap();
        a.mutate(net, Operation::RosterCommit, &request)
    };
    assert_eq!(
        commit(&mut net, std::slice::from_ref(&wrap)),
        Ok(Outcome::Committed(added))
    );
    net.now += 24 * 60 * 60;
    for wraps in [vec![flip_last(wrap.clone())], vec![]] {
        assert_eq!(commit(&mut net, &wraps), Err(client::Error::Refused));
    }
    assert_eq!(
        net.store(|tx| tx.wrap(&collection, &added, &B)),
        Some(wrap.clone())
    );
    assert_eq!(
        commit(&mut net, std::slice::from_ref(&wrap)),
        Ok(Outcome::Committed(added))
    );
}

// TEST-S5-01. A device still listed at the head reads only its own wrap, as
// committed by any state in the stored chain, so a joiner can read its
// enrollment wrap after later commits. A carried wrap comes from the head
// that issued it, a device without a commitment gets null, and a head
// outside the chain or a device no longer listed is refused.
#[test]
fn wrap_read_serves_the_devices_own_wrap_from_any_state_in_its_chain() {
    let genesis = fixture("genesis");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, named(&["first-add", "carry-provision"]), false);
    let added = state(&genesis, &["first-add"]).head;
    let head = state(&genesis, &["first-add", "carry-provision"]).head;
    net.store(|tx| tx.save_wrap(collection, added, B, fixture("first-wrap")));
    let (a, b) = (net.device(collection, A, 2), net.device(collection, B, 4));
    let read = |net: &mut Net, client: &Client<Key>, head: &Hash, recipient: &Id| {
        client.call(
            net,
            Operation::WrapRead,
            &client::wrap_read(head, recipient),
        )
    };
    assert_eq!(read(&mut net, &b, &head, &B), Ok(fixture("first-wrap")));
    assert_eq!(read(&mut net, &b, &added, &B), Ok(fixture("first-wrap")));
    assert_eq!(read(&mut net, &b, &collection, &B), Ok(vec![0xf6]));
    assert_eq!(read(&mut net, &a, &head, &A), Ok(vec![0xf6]));
    assert_eq!(read(&mut net, &a, &head, &B), Err(client::Error::Refused));
    assert_eq!(
        read(&mut net, &b, &[0xaa; 32], &B),
        Err(client::Error::Refused)
    );

    // A's grant predates a removal that leaves only B listed.
    let mut net = Net::new(ORIGIN);
    let chain = ["first-add", "transfer", "provision", "replace", "remove"];
    let collection = net.preload(&genesis, named(&chain), false);
    let removed = [77; 16];
    let grant = Grant {
        collection,
        service_key: Key::new(2).public(),
        scope: Scope::Device(A),
    };
    net.store(|tx| tx.save_grant(removed, grant));
    let a = Client::new(ORIGIN, &ca(), removed, collection, Key::new(2)).unwrap();
    let added = state(&genesis, &chain[..1]).head;
    assert_eq!(read(&mut net, &a, &added, &A), Err(client::Error::Refused));
    // Later commits superseded B's enrollment wrap, so it reads as released.
    let b = net.device(collection, B, 4);
    assert_eq!(read(&mut net, &b, &added, &B), Ok(vec![0xf6]));
}

#[test]
fn only_the_main_newt_can_freeze_a_removal() {
    let genesis = fixture("genesis");
    let add = fixture("first-add");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, vec![add.clone()], false);
    let a = net.device(collection, A, 2);
    let b = net.device(collection, B, 4);
    let parent = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
        .unwrap()
        .advance(&add)
        .unwrap();
    let core = sha256(parent.remove_core(&B, &mut [0; 2048]).unwrap());
    let (intent, _) = removal_intent(parent.checkpoint(), &core, &Key::new(1));
    assert_eq!(
        b.call(&mut net, Operation::CutoverBegin, &intent),
        Err(client::Error::Refused)
    );
    assert!(net.store(|tx| tx.cutover(&collection)).is_none());
    let (bad_signer, _) = removal_intent(parent.checkpoint(), &core, &Key::new(3));
    assert_eq!(
        a.call(&mut net, Operation::CutoverBegin, &bad_signer),
        Err(client::Error::Refused)
    );
    assert!(a.call(&mut net, Operation::CutoverBegin, &intent).is_ok());
    assert_eq!(
        b.call(&mut net, Operation::RosterList, &[0x80]),
        Err(client::Error::Refused)
    );
}

#[test]
fn aborting_cutover_cannot_reopen_a_rendezvous() {
    use newt_hub_protocol::client::{Service, cutover, pairing};

    for redeemed in [false, true] {
        let genesis = fixture("genesis");
        let add = fixture("first-add");
        let mut net = Net::new(ORIGIN);
        let collection = net.preload(&genesis, vec![add.clone()], false);
        let grant = net.hub.issue_grant(collection, A).unwrap();
        let main = Client::new(ORIGIN, &ca(), grant, collection, Key::new(2)).unwrap();
        let service = Service {
            origin: ORIGIN,
            grant: &grant,
            collection: &collection,
        };
        let reply = main
            .call(&mut net, Operation::PairingOpen, &[0x80])
            .unwrap();
        let open = pairing::Opened::decode(&reply).unwrap();
        let ordinary = net.device(collection, B, 4);
        let read = client::relay(&open.attempt, 1, None).unwrap();
        assert_eq!(
            ordinary.call(&mut net, Operation::Relay, &read),
            Err(client::Error::Refused)
        );
        let newcomer = descriptor(
            [8; 16],
            &Key::new(3),
            &Key::new(4),
            "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
        );
        let mut bytes = [0; 512];
        let redeem = pairing::redeem_code(open.code, &newcomer, &mut bytes).unwrap();
        let join = redeemed.then(|| {
            let reply = net
                .hub
                .handle(Operation::PairingRedeem, redeem, net.now)
                .unwrap();
            pairing::Redeemed::decode(&reply).unwrap()
        });

        let parent = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
            .unwrap()
            .advance(&add)
            .unwrap();
        let core = sha256(parent.remove_core(&B, &mut [0; 2048]).unwrap());
        let (begin, digest) = removal_intent(parent.checkpoint(), &core, &Key::new(1));
        let inner = cutover::intent(&parent.checkpoint(), &core, &mut [0; 108])
            .unwrap()
            .to_vec();
        let reply = main
            .call(&mut net, Operation::CutoverBegin, &begin)
            .unwrap();
        let fence = cutover::began(&service, &sha256(&begin), &inner, &reply)
            .unwrap()
            .fence()
            .unwrap();
        let signature = Key::new(1).sign_prehash(&cutover::abort_digest(&digest, &fence).unwrap());
        let abort = cutover::abort(&digest, &fence, &signature, &mut [0; 256])
            .unwrap()
            .request()
            .to_vec();
        assert_eq!(
            main.mutate(&mut net, Operation::CutoverAbort, &abort),
            Ok(Outcome::Committed(fence))
        );
        assert_eq!(
            net.hub.handle(Operation::PairingRedeem, redeem, net.now),
            Err(Error::Refused)
        );
        if let Some(join) = join {
            let temporary = Service {
                origin: ORIGIN,
                grant: &join.grant,
                collection: &collection,
            };
            assert_eq!(
                net.hub
                    .handle(Operation::Challenge, &temporary.ask(), net.now),
                Err(Error::Refused)
            );
        }
        assert!(main.call(&mut net, Operation::PairingOpen, &[0x80]).is_ok());
    }
}

#[test]
fn abort_clears_only_its_fence_and_keeps_the_removed_device_retired() {
    use newt_hub_protocol::client::{Service, cutover};

    let genesis = fixture("genesis");
    let add = fixture("first-add");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, vec![add.clone()], false);
    let grant = net.hub.issue_grant(collection, A).unwrap();
    let main = Client::new(ORIGIN, &ca(), grant, collection, Key::new(2)).unwrap();
    let peer = net.device(collection, B, 4);
    let service = Service {
        origin: ORIGIN,
        grant: &grant,
        collection: &collection,
    };
    let parent = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
        .unwrap()
        .advance(&add)
        .unwrap();
    let at = parent.checkpoint();
    let core = sha256(parent.remove_core(&B, &mut [0; 2048]).unwrap());
    let inner = cutover::intent(&at, &core, &mut [0; 108]).unwrap().to_vec();
    let intent = sha256(&inner);
    let signature = Key::new(1).sign_prehash(&intent);
    let begin = cutover::begin(&inner, &signature, &mut [0; 320])
        .unwrap()
        .request()
        .to_vec();
    let start = |net: &mut Net| {
        let reply = main.call(net, Operation::CutoverBegin, &begin).unwrap();
        cutover::began(&service, &sha256(&begin), &inner, &reply)
            .unwrap()
            .fence()
            .unwrap()
    };
    let abort = |fence: Hash, signer: Key| {
        let signature = signer.sign_prehash(&cutover::abort_digest(&intent, &fence).unwrap());
        cutover::abort(&intent, &fence, &signature, &mut [0; 256])
            .unwrap()
            .request()
            .to_vec()
    };

    let book = [8; 16];
    let original = envelope(at, book, 1, None, 0);
    let source = sha256(&original);
    let put = client::record_cas(None, &original).unwrap();
    assert_eq!(
        peer.mutate(&mut net, Operation::RecordCas, &put),
        Ok(Outcome::Committed(source))
    );
    let fence = start(&mut net);
    assert_eq!(start(&mut net), fence);

    let target = Checkpoint {
        version: at.version + 1,
        epoch: at.epoch + 1,
        ..at
    };
    let replacement = client::seal_position(
        &mut fresh(503),
        &[0x79; 32],
        &Position {
            book,
            revision: 2,
            predecessor: Some(source),
            locator: &vector("Locator", 0),
            binding: Binding::Migration {
                parent: at,
                target,
                core,
            },
        },
    )
    .unwrap();
    let stage = client::cutover_stage(&intent, &replacement).unwrap();
    assert!(
        main.mutate(&mut net, Operation::CutoverStage, &stage)
            .is_ok()
    );

    // Even a valid service proof by main cannot substitute the roster signature.
    let wrong = abort(fence, Key::new(3));
    assert_eq!(
        main.mutate(&mut net, Operation::CutoverAbort, &wrong),
        Err(client::Error::Refused)
    );
    let edited = envelope(at, book, 2, Some(source), 0);
    let write = client::record_cas(Some(1), &edited).unwrap();
    assert_eq!(
        main.mutate(&mut net, Operation::RecordCas, &write),
        Err(client::Error::Refused)
    );

    let request = abort(fence, Key::new(1));
    net.lose_replies = 1;
    net.faulty = Some(Operation::CutoverAbort);
    assert_eq!(
        main.mutate(&mut net, Operation::CutoverAbort, &request),
        Ok(Outcome::Committed(fence))
    );
    assert_eq!(
        main.status(&mut net, Operation::CutoverAbort, &request),
        Ok(Outcome::Committed(fence))
    );
    assert!(net.store(|tx| tx.cutover(&collection)).is_none());
    assert!(
        net.store(|tx| tx.staged_record(&collection, &book))
            .is_none()
    );
    assert!(net.store(|tx| tx.retired(&collection, &B)));
    assert_eq!(
        peer.call(&mut net, Operation::RosterList, &[0x80]),
        Err(client::Error::Refused)
    );
    let read = client::record_read(&book);
    assert_eq!(
        main.call(&mut net, Operation::RecordRead, &read),
        Ok(original)
    );
    assert_eq!(
        main.mutate(&mut net, Operation::RecordCas, &write),
        Ok(Outcome::Committed(sha256(&edited)))
    );

    let later = start(&mut net);
    assert_ne!(later, fence);
    assert_eq!(
        main.mutate(&mut net, Operation::CutoverAbort, &request),
        Ok(Outcome::Committed(fence))
    );
    assert!(net.store(|tx| tx.collection(&collection)).unwrap().fenced);
    net.now += 24 * 60 * 60 + 1;
    assert_eq!(
        main.mutate(&mut net, Operation::CutoverAbort, &request),
        Err(client::Error::Refused)
    );
    assert_eq!(start(&mut net), later);
    let request = abort(later, Key::new(1));
    assert_eq!(
        main.mutate(&mut net, Operation::CutoverAbort, &request),
        Ok(Outcome::Committed(later))
    );
}

#[test]
fn a_cutover_over_the_devices_capacity_leaves_the_hub_unfenced() {
    use newt_hub_protocol::client::cutover;
    let genesis = fixture("genesis");
    let add = fixture("first-add");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, vec![add.clone()], false);
    let grant = net.hub.issue_grant(collection, A).unwrap();
    let main = Client::new(ORIGIN, &ca(), grant, collection, Key::new(2)).unwrap();
    let member = net.device(collection, B, 4);
    let parent = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
        .unwrap()
        .advance(&add)
        .unwrap();
    let at = parent.checkpoint();
    let book = [8; 16];
    let mut original = Vec::new();
    let mut digests = [[0; 32]; 4];
    for (index, digest) in digests.iter_mut().enumerate() {
        let base = (index != 0).then_some(index as u32);
        let predecessor = base.map(|_| sha256(&original));
        original = envelope(at, book, index as u32 + 1, predecessor, 0);
        *digest = sha256(&original);
        let send = client::record_cas(base, &original).unwrap();
        assert_eq!(
            member.mutate(&mut net, Operation::RecordCas, &send),
            Ok(Outcome::Committed(*digest))
        );
    }

    let mut bytes = [0; 108];
    let core = sha256(parent.remove_core(&B, &mut [0; 2048]).unwrap());
    let intent = cutover::intent(&at, &core, &mut bytes).unwrap();
    let signature = Key::new(1).sign_prehash(&sha256(intent));
    let request = |limit| {
        cbor(|out| {
            out.array(3)?;
            out.raw(intent)?;
            out.bytes(&signature)?;
            out.uint(limit)
        })
    };
    let mut buffer = [0; 320];
    for limit in [0, 1] {
        let ours = cutover::begin_bounded(intent, &signature, limit, &mut buffer).unwrap();
        assert_eq!(*ours.digest(), sha256(&request(u64::from(limit))));
    }
    assert!(cutover::begin_bounded(intent, &signature, 201, &mut buffer).is_err());
    assert_eq!(
        main.call(&mut net, Operation::CutoverBegin, &request(0)),
        Err(client::Error::Refused)
    );
    assert!(net.store(|tx| tx.cutover(&collection)).is_none());
    assert!(!net.store(|tx| tx.retired(&collection, &B)));
    assert!(!net.store(|tx| tx.collection(&collection)).unwrap().fenced);
    assert_eq!(
        member.call(&mut net, Operation::RecordRead, &client::record_read(&book)),
        Ok(original)
    );
    let (core_hash, capacity) = parent.removal_capacity(&B, 2327, &mut [0; 2048]).unwrap();
    assert_eq!(core_hash, core);
    assert!(capacity > 0);
    let begin = request(1);
    let reply = main
        .call(&mut net, Operation::CutoverBegin, &begin)
        .unwrap();
    let service = newt_hub_protocol::client::Service {
        origin: ORIGIN,
        grant: &grant,
        collection: &collection,
    };
    let inventory = cutover::began(&service, &sha256(&begin), intent, &reply).unwrap();
    let observed = cutover::Source {
        book,
        revision: 4,
        digest: digests[3],
    };
    assert!(inventory.covers(&[observed]).unwrap());
    assert_eq!(inventory.evidence(&observed).unwrap(), Some((0, None)));
    assert!(
        !inventory
            .covers(&[cutover::Source {
                revision: 5,
                ..observed
            }])
            .unwrap()
    );
    assert!(
        !inventory
            .covers(&[cutover::Source {
                digest: [7; 32],
                ..observed
            }])
            .unwrap()
    );
    assert!(
        !inventory
            .covers(&[cutover::Source {
                book: [7; 16],
                ..observed
            }])
            .unwrap()
    );
    let mut held = [[[0; 36]; 4]];
    let previous = cutover::Source {
        revision: 2,
        digest: digests[1],
        ..observed
    };
    inventory.observe(&previous, &mut held).unwrap();
    assert!(
        inventory
            .observe(
                &cutover::Source {
                    digest: [7; 32],
                    ..previous
                },
                &mut held
            )
            .is_err(),
        "a known conflict survives a higher frozen revision"
    );
    inventory
        .observe(
            &cutover::Source {
                revision: 3,
                digest: digests[2],
                ..observed
            },
            &mut held,
        )
        .unwrap();
    assert_eq!(
        cutover::held_predecessor(&held[0], &observed),
        Some(digests[2])
    );
    assert!(net.store(|tx| tx.retired(&collection, &B)));
}

#[test]
fn removal_replaces_a_frozen_place_and_publishes_only_surviving_wraps() {
    let genesis = fixture("genesis");
    let add = fixture("first-add");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, vec![add.clone()], false);
    let a = net.device(collection, A, 2);
    let b = net.device(collection, B, 4);
    let parent = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
        .unwrap()
        .advance(&add)
        .unwrap();
    let at = parent.checkpoint();
    let book = [8; 16];
    let original = envelope(at, book, 1, None, 0);
    let source = sha256(&original);
    let write = client::record_cas(None, &original).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &write),
        Ok(Outcome::Committed(source))
    );
    let core = sha256(parent.remove_core(&B, &mut [0; 2048]).unwrap());
    let (begin, intent) = removal_intent(at, &core, &Key::new(1));
    let mut intent_bytes = [0; 108];
    let request =
        newt_hub_protocol::client::cutover::intent(&at, &core, &mut intent_bytes).unwrap();
    let signature = Key::new(1).sign_prehash(&intent);
    let frozen = a.begin_cutover(&mut net, request, &signature).unwrap();
    assert_eq!(
        frozen,
        [newt_hub_protocol::client::cutover::Source {
            book,
            revision: 1,
            digest: source
        }]
    );
    assert_eq!(
        a.begin_cutover(&mut net, request, &signature).unwrap(),
        frozen
    );
    assert_eq!(net.requests.last(), Some(&begin));
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &write),
        Err(client::Error::Refused)
    );
    assert_eq!(
        b.call(&mut net, Operation::RecordRead, &client::record_read(&book)),
        Err(client::Error::Refused)
    );

    let locator = vector("Locator", 0);
    let next_key = [0x79; 32];
    let target = Checkpoint {
        version: at.version + 1,
        epoch: at.epoch + 1,
        ..at
    };
    let replacement = client::seal_position(
        &mut fresh(503),
        &next_key,
        &Position {
            book,
            revision: 2,
            predecessor: Some(source),
            locator: &locator,
            binding: Binding::Migration {
                parent: at,
                target,
                core,
            },
        },
    )
    .unwrap();
    let replacement_digest = sha256(&replacement);
    let manifest = cbor(|out| {
        out.array(2)?;
        out.uint(Form::RotationManifest as u64)?;
        out.array(1)?;
        out.array(3)?;
        out.array(3)?;
        out.bytes(&book)?;
        out.uint(1)?;
        out.bytes(&source)?;
        out.bytes(&replacement_digest)?;
        out.null()
    });
    let empty = cbor(|out| {
        out.array(2)?;
        out.uint(Form::RotationManifest as u64)?;
        out.array(0)
    });
    let (omission, omitted_wraps, _) = removal_package(&parent, &empty, &next_key);
    let bad = client::cutover_commit(&intent, &omission, &omitted_wraps).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::CutoverCommit, &bad),
        Err(client::Error::Refused)
    );
    let (signed, wraps, next) = removal_package(&parent, &manifest, &next_key);
    let commit = client::cutover_commit(&intent, &signed, &wraps).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::CutoverCommit, &commit),
        Err(client::Error::Refused)
    );
    let stage = client::cutover_stage(&intent, &replacement).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::CutoverStage, &stage),
        Ok(Outcome::Committed(replacement_digest))
    );
    assert_eq!(
        a.call(&mut net, Operation::RecordRead, &client::record_read(&book))
            .unwrap(),
        original
    );
    net.lose_replies = 1;
    net.faulty = Some(Operation::CutoverCommit);
    assert_eq!(
        a.mutate(&mut net, Operation::CutoverCommit, &commit),
        Ok(Outcome::Committed(next.head))
    );
    assert_eq!(
        a.status(&mut net, Operation::CutoverCommit, &commit),
        Ok(Outcome::Committed(next.head))
    );
    assert!(net.store(|tx| tx.cutover(&collection)).is_none());
    assert!(
        net.store(|tx| tx.staged_record(&collection, &book))
            .is_none()
    );
    assert_eq!(
        b.call(
            &mut net,
            Operation::WrapRead,
            &client::wrap_read(&next.head, &A)
        ),
        Err(client::Error::Refused)
    );
    assert_eq!(
        a.call(
            &mut net,
            Operation::WrapRead,
            &client::wrap_read(&next.head, &A)
        )
        .unwrap(),
        wraps[0]
    );
    let live = a
        .call(&mut net, Operation::RecordRead, &client::record_read(&book))
        .unwrap();
    assert_eq!(live, replacement);
    let dir = Scratch::new();
    let roster = DurableRoster::install(&dir.0, &collection, &genesis, &[&add, &signed]).unwrap();
    assert_eq!(
        client::open_position(&roster, &next_key, &book, &live)
            .unwrap()
            .locator,
        locator
    );
    assert!(client::open_position(&roster, &[2; 32], &book, &live).is_err());

    // The firmware uses the same manifest with only its adopted head table.
    use newt_hub_protocol::{client::Read, roster::SignedSuccessor};
    let read = |bytes| {
        let Read::Record(envelope) = Read::decode(P256::HOST, bytes, &collection, &book).unwrap()
        else {
            panic!("expected the migrated envelope")
        };
        envelope
    };
    let rotation = SignedSuccessor::decode(P256::HOST, &signed).unwrap();
    let carried = newt_hub_protocol::client::cutover::carried_sources(&rotation, &next)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        carried,
        [[
            newt_hub_protocol::client::cutover::Source {
                book,
                revision: 1,
                digest: source
            },
            newt_hub_protocol::client::cutover::Source {
                book,
                revision: 2,
                digest: replacement_digest
            },
        ]]
    );
    assert!(
        newt_hub_protocol::client::cutover::carried_sources(
            &rotation,
            &Checkpoint {
                head: [7; 32],
                ..next
            },
        )
        .is_err(),
        "the manifest must belong to the adopted head"
    );
    let row = |version| match version {
        1 => Some(at.head),
        2 => Some(next.head),
        _ => None,
    };
    let proof = read(&live).verify_migration(&next, &rotation, row).unwrap();
    let admitted = read(&live).admit_migration(&proof).unwrap();
    assert_eq!(
        admitted
            .open(&next_key, &mut [0; newt_hub_protocol::wire::RECORD_BUCKET])
            .unwrap(),
        locator
    );
    assert!(
        read(&live)
            .verify_migration(&next, &rotation, |_| None)
            .is_err(),
        "unadopted rotation"
    );
    let omission = SignedSuccessor::decode(P256::HOST, &omission).unwrap();
    assert!(
        read(&live).verify_migration(&next, &omission, row).is_err(),
        "another manifest"
    );
    let (sibling, _, _) = removal_package(&parent, &manifest, &[0x83; 32]);
    let sibling = SignedSuccessor::decode(P256::HOST, &sibling).unwrap();
    assert!(
        read(&live).verify_migration(&next, &sibling, row).is_err(),
        "another rotation"
    );
    let mut damaged = live.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(
        read(&damaged)
            .verify_migration(&next, &rotation, row)
            .is_err(),
        "another envelope"
    );
    assert!(
        read(&damaged).admit_migration(&proof).is_err(),
        "reused proof"
    );

    // The retired device still has its old service key and may obtain a new
    // setup file. It must not regain even relay access with the old identity.
    assert_eq!(
        b.call(&mut net, Operation::RecordRead, &client::record_read(&book)),
        Err(client::Error::Refused)
    );
    let old_public = "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d";
    let fresh_public = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    let old = descriptor(B, &Key::new(3), &Key::new(4), old_public);
    let replacement = descriptor(X, &Key::new(9), &Key::new(10), fresh_public);
    let mut token = [0; 32];
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
    assert_eq!(
        redeem(&mut net, false, &token, [17; 16], &old),
        Err(Error::Refused)
    );
    assert!(redeem(&mut net, false, &token, [17; 16], &replacement).is_ok());
    // A fresh identity has only the temporary relay grant until both Newts
    // actually compare numbers and approve a signed add.
    let stored = net.store(|tx| tx.grant(&[17; 16])).unwrap();
    assert!(matches!(stored.scope, Scope::Pairing { .. }));
    assert_eq!(stored.service_key, Key::new(10).public());
}

fn removal_intent(at: Checkpoint, core: &Hash, key: &Key) -> (Vec<u8>, Hash) {
    let mut bytes = [0; 108];
    let intent = newt_hub_protocol::client::cutover::intent(&at, core, &mut bytes).unwrap();
    let digest = sha256(intent);
    let request = cbor(|out| {
        out.array(2)?;
        out.raw(intent)?;
        out.bytes(&key.sign_prehash(&digest))
    });
    (request, digest)
}

fn removal_package(
    parent: &VerifiedRoster,
    manifest: &[u8],
    key: &Hash,
) -> (Vec<u8>, Vec<Vec<u8>>, Checkpoint) {
    use newt_hub_protocol::roster::{MAX_ROTATION_WRAP, signed_successor};
    let mut buffer = [0; 4096];
    let mut wraps = [[0; MAX_ROTATION_WRAP]; 1];
    let removal = parent
        .remove_device(
            &B,
            manifest,
            &mut fresh(129),
            &[1; 32],
            key,
            &mut buffer,
            &mut wraps,
        )
        .unwrap();
    let mut signed = [0; 4096];
    let signature = Key::new(1).sign_prehash(&sha256(removal.body));
    let signed = signed_successor(removal.body, &signature, &mut signed)
        .unwrap()
        .to_vec();
    let next = parent.advance(&signed).unwrap().checkpoint();
    let wraps = removal.issued().map(<[u8]>::to_vec).collect();
    (signed, wraps, next)
}

#[test]
fn a_saved_removal_retry_requires_the_exact_intent_parent_signer_and_wraps() {
    use newt_hub_protocol::client::cutover;
    let genesis = fixture("genesis");
    let add = fixture("first-add");
    let collection = sha256(&genesis);
    let parent = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
        .unwrap()
        .advance(&add)
        .unwrap();
    let at = parent.checkpoint();
    let core = sha256(parent.remove_core(&B, &mut [0; 2048]).unwrap());
    let (_, intent) = removal_intent(at, &core, &Key::new(1));
    let manifest = cbor(|out| {
        out.array(2)?;
        out.uint(Form::RotationManifest as u64)?;
        out.array(0)
    });
    let (signed, wraps, next) = removal_package(&parent, &manifest, &[0x70; 32]);
    let encode = |signed: &[u8], wrap: &[u8]| {
        let mut buffer = [0; 4096];
        cutover::commit(P256::HOST, &intent, signed, [wrap].into_iter(), &mut buffer)
            .unwrap()
            .request()
            .to_vec()
    };
    let request = encode(&signed, &wraps[0]);
    let saved = || cutover::SavedCommit::decode(P256::HOST, &request).unwrap();
    let mut held = parent.clone();
    let verified = saved().verify(&mut held, &intent, &core).unwrap();
    assert_eq!(verified.head(), &next.head);
    assert_eq!(verified.body(&mut [0; 4096]).unwrap().request(), request);
    assert!(
        saved().verify(&mut held, &intent, &core).is_err(),
        "replay after adoption"
    );
    assert!(
        saved()
            .verify(&mut parent.clone(), &[0; 32], &core)
            .is_err(),
        "different intent"
    );
    assert!(
        saved()
            .verify(&mut parent.clone(), &intent, &[0; 32])
            .is_err(),
        "different target core"
    );
    let mut bad_signer = signed.clone();
    let end = bad_signer.len();
    bad_signer[end - 1] ^= 1;
    let mut bad_wrap = wraps[0].clone();
    let end = bad_wrap.len();
    bad_wrap[end - 1] ^= 1;
    for request in [encode(&bad_signer, &wraps[0]), encode(&signed, &bad_wrap)] {
        assert!(
            cutover::SavedCommit::decode(P256::HOST, &request)
                .unwrap()
                .verify(&mut parent.clone(), &intent, &core)
                .is_err()
        );
    }
}

#[test]
fn removal_rejects_a_changed_later_replacement_without_publishing_earlier_books() {
    let genesis = fixture("genesis");
    let add = fixture("first-add");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, vec![add.clone()], false);
    let main = net.device(collection, A, 2);
    let parent = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
        .unwrap()
        .advance(&add)
        .unwrap();
    let at = parent.checkpoint();
    let core = sha256(parent.remove_core(&B, &mut [0; 2048]).unwrap());
    let (begin, intent) = removal_intent(at, &core, &Key::new(1));
    let books = [[1; 16], [2; 16]];
    let places = books.map(|book| envelope(at, book, 1, None, 0));
    for place in &places {
        let write = client::record_cas(None, place).unwrap();
        assert_eq!(
            main.mutate(&mut net, Operation::RecordCas, &write),
            Ok(Outcome::Committed(sha256(place)))
        );
    }
    main.call(&mut net, Operation::CutoverBegin, &begin)
        .unwrap();
    let locator = vector("Locator", 0);
    let key = [0x70; 32];
    let target = Checkpoint {
        version: at.version + 1,
        epoch: at.epoch + 1,
        ..at
    };
    let mut replacements = [[0; 32]; 2];
    for (index, (book, source)) in books.iter().zip(&places).enumerate() {
        let replacement = client::seal_position(
            &mut fresh(129 + index as u64),
            &key,
            &Position {
                book: *book,
                revision: 2,
                predecessor: Some(sha256(source)),
                locator: &locator,
                binding: Binding::Migration {
                    parent: at,
                    target,
                    core,
                },
            },
        )
        .unwrap();
        let stage = client::cutover_stage(&intent, &replacement).unwrap();
        replacements[index] = sha256(&replacement);
        assert_eq!(
            main.mutate(&mut net, Operation::CutoverStage, &stage),
            Ok(Outcome::Committed(replacements[index]))
        );
    }
    replacements[1][0] ^= 1;
    let manifest = cbor(|out| {
        out.array(2)?;
        out.uint(Form::RotationManifest as u64)?;
        out.array(books.len())?;
        for ((book, source), replacement) in books.iter().zip(&places).zip(&replacements) {
            out.array(3)?;
            out.array(3)?;
            out.bytes(book)?;
            out.uint(1)?;
            out.bytes(&sha256(source))?;
            out.bytes(replacement)?;
            out.null()?;
        }
        Ok(())
    });
    let (signed, wraps, _) = removal_package(&parent, &manifest, &key);
    let commit = client::cutover_commit(&intent, &signed, &wraps).unwrap();
    assert_eq!(
        main.mutate(&mut net, Operation::CutoverCommit, &commit),
        Err(client::Error::Refused)
    );
    for (book, old_place) in books.iter().zip(places) {
        assert_eq!(
            main.call(&mut net, Operation::RecordRead, &client::record_read(book))
                .unwrap(),
            old_place
        );
    }
    assert!(net.store(|tx| tx.collection(&collection)).unwrap().fenced);
    assert!(net.store(|tx| tx.cutover(&collection)).is_some());
}

#[test]
fn operator_retire_denies_challenge_and_signed_calls_without_fencing_the_collection() {
    use newt_hub_protocol::hub::{RetireError, service_proof};

    let genesis = fixture("genesis");
    let add = fixture("first-add");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, vec![add.clone()], false);
    let a = net.device(collection, A, 2);
    let b_grant = net.hub.issue_grant(collection, B).unwrap();
    let b = Client::new(ORIGIN, &ca(), b_grant, collection, Key::new(4)).unwrap();

    assert_eq!(
        net.hub.retire_device([0x99; 32], B),
        Err(RetireError::UnknownCollection)
    );
    assert_eq!(
        net.hub.retire_device(collection, [0x99; 16]),
        Err(RetireError::UnknownDevice)
    );
    assert_eq!(
        net.hub.retire_device(collection, A),
        Err(RetireError::Authority)
    );
    assert!(!net.store(|tx| tx.retired(&collection, &A)));

    // Issue a valid challenge and build a signed request for B before retiring.
    let challenge_body = cbor(|out| {
        out.array(1)?;
        out.bytes(&b_grant)
    });
    let book = [8; 16];
    let read_req = client::record_read(&book);
    let sign_read = |net: &mut Net| {
        let reply = net
            .hub
            .handle(Operation::Challenge, &challenge_body, net.now)
            .unwrap();
        assert_eq!(&reply[..3], &[0x81, 0x58, 0x20]);
        let nonce: Hash = reply[3..].try_into().unwrap();
        let proof = service_proof(
            ORIGIN,
            &b_grant,
            &collection,
            Operation::RecordRead,
            &nonce,
            &sha256(&read_req),
        )
        .unwrap();
        let signature = Key::new(4).sign_prehash(&sha256(&proof));
        cbor(|out| {
            out.array(4)?;
            out.bytes(&b_grant)?;
            out.bytes(&nonce)?;
            out.raw(&read_req)?;
            out.bytes(&signature)
        })
    };
    let before = sign_read(&mut net);
    assert_eq!(
        net.hub.handle(Operation::RecordRead, &before, net.now),
        Ok(vec![0xf6])
    );
    let signed_read = sign_read(&mut net);

    assert_eq!(net.hub.retire_device(collection, B), Ok(true));
    assert_eq!(net.hub.retire_device(collection, B), Ok(false));

    // Pre-issued signed call and fresh challenges are both denied.
    assert_eq!(
        net.hub.handle(Operation::RecordRead, &signed_read, net.now),
        Err(Error::Refused)
    );
    assert_eq!(
        net.hub
            .handle(Operation::Challenge, &challenge_body, net.now),
        Err(Error::Refused)
    );
    assert_eq!(
        b.call(&mut net, Operation::RecordRead, &read_req),
        Err(client::Error::Refused)
    );

    // No cutover fence was started, so unretired members continue syncing.
    assert!(!net.store(|tx| tx.collection(&collection)).unwrap().fenced);
    assert!(net.store(|tx| tx.cutover(&collection)).is_none());
    let at = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
        .unwrap()
        .advance(&add)
        .unwrap()
        .checkpoint();
    let place = envelope(at, book, 1, None, 0);
    let write = client::record_cas(None, &place).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RecordCas, &write),
        Ok(Outcome::Committed(sha256(&place)))
    );
    assert_eq!(
        a.call(&mut net, Operation::RecordRead, &read_req),
        Ok(place)
    );
}

#[test]
fn retiring_a_device_allows_honest_add_and_authority_transfer_while_keeping_it_denied() {
    use newt_hub_protocol::roster::signed_successor;

    let genesis = fixture("genesis");
    let add = fixture("first-add");
    let first_wrap = fixture("first-wrap");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, vec![add.clone()], false);
    let a = net.device(collection, A, 2);
    let b = net.device(collection, B, 4);
    let parent = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
        .unwrap()
        .advance(&add)
        .unwrap();

    assert_eq!(net.hub.retire_device(collection, B), Ok(true));
    assert_eq!(
        b.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&[1; 16])
        ),
        Err(client::Error::Refused)
    );

    // Honest add of C succeeds even though retired B remains in the signed roster.
    let c_id: Id = [3; 16];
    let c_wrap_pub = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    let c_desc = descriptor(c_id, &Key::new(9), &Key::new(10), c_wrap_pub);
    let mut body = [0; 4096];
    let mut wrap_buf = [0; 512];
    let added = parent
        .add_device(
            &c_desc,
            &mut fresh(201),
            &[1; 32],
            &[2; 32],
            &mut body,
            &mut wrap_buf,
        )
        .unwrap();
    let sig_add = Key::new(1).sign_prehash(&sha256(added.body));
    let mut signed_buf = [0; 4096];
    let signed_add = signed_successor(added.body, &sig_add, &mut signed_buf)
        .unwrap()
        .to_vec();
    let wrap_c = added.wrap.to_vec();
    let after_add = parent.advance(&signed_add).unwrap();
    let add_commit = client::roster_commit(&signed_add, std::slice::from_ref(&wrap_c)).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RosterCommit, &add_commit),
        Ok(Outcome::Committed(after_add.checkpoint().head))
    );
    let c = net.device(collection, c_id, 10);
    assert_eq!(
        c.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&[1; 16])
        ),
        Ok(vec![0xf6])
    );
    assert_eq!(
        b.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&[1; 16])
        ),
        Err(client::Error::Refused)
    );

    // Authority transfer A -> C (while retired B stays in the roster) succeeds.
    let genesis_view = codec().decode(Form::Genesis, &genesis).unwrap();
    let a_row = codec()
        .decode(Form::Device, genesis_view.field(2).unwrap().encoded())
        .unwrap();
    let a_wrap_pub = a_row.field(4).unwrap().bytes().unwrap().to_vec();
    let add_view = codec().decode(Form::SignedSuccessor, &add).unwrap();
    let add_body = codec()
        .decode(Form::SignedBody, add_view.field(0).unwrap().encoded())
        .unwrap();
    let add_core = codec()
        .decode(Form::Core, add_body.field(0).unwrap().encoded())
        .unwrap();
    let b_desc = add_core
        .field(7)
        .unwrap()
        .items()
        .unwrap()
        .nth(1)
        .unwrap()
        .unwrap()
        .encoded()
        .to_vec();
    let a_member = cbor(|out| {
        out.array(5)?;
        out.bytes(&A)?;
        out.uint(2)?;
        out.bytes(&Key::new(1).public())?;
        out.bytes(&Key::new(2).public())?;
        out.bytes(&a_wrap_pub)
    });
    let c_authority = cbor(|out| {
        out.array(5)?;
        out.bytes(&c_id)?;
        out.uint(1)?;
        out.bytes(&Key::new(9).public())?;
        out.bytes(&Key::new(10).public())?;
        out.bytes(&hex(c_wrap_pub))
    });
    let at = after_add.checkpoint();
    let core = cbor(|out| {
        out.array(10)?;
        out.uint(Form::Core as u64)?;
        out.uint(1)?;
        out.uint(1)?;
        out.bytes(&collection)?;
        out.bytes(&at.head)?;
        out.uint(3)?;
        out.uint(at.version + 1)?;
        out.uint(at.epoch)?;
        out.array(3)?;
        out.raw(&a_member)?;
        out.raw(&b_desc)?;
        out.raw(&c_authority)?;
        out.null()
    });
    let first_wrap_view = codec().decode(Form::Wrap, &first_wrap).unwrap();
    let sample_enc = first_wrap_view.field(1).unwrap().bytes().unwrap();
    let sample_sealed = first_wrap_view.field(2).unwrap().bytes().unwrap();
    let core_hash = sha256(&core);
    let make_wrap = |recipient: &Id, role: u64, wrap_key: &[u8]| {
        cbor(|out| {
            out.array(4)?;
            out.uint(Form::Wrap as u64)?;
            out.array(9)?;
            out.uint(Form::WrapHeader as u64)?;
            out.bytes(&core_hash)?;
            out.uint(at.version + 1)?;
            out.uint(at.epoch)?;
            out.bytes(&collection)?;
            out.uint(1)?;
            out.bytes(recipient)?;
            out.uint(role)?;
            out.bytes(wrap_key)?;
            out.bytes(sample_enc)?;
            out.bytes(sample_sealed)
        })
    };
    let transfer_wrap_a = make_wrap(&A, 2, &a_wrap_pub);
    let transfer_wrap_c = make_wrap(&c_id, 1, &hex(c_wrap_pub));
    let transfer_body = cbor(|out| {
        out.array(4)?;
        out.uint(Form::SignedBody as u64)?;
        out.raw(&core)?;
        out.array(3)?;
        out.array(3)?;
        out.bytes(&A)?;
        out.uint(at.version + 1)?;
        out.bytes(&sha256(&transfer_wrap_a))?;
        out.array(3)?;
        out.bytes(&B)?;
        out.uint(1)?;
        out.bytes(&sha256(&first_wrap))?;
        out.array(3)?;
        out.bytes(&c_id)?;
        out.uint(at.version + 1)?;
        out.bytes(&sha256(&transfer_wrap_c))?;
        out.null()
    });
    let sig_transfer = Key::new(1).sign_prehash(&sha256(&transfer_body));
    let mut transfer_signed_buf = [0; 4096];
    let signed_transfer = signed_successor(&transfer_body, &sig_transfer, &mut transfer_signed_buf)
        .unwrap()
        .to_vec();
    let after_transfer = after_add.advance(&signed_transfer).unwrap();
    let transfer_commit =
        client::roster_commit(&signed_transfer, &[transfer_wrap_a, transfer_wrap_c]).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RosterCommit, &transfer_commit),
        Ok(Outcome::Committed(after_transfer.checkpoint().head))
    );

    // B remains denied after both commits; C is now authority and syncs.
    assert_eq!(
        b.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&[1; 16])
        ),
        Err(client::Error::Refused)
    );
    let place = envelope(after_transfer.checkpoint(), [7; 16], 1, None, 0);
    assert_eq!(
        c.mutate(
            &mut net,
            Operation::RecordCas,
            &client::record_cas(None, &place).unwrap()
        ),
        Ok(Outcome::Committed(sha256(&place)))
    );
}

#[test]
fn readding_a_dropped_retired_device_is_still_refused() {
    use newt_hub_protocol::roster::signed_successor;

    let genesis = fixture("genesis");
    let add = fixture("first-add");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, vec![add.clone()], false);
    let a = net.device(collection, A, 2);
    let parent = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
        .unwrap()
        .advance(&add)
        .unwrap();
    let at = parent.checkpoint();
    let core = sha256(parent.remove_core(&B, &mut [0; 2048]).unwrap());
    let (begin, intent) = removal_intent(at, &core, &Key::new(1));
    a.call(&mut net, Operation::CutoverBegin, &begin).unwrap();

    // Commit removal with empty manifest (no live records), dropping B from head.
    let empty_manifest = cbor(|out| {
        out.array(2)?;
        out.uint(Form::RotationManifest as u64)?;
        out.array(0)
    });
    let next_key = [0x79; 32];
    let (signed_remove, remove_wraps, next_cp) =
        removal_package(&parent, &empty_manifest, &next_key);
    let commit = client::cutover_commit(&intent, &signed_remove, &remove_wraps).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::CutoverCommit, &commit),
        Ok(Outcome::Committed(next_cp.head))
    );
    let after_remove = parent.advance(&signed_remove).unwrap();

    // Re-adding the retired B that was dropped from the roster must be refused.
    let b_desc = descriptor(
        B,
        &Key::new(3),
        &Key::new(4),
        "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
    );
    let mut body = [0; 4096];
    let mut wrap_buf = [0; 512];
    let readd = after_remove
        .add_device(
            &b_desc,
            &mut fresh(303),
            &[1; 32],
            &next_key,
            &mut body,
            &mut wrap_buf,
        )
        .unwrap();
    let sig = Key::new(1).sign_prehash(&sha256(readd.body));
    let mut signed_buf = [0; 4096];
    let signed_readd = signed_successor(readd.body, &sig, &mut signed_buf)
        .unwrap()
        .to_vec();
    let readd_commit = client::roster_commit(&signed_readd, &[readd.wrap.to_vec()]).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RosterCommit, &readd_commit),
        Err(client::Error::Refused)
    );
}

#[test]
fn authority_transfer_to_a_retired_device_is_refused() {
    use newt_hub_protocol::roster::signed_successor;

    let genesis = fixture("genesis");
    let add = fixture("first-add");
    let first_wrap = fixture("first-wrap");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, vec![add.clone()], false);
    let a = net.device(collection, A, 2);
    let b = net.device(collection, B, 4);
    let parent = VerifiedRoster::genesis(P256::HOST, &collection, &genesis)
        .unwrap()
        .advance(&add)
        .unwrap();

    // Add honest C, then retire C.
    let c_id: Id = [3; 16];
    let c_wrap_pub = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    let c_desc = descriptor(c_id, &Key::new(9), &Key::new(10), c_wrap_pub);
    let mut body = [0; 4096];
    let mut wrap_buf = [0; 512];
    let added = parent
        .add_device(
            &c_desc,
            &mut fresh(209),
            &[1; 32],
            &[2; 32],
            &mut body,
            &mut wrap_buf,
        )
        .unwrap();
    let sig_add = Key::new(1).sign_prehash(&sha256(added.body));
    let mut signed_buf = [0; 4096];
    let signed_add = signed_successor(added.body, &sig_add, &mut signed_buf)
        .unwrap()
        .to_vec();
    let wrap_c = added.wrap.to_vec();
    let after_add = parent.advance(&signed_add).unwrap();
    assert_eq!(
        a.mutate(
            &mut net,
            Operation::RosterCommit,
            &client::roster_commit(&signed_add, std::slice::from_ref(&wrap_c)).unwrap()
        ),
        Ok(Outcome::Committed(after_add.checkpoint().head))
    );
    let c = net.device(collection, c_id, 10);
    assert_eq!(net.hub.retire_device(collection, c_id), Ok(true));

    // Shared member descriptors and wrap sample bytes from fixtures.
    let genesis_view = codec().decode(Form::Genesis, &genesis).unwrap();
    let a_row = codec()
        .decode(Form::Device, genesis_view.field(2).unwrap().encoded())
        .unwrap();
    let a_wrap_pub = a_row.field(4).unwrap().bytes().unwrap().to_vec();
    let add_view = codec().decode(Form::SignedSuccessor, &add).unwrap();
    let add_body = codec()
        .decode(Form::SignedBody, add_view.field(0).unwrap().encoded())
        .unwrap();
    let add_core = codec()
        .decode(Form::Core, add_body.field(0).unwrap().encoded())
        .unwrap();
    let b_desc = add_core
        .field(7)
        .unwrap()
        .items()
        .unwrap()
        .nth(1)
        .unwrap()
        .unwrap()
        .encoded()
        .to_vec();
    let b_row = codec().decode(Form::Device, &b_desc).unwrap();
    let b_wrap_pub = b_row.field(4).unwrap().bytes().unwrap().to_vec();
    let first_wrap_view = codec().decode(Form::Wrap, &first_wrap).unwrap();
    let sample_enc = first_wrap_view.field(1).unwrap().bytes().unwrap();
    let sample_sealed = first_wrap_view.field(2).unwrap().bytes().unwrap();

    let a_member = cbor(|out| {
        out.array(5)?;
        out.bytes(&A)?;
        out.uint(2)?;
        out.bytes(&Key::new(1).public())?;
        out.bytes(&Key::new(2).public())?;
        out.bytes(&a_wrap_pub)
    });
    let b_authority = cbor(|out| {
        out.array(5)?;
        out.bytes(&B)?;
        out.uint(1)?;
        out.bytes(&Key::new(3).public())?;
        out.bytes(&Key::new(4).public())?;
        out.bytes(&b_wrap_pub)
    });
    let c_authority = cbor(|out| {
        out.array(5)?;
        out.bytes(&c_id)?;
        out.uint(1)?;
        out.bytes(&Key::new(9).public())?;
        out.bytes(&Key::new(10).public())?;
        out.bytes(&hex(c_wrap_pub))
    });

    let at = after_add.checkpoint();
    let make_wrap = |core_hash: &Hash, recipient: &Id, role: u64, wrap_key: &[u8]| {
        cbor(|out| {
            out.array(4)?;
            out.uint(Form::Wrap as u64)?;
            out.array(9)?;
            out.uint(Form::WrapHeader as u64)?;
            out.bytes(core_hash)?;
            out.uint(at.version + 1)?;
            out.uint(at.epoch)?;
            out.bytes(&collection)?;
            out.uint(1)?;
            out.bytes(recipient)?;
            out.uint(role)?;
            out.bytes(wrap_key)?;
            out.bytes(sample_enc)?;
            out.bytes(sample_sealed)
        })
    };

    // Attempt 1: authority transfer A -> retired C must be refused.
    let bad_core = cbor(|out| {
        out.array(10)?;
        out.uint(Form::Core as u64)?;
        out.uint(1)?;
        out.uint(1)?;
        out.bytes(&collection)?;
        out.bytes(&at.head)?;
        out.uint(3)?;
        out.uint(at.version + 1)?;
        out.uint(at.epoch)?;
        out.array(3)?;
        out.raw(&a_member)?;
        out.raw(&b_desc)?;
        out.raw(&c_authority)?;
        out.null()
    });
    let bad_core_hash = sha256(&bad_core);
    let bad_wrap_a = make_wrap(&bad_core_hash, &A, 2, &a_wrap_pub);
    let bad_wrap_c = make_wrap(&bad_core_hash, &c_id, 1, &hex(c_wrap_pub));
    let bad_body = cbor(|out| {
        out.array(4)?;
        out.uint(Form::SignedBody as u64)?;
        out.raw(&bad_core)?;
        out.array(3)?;
        out.array(3)?;
        out.bytes(&A)?;
        out.uint(at.version + 1)?;
        out.bytes(&sha256(&bad_wrap_a))?;
        out.array(3)?;
        out.bytes(&B)?;
        out.uint(1)?;
        out.bytes(&sha256(&first_wrap))?;
        out.array(3)?;
        out.bytes(&c_id)?;
        out.uint(at.version + 1)?;
        out.bytes(&sha256(&bad_wrap_c))?;
        out.null()
    });
    let bad_sig = Key::new(1).sign_prehash(&sha256(&bad_body));
    let mut bad_signed_buf = [0; 4096];
    let bad_signed = signed_successor(&bad_body, &bad_sig, &mut bad_signed_buf)
        .unwrap()
        .to_vec();
    let bad_commit = client::roster_commit(&bad_signed, &[bad_wrap_a, bad_wrap_c]).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RosterCommit, &bad_commit),
        Err(client::Error::Refused)
    );

    // Attempt 2: authority transfer A -> honest B (keeping retired C as member) succeeds.
    let good_core = cbor(|out| {
        out.array(10)?;
        out.uint(Form::Core as u64)?;
        out.uint(1)?;
        out.uint(1)?;
        out.bytes(&collection)?;
        out.bytes(&at.head)?;
        out.uint(3)?;
        out.uint(at.version + 1)?;
        out.uint(at.epoch)?;
        out.array(3)?;
        out.raw(&a_member)?;
        out.raw(&b_authority)?;
        out.raw(&c_desc)?;
        out.null()
    });
    let good_core_hash = sha256(&good_core);
    let good_wrap_a = make_wrap(&good_core_hash, &A, 2, &a_wrap_pub);
    let good_wrap_b = make_wrap(&good_core_hash, &B, 1, &b_wrap_pub);
    let good_body = cbor(|out| {
        out.array(4)?;
        out.uint(Form::SignedBody as u64)?;
        out.raw(&good_core)?;
        out.array(3)?;
        out.array(3)?;
        out.bytes(&A)?;
        out.uint(at.version + 1)?;
        out.bytes(&sha256(&good_wrap_a))?;
        out.array(3)?;
        out.bytes(&B)?;
        out.uint(at.version + 1)?;
        out.bytes(&sha256(&good_wrap_b))?;
        out.array(3)?;
        out.bytes(&c_id)?;
        out.uint(at.version)?;
        out.bytes(&sha256(&wrap_c))?;
        out.null()
    });
    let good_sig = Key::new(1).sign_prehash(&sha256(&good_body));
    let mut good_signed_buf = [0; 4096];
    let good_signed = signed_successor(&good_body, &good_sig, &mut good_signed_buf)
        .unwrap()
        .to_vec();
    let after_transfer = after_add.advance(&good_signed).unwrap();
    let good_commit = client::roster_commit(&good_signed, &[good_wrap_a, good_wrap_b]).unwrap();
    assert_eq!(
        a.mutate(&mut net, Operation::RosterCommit, &good_commit),
        Ok(Outcome::Committed(after_transfer.checkpoint().head))
    );

    // Retired C stays denied; new honest authority B can sync and act.
    assert_eq!(
        c.call(
            &mut net,
            Operation::RecordRead,
            &client::record_read(&[1; 16])
        ),
        Err(client::Error::Refused)
    );
    let place = envelope(after_transfer.checkpoint(), [7; 16], 1, None, 0);
    assert_eq!(
        b.mutate(
            &mut net,
            Operation::RecordCas,
            &client::record_cas(None, &place).unwrap()
        ),
        Ok(Outcome::Committed(sha256(&place)))
    );
}
