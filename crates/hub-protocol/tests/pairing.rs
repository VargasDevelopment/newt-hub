#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

#[allow(dead_code)]
mod support;

use std::{
    cell::RefCell,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use newt_hub_protocol::{
    crypto::sha256,
    hub::{
        Hash, Id, Operation, RELAY_TTL,
        client::{self, Client, Outcome, Signer},
        pairing::{Endpoint, Error, Identity, Inviter, Joiner, Wraps, approve, resume, sas_digits},
    },
    roster::{
        Checkpoint, VerifiedRoster,
        durable::{DurableRoster, Observation, Package},
        signed_successor,
    },
    wire::Form,
};
use support::hub::*;

const ATTEMPT: Id = [9; 16];
const C: Id = [7; 16];
const B_WRAP_PUBLIC: &str = "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d";
// RFC 7748 Section 6.1 Alice key pair, C's synthetic wrap keys.
const C_WRAP: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const C_WRAP_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const ID_KEY: [u8; 32] = [1; 32];
const CONTENT_KEY: [u8; 32] = [2; 32];
const START: u64 = 1_000_000;

fn secret(text: &str) -> [u8; 32] {
    hex(text).try_into().unwrap()
}

fn chain(genesis: &[u8], successors: &[&[u8]]) -> Vec<u8> {
    cbor(|out| {
        out.array(2)?;
        out.raw(genesis)?;
        out.array(successors.len())?;
        successors
            .iter()
            .try_for_each(|successor| out.raw(successor))
    })
}

fn flip_last(mut message: Vec<u8>) -> Vec<u8> {
    *message.last_mut().unwrap() ^= 1;
    message
}

/// The enrollment wrap alone, for a head that is the enrolled state.
fn only(enrollment: &[u8]) -> Wraps<'_> {
    Wraps {
        enrollment,
        head: None,
    }
}

fn persisted(directory: &Path) -> bool {
    directory.join("roster.state").exists()
}

/// The genesis authority A (keys 1 and 2) and joiner B (keys 3 and 4).
struct Cast {
    genesis: Vec<u8>,
    _dir: Scratch,
    keys: [Key; 4],
    a: Vec<u8>,
    b: Vec<u8>,
    b_wrap: [u8; 32],
    trust: Vec<u8>,
    /// Each joiner's durable directory, kept until the test ends.
    b_dirs: RefCell<Vec<Scratch>>,
}

impl Cast {
    /// The cast and A's durable roster at genesis.
    fn new() -> (Self, DurableRoster) {
        let genesis = fixture("genesis");
        let dir = Scratch::new();
        let roster = DurableRoster::initialize(&dir.0, &sha256(&genesis), &genesis).unwrap();
        let keys = [1, 2, 3, 4].map(Key::new);
        let b = descriptor(B, &keys[2], &keys[3], B_WRAP_PUBLIC);
        let cast = Self {
            genesis,
            _dir: dir,
            keys,
            a: vector("Device", 0),
            b,
            b_wrap: secret(B_WRAP),
            trust: ca(),
            b_dirs: RefCell::default(),
        };
        (cast, roster)
    }

    fn endpoint(&self) -> Endpoint<'_> {
        Endpoint {
            origin: ORIGIN,
            trust: &self.trust,
        }
    }

    fn readers(
        &self,
        roster: &DurableRoster,
        seed: u64,
    ) -> (Inviter<'_, Key>, Vec<u8>, Joiner<'_, Key>) {
        let dir = Scratch::new();
        let path = dir.0.clone();
        self.b_dirs.borrow_mut().push(dir);
        self.readers_in(roster, seed, &path)
    }

    /// Readers whose joiner keeps its durable state in `dir`.
    fn readers_in(
        &self,
        roster: &DurableRoster,
        seed: u64,
        dir: &Path,
    ) -> (Inviter<'_, Key>, Vec<u8>, Joiner<'_, Key>) {
        let (a, hello) = Inviter::open(
            &mut fresh(seed),
            roster,
            Identity {
                descriptor: &self.a,
                signing: &self.keys[0],
                service: &self.keys[1],
            },
            &self.endpoint(),
            START,
        )
        .unwrap();
        let b = Joiner::open(
            &mut fresh(seed + 1),
            Identity {
                descriptor: &self.b,
                signing: &self.keys[2],
                service: &self.keys[3],
            },
            &self.b_wrap,
            &self.endpoint(),
            dir,
            START,
        )
        .unwrap();
        (a, hello, b)
    }

    /// The directory of the latest joiner from `readers`.
    fn b_dir(&self) -> PathBuf {
        self.b_dirs.borrow().last().unwrap().0.clone()
    }
}

#[derive(Debug, PartialEq)]
enum Stop {
    At(usize, Error),
    /// The readers saw different digits, so neither confirmed.
    Digits,
}

/// A relay's change to one message in transit.
type Substitute<'a> = Box<dyn Fn(Vec<u8>) -> Vec<u8> + 'a>;

struct Run {
    sent: Vec<Vec<u8>>,
    next: Option<Vec<u8>>,
}

/// Carry each step through `relay`, which may change it in transit, to its
/// reader until step `last`. Readers confirm only when their digits match.
/// With `twice`, every step is delivered again and must replay its response.
fn exchange<S: Signer>(
    a: &mut Inviter<'_, S>,
    b: &mut Joiner<'_, S>,
    hello: Vec<u8>,
    last: usize,
    twice: bool,
    mut relay: impl FnMut(usize, Vec<u8>) -> Vec<u8>,
) -> Result<Run, Stop> {
    let mut sent = Vec::new();
    let mut next = Some(hello);
    for step in 1..=last {
        if step == 7 {
            if a.digits() != b.digits() {
                return Err(Stop::Digits);
            }
            assert_eq!(b.confirm(START), Ok(None));
            next = Some(a.confirm(START).map_err(|error| Stop::At(7, error))?);
        }
        let message = relay(step, next.take().expect("the writer has a message"));
        let mut deliver = || {
            if step % 2 == 1 {
                b.receive(step, &message, START)
            } else {
                a.receive(step, &message, START)
            }
        };
        let reply = deliver().map_err(|error| Stop::At(step, error))?;
        if twice {
            assert_eq!(deliver(), Ok(reply.clone()), "replay of step {step}");
        }
        sent.push(message);
        next = reply;
    }
    Ok(Run { sent, next })
}

fn put(net: &mut Net, client: &Client<Key>, step: usize, message: &[u8]) {
    let request = client::relay(&ATTEMPT, step, Some(message)).unwrap();
    client.call(net, Operation::Relay, &request).unwrap();
}

fn get(net: &mut Net, client: &Client<Key>, step: usize) -> Vec<u8> {
    let request = client::relay(&ATTEMPT, step, None).unwrap();
    let reply = client.call(net, Operation::Relay, &request).unwrap();
    client::relay_message(&reply).unwrap().unwrap().to_vec()
}

/// Publish the authority's staged package with roster/commit, then adopt it.
/// Returns the new head.
fn publish(net: &mut Net, authority: &Client<Key>, roster: &mut DurableRoster) -> Checkpoint {
    let package = roster.retry().unwrap().unwrap().clone();
    let head = roster
        .verified()
        .unwrap()
        .advance(&package.successor)
        .unwrap()
        .checkpoint();
    let request = client::roster_commit(&package.successor, &package.wraps).unwrap();
    assert_eq!(
        authority.mutate(net, Operation::RosterCommit, &request),
        Ok(Outcome::Committed(head.head))
    );
    assert_eq!(
        roster.observe(&package.successor).unwrap(),
        Observation::Adopted
    );
    head
}

/// What a newly listed joiner reads with its device grant: the whole chain,
/// then its own wrap at `head`.
fn fetch(
    net: &mut Net,
    collection: Hash,
    joiner: Id,
    scalar: u8,
    head: &Hash,
) -> (Vec<u8>, Vec<u8>) {
    let device = net.device(collection, joiner, scalar);
    let chain = device
        .call(net, Operation::RosterRead, &client::roster_read(None))
        .unwrap();
    let reply = device
        .call(net, Operation::WrapRead, &client::wrap_read(head, &joiner))
        .unwrap();
    (chain, client::wrap(&reply).unwrap().unwrap().to_vec())
}

#[test]
fn saved_wrapping_secret_has_the_rfc7748_public_key() {
    assert_eq!(
        newt_hub_protocol::crypto::wrap_public(&secret(C_WRAP)),
        secret(C_WRAP_PUBLIC)
    );
}

#[test]
fn digits_match_the_independent_sas_vector() {
    let sas = include_str!("fixtures/derivations.txt")
        .lines()
        .find_map(|line| line.strip_prefix("sas-bytes "))
        .map(hex)
        .unwrap();
    assert_eq!(sas_digits(&sas.try_into().unwrap()), [8910, 1142, 2138]);
    assert_eq!(sas_digits(&[0; 5]), [1000; 3]);
    assert_eq!(sas_digits(&[0xff; 5]), [9191; 3]);
}

#[test]
fn a_comparison_cannot_confirm_a_changed_transcript_or_the_opposite_role() {
    use newt_hub_protocol::{
        crypto::PairingSecret,
        device::pairing::{Comparison, Role},
    };
    let a = PairingSecret::generate(&mut fresh(3)).unwrap();
    let b = PairingSecret::generate(&mut fresh(4)).unwrap();
    let a_share = a.public_key();
    let b_share = b.public_key();
    let transcript = b"frozen comparison";
    let a = Comparison::new(a, &b_share, transcript).unwrap();
    let b = Comparison::new(b, &a_share, transcript).unwrap();
    assert_eq!(a.digits(), b.digits());
    let mut scratch = [0; 64];
    let mac = a.confirm(Role::Inviter, transcript, &mut scratch).unwrap();
    assert_eq!(
        b.matches(Role::Inviter, transcript, &mac, &mut scratch),
        Ok(true)
    );
    assert_eq!(
        b.matches(Role::Joiner, transcript, &mac, &mut scratch),
        Ok(false)
    );
    assert!(
        a.confirm(Role::Inviter, b"changed comparison", &mut scratch)
            .is_err()
    );
}

// TEST-S5-01. A and B run every step through the Hub relay and compare the
// same digits. The authority's signed add carries B's wrap; B verifies the
// chain through the compared checkpoint, opens the wrap and only then saves.
#[test]
fn readers_pair_through_the_hub_and_the_joiner_activates_at_the_compared_checkpoint() {
    let (cast, mut roster) = Cast::new();
    let mut net = Net::new(ORIGIN);
    let collection = sha256(&cast.genesis);
    let main_grant = [8; 16];
    let mut first = [0; 32];
    assert_eq!(net.hub.new_invite(&mut first, net.now), Ok(true));
    redeem(&mut net, true, &first, main_grant, &cast.genesis).unwrap();
    let client_a = Client::new(ORIGIN, &cast.trust, main_grant, collection, Key::new(2)).unwrap();
    let mut join = [0; 32];
    assert_eq!(net.hub.new_invite(&mut join, net.now), Ok(false));
    // Lose the setup response. The saved grant and service key suffice to
    // learn the collection, without sending the redeemed invite again.
    drop(redeem(&mut net, false, &join, ATTEMPT, &cast.b).unwrap());
    let provisional = Client::new(ORIGIN, &cast.trust, ATTEMPT, [0; 32], Key::new(4)).unwrap();
    assert_eq!(
        provisional
            .call(&mut net, Operation::SetupReconcile, &[0x80])
            .unwrap(),
        cbor(|out| out.bytes(&collection))
    );
    let other_key = Client::new(ORIGIN, &cast.trust, ATTEMPT, [0; 32], Key::new(6)).unwrap();
    assert!(
        other_key
            .call(&mut net, Operation::SetupReconcile, &[0x80])
            .is_err()
    );
    assert_eq!(
        redeem(&mut net, false, &join, [6; 16], &cast.b),
        Err(newt_hub_protocol::hub::Error::Refused)
    );
    assert_eq!(
        client_a
            .call(&mut net, Operation::PairingPending, &[0x80])
            .unwrap(),
        cbor(|out| out.bytes(&ATTEMPT))
    );
    let client_b = Client::new(ORIGIN, &cast.trust, ATTEMPT, collection, Key::new(4)).unwrap();
    let dir_b;
    {
        let (mut a, hello, mut b) = cast.readers(&roster, 1);
        dir_b = cast.b_dir();
        put(&mut net, &client_a, 1, &hello);
        assert!(
            client_b
                .call(&mut net, Operation::RosterRead, &client::roster_read(None))
                .is_err()
        );
        let next = b.receive(1, &hello, net.now).unwrap().unwrap();
        let foreign_device = descriptor(C, &Key::new(5), &Key::new(6), C_WRAP_PUBLIC);
        let foreign_hello = cbor(|out| {
            out.array(4)?;
            out.uint(Form::PairingHello as u64)?;
            out.uint(2)?;
            out.bytes(&[4; 32])?;
            out.raw(&foreign_device)
        });
        let invalid_step = client::relay(&ATTEMPT, 2, Some(&foreign_hello)).unwrap();
        assert!(
            client_b
                .call(&mut net, Operation::Relay, &invalid_step)
                .is_err()
        );
        assert_eq!(b.receive(1, &hello, net.now), Ok(Some(next)));
        // Each writer polls the previous step, then writes its own.
        for step in 1..=11 {
            let joiner_reads = step % 2 == 1;
            let client = if joiner_reads { &client_b } else { &client_a };
            let message = get(&mut net, client, step);
            let mut reply = if joiner_reads {
                b.receive(step, &message, net.now)
            } else {
                a.receive(step, &message, net.now)
            }
            .unwrap();
            if step == 6 {
                let digits = a.digits().unwrap();
                assert_eq!(b.digits(), Some(digits));
                assert!(digits.iter().all(|group| (1000..=9191).contains(group)));
                assert_eq!(b.confirm(net.now), Ok(None));
                reply = Some(a.confirm(net.now).unwrap());
            }
            if let Some(reply) = reply {
                put(&mut net, client, step + 1, &reply);
            }
        }

        // Before the authority approves, B has nothing to activate.
        let reply = client_a
            .call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .unwrap();
        assert_eq!(b.activate(&reply, only(&[])).err(), Some(Error::Pending));
        assert!(!persisted(&dir_b));

        let evidence = get(&mut net, &client_a, 11);
        approve(
            &mut roster,
            &cast.endpoint(),
            &evidence,
            &mut fresh(9),
            &ID_KEY,
            &CONTENT_KEY,
            &cast.keys[0],
        )
        .unwrap();
        let head = publish(&mut net, &client_a, &mut roster);

        // The Hub now lists B, so B can hold a device grant and read its wrap.
        let reply = client_b
            .call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .unwrap();
        let wrap = client_b
            .call(
                &mut net,
                Operation::WrapRead,
                &client::wrap_read(&head.head, &B),
            )
            .unwrap();
        let wrap = client::wrap(&wrap).unwrap().unwrap();
        assert!(
            client_b
                .call(&mut net, Operation::PairingPending, &[0x80])
                .is_err()
        );
        let evidence_request = client::relay(&ATTEMPT, 11, None).unwrap();
        assert!(
            client_b
                .call(&mut net, Operation::Relay, &evidence_request)
                .is_err()
        );
        let active = b.activate(&reply, only(&wrap)).unwrap();
        assert_eq!((*active.id_key, *active.content_key), (ID_KEY, CONTENT_KEY));
        assert_eq!(active.roster.verified().unwrap().checkpoint(), head);

        // The promoted grant can fetch and decrypt a position immediately.
        let book = [8; 16];
        let locator = vector("Locator", 0);
        let sealed = client::seal_position(
            &mut fresh(10),
            &CONTENT_KEY,
            &client::Position {
                book,
                revision: 1,
                predecessor: None,
                binding: client::Binding::Writer(head),
                locator: &locator,
            },
        )
        .unwrap();
        assert_eq!(
            client_a.mutate(
                &mut net,
                Operation::RecordCas,
                &client::record_cas(None, &sealed).unwrap()
            ),
            Ok(Outcome::Committed(sha256(&sealed))),
        );
        let reply = client_b
            .call(&mut net, Operation::RecordRead, &client::record_read(&book))
            .unwrap();
        let opened =
            client::open_position(&active.roster, &active.content_key, &book, &reply).unwrap();
        assert_eq!(opened.locator, locator);
    }
    // The promoted member cannot read a later setup-file relay.
    let third = descriptor(C, &Key::new(5), &Key::new(6), C_WRAP_PUBLIC);
    let third_attempt = [70; 16];
    let mut invite = [0; 32];
    assert_eq!(net.hub.new_invite(&mut invite, net.now), Ok(false));
    redeem(&mut net, false, &invite, third_attempt, &third).unwrap();
    let read = client::relay(&third_attempt, 1, None).unwrap();
    assert_eq!(
        client_b.call(&mut net, Operation::Relay, &read),
        Err(client::Error::Refused),
    );
    // The saved chain survives a restart.
    let reopened = DurableRoster::open(&dir_b, &collection).unwrap();
    assert_eq!(
        reopened.verified().unwrap().checkpoint(),
        roster.verified().unwrap().checkpoint()
    );
}

// TEST-S5-01. B is an ordinary member and invites C. B cannot approve, and C
// cannot activate before the authority separately approves the exact core.
// A forged, stale or tampered approval is refused, and C refuses a Hub
// history that differs from the checkpoint it compared.
#[test]
fn a_nonauthority_peer_relays_evidence_for_separate_authority_approval() {
    let genesis = fixture("genesis");
    let first_add = fixture("first-add");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, vec![first_add.clone()], false);
    let client_a = net.device(collection, A, 2);
    let (dir_a, dir_b, dir_c) = (Scratch::new(), Scratch::new(), Scratch::new());
    let mut roster_a = DurableRoster::initialize(&dir_a.0, &collection, &genesis).unwrap();
    let mut roster_b = DurableRoster::initialize(&dir_b.0, &collection, &genesis).unwrap();
    for roster in [&mut roster_a, &mut roster_b] {
        assert_eq!(roster.observe(&first_add).unwrap(), Observation::Adopted);
    }
    let [k1, k3, k4, k7, k8] = [1, 3, 4, 7, 8].map(Key::new);
    let trust = ca();
    let endpoint = Endpoint {
        origin: ORIGIN,
        trust: &trust,
    };
    let b_descriptor = descriptor(B, &k3, &k4, B_WRAP_PUBLIC);
    let c_descriptor = descriptor(C, &k7, &k8, C_WRAP_PUBLIC);
    let c_wrap = secret(C_WRAP);
    let (mut b, hello) = Inviter::open(
        &mut fresh(1),
        &roster_b,
        Identity {
            descriptor: &b_descriptor,
            signing: &k3,
            service: &k4,
        },
        &endpoint,
        START,
    )
    .unwrap();
    let mut c = Joiner::open(
        &mut fresh(2),
        Identity {
            descriptor: &c_descriptor,
            signing: &k7,
            service: &k8,
        },
        &c_wrap,
        &endpoint,
        &dir_c.0,
        START,
    )
    .unwrap();
    let run = exchange(&mut b, &mut c, hello, 10, false, |_, message| message).unwrap();
    let evidence = &run.next.unwrap();
    // C saved its pending enrollment before step 10, but the add is not on
    // the Hub yet.
    assert_eq!(
        c.activate(&chain(&genesis, &[&first_add]), only(&[])).err(),
        Some(Error::Pending)
    );
    assert_eq!(c.receive(11, evidence, START), Ok(None));
    let approve_with = |roster: &mut DurableRoster, evidence: &[u8], key: &Key| {
        approve(
            roster,
            &endpoint,
            evidence,
            &mut fresh(5),
            &ID_KEY,
            &CONTENT_KEY,
            key,
        )
    };

    assert_eq!(
        c.activate(&chain(&genesis, &[&first_add]), only(&[])).err(),
        Some(Error::Pending)
    );
    // B is no authority, so its signature cannot make the add.
    assert!(approve_with(&mut roster_b, evidence, &k3).is_err());
    assert_eq!(roster_b.retry().unwrap(), None);

    // B, a member, signs an approval whose joiner proof is invalid.
    // Evidence is [approval, signature]: a one-byte head, then 66 signature bytes.
    let approval = evidence[1..evidence.len() - 66].to_vec();
    let proof = &run.sent[9][3..67];
    let at = approval
        .windows(64)
        .position(|window| window == proof)
        .unwrap();
    let mut forged = approval.clone();
    forged[at + 63] ^= 1;
    let resigned = cbor(|out| {
        out.array(2)?;
        out.raw(&forged)?;
        out.bytes(&k3.sign_prehash(&sha256(&forged)))
    });
    assert_eq!(
        approve_with(&mut roster_a, &resigned, &k1).err(),
        Some(Error::Possession)
    );
    assert_eq!(
        approve_with(&mut roster_a, &flip_last(evidence.clone()), &k1).err(),
        Some(Error::Possession)
    );
    assert_eq!(roster_a.retry().unwrap(), None);

    approve_with(&mut roster_a, evidence, &k1).unwrap();
    // The saved successor must be published before another child is signed.
    assert!(approve_with(&mut roster_a, evidence, &k1).is_err());
    let head = publish(&mut net, &client_a, &mut roster_a);
    assert_eq!(
        approve_with(&mut roster_a, evidence, &k1).err(),
        Some(Error::Stale)
    );

    // A Hub history that differs at the compared checkpoint is refused.
    let (reply, wrap) = fetch(&mut net, collection, C, 8, &head.head);
    let alternative = fixture("first-alternative");
    assert_eq!(
        c.activate(&chain(&genesis, &[&alternative]), only(&wrap))
            .err(),
        Some(Error::Mismatch)
    );
    assert!(!persisted(&dir_c.0));
    let active = c.activate(&reply, only(&wrap)).unwrap();
    assert_eq!((*active.id_key, *active.content_key), (ID_KEY, CONTENT_KEY));
    assert_eq!(
        active.roster.verified().unwrap().checkpoint(),
        roster_a.verified().unwrap().checkpoint()
    );
}

// TEST-S5-01. The digits cover the checkpoint in the start, not the
// approved core. A listed peer that pins one history and signs a core built
// on another cannot enroll the joiner on the history it did not compare.
#[test]
fn a_peer_that_pinned_another_history_cannot_enroll_the_joiner_on_this_one() {
    let genesis = fixture("genesis");
    let first_add = fixture("first-add");
    let mut net = Net::new(ORIGIN);
    let collection = net.preload(&genesis, vec![first_add.clone()], false);
    let client_a = net.device(collection, A, 2);
    let (dir_fork, dir_real, dir_c) = (Scratch::new(), Scratch::new(), Scratch::new());
    let mut fork = DurableRoster::initialize(&dir_fork.0, &collection, &genesis).unwrap();
    let mut real = DurableRoster::initialize(&dir_real.0, &collection, &genesis).unwrap();
    assert_eq!(
        fork.observe(&fixture("first-alternative")).unwrap(),
        Observation::Adopted
    );
    assert_eq!(real.observe(&first_add).unwrap(), Observation::Adopted);
    let [k1, k2, k7, k8] = [1, 2, 7, 8].map(Key::new);
    let trust = ca();
    let endpoint = Endpoint {
        origin: ORIGIN,
        trust: &trust,
    };
    let a_descriptor = vector("Device", 0);
    let c_descriptor = descriptor(C, &k7, &k8, C_WRAP_PUBLIC);
    let c_wrap = secret(C_WRAP);
    let (mut a, hello) = Inviter::open(
        &mut fresh(1),
        &fork,
        Identity {
            descriptor: &a_descriptor,
            signing: &k1,
            service: &k2,
        },
        &endpoint,
        START,
    )
    .unwrap();
    let mut c = Joiner::open(
        &mut fresh(2),
        Identity {
            descriptor: &c_descriptor,
            signing: &k7,
            service: &k8,
        },
        &c_wrap,
        &endpoint,
        &dir_c.0,
        START,
    )
    .unwrap();
    let run = exchange(&mut a, &mut c, hello, 10, false, |_, message| message).unwrap();

    // A re-signs its approval with the core that adds C on the real head.
    let real_head = real.verified().unwrap();
    let mut core = vec![0; 2048];
    let candidate = sha256(real_head.add_core(&c_descriptor, &mut core).unwrap());
    let evidence = run.next.unwrap();
    let mut approval = evidence[1..evidence.len() - 66].to_vec();
    let at = approval.len() - 32;
    approval[at..].copy_from_slice(&candidate);
    let forged = cbor(|out| {
        out.array(2)?;
        out.raw(&approval)?;
        out.bytes(&k1.sign_prehash(&sha256(&approval)))
    });
    assert_eq!(c.receive(11, &forged, START), Ok(None));

    // The authority enrolls exactly that core on the real history.
    let (mut body, mut wrap) = (vec![0; 4096], vec![0; 512]);
    let add = real_head
        .add_device(
            &c_descriptor,
            &mut fresh(5),
            &ID_KEY,
            &CONTENT_KEY,
            &mut body,
            &mut wrap,
        )
        .unwrap();
    let mut successor = vec![0; 4096];
    let successor = signed_successor(
        add.body,
        &k1.sign_prehash(&sha256(add.body)),
        &mut successor,
    )
    .unwrap()
    .to_vec();
    let wraps = vec![add.wrap.to_vec()];
    real.stage(|_| Ok(Package { successor, wraps })).unwrap();
    let head = publish(&mut net, &client_a, &mut real);
    let (reply, wrap) = fetch(&mut net, collection, C, 8, &head.head);
    assert_eq!(c.activate(&reply, only(&wrap)).err(), Some(Error::Mismatch));
    assert!(!persisted(&dir_c.0));
}

// An approval that loses its entropy is not a bad wrap or a bad roster, and
// enrolls no one.
#[test]
fn an_approval_without_entropy_says_so_and_changes_nothing() {
    for cloned in [false, true] {
        let (cast, mut roster) = Cast::new();
        let (mut a, hello, mut b) = cast.readers(&roster, 1);
        let run = exchange(&mut a, &mut b, hello, 11, false, |_, message| message).unwrap();
        let before = roster.verified().unwrap().checkpoint();
        let mut dead = fresh(9);
        if cloned {
            dead.suspend_for_clone();
        } else {
            dead.suspend_for_entropy_failure();
        }
        let refused = approve(
            &mut roster,
            &cast.endpoint(),
            &run.sent[10],
            &mut dead,
            &ID_KEY,
            &CONTENT_KEY,
            &cast.keys[0],
        );
        assert_eq!(refused, Err(Error::Crypto));
        assert_eq!(roster.verified().unwrap().checkpoint(), before);
        assert!(roster.retry().unwrap().is_none());
        let (mut body, mut wrap) = (vec![0; 4096], vec![0; 512]);
        let refused = roster.verified().unwrap().add_device(
            &descriptor(C, &Key::new(7), &Key::new(8), C_WRAP_PUBLIC),
            &mut dead,
            &ID_KEY,
            &CONTENT_KEY,
            &mut body,
            &mut wrap,
        );
        assert_eq!(
            refused.err(),
            Some(newt_hub_protocol::roster::Error::Entropy)
        );
    }
}

// TEST-S5-01. A wrap that B's wrap secret cannot open leaves B inactive with
// nothing saved.
#[test]
fn an_unopenable_wrap_leaves_the_joiner_inactive() {
    let (mut cast, mut roster) = Cast::new();
    // B claims a wrap key whose secret it does not hold.
    cast.b_wrap = secret(C_WRAP);
    let (mut a, hello, mut b) = cast.readers(&roster, 1);
    let run = exchange(&mut a, &mut b, hello, 11, false, |_, message| message).unwrap();
    approve(
        &mut roster,
        &cast.endpoint(),
        &run.sent[10],
        &mut fresh(9),
        &ID_KEY,
        &CONTENT_KEY,
        &cast.keys[0],
    )
    .unwrap();
    let mut net = Net::new(ORIGIN);
    let collection = net.hub.install_collection(&cast.genesis).unwrap();
    let client_a = net.device(collection, A, 2);
    let head = publish(&mut net, &client_a, &mut roster);
    let (reply, wrap) = fetch(&mut net, collection, B, 4, &head.head);
    assert_eq!(b.activate(&reply, only(&wrap)).err(), Some(Error::Crypto));
    assert!(!persisted(&cast.b_dir()));
}

// TEST-S5-01. B saves its pending enrollment before step 10, which lets the
// authority commit. After a cold restart, with the joiner and every volatile
// value gone, B activates from durable state alone, whether or not A's
// approval arrived first. The chain is saved in one write: a cut before it
// lands, after it lands, or one that left only genesis still finishes, and
// a different saved history is refused.
#[test]
fn a_cold_restart_activates_from_the_durable_pending_enrollment() {
    for last in [10, 11] {
        let (cast, mut roster) = Cast::new();
        // Another attempt's record, for the check that finishing leaves it.
        let foreign = {
            let other = Scratch::new();
            let (mut a, hello, mut b) = cast.readers_in(&roster, 20, &other.0);
            exchange(&mut a, &mut b, hello, 10, false, |_, message| message).unwrap();
            fs::read(other.0.join("enroll.pending")).unwrap()
        };
        let evidence = {
            let (mut a, hello, mut b) = cast.readers(&roster, 1);
            let run = exchange(&mut a, &mut b, hello, last, false, |_, message| message).unwrap();
            run.next.unwrap_or_else(|| run.sent[10].clone())
        };
        approve(
            &mut roster,
            &cast.endpoint(),
            &evidence,
            &mut fresh(9),
            &ID_KEY,
            &CONTENT_KEY,
            &cast.keys[0],
        )
        .unwrap();
        let mut net = Net::new(ORIGIN);
        let collection = net.hub.install_collection(&cast.genesis).unwrap();
        let client_a = net.device(collection, A, 2);
        let head = publish(&mut net, &client_a, &mut roster);
        let (reply, wrap) = fetch(&mut net, collection, B, 4, &head.head);
        let resume_in = |dir: &Path| {
            resume(dir, &cast.b, &cast.b_wrap, &reply, only(&wrap))
                .map(|active| active.roster.verified().unwrap().checkpoint())
        };
        let dir = cast.b_dir();
        let pending = fs::read(dir.join("enroll.pending")).unwrap();

        // A new attempt cannot replace the pending one.
        let again = Joiner::open(
            &mut fresh(50),
            Identity {
                descriptor: &cast.b,
                signing: &cast.keys[2],
                service: &cast.keys[3],
            },
            &cast.b_wrap,
            &cast.endpoint(),
            &dir,
            START,
        );
        assert_eq!(again.err(), Some(Error::Pending));

        // The chain write never lands: nothing is saved and the record stays.
        fs::create_dir(dir.join("roster.next")).unwrap();
        assert_eq!(resume_in(&dir), Err(Error::Store));
        assert!(!persisted(&dir));
        fs::remove_dir(dir.join("roster.next")).unwrap();
        assert_eq!(resume_in(&dir), Ok(head));

        // Until the caller has saved its active state and finished, resume
        // repeats with the same keys, even after a failed clear.
        let resumed = || resume(&dir, &cast.b, &cast.b_wrap, &reply, only(&wrap)).unwrap();
        let active = resumed();
        assert_eq!((*active.id_key, *active.content_key), (ID_KEY, CONTENT_KEY));
        let mode = |bits| fs::set_permissions(&dir, fs::Permissions::from_mode(bits)).unwrap();
        mode(0o555);
        // Root ignores directory permissions, so the failed delete cannot be
        // staged this way; a probe write shows whether they hold.
        let probe = dir.join("probe");
        if fs::write(&probe, b"").is_ok() {
            fs::remove_file(&probe).unwrap();
        } else {
            assert_eq!(active.finish(), Err(Error::Store));
        }
        mode(0o755);
        drop(active);
        let active = resumed();
        assert_eq!((*active.id_key, *active.content_key), (ID_KEY, CONTENT_KEY));

        // Finishing leaves another attempt's record alone.
        fs::write(dir.join("enroll.pending"), &foreign).unwrap();
        assert_eq!(active.finish(), Ok(()));
        assert_eq!(fs::read(dir.join("enroll.pending")).unwrap(), foreign);
        fs::write(dir.join("enroll.pending"), &pending).unwrap();
        assert_eq!(active.finish(), Ok(()));
        assert!(!dir.join("enroll.pending").exists());
        drop(active);
        assert_eq!(resume_in(&dir), Err(Error::Order));
        if last == 10 {
            continue;
        }

        // Only genesis was saved.
        let other = Scratch::new();
        fs::write(other.0.join("enroll.pending"), &pending).unwrap();
        drop(DurableRoster::initialize(&other.0, &collection, &cast.genesis).unwrap());
        assert_eq!(resume_in(&other.0), Ok(head));

        // A saved approval for another core is refused, even beside the exact add.
        let other = Scratch::new();
        let mut forged = pending[..pending.len() - 32].to_vec();
        let at = forged.len() - 1;
        forged[at] ^= 1;
        let digest = sha256(&forged);
        forged.extend_from_slice(&digest);
        fs::write(other.0.join("enroll.pending"), &forged).unwrap();
        assert_eq!(resume_in(&other.0), Err(Error::Mismatch));
        assert!(!persisted(&other.0));

        // Another history is saved here.
        let other = Scratch::new();
        fs::write(other.0.join("enroll.pending"), &pending).unwrap();
        let mut saved = DurableRoster::initialize(&other.0, &collection, &cast.genesis).unwrap();
        let alternative = fixture("first-alternative");
        assert_eq!(saved.observe(&alternative).unwrap(), Observation::Adopted);
        let at = saved.verified().unwrap().checkpoint();
        drop(saved);
        assert_eq!(resume_in(&other.0), Err(Error::Mismatch));
        let reopened = DurableRoster::open(&other.0, &collection).unwrap();
        assert_eq!(reopened.verified().unwrap().checkpoint(), at);

        // Without the durable record there is nothing to resume.
        let empty = Scratch::new();
        assert_eq!(resume_in(&empty.0), Err(Error::Order));
        assert!(!persisted(&empty.0));
    }
}

// TEST-S5-01. Two attempts share one directory. Whichever reaches step 9
// second is refused, in either order, and approval evidence updates only its
// own attempt's record.
#[test]
fn a_second_attempt_cannot_replace_a_pending_enrollment() {
    let (cast, roster) = Cast::new();
    for first in [0, 1] {
        let dir = Scratch::new();
        let (mut a1, hello1, mut b1) = cast.readers_in(&roster, 1, &dir.0);
        let (mut a2, hello2, mut b2) = cast.readers_in(&roster, 30, &dir.0);
        let mut runs = [
            (&mut a1, &mut b1, Some(hello1)),
            (&mut a2, &mut b2, Some(hello2)),
        ];
        let mut run = |index: usize| {
            let (a, b, hello) = &mut runs[index];
            exchange(a, b, hello.take().unwrap(), 10, false, |_, message| message)
        };
        let winner = run(first).unwrap();
        let saved = fs::read(dir.0.join("enroll.pending")).unwrap();
        assert_eq!(run(1 - first).err(), Some(Stop::At(9, Error::Pending)));
        assert_eq!(fs::read(dir.0.join("enroll.pending")).unwrap(), saved);
        let evidence = winner.next.unwrap();
        let (_, winner_b, _) = &mut runs[first];
        assert_eq!(winner_b.receive(11, &evidence, START), Ok(None));
    }

    // The first attempt's record is gone (finished elsewhere) and a second
    // attempt saved its own: the first's late approval does not replace it.
    let dir = Scratch::new();
    let (mut a1, hello1, mut b1) = cast.readers_in(&roster, 1, &dir.0);
    let (mut a2, hello2, mut b2) = cast.readers_in(&roster, 30, &dir.0);
    let first = exchange(&mut a1, &mut b1, hello1, 10, false, |_, message| message).unwrap();
    fs::remove_file(dir.0.join("enroll.pending")).unwrap();
    exchange(&mut a2, &mut b2, hello2, 10, false, |_, message| message).unwrap();
    let second = fs::read(dir.0.join("enroll.pending")).unwrap();
    assert_eq!(
        b1.receive(11, &first.next.unwrap(), START),
        Err(Error::Pending)
    );
    assert_eq!(fs::read(dir.0.join("enroll.pending")).unwrap(), second);
}

/// B's exchange, A's approval and the add published through a Hub: the
/// signed add and B's enrollment wrap.
fn enroll(cast: &Cast, roster: &mut DurableRoster) -> (Vec<u8>, Vec<u8>) {
    let evidence = {
        let (mut a, hello, mut b) = cast.readers(roster, 1);
        let run = exchange(&mut a, &mut b, hello, 11, false, |_, message| message).unwrap();
        run.sent[10].clone()
    };
    approve(
        roster,
        &cast.endpoint(),
        &evidence,
        &mut fresh(9),
        &ID_KEY,
        &CONTENT_KEY,
        &cast.keys[0],
    )
    .unwrap();
    let mut net = Net::new(ORIGIN);
    let collection = net.hub.install_collection(&cast.genesis).unwrap();
    let client_a = net.device(collection, A, 2);
    let head = publish(&mut net, &client_a, roster);
    let (reply, enrollment) = fetch(&mut net, collection, B, 4, &head.head);
    let add = client::chain(&reply).unwrap().successors[0].to_vec();
    (add, enrollment)
}

/// After B's enrollment, A provisions a recovery member and then turns it
/// off: a rotation that issues A and B fresh wraps. B's later wrap carries
/// `id_key` and a new content key, sealed to `seal_to`.
fn rotate(
    cast: &Cast,
    enrolled: &VerifiedRoster,
    enrollment: &[u8],
    seal_to: &str,
    id_key: &[u8; 32],
) -> ([Vec<u8>; 2], Vec<u8>) {
    let recovery = cbor(|out| {
        out.array(4)?;
        out.bytes(&[3; 16])?;
        out.bytes(&Key::new(5).public())?;
        out.bytes(&Key::new(6).public())?;
        out.bytes(&hex(C_WRAP_PUBLIC))
    });
    let devices = [cast.a.as_slice(), cast.b.as_slice()];
    let at = enrolled.checkpoint();
    let provision_core = core(&at, 4, &devices, Some(&recovery));
    let provision = sign(
        &provision_core,
        &[
            (B, at.version, sha256(enrollment)),
            ([3; 16], at.version + 1, [0x11; 32]),
        ],
        None,
        &cast.keys[0],
    );
    let provisioned = enrolled.advance(&provision).unwrap();
    let off_core = core(&provisioned.checkpoint(), 6, &devices, None);
    let later = issue_wrap(
        &off_core,
        &B,
        2,
        &secret(B_WRAP_PUBLIC),
        &secret(seal_to),
        (id_key, &[6; 32]),
    );
    let version = at.version + 2;
    let manifest = cbor(|out| {
        out.array(2)?;
        out.uint(24)?;
        out.array(0)
    });
    let off = sign(
        &off_core,
        &[(A, version, [0x22; 32]), (B, version, sha256(&later))],
        Some(&manifest),
        &cast.keys[0],
    );
    // B's later wrap is valid at the rotated head.
    let rotated = provisioned.advance(&off).unwrap();
    rotated.verify_wrap(&rotated, &B, &later).unwrap();
    ([provision, off], later)
}

// TEST-S5-01. After a later rotation, activation needs both wraps: the exact
// enrollment wrap must open, and the keys come from B's wrap at the head, so
// the installed head and the content key share an epoch. The ID key stays
// stable. The rotation wrap is no enrollment wrap, and a missing or
// unopenable head wrap, an unopenable enrollment wrap, or a head wrap with
// another ID key is refused with nothing saved.
#[test]
fn activation_after_a_rotation_opens_both_wraps_and_returns_the_head_keys() {
    // (B holds C's wrap secret, the head wrap is sealed to C's key.)
    for (holds_c, sealed_to_c) in [(false, false), (true, true), (false, true)] {
        let (mut cast, mut roster) = Cast::new();
        if holds_c {
            cast.b_wrap = secret(C_WRAP);
        }
        let (add, enrollment) = enroll(&cast, &mut roster);
        let enrolled = roster.verified().unwrap();
        let seal_to = if sealed_to_c {
            C_WRAP_PUBLIC
        } else {
            B_WRAP_PUBLIC
        };
        let ([provision, off], later) = rotate(&cast, &enrolled, &enrollment, seal_to, &ID_KEY);
        let full = chain(&cast.genesis, &[&add, &provision, &off]);
        let dir = cast.b_dir();
        let resumed = |full: &[u8], enrollment: &[u8], head: Option<&[u8]>| {
            resume(
                &dir,
                &cast.b,
                &cast.b_wrap,
                full,
                Wraps { enrollment, head },
            )
        };

        assert_eq!(
            resumed(&full, &later, Some(&later)).err(),
            Some(Error::Mismatch)
        );
        assert_eq!(
            resumed(&full, &enrollment, None).err(),
            Some(Error::Mismatch)
        );
        assert_eq!(
            resumed(&full, &enrollment, Some(&enrollment)).err(),
            Some(Error::Mismatch)
        );
        let opens = holds_c == sealed_to_c && !holds_c;
        if opens {
            let ([provision, off], other_id) =
                rotate(&cast, &enrolled, &enrollment, seal_to, &[9; 32]);
            let other = chain(&cast.genesis, &[&add, &provision, &off]);
            assert_eq!(
                resumed(&other, &enrollment, Some(&other_id)).err(),
                Some(Error::Mismatch)
            );
            assert!(!persisted(&dir));
            let active = resumed(&full, &enrollment, Some(&later)).unwrap();
            assert_eq!((*active.id_key, *active.content_key), (ID_KEY, [6; 32]));
            assert_eq!(active.roster.verified().unwrap().checkpoint().version, 3);
        } else {
            assert_eq!(
                resumed(&full, &enrollment, Some(&later)).err(),
                Some(Error::Crypto)
            );
        }
        assert_eq!(persisted(&dir), opens);
    }
}

// TEST-S5-01. A legal transfer of authority to B after the add changes only
// B's role at the head. B still activates from its enrollment wrap and its
// head wrap, which binds the new role. A transfer keeps the epoch, so a head
// wrap with another content key is refused with nothing saved.
#[test]
fn activation_after_authority_moves_to_the_joiner() {
    let (cast, mut roster) = Cast::new();
    let (add, enrollment) = enroll(&cast, &mut roster);
    let enrolled = roster.verified().unwrap();
    let a = member(A, 2, &cast.keys[0], &cast.keys[1], &"0b".repeat(32));
    let b = member(B, 1, &cast.keys[2], &cast.keys[3], B_WRAP_PUBLIC);
    let transfer_core = core(&enrolled.checkpoint(), 3, &[&a, &b], None);
    let version = enrolled.checkpoint().version + 1;
    let dir = cast.b_dir();
    let resumed = |content_key: &[u8; 32]| {
        let wrap = issue_wrap(
            &transfer_core,
            &B,
            1,
            &secret(B_WRAP_PUBLIC),
            &secret(B_WRAP_PUBLIC),
            (&ID_KEY, content_key),
        );
        let transfer = sign(
            &transfer_core,
            &[(A, version, [0x22; 32]), (B, version, sha256(&wrap))],
            None,
            &cast.keys[0],
        );
        let full = chain(&cast.genesis, &[&add, &transfer]);
        let wraps = Wraps {
            enrollment: &enrollment,
            head: Some(&wrap),
        };
        resume(&dir, &cast.b, &cast.b_wrap, &full, wraps)
    };

    assert_eq!(resumed(&[6; 32]).err(), Some(Error::Mismatch));
    assert!(!persisted(&dir));
    let active = resumed(&CONTENT_KEY).unwrap();
    assert_eq!((*active.id_key, *active.content_key), (ID_KEY, CONTENT_KEY));
    assert_eq!(active.roster.verified().unwrap().checkpoint().version, 2);
}

// TEST-S5-01. A start whose roster_version leaves no room for an add, up to
// a full-width counter, is refused when B first sees it.
#[test]
fn a_start_at_the_chain_bound_is_refused() {
    let (cast, roster) = Cast::new();
    for version in [64, u64::MAX] {
        let (mut a, hello, mut b) = cast.readers(&roster, 1);
        let result = exchange(&mut a, &mut b, hello, 3, false, |step, message| {
            if step == 3 {
                with_version(&message, version)
            } else {
                message
            }
        });
        assert_eq!(result.err(), Some(Stop::At(3, Error::Invalid)), "{version}");
    }
}

/// The start array with its roster_version (field 10) replaced.
fn with_version(start: &[u8], version: u64) -> Vec<u8> {
    let start = codec().decode(Form::PairStart, start).unwrap();
    cbor(|out| {
        out.array(15)?;
        out.uint(9)?;
        for index in 0..14 {
            if index == 10 {
                out.uint(version)?;
            } else {
                out.raw(start.field(index).unwrap().encoded())?;
            }
        }
        Ok(())
    })
}

// TEST-S5-01. A relay that changes any message in either direction is
// caught by the start check, the commitment, the digits, a confirmation or
// a possession proof.
#[test]
fn a_relay_that_substitutes_a_message_in_either_direction_is_caught() {
    let (cast, roster) = Cast::new();
    let x = descriptor([5; 16], &Key::new(5), &Key::new(6), C_WRAP_PUBLIC);
    let hello = |role: u64, descriptor: &[u8]| {
        cbor(|out| {
            out.array(4)?;
            out.uint(38)?;
            out.uint(role)?;
            out.bytes(&[0x5a; 32])?;
            out.raw(descriptor)
        })
    };
    let attacker_share = cbor(|out| out.bytes(&hex(B_WRAP_PUBLIC)));
    let collection = sha256(&cast.genesis);
    let cases: [(usize, Substitute<'_>, Stop); 11] = [
        (1, Box::new(|_| hello(1, &x)), Stop::At(3, Error::Mismatch)),
        (2, Box::new(|_| hello(2, &x)), Stop::At(3, Error::Mismatch)),
        // B commits over the start it received, so A's check catches it.
        (
            3,
            Box::new(move |start| {
                let mut start = start;
                let first = start.windows(32).position(|w| w == collection).unwrap();
                let head = first + 32 + 2;
                start[head] ^= 1;
                start
            }),
            Stop::At(6, Error::Commitment),
        ),
        (4, Box::new(flip_last), Stop::At(6, Error::Commitment)),
        (5, Box::new(move |_| attacker_share.clone()), Stop::Digits),
        (6, Box::new(flip_last), Stop::At(6, Error::Commitment)),
        (7, Box::new(flip_last), Stop::At(7, Error::Confirmation)),
        (8, Box::new(flip_last), Stop::At(8, Error::Confirmation)),
        (9, Box::new(flip_last), Stop::At(9, Error::Possession)),
        (10, Box::new(flip_last), Stop::At(10, Error::Possession)),
        (11, Box::new(flip_last), Stop::At(11, Error::Possession)),
    ];
    for (target, tamper, expected) in cases {
        let (mut a, hello, mut b) = cast.readers(&roster, target as u64 * 10);
        let outcome = exchange(&mut a, &mut b, hello, 11, false, |step, message| {
            if step == target {
                tamper(message)
            } else {
                message
            }
        });
        assert_eq!(outcome.err(), Some(expected), "step {target}");
    }
}

// TEST-S5-01. Out-of-order, premature, reflected and changed steps close the
// attempt for good.
#[test]
fn reordered_premature_reflected_or_changed_steps_close_the_attempt() {
    let (cast, roster) = Cast::new();
    let ok = |_: usize, message: Vec<u8>| message;

    let (mut a, hello, mut b) = cast.readers(&roster, 1);
    assert_eq!(b.receive(3, &hello, START), Err(Error::Order));
    assert_eq!(b.receive(1, &hello, START), Err(Error::Closed));
    assert_eq!(a.receive(4, &hello, START), Err(Error::Order));
    assert_eq!(a.confirm(START), Err(Error::Closed));

    // Confirming before the shares are exchanged is premature on either side.
    let (mut a, hello, mut b) = cast.readers(&roster, 2);
    exchange(&mut a, &mut b, hello, 4, false, ok).unwrap();
    assert_eq!(a.confirm(START), Err(Error::Order));
    assert_eq!(b.confirm(START), Err(Error::Order));

    // B's confirmation cannot arrive before A has confirmed.
    let (mut a, hello, mut b) = cast.readers(&roster, 3);
    exchange(&mut a, &mut b, hello, 6, false, ok).unwrap();
    let forged = cbor(|out| out.bytes(&[0; 32]));
    assert_eq!(a.receive(8, &forged, START), Err(Error::Order));

    // A's own confirmation reflected back as B's.
    let (mut a, hello, mut b) = cast.readers(&roster, 4);
    let run = exchange(&mut a, &mut b, hello, 7, false, ok).unwrap();
    assert_eq!(a.receive(8, &run.sent[6], START), Err(Error::Confirmation));

    // A's own possession proofs reflected back as B's.
    let (mut a, hello, mut b) = cast.readers(&roster, 5);
    let run = exchange(&mut a, &mut b, hello, 9, false, ok).unwrap();
    assert_eq!(a.receive(10, &run.sent[8], START), Err(Error::Possession));

    // A changed step closes the attempt; later valid steps are refused.
    let (mut a, hello, mut b) = cast.readers(&roster, 6);
    let run = exchange(&mut a, &mut b, hello, 4, false, ok).unwrap();
    assert_eq!(
        a.receive(2, &flip_last(run.sent[1].clone()), START),
        Err(Error::Changed)
    );
    assert_eq!(a.receive(4, &run.sent[3], START), Err(Error::Closed));
}

#[test]
fn one_newt_choosing_same_does_not_release_the_other_confirmation() {
    let (cast, roster) = Cast::new();
    let unchanged = |_: usize, message: Vec<u8>| message;

    let (mut a, hello, mut b) = cast.readers(&roster, 1);
    exchange(&mut a, &mut b, hello, 6, false, unchanged).unwrap();
    let inviter = a.confirm(START).unwrap();
    assert_eq!(b.receive(7, &inviter, START), Ok(None));
    assert_eq!(b.receive(7, &inviter, START), Ok(None));

    let (mut a, hello, mut b) = cast.readers(&roster, 2);
    exchange(&mut a, &mut b, hello, 6, false, unchanged).unwrap();
    assert_eq!(b.confirm(START), Ok(None));
    assert!(!persisted(&cast.b_dir()));
}

// TEST-S5-01. A reconnect may deliver any step again and gets the saved
// response. A step after the ten-minute deadline, or a restart with fresh
// values before confirmation, closes the attempt.
#[test]
fn reconnects_replay_while_timeouts_and_restarts_close_the_attempt() {
    let (cast, roster) = Cast::new();
    let ok = |_: usize, message: Vec<u8>| message;
    let (mut a, hello, mut b) = cast.readers(&roster, 1);
    exchange(&mut a, &mut b, hello, 11, true, ok).unwrap();

    let late = START + RELAY_TTL;
    for step in 1..=11 {
        let (mut a, hello, mut b) = cast.readers(&roster, step as u64 * 10);
        let run = exchange(&mut a, &mut b, hello, step - 1, false, ok).unwrap();
        let outcome = match (step, run.next) {
            (7, None) => a.confirm(late).map(Some),
            (_, Some(message)) if step % 2 == 1 => b.receive(step, &message, late),
            (_, Some(message)) => a.receive(step, &message, late),
            (_, None) => unreachable!("every other step has a pending message"),
        };
        assert_eq!(outcome, Err(Error::Expired), "step {step}");
    }
    let (mut a, hello, mut b) = cast.readers(&roster, 200);
    exchange(&mut a, &mut b, hello, 6, false, ok).unwrap();
    assert_eq!(b.confirm(late), Err(Error::Expired));

    // A restarts before confirmation with a fresh hello or a fresh start.
    let (mut restarted, again, _) = cast.readers(&roster, 300);
    for restart_at in [1, 3] {
        let (mut a, hello, mut b) = cast.readers(&roster, 310 + restart_at as u64);
        let run = exchange(&mut a, &mut b, hello, 4, false, ok).unwrap();
        let replacement = if restart_at == 1 {
            again.clone()
        } else {
            restarted.receive(2, &run.sent[1], START).unwrap().unwrap()
        };
        assert_eq!(
            b.receive(restart_at, &replacement, START),
            Err(Error::Changed)
        );
    }
}

// TEST-S5-01. A contender cannot take over an attempt already bound to B:
// the relay keeps the first hello, and B cannot write over a contender's.
#[test]
fn a_contender_cannot_join_an_attempt_bound_to_another_joiner() {
    let (cast, roster) = Cast::new();
    let mut net = Net::new(ORIGIN);
    let collection = net.hub.install_collection(&cast.genesis).unwrap();
    let client_a = net.device(collection, A, 2);
    let contender_keys = [Key::new(5), Key::new(6)];
    let contender = descriptor(
        [5; 16],
        &contender_keys[0],
        &contender_keys[1],
        C_WRAP_PUBLIC,
    );
    let c_wrap = secret(C_WRAP);
    for contender_first in [false, true] {
        let (_a, hello, mut b) = cast.readers(&roster, if contender_first { 20 } else { 10 });
        let dir_c = Scratch::new();
        let mut c = Joiner::open(
            &mut fresh(99),
            Identity {
                descriptor: &contender,
                signing: &contender_keys[0],
                service: &contender_keys[1],
            },
            &c_wrap,
            &cast.endpoint(),
            &dir_c.0,
            START,
        )
        .unwrap();
        net.now += RELAY_TTL;
        put(&mut net, &client_a, 1, &hello);
        let mut grant = |key: &Key, scalar| {
            let grant = net
                .hub
                .issue_pairing_grant(collection, ATTEMPT, key.public(), net.now)
                .unwrap();
            Client::new(ORIGIN, &cast.trust, grant, collection, Key::new(scalar)).unwrap()
        };
        let (client_b, client_c) = (grant(&cast.keys[3], 4), grant(&contender_keys[1], 6));
        let hello_b = b.receive(1, &hello, START).unwrap().unwrap();
        let hello_c = c.receive(1, &hello, START).unwrap().unwrap();
        let (first, second) = if contender_first {
            ((&client_c, &hello_c), (&client_b, &hello_b))
        } else {
            ((&client_b, &hello_b), (&client_c, &hello_c))
        };
        put(&mut net, first.0, 2, first.1);
        let request = client::relay(&ATTEMPT, 2, Some(second.1)).unwrap();
        assert_eq!(
            second.0.call(&mut net, Operation::Relay, &request),
            Err(client::Error::Refused)
        );
        assert_eq!(&get(&mut net, &client_a, 2), first.1);
    }
}

#[test]
fn expired_files_and_cancelled_attempts_leave_no_enrollment() {
    use newt_hub_protocol::hub::Error::Refused;
    let (cast, _) = Cast::new();
    let mut net = Net::new(ORIGIN);
    let mut first = [0; 32];
    let main = [8; 16];
    assert_eq!(net.hub.new_invite(&mut first, net.now), Ok(true));
    net.now += RELAY_TTL;
    assert_eq!(
        redeem(&mut net, true, &first, main, &cast.genesis),
        Err(Refused)
    );

    assert_eq!(net.hub.new_invite(&mut first, net.now), Ok(true));
    redeem(&mut net, true, &first, main, &cast.genesis).unwrap();
    let collection = sha256(&cast.genesis);
    let a = Client::new(ORIGIN, &cast.trust, main, collection, Key::new(2)).unwrap();
    let b = Client::new(ORIGIN, &cast.trust, ATTEMPT, collection, Key::new(4)).unwrap();
    let mut token = [0; 32];
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
    assert_eq!(
        redeem(&mut net, true, &token, [5; 16], &cast.genesis),
        Err(Refused)
    );
    net.now += RELAY_TTL;
    assert_eq!(
        redeem(&mut net, false, &token, ATTEMPT, &cast.b),
        Err(Refused)
    );

    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
    redeem(&mut net, false, &token, ATTEMPT, &cast.b).unwrap();
    let commit = client::roster_commit(&fixture("first-add"), &[fixture("first-wrap")]).unwrap();
    // Even a validly signed roster child cannot bypass comparison on a
    // collection set up through the invite command.
    assert!(
        a.mutate(&mut net, Operation::RosterCommit, &commit)
            .is_err()
    );
    assert!(
        b.call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .is_err()
    );
    let cancel = cbor(|out| {
        out.array(1)?;
        out.bytes(&ATTEMPT)
    });
    a.call(&mut net, Operation::PairingCancel, &cancel).unwrap();
    assert_eq!(
        a.call(&mut net, Operation::PairingPending, &[0x80]),
        Ok(vec![0xf6])
    );
    // Once the pending join is gone, the authority's exact staged add can still
    // land so roster versions stay single-use, without activating the joiner's
    // cancelled grant.
    let head = sha256(
        codec()
            .decode(Form::SignedSuccessor, &fixture("first-add"))
            .unwrap()
            .field(0)
            .unwrap()
            .encoded(),
    );
    assert_eq!(
        a.mutate(&mut net, Operation::RosterCommit, &commit),
        Ok(Outcome::Committed(head))
    );
    assert!(
        b.call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .is_err()
    );
    assert!(
        b.call(&mut net, Operation::WrapRead, &client::wrap_read(&head, &B))
            .is_err()
    );
    assert_eq!(
        a.call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .unwrap(),
        chain(&cast.genesis, &[&fixture("first-add")])
    );
    assert_eq!(
        redeem(&mut net, false, &token, [5; 16], &cast.b),
        Err(Refused)
    );
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
}

#[test]
fn an_expired_pending_join_still_lets_main_land_the_resent_add_without_activating_the_joiner() {
    let (cast, mut roster) = Cast::new();
    let mut net = Net::new(ORIGIN);
    let collection = sha256(&cast.genesis);
    let main_grant = [8; 16];
    let mut token = [0; 32];
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(true));
    redeem(&mut net, true, &token, main_grant, &cast.genesis).unwrap();
    let client_a = Client::new(ORIGIN, &cast.trust, main_grant, collection, Key::new(2)).unwrap();

    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
    redeem(&mut net, false, &token, ATTEMPT, &cast.b).unwrap();
    let client_b = Client::new(ORIGIN, &cast.trust, ATTEMPT, collection, Key::new(4)).unwrap();

    let (mut a, hello, mut b) = cast.readers(&roster, 1);
    put(&mut net, &client_a, 1, &hello);
    for step in 1..=10 {
        let joiner_reads = step % 2 == 1;
        let client = if joiner_reads { &client_b } else { &client_a };
        let message = get(&mut net, client, step);
        let mut reply = if joiner_reads {
            b.receive(step, &message, net.now)
        } else {
            a.receive(step, &message, net.now)
        }
        .unwrap();
        if step == 6 {
            assert_eq!(a.digits(), b.digits());
            assert_eq!(b.confirm(net.now), Ok(None));
            reply = Some(a.confirm(net.now).unwrap());
        }
        if let Some(reply) = reply {
            put(&mut net, client, step + 1, &reply);
        }
    }
    let evidence = get(&mut net, &client_a, 11);
    approve(
        &mut roster,
        &cast.endpoint(),
        &evidence,
        &mut fresh(9),
        &ID_KEY,
        &CONTENT_KEY,
        &cast.keys[0],
    )
    .unwrap();

    // The first commit never reached the Hub, and the pending join expires.
    let package = roster.retry().unwrap().unwrap().clone();
    let next_head = roster
        .verified()
        .unwrap()
        .advance(&package.successor)
        .unwrap()
        .checkpoint()
        .head;
    let commit = client::roster_commit(&package.successor, &package.wraps).unwrap();
    net.now += RELAY_TTL;
    assert_eq!(
        client_a.call(&mut net, Operation::PairingPending, &[0x80]),
        Ok(vec![0xf6])
    );

    // Resending that exact staged add still lands on an honest Hub, idempotently,
    // both within and after receipt expiry, without promoting the expired joiner.
    assert_eq!(
        client_a.mutate(&mut net, Operation::RosterCommit, &commit),
        Ok(Outcome::Committed(next_head))
    );
    assert_eq!(
        client_a.mutate(&mut net, Operation::RosterCommit, &commit),
        Ok(Outcome::Committed(next_head))
    );
    net.now += 700;
    assert_eq!(
        client_a.mutate(&mut net, Operation::RosterCommit, &commit),
        Ok(Outcome::Committed(next_head))
    );

    assert!(
        client_b
            .call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .is_err()
    );
    assert!(
        client_b
            .call(
                &mut net,
                Operation::WrapRead,
                &client::wrap_read(&next_head, &B)
            )
            .is_err()
    );
    assert_eq!(
        client_a
            .call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .unwrap(),
        chain(&cast.genesis, &[&package.successor])
    );
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
}

#[test]
fn an_unpaired_device_add_is_refused_on_a_setup_managed_collection() {
    let (cast, _) = Cast::new();
    let mut net = Net::new(ORIGIN);
    let collection = sha256(&cast.genesis);
    let main_grant = [8; 16];
    let mut token = [0; 32];
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(true));
    redeem(&mut net, true, &token, main_grant, &cast.genesis).unwrap();
    let client_a = Client::new(ORIGIN, &cast.trust, main_grant, collection, Key::new(2)).unwrap();

    // B never redeemed a setup join invite: the authority's signed add must be refused.
    let commit_b = client::roster_commit(&fixture("first-add"), &[fixture("first-wrap")]).unwrap();
    assert!(
        client_a
            .mutate(&mut net, Operation::RosterCommit, &commit_b)
            .is_err()
    );
    assert_eq!(
        client_a
            .call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .unwrap(),
        chain(&cast.genesis, &[])
    );

    // Another device C redeeming and expiring still does not authorize adding unpaired B.
    let device_c = descriptor(C, &Key::new(5), &Key::new(6), C_WRAP_PUBLIC);
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
    redeem(&mut net, false, &token, [11; 16], &device_c).unwrap();
    net.now += RELAY_TTL;
    assert!(
        client_a
            .mutate(&mut net, Operation::RosterCommit, &commit_b)
            .is_err()
    );
    assert_eq!(
        client_a
            .call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .unwrap(),
        chain(&cast.genesis, &[])
    );

    // Once B itself redeems a join, expires, and is replaced by a live join for C,
    // main's resent add for B lands without activating B or disturbing C's pending join.
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
    redeem(&mut net, false, &token, ATTEMPT, &cast.b).unwrap();
    net.now += RELAY_TTL;
    let c_attempt = [10; 16];
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
    redeem(&mut net, false, &token, c_attempt, &device_c).unwrap();

    let head = sha256(
        codec()
            .decode(Form::SignedSuccessor, &fixture("first-add"))
            .unwrap()
            .field(0)
            .unwrap()
            .encoded(),
    );
    assert_eq!(
        client_a.mutate(&mut net, Operation::RosterCommit, &commit_b),
        Ok(Outcome::Committed(head))
    );
    let client_b = Client::new(ORIGIN, &cast.trust, ATTEMPT, collection, Key::new(4)).unwrap();
    assert!(
        client_b
            .call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .is_err()
    );
    assert_eq!(
        client_a
            .call(&mut net, Operation::PairingPending, &[0x80])
            .unwrap(),
        cbor(|out| out.bytes(&c_attempt))
    );
}

#[test]
fn a_declined_join_revokes_the_old_grant_and_allows_a_new_file() {
    let (cast, _) = Cast::new();
    let mut net = Net::new(ORIGIN);
    let mut token = [0; 32];
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(true));
    redeem(&mut net, true, &token, [8; 16], &cast.genesis).unwrap();
    let collection = sha256(&cast.genesis);
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
    redeem(&mut net, false, &token, ATTEMPT, &cast.b).unwrap();
    let joining = Client::new(ORIGIN, &cast.trust, ATTEMPT, collection, Key::new(4)).unwrap();
    let cancel = cbor(|out| {
        out.array(1)?;
        out.bytes(&ATTEMPT)
    });
    assert_eq!(
        joining.call(&mut net, Operation::PairingCancel, &cancel),
        Ok(vec![0xf6])
    );
    assert!(
        joining
            .call(&mut net, Operation::SetupReconcile, &[0x80])
            .is_err()
    );
    let main = Client::new(ORIGIN, &cast.trust, [8; 16], collection, Key::new(2)).unwrap();
    assert_eq!(
        main.call(
            &mut net,
            Operation::Relay,
            &client::relay(&ATTEMPT, 1, None).unwrap()
        ),
        Err(client::Error::Refused),
    );
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
    let replacement = [7; 16];
    assert_eq!(
        redeem(&mut net, false, &token, replacement, &cast.b),
        Ok(cbor(|out| out.bytes(&collection))),
    );
    let next = Client::new(ORIGIN, &cast.trust, replacement, collection, Key::new(4)).unwrap();
    assert!(
        next.call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .is_err()
    );
}

#[test]
fn a_first_file_cannot_claim_a_collection_initialized_in_the_meantime() {
    let (cast, _) = Cast::new();
    let mut net = Net::new(ORIGIN);
    let mut token = [0; 32];
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(true));
    net.hub
        .install_collection(&fixture("other-genesis"))
        .unwrap();
    assert_eq!(
        redeem(&mut net, true, &token, [5; 16], &cast.genesis),
        Err(newt_hub_protocol::hub::Error::Refused)
    );
}

#[test]
fn transfer_to_an_unactivated_joiner_is_refused() {
    let (cast, _) = Cast::new();
    let mut net = Net::new(ORIGIN);
    let collection = sha256(&cast.genesis);
    let main_grant = [8; 16];
    let mut token = [0; 32];
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(true));
    redeem(&mut net, true, &token, main_grant, &cast.genesis).unwrap();
    let client_a = Client::new(ORIGIN, &cast.trust, main_grant, collection, Key::new(2)).unwrap();

    // B redeems a join invite, which then expires before A's add lands.
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
    redeem(&mut net, false, &token, ATTEMPT, &cast.b).unwrap();
    net.now += RELAY_TTL;

    // A's delayed add lands through setup_joins without activating B's grant.
    let add = fixture("first-add");
    let added_head = sha256(
        codec()
            .decode(Form::SignedSuccessor, &add)
            .unwrap()
            .field(0)
            .unwrap()
            .encoded(),
    );
    let commit_b = client::roster_commit(&add, &[fixture("first-wrap")]).unwrap();
    assert_eq!(
        client_a.mutate(&mut net, Operation::RosterCommit, &commit_b),
        Ok(Outcome::Committed(added_head))
    );

    // Transferring authority A -> unactivated B must be refused so A keeps authority.
    let transfer = fixture("transfer");
    let transfer_commit = client::roster_commit(
        &transfer,
        &[fixture("transfer-wrap-a"), fixture("transfer-wrap-z")],
    )
    .unwrap();
    assert_eq!(
        client_a.mutate(&mut net, Operation::RosterCommit, &transfer_commit),
        Err(client::Error::Refused)
    );
    assert_eq!(
        client_a
            .call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .unwrap(),
        chain(&cast.genesis, &[&add])
    );
    assert_eq!(
        client_a.call(&mut net, Operation::PairingPending, &[0x80]),
        Ok(vec![0xf6])
    );
}

#[test]
fn transfer_to_an_active_joiner_succeeds() {
    let (cast, mut roster) = Cast::new();
    let mut net = Net::new(ORIGIN);
    let collection = sha256(&cast.genesis);
    let main_grant = [8; 16];
    let mut token = [0; 32];
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(true));
    redeem(&mut net, true, &token, main_grant, &cast.genesis).unwrap();
    let client_a = Client::new(ORIGIN, &cast.trust, main_grant, collection, Key::new(2)).unwrap();

    // Pair and activate B through the real setup flow so B holds an active device grant.
    assert_eq!(net.hub.new_invite(&mut token, net.now), Ok(false));
    redeem(&mut net, false, &token, ATTEMPT, &cast.b).unwrap();
    let client_b = Client::new(ORIGIN, &cast.trust, ATTEMPT, collection, Key::new(4)).unwrap();
    let (mut a, hello, mut b) = cast.readers(&roster, 1);
    put(&mut net, &client_a, 1, &hello);
    for step in 1..=10 {
        let joiner_reads = step % 2 == 1;
        let client = if joiner_reads { &client_b } else { &client_a };
        let message = get(&mut net, client, step);
        let mut reply = if joiner_reads {
            b.receive(step, &message, net.now)
        } else {
            a.receive(step, &message, net.now)
        }
        .unwrap();
        if step == 6 {
            assert_eq!(a.digits(), b.digits());
            assert_eq!(b.confirm(net.now), Ok(None));
            reply = Some(a.confirm(net.now).unwrap());
        }
        if let Some(reply) = reply {
            put(&mut net, client, step + 1, &reply);
        }
    }
    let evidence = get(&mut net, &client_a, 11);
    approve(
        &mut roster,
        &cast.endpoint(),
        &evidence,
        &mut fresh(9),
        &ID_KEY,
        &CONTENT_KEY,
        &cast.keys[0],
    )
    .unwrap();
    let package = roster.retry().unwrap().unwrap().clone();
    let after_add = roster
        .verified()
        .unwrap()
        .advance(&package.successor)
        .unwrap();
    let add_commit = client::roster_commit(&package.successor, &package.wraps).unwrap();
    assert_eq!(
        client_a.mutate(&mut net, Operation::RosterCommit, &add_commit),
        Ok(Outcome::Committed(after_add.checkpoint().head))
    );
    assert!(
        client_b
            .call(&mut net, Operation::RosterRead, &client::roster_read(None))
            .is_ok()
    );

    // Build and commit authority transfer A -> active B.
    let genesis_view = codec().decode(Form::Genesis, &cast.genesis).unwrap();
    let a_row = codec()
        .decode(Form::Device, genesis_view.field(2).unwrap().encoded())
        .unwrap();
    let a_wrap_pub = a_row.field(4).unwrap().bytes().unwrap().to_vec();
    let b_row = codec().decode(Form::Device, &cast.b).unwrap();
    let b_wrap_pub = b_row.field(4).unwrap().bytes().unwrap().to_vec();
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
        out.array(2)?;
        out.raw(&a_member)?;
        out.raw(&b_authority)?;
        out.null()
    });
    let core_hash = sha256(&core);
    let sample = codec().decode(Form::Wrap, &package.wraps[0]).unwrap();
    let sample_enc = sample.field(1).unwrap().bytes().unwrap();
    let sample_sealed = sample.field(2).unwrap().bytes().unwrap();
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
    let wrap_a = make_wrap(&A, 2, &a_wrap_pub);
    let wrap_b = make_wrap(&B, 1, &b_wrap_pub);
    let body = cbor(|out| {
        out.array(4)?;
        out.uint(Form::SignedBody as u64)?;
        out.raw(&core)?;
        out.array(2)?;
        out.array(3)?;
        out.bytes(&A)?;
        out.uint(at.version + 1)?;
        out.bytes(&sha256(&wrap_a))?;
        out.array(3)?;
        out.bytes(&B)?;
        out.uint(at.version + 1)?;
        out.bytes(&sha256(&wrap_b))?;
        out.null()
    });
    let sig = Key::new(1).sign_prehash(&sha256(&body));
    let mut signed_buf = [0; 4096];
    let signed = signed_successor(&body, &sig, &mut signed_buf)
        .unwrap()
        .to_vec();
    let after_transfer = after_add.advance(&signed).unwrap();
    let transfer_commit = client::roster_commit(&signed, &[wrap_a, wrap_b]).unwrap();
    assert_eq!(
        client_a.mutate(&mut net, Operation::RosterCommit, &transfer_commit),
        Ok(Outcome::Committed(after_transfer.checkpoint().head))
    );

    // B is now authority and A is an ordinary member.
    assert_eq!(
        client_b.call(&mut net, Operation::PairingPending, &[0x80]),
        Ok(vec![0xf6])
    );
    assert_eq!(
        client_a.call(&mut net, Operation::PairingPending, &[0x80]),
        Err(client::Error::Refused)
    );
}
