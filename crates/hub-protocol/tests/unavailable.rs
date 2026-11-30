//! A platform operation that cannot run, such as without memory, says nothing
//! about the bytes. Every path must report it as exactly that, at every point
//! check and every verification, and change nothing.
#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

#[allow(dead_code)]
mod support;

use std::{cell::Cell, fmt::Debug};

use newt_hub_protocol::{
    client::{self, Read},
    crypto::sha256,
    ecdsa::{self, Blinding, Nonces, P256Port, Unavailable},
    roster::{Error, P256, SignedSuccessor, VerifiedRoster},
    verify::HostPort,
    wire::{Codec, Fault, Form, Name, V1Bounds},
};
use support::hub::*;

thread_local! {
    static ASKED: Cell<usize> = const { Cell::new(0) };
    static FAILS: Cell<Option<usize>> = const { Cell::new(None) };
}

/// The host's port, whose `FAILS`th operation cannot run.
struct Failing;

fn ask() -> Result<(), Unavailable> {
    let at = ASKED.replace(ASKED.get() + 1);
    if FAILS.get() == Some(at) {
        return Err(Unavailable);
    }
    Ok(())
}

impl P256Port for Failing {
    fn point(encoded: &[u8; 65]) -> Result<bool, Unavailable> {
        ask()?;
        HostPort::point(encoded)
    }

    fn verify(
        public: &[u8; 65],
        digest: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<bool, Unavailable> {
        ask()?;
        HostPort::verify(public, digest, signature)
    }

    fn sign(
        secret: &[u8; 32],
        digest: &[u8; 32],
        nonces: &mut Nonces,
        blinding: &mut Blinding<'_>,
        signature: &mut [u8; 64],
    ) -> Result<(), Unavailable> {
        ask()?;
        HostPort::sign(secret, digest, nonces, blinding, signature)
    }

    fn scrub() {}
}

const PORT: P256 = P256::of::<Failing>();

/// Run `work` with each of its `expected` operations failing in turn.
fn each<T, E: Debug + PartialEq>(
    label: &str,
    expected: usize,
    unavailable: E,
    mut work: impl FnMut() -> Result<T, E>,
) {
    let mut run = |fails| {
        FAILS.set(fails);
        ASKED.set(0);
        let error = work().err();
        FAILS.set(None);
        error
    };
    assert_eq!(run(None), None, "{label}");
    assert_eq!(ASKED.get(), expected, "{label}");
    for at in 0..expected {
        assert_eq!(
            run(Some(at)).as_ref(),
            Some(&unavailable),
            "{label} at {at}"
        );
    }
}

fn signed_body(signed: &[u8]) -> Vec<u8> {
    let signed = codec().decode(Form::SignedSuccessor, signed).unwrap();
    signed.field(0).unwrap().encoded().to_vec()
}

/// The main chain's links, with the point checks each costs.
const LINKS: [(&str, usize); 4] = [
    ("first-add", 4),
    ("transfer", 4),
    ("provision", 6),
    ("replace", 6),
];

#[test]
fn every_codec_check_is_unavailable() {
    let codec = Codec::new(&V1Bounds, |key| Failing::point(key));
    for (form, points) in [
        (Form::Device, 2),
        (Form::Recovery, 2),
        (Form::Genesis, 2),
        (Form::PairingHello, 2),
        (Form::PairStart, 4),
    ] {
        let name = format!("{form:?}");
        let bytes = vector(&name, 0);
        each(&name, points, Fault::Unavailable, || {
            codec.validate(form, &bytes).map(drop)
        });
        each(&name, points, Fault::Unavailable, || {
            codec.decode(form, &bytes).map(drop)
        });
    }
    let trust = pin(ORIGIN);
    each("trust", 0, Fault::Unavailable, || {
        codec.trust_names(ORIGIN, &trust)
    });
}

#[test]
fn every_roster_check_is_unavailable_and_changes_nothing() {
    const GONE: Error = Error::Unavailable;
    let genesis = fixture("genesis");
    let collection = sha256(&genesis);
    let mut slot = None;
    each("genesis", 2, GONE, || {
        let built = VerifiedRoster::genesis_into(&mut slot, PORT, &collection, &genesis);
        assert_eq!(slot.is_some(), built.is_ok());
        built
    });

    let mut state = VerifiedRoster::genesis(PORT, &collection, &genesis).unwrap();
    for (name, points) in LINKS {
        let link = fixture(name);
        let next = state.advance(&link).unwrap();
        let body = signed_body(&link);
        let unchanged = |after: &VerifiedRoster| {
            FAILS.set(None);
            assert_eq!(after.checkpoint(), state.checkpoint(), "{name}");
            assert_eq!(after.core_hash(), state.core_hash(), "{name}");
            let again = after.advance(&link).unwrap();
            assert_eq!(again.checkpoint(), next.checkpoint(), "{name}");
            assert_eq!(again.core_hash(), next.core_hash(), "{name}");
        };
        each(name, points + 1, GONE, || {
            let mut after = state.clone();
            after
                .advance_in_place(&link)
                .inspect_err(|_| unchanged(&after))
        });
        each(name, points + 1, GONE, || state.advance(&link));
        each(name, points, Fault::Unavailable, || {
            SignedSuccessor::decode(PORT, &link).map(drop)
        });
        // The points were checked once, when the successor was decoded.
        let signed = SignedSuccessor::decode(PORT, &link).unwrap();
        each(name, 1, GONE, || {
            let mut after = state.clone();
            after
                .advance_signed(&signed)
                .inspect_err(|_| unchanged(&after))
        });
        let mut slot = None;
        each(name, points, GONE, || {
            let at = next.checkpoint();
            let built = VerifiedRoster::from_body_into(&mut slot, PORT, &at, &body);
            assert_eq!(slot.is_some(), built.is_ok());
            built
        });
        state = next;
    }
}

#[test]
fn every_check_of_an_addition_is_unavailable() {
    const GONE: Error = Error::Unavailable;
    let genesis = fixture("genesis");
    let state = VerifiedRoster::genesis(PORT, &sha256(&genesis), &genesis).unwrap();
    let body = signed_body(&fixture("first-add"));
    let body = codec().decode(Form::SignedBody, &body).unwrap();
    let core = codec()
        .decode(Form::Core, body.field(0).unwrap().encoded())
        .unwrap();
    let devices: Vec<_> = core
        .named(Name::Devices)
        .unwrap()
        .items()
        .unwrap()
        .map(|row| row.unwrap().encoded())
        .collect();
    let joiner = *devices
        .iter()
        .find(|row| !state.lists(row).unwrap())
        .unwrap();
    let mut out = [0; 2048];
    each("lists", 2, GONE, || state.lists(joiner));
    each("lists keys", 2, GONE, || state.lists_keys(joiner));
    // The joiner, then the core this device encoded.
    each("core", 2 + 4, GONE, || {
        state.add_core(joiner, &mut out).map(drop)
    });
    let mut wrap = [0; 512];
    each("add", 2 + 4 + 2 + 4, GONE, || {
        state
            .add_device(
                joiner,
                &mut fresh(1),
                &[1; 32],
                &[2; 32],
                &mut out,
                &mut wrap,
            )
            .map(drop)
    });
}

#[test]
fn every_client_check_is_unavailable() {
    const GONE: client::Error = client::Error::Unavailable;
    let genesis = fixture("genesis");
    let collection = sha256(&genesis);
    let links = LINKS.map(|(name, _)| fixture(name));
    let points: usize = LINKS.iter().map(|(_, points)| points).sum();
    let chain = [&[0x82][..], &genesis, &[0x84], &links.concat()].concat();
    each("chain", 2 + points, GONE, || {
        client::chain(PORT, &chain)?.try_for_each(|signed| signed.map(drop))
    });
    // A whole chain costs its points once, and one signature for each link.
    let start = VerifiedRoster::genesis(PORT, &collection, &genesis).unwrap();
    each(
        "chain and advance",
        2 + points + LINKS.len(),
        Error::Unavailable,
        || {
            let mut state = start.clone();
            for signed in client::chain(PORT, &chain).map_err(|_| Error::Unavailable)? {
                let signed = signed.map_err(|_| Error::Unavailable)?;
                state.advance_signed(&signed)?;
            }
            Ok(())
        },
    );

    let (name, points) = LINKS[3];
    let book = [5; 16];
    let proof = [&[0x82][..], &fixture(name), &[0x50], &book].concat();
    each("drop proof", points, GONE, || {
        client::drop_proof(PORT, &proof).map(drop)
    });
    each("read", points, GONE, || {
        Read::decode(PORT, &proof, &collection, &book).map(drop)
    });
}

#[test]
fn a_signature_check_is_unavailable_and_never_valid() {
    let mut secret = [0; 32];
    secret[31] = 4;
    let digest = [7; 32];
    let signature = ecdsa::sign::<HostPort>(&secret, &digest, &mut fresh(1)).unwrap();
    let genesis = fixture("genesis");
    let genesis = codec().decode(Form::Genesis, &genesis).unwrap();
    let device = genesis.named(Name::Initial).unwrap().encoded();
    let device = codec().decode(Form::Device, device).unwrap();
    let key = device.named(Name::Signing).unwrap().bytes().unwrap();
    each("verify", 1, Unavailable, || {
        ecdsa::verify::<Failing>(key.try_into().unwrap(), &digest, &signature)
    });
    each("sign", 1, ecdsa::SignError::Unavailable, || {
        ecdsa::sign::<Failing>(&secret, &digest, &mut fresh(1))
    });
    let service = client::Service {
        origin: ORIGIN,
        grant: &[9; 16],
        collection: &[8; 32],
    };
    let challenge = [&[0x81, 0x58, 0x20][..], &[7; 32]].concat();
    each("body", 1, client::Error::Unavailable, || {
        let mut buffer = [0; client::Body::OVERHEAD + 18];
        let read = client::Request::RecordRead { book: &[5; 16] };
        let challenge = client::Challenge::decode(&challenge)?;
        let sign = |digest: &_| ecdsa::sign::<Failing>(&secret, digest, &mut fresh(1));
        client::Body::new(&read, &mut buffer)?
            .sign(&service, challenge, sign)
            .map(drop)
    });
}
