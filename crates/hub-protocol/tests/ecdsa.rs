#![cfg(all(feature = "client-crypto", feature = "host-verify"))]

#[allow(dead_code)]
mod support;

use std::cell::{Cell, RefCell};

use newt_hub_protocol::{
    crypto::{Error, NetworkEntropy, TryCryptoRng, TryRng, hmac_sha256, sha256},
    ecdsa::{Blinding, Nonces, P256Port, SignError, Unavailable, sign, verify},
    verify::{HostPort, p256_prehash},
};
use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use support::hub::{Counter, fresh};

const ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const HALF_ORDER: &str = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8";

fn array<const N: usize>(text: &str) -> [u8; N] {
    let bytes: Vec<u8> = text
        .as_bytes()
        .chunks_exact(2)
        .map(|byte| u8::from_str_radix(std::str::from_utf8(byte).unwrap(), 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

fn public(secret: &[u8; 32]) -> [u8; 65] {
    let key = SigningKey::from_slice(secret).unwrap();
    key.verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

/// `value` plus `by`, as 256-bit big-endian.
fn plus(mut value: [u8; 32], by: i8) -> [u8; 32] {
    let mut carry = i16::from(by);
    for byte in value.iter_mut().rev() {
        carry += i16::from(*byte);
        *byte = carry.rem_euclid(256) as u8;
        carry = carry.div_euclid(256);
    }
    value
}

thread_local! {
    static DRAWN: RefCell<Vec<[u8; 32]>> = const { RefCell::new(Vec::new()) };
    static RETURNS: Cell<Result<[u8; 64], Unavailable>> = const { Cell::new(Err(Unavailable)) };
    static CALLS: Cell<usize> = const { Cell::new(0) };
    static BLINDS: Cell<usize> = const { Cell::new(1) };
    /// Whether a blinding that failed ends the signature, as a port should.
    static STOPS: Cell<bool> = const { Cell::new(false) };
    /// The calls made when the last scrub ran.
    static SIGNED: Cell<usize> = const { Cell::new(0) };
    static SCRUBS: Cell<usize> = const { Cell::new(0) };
}

/// A port that draws three candidates and returns what the test asked for.
struct Scripted;

impl P256Port for Scripted {
    fn point(_: &[u8; 65]) -> Result<bool, Unavailable> {
        CALLS.set(CALLS.get() + 1);
        Err(Unavailable)
    }

    fn verify(_: &[u8; 65], _: &[u8; 32], _: &[u8; 64]) -> Result<bool, Unavailable> {
        CALLS.set(CALLS.get() + 1);
        RETURNS.get().map(|_| true)
    }

    fn sign(
        _: &[u8; 32],
        _: &[u8; 32],
        nonces: &mut Nonces,
        blinding: &mut Blinding,
        signature: &mut [u8; 64],
    ) -> Result<(), Unavailable> {
        CALLS.set(CALLS.get() + 1);
        DRAWN.with_borrow_mut(|drawn| {
            drawn.resize(3, [0; 32]);
            drawn
                .iter_mut()
                .for_each(|candidate| nonces.draw(candidate));
        });
        let failed = (0..BLINDS.get()).any(|_| blinding.fill(&mut [0; 32]).is_err());
        if failed && STOPS.get() {
            return Err(Unavailable);
        }
        *signature = RETURNS.get()?;
        Ok(())
    }

    fn scrub() {
        SCRUBS.set(SCRUBS.get() + 1);
        SIGNED.set(CALLS.get());
    }
}

const SECRET: &str = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";

#[test]
fn rfc6979_p256_sha256_known_answers() {
    // RFC 6979 A.2.5. The second signature is already low-s.
    for (message, nonce, r, s) in [
        (
            "sample",
            "a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60",
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
            "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
        ),
        (
            "test",
            "d16b6ae827f17175e040871a1c7ec3500192c4c92677336ec2537acaee0008e0",
            "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
            "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
        ),
    ] {
        let (secret, digest) = (array(SECRET), sha256(message.as_bytes()));
        let published = Signature::from_scalars(array::<32>(r), array::<32>(s)).unwrap();
        let expected: [u8; 64] = published.normalize_s().to_bytes().into();
        assert_eq!(
            sign::<HostPort>(&secret, &digest, &mut fresh(1)),
            Ok(expected)
        );
        RETURNS.set(Ok(expected));
        assert_eq!(
            sign::<Scripted>(&secret, &digest, &mut fresh(1)),
            Ok(expected)
        );
        DRAWN.with_borrow(|drawn| assert_eq!(drawn[0], array(nonce)));
    }
}

#[test]
fn rejected_candidates_continue_the_rfc6979_chain() {
    let (secret, digest): ([u8; 32], _) = (array(SECRET), sha256(b"sample"));
    let (mut key, mut value) = ([0; 32], [1; 32]);
    for separator in [0, 1] {
        key = hmac_sha256(&key, &[&value[..], &[separator], &secret, &digest].concat());
        value = hmac_sha256(&key, &value);
    }
    let expected: Vec<[u8; 32]> = (0..3)
        .map(|_| {
            value = hmac_sha256(&key, &value);
            let candidate = value;
            key = hmac_sha256(&key, &[&value[..], &[0]].concat());
            value = hmac_sha256(&key, &value);
            candidate
        })
        .collect();
    let _ = sign::<Scripted>(&secret, &digest, &mut fresh(1));
    DRAWN.with_borrow(|drawn| assert_eq!(*drawn, expected));
}

#[test]
fn host_port_matches_the_p256_crate_signer() {
    let order = array(ORDER);
    let edges = [[0; 32], order, plus(order, -1), plus(order, 1), [0xff; 32]];
    let secrets = [plus([0; 32], 1), plus(order, -1), array(SECRET)];
    let random = (0_u32..200).map(|at| sha256(&at.to_be_bytes()));
    let cases = secrets
        .iter()
        .flat_map(|&secret| edges.map(|digest| (secret, digest)))
        .chain(random.map(|secret| (secret, sha256(&secret))));
    let mut normalized = 0;
    for (secret, digest) in cases {
        let key = SigningKey::from_slice(&secret).unwrap();
        let raw: Signature = key.sign_prehash(&digest).unwrap();
        let signature = sign::<HostPort>(&secret, &digest, &mut fresh(1)).unwrap();
        assert_eq!(signature, <[u8; 64]>::from(raw.normalize_s().to_bytes()));
        assert_eq!(
            verify::<HostPort>(&public(&secret), &digest, &signature),
            Ok(true)
        );
        normalized += usize::from(raw.normalize_s() != raw);
    }
    assert!(normalized > 50, "both halves of s are exercised");
}

#[test]
fn keys_outside_the_group_never_reach_the_port() {
    let order = array(ORDER);
    CALLS.set(0);
    for secret in [[0; 32], order, plus(order, 1), [0xff; 32]] {
        assert_eq!(
            sign::<Scripted>(&secret, &[7; 32], &mut fresh(1)),
            Err(SignError::Key)
        );
    }
    assert_eq!(CALLS.get(), 0);
}

#[test]
fn a_port_signature_is_brought_into_the_profile_or_refused() {
    let (order, half): ([u8; 32], [u8; 32]) = (array(ORDER), array(HALF_ORDER));
    let one = plus([0; 32], 1);
    let signed = |r: [u8; 32], s: [u8; 32]| {
        RETURNS.set(Ok([r, s].concat().try_into().unwrap()));
        sign::<Scripted>(&one, &[7; 32], &mut fresh(1))
    };
    for (s, low) in [
        (one, one),
        (half, half),
        (plus(half, 1), half),
        (plus(order, -1), one),
    ] {
        assert_eq!(signed(one, s).unwrap()[32..], low);
    }
    let zero = [0; 32];
    for (r, s) in [
        (zero, one),
        (order, one),
        (one, zero),
        (one, order),
        (one, [0xff; 32]),
    ] {
        assert_eq!(signed(r, s), Err(SignError::Unavailable));
    }
    RETURNS.set(Err(Unavailable));
    assert_eq!(
        sign::<Scripted>(&one, &[7; 32], &mut fresh(1)),
        Err(SignError::Unavailable)
    );
}

#[test]
fn every_way_out_of_sign_ends_with_one_scrub() {
    let one = plus([0; 32], 1);
    let good = sign::<HostPort>(&one, &[7; 32], &mut fresh(1)).unwrap();
    for (secret, returns) in [
        ([0; 32], Ok(good)),
        (one, Ok(good)),
        (one, Ok([0; 64])),
        (one, Err(Unavailable)),
    ] {
        SCRUBS.set(0);
        CALLS.set(0);
        RETURNS.set(returns);
        let _ = sign::<Scripted>(&secret, &[7; 32], &mut fresh(1));
        assert_eq!(SCRUBS.get(), 1);
        assert_eq!(SIGNED.get(), CALLS.get(), "scrubbed before the port ran");
    }
}

/// Fails every draw from the `0`th on.
struct Ends(usize);

impl TryRng for Ends {
    type Error = std::io::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("wrappers use byte draws")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("wrappers use byte draws")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.fill(1);
        self.0 = self
            .0
            .checked_sub(1)
            .ok_or(std::io::Error::other("the radio stopped"))?;
        Ok(())
    }
}

impl TryCryptoRng for Ends {}

#[test]
fn a_signature_without_live_entropy_fails_closed() {
    let (one, digest) = (plus([0; 32], 1), [7; 32]);
    let good = sign::<HostPort>(&one, &digest, &mut fresh(1)).unwrap();
    RETURNS.set(Ok(good));
    let mut suspended = fresh(1);
    suspended.suspend_for_entropy_failure();
    let refused = Err(SignError::Entropy);
    assert_eq!(sign::<HostPort>(&one, &digest, &mut suspended), refused);
    // Drawn before the port runs, so a dead source never reaches the key, and
    // the source stays closed.
    CALLS.set(0);
    let mut dead = NetworkEntropy::from_ready_source(Ends(0));
    assert_eq!(sign::<Scripted>(&one, &digest, &mut dead), refused);
    assert_eq!(CALLS.get(), 0);
    assert_eq!(dead.key().map(drop), Err(Error::Entropy));
    // One draw serves the whole signature: more than it holds is refused,
    // whether the port stops there or ignores it.
    for stops in [true, false] {
        STOPS.set(stops);
        for (blinds, signed) in [(1, Ok(good)), (8, Ok(good)), (9, refused)] {
            BLINDS.set(blinds);
            let mut live = NetworkEntropy::from_ready_source(Ends(1));
            assert_eq!(sign::<Scripted>(&one, &digest, &mut live), signed);
        }
    }
    // A port that did not blind.
    BLINDS.set(0);
    assert_eq!(sign::<Scripted>(&one, &digest, &mut fresh(1)), refused);
    // One that could not run says so, whether or not it got to its blinding.
    RETURNS.set(Err(Unavailable));
    for blinds in [0, 1] {
        BLINDS.set(blinds);
        let signed = sign::<Scripted>(&one, &digest, &mut fresh(1));
        assert_eq!(signed, Err(SignError::Unavailable));
    }
}

#[test]
fn the_blinding_never_shows_in_the_signature() {
    let mut entropy: NetworkEntropy<Counter> = fresh(9);
    let first = sign::<HostPort>(&array(SECRET), &[7; 32], &mut entropy);
    let second = sign::<HostPort>(&array(SECRET), &[7; 32], &mut entropy);
    assert_eq!(first, second);
}

#[test]
fn verify_refuses_outside_the_profile_before_the_port() {
    let secret = array(SECRET);
    let (key, digest) = (public(&secret), sha256(b"sample"));
    let signature = sign::<HostPort>(&secret, &digest, &mut fresh(1)).unwrap();
    let (r, s) = signature.split_at(32);
    let high = Signature::from_slice(&signature).unwrap();
    let high = Signature::from_scalars(high.r().to_bytes(), (-*high.s()).to_bytes()).unwrap();
    let order: [u8; 32] = array(ORDER);
    CALLS.set(0);
    RETURNS.set(Ok([0; 64]));
    for outside in [
        high.to_bytes().to_vec(),
        [&[0; 32], s].concat(),
        [&order, s].concat(),
        [r, &[0; 32]].concat(),
        [r, &order].concat(),
    ] {
        let outside = outside.try_into().unwrap();
        assert_eq!(verify::<HostPort>(&key, &digest, &outside), Ok(false));
        assert_eq!(verify::<Scripted>(&key, &digest, &outside), Ok(false));
        assert!(!p256_prehash(&key, &digest, &outside));
    }
    assert_eq!(CALLS.get(), 0);
    let other = public(&plus(secret, 1));
    for (key, digest) in [(key, sha256(b"test")), (other, digest)] {
        assert_eq!(verify::<HostPort>(&key, &digest, &signature), Ok(false));
    }
}

#[test]
fn point_accepts_only_uncompressed_points_on_the_curve() {
    let key = public(&array(SECRET));
    assert_eq!(HostPort::point(&key), Ok(true));
    let with = |at: usize, value: u8| {
        let mut key = key;
        key[at] = value;
        key
    };
    let mut over = [0xff; 65];
    over[0] = 4;
    for bad in [
        [0; 65],
        with(0, 2),
        with(0, 6),
        with(0, 0),
        with(64, key[64] ^ 1),
        over,
    ] {
        assert_eq!(HostPort::point(&bad), Ok(false));
    }
}

#[test]
fn a_port_that_could_not_run_is_unavailable_and_never_valid() {
    let secret = array(SECRET);
    let (key, digest) = (public(&secret), [7; 32]);
    let signature = sign::<HostPort>(&secret, &digest, &mut fresh(1)).unwrap();
    RETURNS.set(Err(Unavailable));
    assert_eq!(
        verify::<Scripted>(&key, &digest, &signature),
        Err(Unavailable)
    );
}
