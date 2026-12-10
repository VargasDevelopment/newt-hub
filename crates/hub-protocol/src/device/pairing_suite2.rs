//! Agile Suite 2 pairing helpers: `PairStart` suite negotiation, joiner
//! bootstrap `min_suite` verification, and Suite 2 (`X-Wing` + `AES-256-GCM`)
//! wrap opening with explicit recipient public-key hash binding.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    crypto::{open_wrap_v2, sha256, wrap_pk_hash_v2, xwing},
    record::Hash,
    roster::{Checkpoint, VerifiedRoster},
    wire::{
        Codec, Form, MAX_SUCCESSORS, Name, Suite, SupportedSuites, XWING_CT_LEN, pair_start_suites,
    },
};

use super::{
    Error, codec,
    credentials::{CollectionKeys, DeviceCredentials},
    pairing::{Endpoint, EnrollmentWrap, EpochKeys, Peer, Role},
};

/// Verified agile `PairStart` parameters returned to the joiner before SAS
/// confirmation. `checkpoint` remains provisional until physically compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinStart {
    pub checkpoint: Checkpoint,
    pub selected_suite: Suite,
    pub peer_supported: SupportedSuites,
}

/// Write an agile 17-element `PairStart` committing to both peers'
/// `supported_suites` and `selected_suite = max(common_suites)`.
///
/// The complete encoded `PairStart` is hashed into SAS and signed in
/// `EnrollmentAttestation`, preventing MITM downgrade of suite negotiation.
pub fn write_start_agile<'o>(
    codec: &Codec<'_>,
    a: Peer<'_>,
    b: Peer<'_>,
    endpoint: &Endpoint<'_>,
    at: &Checkpoint,
    supported: (SupportedSuites, SupportedSuites),
    output: &'o mut [u8],
) -> Result<&'o [u8], Error> {
    let (supported_a, supported_b) = supported;
    let selected = supported_a.max_common(supported_b).ok_or(Error::Mismatch)?;
    Ok(crate::wire::encode(
        codec,
        Form::PairStart,
        output,
        |out| {
            out.array(17)?;
            out.uint(Form::PairStart as u64)?;
            out.uint(1)?;
            out.uint(selected.as_u64())?;
            out.bytes(a.challenge)?;
            out.bytes(b.challenge)?;
            out.uint(Role::Inviter as u64)?;
            out.uint(Role::Joiner as u64)?;
            out.text(endpoint.origin)?;
            out.raw(endpoint.trust)?;
            out.bytes(&at.collection)?;
            out.bytes(&at.head)?;
            out.uint(at.version)?;
            out.uint(at.epoch)?;
            out.raw(a.descriptor)?;
            out.raw(b.descriptor)?;
            supported_a.encode(out)?;
            supported_b.encode(out)
        },
    )?)
}

/// Verify an agile 17-element `PairStart` on the joiner, refusing any stripped
/// legacy downgrade, any tampering with `my_supported`, or any `selected_suite`
/// other than `max(common_suites)`.
pub fn join_start_agile(
    codec: &Codec<'_>,
    start: &[u8],
    a: Peer<'_>,
    b: Peer<'_>,
    endpoint: &Endpoint<'_>,
    my_supported: SupportedSuites,
) -> Result<JoinStart, Error> {
    let start = codec.decode(Form::PairStart, start)?;
    let (selected_suite, agile) = pair_start_suites(start)?;
    let Some((peer_supported, echoed_b)) = agile else {
        return Err(Error::Mismatch);
    };
    if echoed_b != my_supported || peer_supported.max_common(my_supported) != Some(selected_suite) {
        return Err(Error::Mismatch);
    }
    if start.field(2)?.bytes()? != a.challenge
        || start.field(3)?.bytes()? != b.challenge
        || start.named(Name::Origin)?.text()? != endpoint.origin
        || start.named(Name::Trust)?.encoded() != endpoint.trust
        || start.named(Name::PeerA)?.encoded() != a.descriptor
        || start.named(Name::PeerB)?.encoded() != b.descriptor
    {
        return Err(Error::Mismatch);
    }
    let version = start.field(10)?.uint()?;
    if version >= MAX_SUCCESSORS {
        return Err(Error::Bounds);
    }
    let fixed = |field| {
        let field: crate::wire::Value<'_> = start.field(field)?;
        field.bytes()?.try_into().map_err(|_| Error::Bounds)
    };
    Ok(JoinStart {
        checkpoint: Checkpoint {
            collection: fixed(8)?,
            head: fixed(9)?,
            version,
            epoch: start.field(11)?.uint()?,
        },
        selected_suite,
        peer_supported,
    })
}

/// Joiner bootstrap check for Suite 1 or Suite 2: verifies that the fetched
/// roster enforces `min_suite >= selected_suite` (blocking joiner bootstrap
/// downgrade attacks), lists the compared peer at `at_pin`, and matches the
/// exact kind 1 add core computed from `at_pin_cbor`.
pub fn enrollment_matches_agile(
    at_pin: &VerifiedRoster,
    at_pin_cbor: &[u8],
    enrolled: &VerifiedRoster,
    peers: (&[u8], &[u8]),
    selected_suite: Suite,
    approved: Option<&Hash>,
    scratch: &mut [u8],
) -> Result<bool, crate::roster::Error> {
    let (peer, joiner) = peers;
    if at_pin.suite() != selected_suite
        || enrolled.suite() != selected_suite
        || at_pin.min_suite() < selected_suite
        || enrolled.min_suite() < selected_suite
    {
        return Ok(false);
    }
    if !at_pin.lists(peer)? {
        return Ok(false);
    }
    let expected = sha256(at_pin.add_core_with_parent(at_pin_cbor, joiner, scratch)?);
    Ok(approved.is_none_or(|core| core == &expected) && enrolled.core_hash() == Some(expected))
}

impl EnrollmentWrap<'_> {
    /// Suite encoded in this verified wrap's header.
    pub fn suite(&self) -> Result<Suite, Error> {
        let header = self.0.field(0)?.view(Form::WrapHeader);
        Ok(Suite::from_u64(header.field(4)?.uint()?)?)
    }

    /// Open a verified Suite 1 or Suite 2 wrap using `secret` (32-byte X25519
    /// scalar for Suite 1 or 32-byte X-Wing seed for Suite 2) and caller-lent
    /// `scratch` (`>= 17,951 B` raw for embedded `sdk-crypto` Suite 2).
    ///
    /// For Suite 2, verifies that `WrapHeader`'s recipient key digest equals
    /// `SHA-256("newt-hub-wrap-pk-v2" || xwing_pk(secret))` before opening,
    /// binding the full 1,216-byte recipient public key against key-substitution
    /// attacks.
    pub fn open_with_scratch(
        self,
        secret: &[u8; 32],
        scratch: &mut [u8],
    ) -> Result<CollectionKeys, Error> {
        match self.suite()? {
            Suite::V1 => self.open(secret),
            Suite::V2 => self.open_v2(secret, scratch),
        }
    }

    pub(super) fn open_v1(self, secret: &[u8; 32]) -> Result<CollectionKeys, Error> {
        let header_view = self.0.field(0)?.view(Form::WrapHeader);
        if header_view.field(4)?.uint()? != 1 {
            return Err(Error::Mismatch);
        }
        let header = header_view.encoded();
        let mut info = [0; 160];
        let info = info.get_mut(..header.len()).ok_or(Error::Bounds)?;
        info.copy_from_slice(header);
        // Wrap info is the verified header under its own canonical tag.
        info[1] = Form::WrapInfo as u8;
        let sealed = self.0.named(Name::Sealed)?.bytes()?;
        let (ciphertext, tag) = sealed.split_at(70);
        let mut payload = Zeroizing::new([0; 70]);
        payload.copy_from_slice(ciphertext);
        let peer = self
            .0
            .field(1)?
            .bytes()?
            .try_into()
            .map_err(|_| Error::Bounds)?;
        let tag = tag.try_into().map_err(|_| Error::Bounds)?;
        crate::crypto::open_wrap(secret, peer, info, header, tag, &mut payload[..])?;
        decode_wrap_payload(&payload[..])
    }

    fn open_v2(self, seed: &[u8; 32], scratch: &mut [u8]) -> Result<CollectionKeys, Error> {
        let header_view = self.0.field(0)?.view(Form::WrapHeader);
        let header = header_view.encoded();
        let header_pk_hash: &[u8; 32] = header_view
            .field(7)?
            .bytes()?
            .try_into()
            .map_err(|_| Error::Bounds)?;
        // Scope `derived_pk` (1,216 B) so it is popped off the stack before
        // `open_wrap_v2` runs ML-KEM-768 decapsulation.
        let actual_pk_hash = {
            let derived_pk = xwing::public_key(seed, scratch)?;
            wrap_pk_hash_v2(&derived_pk)
        };
        if !bool::from(actual_pk_hash.ct_eq(header_pk_hash)) {
            return Err(Error::Mismatch);
        }

        let mut info = [0; 160];
        let info = info.get_mut(..header.len()).ok_or(Error::Bounds)?;
        info.copy_from_slice(header);
        // Wrap info is the verified header under its own canonical tag.
        info[1] = Form::WrapInfo as u8;
        let sealed = self.0.named(Name::Sealed)?.bytes()?;
        let (ciphertext, tag) = sealed.split_at(70);
        let mut payload = Zeroizing::new([0; 70]);
        payload.copy_from_slice(ciphertext);
        let enc: &[u8; XWING_CT_LEN] = self
            .0
            .field(1)?
            .bytes()?
            .try_into()
            .map_err(|_| Error::Bounds)?;
        let tag = tag.try_into().map_err(|_| Error::Bounds)?;
        open_wrap_v2(seed, enc, info, header, tag, &mut payload[..], scratch)?;
        decode_wrap_payload(&payload[..])
    }
}

fn decode_wrap_payload(bytes: &[u8]) -> Result<CollectionKeys, Error> {
    let plain = codec().decode(Form::WrapPayload, bytes)?;
    let key = |field| {
        let bytes = plain
            .field(field)?
            .bytes()?
            .try_into()
            .map_err(|_| Error::Bounds)?;
        Ok::<_, Error>(Zeroizing::new(bytes))
    };
    Ok(CollectionKeys {
        id: key(0)?,
        content: key(1)?,
    })
}

impl EpochKeys {
    /// Suite-aware replacement-key verification supporting both Suite 1 and
    /// Suite 2 wraps over caller-lent `scratch`.
    pub fn verify_with_scratch(
        roster: &VerifiedRoster,
        credentials: &DeviceCredentials,
        wrap: &[u8],
        scratch: &mut [u8],
    ) -> Result<Self, Error> {
        let previous = credentials.checkpoint;
        let checkpoint = roster.checkpoint();
        if checkpoint.collection != previous.collection
            || previous.epoch.checked_add(1) != Some(checkpoint.epoch)
            || checkpoint.version <= previous.version
        {
            return Err(Error::Mismatch);
        }
        let keys = EnrollmentWrap::verify(roster, roster, &credentials.device, wrap)?
            .open_with_scratch(&credentials.secrets.wrap, scratch)?;
        if !Self::replaces(credentials, &keys) {
            return Err(Error::Mismatch);
        }
        Ok(Self {
            previous,
            checkpoint,
            device: credentials.device,
            keys,
        })
    }
}
