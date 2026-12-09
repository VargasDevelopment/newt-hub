//! The shared pairing transcript and confirmation code. A caller must lock
//! its start, enforce the commitment order, and send its MAC only after the
//! reader approves all three groups. The Hub never holds the keys here.
use zeroize::Zeroizing;

use crate::{
    Encoder,
    crypto::{PairingSecret, hkdf_sha256, hmac_sha256, sha256, verify_hmac_sha256},
    record::Hash,
    wire::Form,
};

use super::Error;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Role {
    Inviter = 1,
    Joiner = 2,
}

impl Role {
    pub fn opposite(self) -> Self {
        match self {
            Self::Inviter => Self::Joiner,
            Self::Joiner => Self::Inviter,
        }
    }

    fn index(self) -> usize {
        self as usize - 1
    }
}

pub type Digits = [u16; 3];

/// Three consecutive 13-bit values from the first 39 bits, plus 1000 each.
pub fn sas_digits(sas: &[u8; 5]) -> Digits {
    let bits = u64::from_be_bytes([0, 0, 0, sas[0], sas[1], sas[2], sas[3], sas[4]]) >> 1;
    [2, 1, 0].map(|group| 1000 + ((bits >> (13 * group)) & 0x1fff) as u16)
}

fn commitment(start: &[u8], share: &Hash, scratch: &mut [u8]) -> Result<Hash, Error> {
    let mut out = Encoder::new(scratch);
    out.array(3)?;
    out.uint(Form::PairCommitment as u64)?;
    out.raw(start)?;
    out.bytes(share)?;
    Ok(sha256(out.finish()))
}

fn transcript<'a>(
    start: &[u8],
    commitment: &Hash,
    inviter_share: &Hash,
    joiner_share: &Hash,
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    let mut out = Encoder::new(output);
    out.array(4)?;
    out.raw(start)?;
    out.bytes(commitment)?;
    out.bytes(inviter_share)?;
    out.bytes(joiner_share)?;
    Ok(out.finish())
}

pub struct ShareSecret(PairingSecret);

impl ShareSecret {
    pub fn generate(
        entropy: &mut crate::crypto::NetworkEntropy<impl crate::crypto::TryCryptoRng>,
    ) -> Result<Self, Error> {
        Ok(Self(PairingSecret::generate(entropy)?))
    }

    /// Step 4. The joiner sends its commitment and holds its share.
    pub fn commit(self, start: &[u8], scratch: &mut [u8]) -> Result<(CommittedShare, Hash), Error> {
        let public = self.0.public_key();
        let digest = commitment(start, &public, scratch)?;
        Ok((self.freeze(Role::Joiner, start, public, digest), digest))
    }

    /// Step 5. The inviter makes its share available only with a commitment.
    pub fn answer(self, start: &[u8], digest: Hash) -> (CommittedShare, Hash) {
        let public = self.0.public_key();
        (self.freeze(Role::Inviter, start, public, digest), public)
    }

    fn freeze(self, role: Role, start: &[u8], public: Hash, commitment: Hash) -> CommittedShare {
        CommittedShare {
            role,
            start: sha256(start),
            public,
            commitment,
            secret: self.0,
        }
    }
}

pub struct CommittedShare {
    role: Role,
    start: Hash,
    public: Hash,
    commitment: Hash,
    secret: PairingSecret,
}

impl CommittedShare {
    /// Step 6. Check the frozen start and commitment before exposing any
    /// confirmation. The joiner can now send its share.
    pub fn compare<'a>(
        self,
        codec: &crate::wire::Codec<'_>,
        start: &[u8],
        peer_share: &Hash,
        output: &'a mut [u8],
    ) -> Result<(Comparison, &'a [u8], Hash), Error> {
        if sha256(start) != self.start {
            return Err(Error::Mismatch);
        }
        let (a, b) = match self.role {
            Role::Inviter => (&self.public, peer_share),
            Role::Joiner => (peer_share, &self.public),
        };
        if commitment(start, b, output)? != self.commitment {
            return Err(Error::Mismatch);
        }
        let transcript = transcript(start, &self.commitment, a, b, output)?;
        codec.validate(Form::Transcript, transcript)?;
        let comparison = Comparison::new(self.secret, peer_share, transcript)?;
        Ok((comparison, transcript, self.public))
    }
}

pub struct Comparison {
    digits: Digits,
    transcript: Hash,
    keys: Zeroizing<[[u8; 32]; 2]>,
}

impl Comparison {
    pub fn new(secret: PairingSecret, peer_share: &Hash, transcript: &[u8]) -> Result<Self, Error> {
        let shared = secret.agree(peer_share)?;
        let transcript = sha256(transcript);
        let mut scratch = [0; 40];
        let mut out = Encoder::new(&mut scratch);
        out.array(2)?;
        out.uint(Form::SasInfo as u64)?;
        out.bytes(&transcript)?;
        let mut sas = Zeroizing::new([0; 5]);
        hkdf_sha256(None, &*shared, out.finish(), &mut *sas)?;
        let mut keys = Zeroizing::new([[0; 32]; 2]);
        for role in [Role::Inviter, Role::Joiner] {
            let mut out = Encoder::new(&mut scratch);
            out.array(3)?;
            out.uint(Form::ConfirmationInfo as u64)?;
            out.uint(role as u64)?;
            out.bytes(&transcript)?;
            hkdf_sha256(None, &*shared, out.finish(), &mut keys[role.index()])?;
        }
        Ok(Self {
            digits: sas_digits(&sas),
            transcript,
            keys,
        })
    }

    pub fn digits(&self) -> Digits {
        self.digits
    }

    /// Only call after a local Same. Use the original transcript, as already
    /// used to derive the comparison, rather than reading it from the relay.
    pub fn confirm(
        &self,
        role: Role,
        transcript: &[u8],
        scratch: &mut [u8],
    ) -> Result<Hash, Error> {
        let input = self.confirmation_input(role, transcript, scratch)?;
        Ok(hmac_sha256(&self.keys[role.index()], input))
    }

    pub fn matches(
        &self,
        role: Role,
        transcript: &[u8],
        mac: &Hash,
        scratch: &mut [u8],
    ) -> Result<bool, Error> {
        let input = self.confirmation_input(role, transcript, scratch)?;
        Ok(verify_hmac_sha256(&self.keys[role.index()], input, mac))
    }

    fn confirmation_input<'a>(
        &self,
        role: Role,
        transcript: &[u8],
        scratch: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        if sha256(transcript) != self.transcript {
            return Err(Error::Mismatch);
        }
        let mut out = Encoder::new(scratch);
        out.array(4)?;
        out.uint(Form::ConfirmationInput as u64)?;
        out.uint(role as u64)?;
        out.raw(transcript)?;
        out.uint(1)?;
        Ok(out.finish())
    }
}

/// Endpoint and trust already provisioned independently on this Newt.
pub struct Endpoint<'a> {
    pub origin: &'a str,
    pub trust: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct Peer<'a> {
    pub challenge: &'a Hash,
    pub descriptor: &'a [u8],
}

impl<'a> Peer<'a> {
    pub fn read_hello(
        role: Role,
        codec: &crate::wire::Codec<'_>,
        bytes: &'a [u8],
    ) -> Result<Self, Error> {
        let view = codec.decode(Form::PairingHello, bytes)?;
        if view.field(0)?.uint()? != role as u64 {
            return Err(Error::Mismatch);
        }
        let challenge = view
            .field(1)?
            .bytes()?
            .try_into()
            .map_err(|_| Error::Bounds)?;
        Ok(Self {
            challenge,
            descriptor: view.field(2)?.encoded(),
        })
    }

    pub fn write_hello<'o>(
        &self,
        role: Role,
        codec: &crate::wire::Codec<'_>,
        output: &'o mut [u8],
    ) -> Result<&'o [u8], Error> {
        Ok(crate::wire::encode(
            codec,
            Form::PairingHello,
            output,
            |out| {
                out.array(4)?;
                out.uint(Form::PairingHello as u64)?;
                out.uint(role as u64)?;
                out.bytes(self.challenge)?;
                out.raw(self.descriptor)
            },
        )?)
    }
}

pub fn write_start<'o>(
    codec: &crate::wire::Codec<'_>,
    a: Peer<'_>,
    b: Peer<'_>,
    endpoint: &Endpoint<'_>,
    at: &crate::roster::Checkpoint,
    output: &'o mut [u8],
) -> Result<&'o [u8], Error> {
    Ok(crate::wire::encode(
        codec,
        Form::PairStart,
        output,
        |out| {
            out.array(15)?;
            out.uint(Form::PairStart as u64)?;
            out.uint(1)?;
            out.uint(1)?;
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
            out.raw(b.descriptor)
        },
    )?)
}

/// Check the joiner's provisioned endpoint and both frozen hellos. The
/// returned checkpoint is still provisional until compared in person.
pub fn join_start(
    codec: &crate::wire::Codec<'_>,
    start: &[u8],
    a: Peer<'_>,
    b: Peer<'_>,
    endpoint: &Endpoint<'_>,
) -> Result<crate::roster::Checkpoint, Error> {
    use crate::wire::{MAX_SUCCESSORS, Name};
    let start = codec.decode(Form::PairStart, start)?;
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
    Ok(crate::roster::Checkpoint {
        collection: fixed(8)?,
        head: fixed(9)?,
        version,
        epoch: start.field(11)?.uint()?,
    })
}

/// A compared peer must appear at the pin, and its exact joiner must appear
/// in the next signed roster as a kind 1 add. The optional approved core is
/// the one the joiner managed to save before its last restart.
pub fn enrollment_matches(
    at_pin: &crate::roster::VerifiedRoster,
    enrolled: &crate::roster::VerifiedRoster,
    peer: &[u8],
    joiner: &[u8],
    approved: Option<&Hash>,
    scratch: &mut [u8],
) -> Result<bool, crate::roster::Error> {
    if !at_pin.lists(peer)? {
        return Ok(false);
    }
    let expected = sha256(at_pin.add_core(joiner, scratch)?);
    Ok(approved.is_none_or(|core| core == &expected) && enrolled.core_hash() == Some(expected))
}

/// A wrap checked against the recipient's commitment at an anchored head.
pub struct EnrollmentWrap<'a>(crate::wire::View<'a>);

impl<'a> EnrollmentWrap<'a> {
    pub fn verify(
        head: &crate::roster::VerifiedRoster,
        issuing: &crate::roster::VerifiedRoster,
        recipient: &crate::record::Id,
        bytes: &'a [u8],
    ) -> Result<Self, Error> {
        head.verify_wrap(issuing, recipient, bytes)
            .map_err(|_| Error::Mismatch)?;
        Ok(Self(super::codec().decode(Form::Wrap, bytes)?))
    }

    pub fn open(self, secret: &[u8; 32]) -> Result<super::credentials::CollectionKeys, Error> {
        use crate::wire::Name;
        let header = self.0.field(0)?.encoded();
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
        let plain = super::codec().decode(Form::WrapPayload, &payload[..])?;
        let key = |field| {
            let bytes = plain
                .field(field)?
                .bytes()?
                .try_into()
                .map_err(|_| Error::Bounds)?;
            Ok::<_, Error>(Zeroizing::new(bytes))
        };
        Ok(super::credentials::CollectionKeys {
            id: key(0)?,
            content: key(1)?,
        })
    }
}

/// Replacement keys opened from a surviving device's committed wrap.
pub struct EpochKeys {
    previous: crate::roster::Checkpoint,
    checkpoint: crate::roster::Checkpoint,
    device: crate::record::Id,
    keys: super::credentials::CollectionKeys,
}

impl EpochKeys {
    pub fn verify(
        roster: &crate::roster::VerifiedRoster,
        credentials: &super::credentials::DeviceCredentials,
        wrap: &[u8],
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
            .open(&credentials.secrets.wrap)?;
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

    pub fn checkpoint(&self) -> crate::roster::Checkpoint {
        self.checkpoint
    }

    fn replaces(
        credentials: &super::credentials::DeviceCredentials,
        new: &super::credentials::CollectionKeys,
    ) -> bool {
        use subtle::ConstantTimeEq;
        credentials.keys.as_ref().is_some_and(|old| {
            bool::from(old.id.ct_eq(&new.id[..]) & !old.content.ct_eq(&new.content[..]))
        })
    }

    pub(super) fn apply(self, credentials: &mut super::credentials::DeviceCredentials) -> bool {
        if credentials.checkpoint != self.previous
            || credentials.device != self.device
            || !Self::replaces(credentials, &self.keys)
        {
            return false;
        }
        credentials.keys = Some(self.keys);
        credentials.checkpoint = self.checkpoint;
        true
    }
}

/// The two purpose-separated key possession signatures in step 9 or 10.
pub struct Possession {
    pub signing: [u8; 64],
    pub service: [u8; 64],
}

#[derive(Clone, Copy)]
pub enum PossessionKey {
    Signing,
    Service,
}

impl PossessionKey {
    /// Canonical [purpose, pairing role, frozen transcript].
    pub fn prehash(self, role: Role, transcript: &[u8], scratch: &mut [u8]) -> Result<Hash, Error> {
        let form = match self {
            Self::Signing => Form::SigningPossession,
            Self::Service => Form::ServicePossession,
        };
        let mut out = Encoder::new(scratch);
        out.array(3)?;
        out.uint(form as u64)?;
        out.uint(role as u64)?;
        out.raw(transcript)?;
        Ok(sha256(out.finish()))
    }
}

impl Possession {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut input = crate::Decoder::new(bytes);
        if input.array(2)? != 2 {
            return Err(crate::Error::Schema.into());
        }
        let signing = *input.fixed()?;
        let service = *input.fixed()?;
        if !input.remaining().is_empty() {
            return Err(crate::Error::Schema.into());
        }
        Ok(Self { signing, service })
    }

    pub fn encode<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let mut out = Encoder::new(output);
        out.array(2)?;
        out.bytes(&self.signing)?;
        out.bytes(&self.service)?;
        Ok(out.finish())
    }

    pub fn verify<P: crate::ecdsa::P256Port>(
        &self,
        descriptor: &crate::wire::View<'_>,
        role: Role,
        transcript: &[u8],
        scratch: &mut [u8],
    ) -> Result<bool, Error> {
        use crate::wire::{Fault, Name};
        for (name, key, signature) in [
            (Name::Signing, PossessionKey::Signing, &self.signing),
            (Name::Service, PossessionKey::Service, &self.service),
        ] {
            let point = descriptor
                .named(name)?
                .bytes()?
                .try_into()
                .map_err(|_| Error::Bounds)?;
            let digest = key.prehash(role, transcript, scratch)?;
            let authentic = crate::ecdsa::verify::<P>(point, &digest, signature)
                .map_err(|_| Error::Codec(Fault::Unavailable))?;
            if !authentic {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// The two confirmations and both possession proofs over the frozen comparison.
pub fn write_attestation<'a>(
    codec: &crate::wire::Codec<'_>,
    transcript: &[u8],
    confirmations: [&Hash; 2],
    [inviter, joiner]: [&Possession; 2],
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    Ok(crate::wire::encode(
        codec,
        Form::EnrollmentAttestation,
        output,
        |out| {
            out.array(8)?;
            out.uint(Form::EnrollmentAttestation as u64)?;
            out.raw(transcript)?;
            for mac in confirmations {
                out.bytes(mac)?;
            }
            for proof in [
                &inviter.signing,
                &joiner.signing,
                &inviter.service,
                &joiner.service,
            ] {
                out.bytes(proof)?;
            }
            Ok(())
        },
    )?)
}

/// Step 11 binds the comparison and the exact proposed core to the inviter's
/// signing key. The recipient still checks the attestation and that signature.
pub struct Evidence<'a> {
    pub approval: crate::wire::View<'a>,
    pub signature: &'a [u8; 64],
}

impl<'a> Evidence<'a> {
    pub fn decode(codec: &crate::wire::Codec<'_>, bytes: &'a [u8]) -> Result<Self, Error> {
        let mut input = crate::Decoder::new(bytes);
        if input.array(2)? != 2 {
            return Err(crate::Error::Schema.into());
        }
        let approval = codec.take(Form::EnrollApproval, &mut input)?;
        let signature = input.fixed()?;
        if !input.remaining().is_empty() {
            return Err(crate::Error::Schema.into());
        }
        Ok(Self {
            approval,
            signature,
        })
    }

    pub fn write(
        codec: &crate::wire::Codec<'_>,
        attestation: &[u8],
        core: &Hash,
        sign: impl FnOnce(&Hash) -> Result<[u8; 64], Error>,
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let (prefix, payload) = output.split_first_chunk_mut::<1>().ok_or(Error::Bounds)?;
        Encoder::new(prefix).array(2)?;
        let approval = crate::wire::encode(codec, Form::EnrollApproval, payload, |out| {
            out.array(3)?;
            out.uint(Form::EnrollApproval as u64)?;
            out.raw(attestation)?;
            out.bytes(core)
        })?;
        let len = approval.len();
        let signature = sign(&sha256(approval))?;
        let mut out = Encoder::new(&mut payload[len..]);
        out.bytes(&signature)?;
        let total = 1 + len + out.finish().len();
        Ok(&output[..total])
    }
}
