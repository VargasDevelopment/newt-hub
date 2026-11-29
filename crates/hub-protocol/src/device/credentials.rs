//! The canonical local credential payload (SPEC-WIRE-1 tag 36). A pending
//! enrollment has its own secrets but not yet the collection keys, which
//! arrive in its enrollment wrap. It encodes them as zeros, and decoding a
//! pending payload yields no keys, so a caller cannot use them.

use zeroize::{Zeroize, Zeroizing};

use super::{Error, codec};
use crate::{
    Decoder, Encoder,
    record::{Hash, Id},
    roster::Checkpoint,
    wire::{Form, Name},
};

pub const MAX_ORIGIN: usize = 267;

/// Endpoint trust, fixed at enrollment. A pin binds the credential origin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trust {
    /// CA validation with this DNS hostname, the origin's host.
    Ca,
    /// SHA-256 of the leaf SPKI at the exact origin.
    Pin(Hash),
}

/// A canonical HTTPS origin held inline, so credentials need no allocator.
#[derive(Clone, Copy)]
pub struct Origin {
    bytes: [u8; MAX_ORIGIN],
    len: usize,
}

impl Origin {
    pub fn as_str(&self) -> &str {
        // Only validated UTF-8 enters, through `new` or a decoded payload.
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or_default()
    }

    fn copy(text: &str) -> Result<Self, Error> {
        let mut bytes = [0; MAX_ORIGIN];
        bytes
            .get_mut(..text.len())
            .ok_or(Error::Bounds)?
            .copy_from_slice(text.as_bytes());
        Ok(Self { bytes, len: text.len() })
    }

    /// The host part of the origin, for CA hostname checks and SNI.
    pub fn host(&self) -> &str {
        let rest = self.as_str().strip_prefix("https://").unwrap_or_default();
        match rest.strip_prefix('[') {
            Some(ip) => ip.split_once(']').map_or("", |(host, _)| host),
            None => rest.split_once(':').map_or(rest, |(host, _)| host),
        }
    }
}

pub struct DeviceSecrets {
    pub signing: Zeroizing<[u8; 32]>,
    pub service: Zeroizing<[u8; 32]>,
    pub wrap: Zeroizing<[u8; 32]>,
}

pub struct CollectionKeys {
    pub id: Zeroizing<[u8; 32]>,
    pub content: Zeroizing<[u8; 32]>,
}

pub struct DeviceCredentials {
    pub origin: Origin,
    pub trust: Trust,
    pub device: Id,
    pub grant: Id,
    pub secrets: DeviceSecrets,
    /// None while enrollment is pending.
    pub keys: Option<CollectionKeys>,
    pub checkpoint: Checkpoint,
}

/// A canonical tag-36 payload is at most this long (the v1 local bound).
pub const MAX_PAYLOAD: usize = super::seal::MAX_PLAINTEXT;

impl DeviceCredentials {
    /// Build credentials from a validated origin. The trust must match it:
    /// a CA origin needs a DNS host, as the wire requires.
    pub fn new(
        origin: &str,
        trust: Trust,
        device: Id,
        grant: Id,
        secrets: DeviceSecrets,
        checkpoint: Checkpoint,
    ) -> Result<Self, Error> {
        let credentials = Self {
            origin: Origin::copy(origin)?,
            trust,
            device,
            grant,
            secrets,
            keys: None,
            checkpoint,
        };
        // Encoding validates the origin and its trust against the schema.
        let mut scratch = Zeroizing::new([0; MAX_PAYLOAD]);
        credentials.encode(&mut scratch[..])?;
        Ok(credentials)
    }

    /// Write the canonical payload, or leave `output` wiped. Pending
    /// credentials write zero keys, so zero keys can't be active.
    pub fn encode<'a>(&self, output: &'a mut [u8]) -> Result<&'a mut [u8], Error> {
        match self.write(output) {
            Ok(len) => Ok(&mut output[..len]),
            Err(error) => {
                output.zeroize();
                Err(error)
            }
        }
    }

    fn write(&self, output: &mut [u8]) -> Result<usize, Error> {
        let zero = [0; 32];
        let (id, content) = match &self.keys {
            Some(keys) if *keys.id == zero && *keys.content == zero => return Err(Error::Mismatch),
            Some(keys) => (&*keys.id, &*keys.content),
            None => (&zero, &zero),
        };
        let origin = self.origin.as_str();
        let mut out = Encoder::new(output);
        out.array(12)?;
        out.uint(Form::DeviceCredentials as u64)?;
        out.uint(1)?;
        out.text(origin)?;
        match &self.trust {
            Trust::Ca => {
                out.array(2)?;
                out.uint(Form::CaTrust as u64)?;
                out.text(self.origin.host())?;
            }
            Trust::Pin(spki) => {
                out.array(3)?;
                out.uint(Form::PinTrust as u64)?;
                out.text(origin)?;
                out.bytes(spki)?;
            }
        }
        out.bytes(&self.device)?;
        out.bytes(&self.grant)?;
        for secret in [&self.secrets.signing, &self.secrets.service, &self.secrets.wrap] {
            out.bytes(&secret[..])?;
        }
        out.bytes(id)?;
        out.bytes(content)?;
        let at = &self.checkpoint;
        out.array(5)?;
        out.uint(Form::RosterCheckpoint as u64)?;
        out.bytes(&at.collection)?;
        out.bytes(&at.head)?;
        out.uint(at.version)?;
        out.uint(at.epoch)?;
        let len = out.finish().len();
        codec().validate(Form::DeviceCredentials, &output[..len])?;
        Ok(len)
    }

    /// Decode a validated payload. `active` selects whether the collection
    /// keys are present; a pending payload must carry zero keys. Out of
    /// line for the same reason as `seal::open`.
    #[inline(never)]
    pub fn decode(bytes: &[u8], active: bool) -> Result<Self, Error> {
        let view = match codec().decode(Form::DeviceCredentials, bytes) {
            Ok(view) => view,
            Err(error) => {
                return Err(if super::newer_tagged_version(bytes, Form::DeviceCredentials) {
                    Error::Newer
                } else {
                    error.into()
                });
            }
        };
        let fixed = |index| -> Result<[u8; 32], Error> {
            Ok(*Decoder::new(view.field(index)?.encoded()).fixed::<32>()?)
        };
        let id = |index| -> Result<Id, Error> {
            Ok(*Decoder::new(view.field(index)?.encoded()).fixed::<16>()?)
        };
        let trust = view.named(Name::Trust)?;
        let trust = if Some(trust.tag()?) == Form::CaTrust.tag() {
            Trust::Ca
        } else {
            let pin = trust.view(Form::PinTrust).field(1)?;
            Trust::Pin(*Decoder::new(pin.encoded()).fixed::<32>()?)
        };
        let keys = CollectionKeys {
            id: Zeroizing::new(fixed(8)?),
            content: Zeroizing::new(fixed(9)?),
        };
        let zero = *keys.id == [0; 32] && *keys.content == [0; 32];
        if zero == active {
            return Err(Error::Mismatch);
        }
        let at = view.field(10)?.view(Form::RosterCheckpoint);
        let hash = |index| -> Result<Hash, Error> {
            Ok(*Decoder::new(at.field(index)?.encoded()).fixed::<32>()?)
        };
        Ok(Self {
            origin: Origin::copy(view.named(Name::Origin)?.text()?)?,
            trust,
            device: id(3)?,
            grant: id(4)?,
            secrets: DeviceSecrets {
                signing: Zeroizing::new(fixed(5)?),
                service: Zeroizing::new(fixed(6)?),
                wrap: Zeroizing::new(fixed(7)?),
            },
            keys: active.then_some(keys),
            checkpoint: Checkpoint {
                collection: hash(0)?,
                head: hash(1)?,
                version: at.field(2)?.uint()?,
                epoch: at.field(3)?.uint()?,
            },
        })
    }
}
