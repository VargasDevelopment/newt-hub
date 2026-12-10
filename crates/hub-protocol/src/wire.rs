mod origin;
#[cfg(all(
    feature = "client-crypto",
    feature = "host-verify",
    not(target_os = "none")
))]
pub(crate) fn origin_host(value: &str) -> Option<&str> {
    origin::host(value)
}
mod relations;
mod schema;
mod suite;
mod view;

use crate::{Decoder, Encoder, Error, canonical_x25519, canonical_xwing_pk, is_low_order_x25519};

use schema::{Field, ListOrder};
pub use schema::{Form, Name};
pub use suite::{
    MAX_SUPPORTED_SUITES, MAX_WRAP_V1, MAX_WRAP_V2, Suite, SupportedSuites, XWING_CT_LEN,
    XWING_PK_LEN, core_suites, genesis_suites, pair_start_suites,
};
pub use view::{Value, View};

/// Field indexes are zero-based positions after the purpose tag, if present.
/// Return None for a missing limit. Nested fields use their own form.
pub trait Bounds {
    fn maximum(&self, form: Form, field: usize) -> Option<usize>;
    fn record_bucket(&self) -> usize;
}

/// Published limits for the version 1 profile.
pub struct V1Bounds;

pub const MAX_SUCCESSORS: u64 = 64;
/// The longest origin: `https://`, a 253-byte host and a port.
pub const MAX_ORIGIN: usize = 267;
pub const MAX_DEVICES: usize = 8;
pub const MAX_ROTATION_ROWS: usize = 200;
/// The plaintext size of every record.
pub const RECORD_BUCKET: usize = 512;

impl Bounds for V1Bounds {
    fn maximum(&self, form: Form, field: usize) -> Option<usize> {
        use Form::*;

        let (name, max) = match form {
            Core => (Name::Devices, MAX_DEVICES),
            SignedBody => (Name::Commitments, MAX_DEVICES + 1),
            RotationManifest | Inventory => (Name::Rows, MAX_ROTATION_ROWS),
            LocalSealedRecord => (Name::Sealed, 874),
            Locator if form.position(Name::Href) == Some(field) => (Name::Href, 384),
            Locator => (Name::Quote, 82),
            CaTrust => (Name::Host, 253),
            PairStart | BackupAnchor | DeviceCredentials | PinTrust | ServiceProof | Receipt => {
                (Name::Origin, MAX_ORIGIN)
            }
            _ => return None,
        };
        (form.position(name) == Some(field)).then_some(max)
    }

    fn record_bucket(&self) -> usize {
        RECORD_BUCKET
    }
}

/// The platform could not run the operation, for example without memory. It
/// says nothing about the input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unavailable;

/// Why bytes are not a validated form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    /// The bytes are wrong, or do not fit.
    Form(Error),
    /// A point was not checked, so nothing is known about the bytes.
    Unavailable,
}

impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        Self::Form(error)
    }
}

impl From<Unavailable> for Fault {
    fn from(_: Unavailable) -> Self {
        Self::Unavailable
    }
}

/// Use the platform's point validator. The firmware supplies its SDK port.
pub type P256PointCheck = fn(&[u8; 65]) -> Result<bool, Unavailable>;

pub struct Codec<'a> {
    bounds: &'a dyn Bounds,
    p256_point: P256PointCheck,
    max_suite: Suite,
}

impl<'a> Codec<'a> {
    pub fn new(bounds: &'a dyn Bounds, p256_point: P256PointCheck) -> Self {
        Self::with_max_suite(bounds, p256_point, Suite::V2)
    }

    pub fn with_max_suite(
        bounds: &'a dyn Bounds,
        p256_point: P256PointCheck,
        max_suite: Suite,
    ) -> Self {
        Self {
            bounds,
            p256_point,
            max_suite,
        }
    }

    pub fn max_suite(&self) -> Suite {
        self.max_suite
    }

    /// For the forms that hold no P-256 point. One that does is unavailable.
    #[cfg(feature = "client-crypto")]
    pub(crate) fn without_points(bounds: &'a dyn Bounds) -> Self {
        Self::new(bounds, |_| Err(Unavailable))
    }

    /// Return the validated original bytes for hashing and authentication.
    /// Re-encoding and comparing each header avoids a second wire-sized buffer.
    pub fn validate<'b>(&self, form: Form, bytes: &'b [u8]) -> Result<&'b [u8], Fault> {
        let mut input = Decoder::new(bytes);
        self.form(form, &mut input)?;
        if !input.remaining().is_empty() {
            return Err(Error::NonCanonical.into());
        }
        Ok(bytes)
    }

    /// Validate the complete shape before exposing a cursor over borrowed fields.
    pub fn decode<'b>(&self, form: Form, bytes: &'b [u8]) -> Result<View<'b>, Fault> {
        self.validate(form, bytes)
            .map(|bytes| View::new(form, bytes))
    }

    /// Rebuild the canonical drop that a manifest row with a loss reason
    /// stands for. Return None for a replacement row.
    pub fn rebuild_drop<'b>(
        &self,
        row: &[u8],
        output: &'b mut [u8],
    ) -> Result<Option<&'b [u8]>, Fault> {
        let row = self.decode(Form::ManifestRow, row)?;
        let reason = row.named(Name::Reason)?;
        if reason.is_null() {
            return Ok(None);
        }
        let source = row.named(Name::Source)?.view(Form::InventoryRow);
        let mut encoder = Encoder::new(output);
        encoder.array(5)?;
        encoder.uint(Form::Drop.tag().ok_or(Error::Schema)?)?;
        encoder.bytes(source.named(Name::Id)?.bytes()?)?;
        encoder.uint(source.named(Name::Revision)?.uint()?)?;
        encoder.bytes(source.named(Name::Digest)?.bytes()?)?;
        encoder.uint(reason.uint()?)?;
        self.validate(Form::Drop, encoder.finish()).map(Some)
    }

    #[cfg(feature = "client-crypto")]
    pub(crate) fn take<'b>(&self, form: Form, input: &mut Decoder<'b>) -> Result<View<'b>, Fault> {
        let original = input.remaining();
        self.form(form, input)?;
        Ok(View::new(
            form,
            &original[..original.len() - input.remaining().len()],
        ))
    }

    /// Validate a standalone trust descriptor and check that it names
    /// `origin`: a CA descriptor by hostname, a pin by the exact origin.
    pub fn trust_names(&self, origin: &str, trust: &[u8]) -> Result<bool, Fault> {
        let pin = match self.decode(Form::CaTrust, trust) {
            Ok(ca) => return Ok(origin::host(origin) == Some(ca.named(Name::Host)?.text()?)),
            Err(Fault::Form(_)) => self.decode(Form::PinTrust, trust)?,
            Err(Fault::Unavailable) => return Err(Fault::Unavailable),
        };
        Ok(origin == pin.named(Name::Origin)?.text()?)
    }

    pub fn unpad_locator<'b>(&self, bucket: &'b [u8]) -> Result<&'b [u8], Fault> {
        if bucket.len() != self.bounds.record_bucket() {
            return Err(Error::Bound.into());
        }
        let length = bucket.first_chunk().ok_or(Error::Truncated)?;
        let length = usize::from(u16::from_be_bytes(*length));
        let (locator, padding) = bucket[2..].split_at_checked(length).ok_or(Error::Bound)?;
        if padding.iter().any(|&byte| byte != 0) {
            return Err(Error::NonCanonical.into());
        }
        self.validate(Form::Locator, locator)
    }

    pub fn pad_locator(&self, locator: &[u8], bucket: &mut [u8]) -> Result<(), Fault> {
        self.validate(Form::Locator, locator)?;
        let length = u16::try_from(locator.len()).map_err(|_| Error::Bound)?;
        if bucket.len() != self.bounds.record_bucket()
            || bucket.len().saturating_sub(2) < locator.len()
        {
            return Err(Error::Bound.into());
        }
        bucket[..2].copy_from_slice(&length.to_be_bytes());
        bucket[2..][..locator.len()].copy_from_slice(locator);
        bucket[2 + locator.len()..].fill(0);
        Ok(())
    }

    fn maximum(&self, form: Form, field: usize) -> Result<usize, Error> {
        self.bounds.maximum(form, field).ok_or(Error::Bound)
    }

    fn form(&self, form: Form, input: &mut Decoder<'_>) -> Result<(), Fault> {
        if form == Form::Inventory {
            return self.field(form, 0, form.fields()[0], input);
        }
        let original = input.remaining();
        let fields = form.fields();
        let tag = form.tag();
        let base_count = fields.len() + usize::from(tag.is_some());
        let (min_count, max_count) = suite::allowed_counts(form, base_count);
        let actual_count = input.array(max_count)?;
        if actual_count != min_count && actual_count != max_count {
            return Err(Error::Schema.into());
        }
        if let Some(tag) = tag
            && input.uint()? != tag
        {
            return Err(Error::Schema.into());
        }

        for (index, &field) in fields.iter().enumerate() {
            self.field(form, index, field, input)?;
        }
        if actual_count != min_count {
            match form {
                Form::Genesis | Form::Core => {
                    let min_suite = Suite::from_u64(input.uint()?)?;
                    if min_suite > self.max_suite {
                        return Err(Error::Schema.into());
                    }
                }
                Form::PairStart => {
                    SupportedSuites::decode(input, Suite::V2)?;
                    SupportedSuites::decode(input, Suite::V2)?;
                }
                _ => return Err(Error::Schema.into()),
            }
        }
        let view = View::new(form, &original[..original.len() - input.remaining().len()]);
        Ok(relations::check(form, view, actual_count, self.max_suite)?)
    }

    fn field(
        &self,
        form: Form,
        index: usize,
        field: Field,
        input: &mut Decoder<'_>,
    ) -> Result<(), Fault> {
        match field {
            Field::Named(_, inner) => self.field(form, index, *inner, input)?,
            Field::Uint(min, max) => {
                if !(min..=max).contains(&input.uint()?) {
                    return Err(Error::Schema.into());
                }
            }
            Field::Suite => {
                let value = Suite::from_u64(input.uint()?)?;
                if value > self.max_suite {
                    return Err(Error::Schema.into());
                }
            }
            Field::Fixed(size) => {
                if input.bytes(size)?.len() != size {
                    return Err(Error::Schema.into());
                }
            }
            Field::Bytes => {
                input.bytes(self.maximum(form, index)?)?;
            }
            Field::Bucket => {
                let bucket = self.bounds.record_bucket();
                if input.bytes(bucket)?.len() != bucket {
                    return Err(Error::Schema.into());
                }
            }
            Field::Text(kind) => {
                let value = input.text(self.maximum(form, index)?)?;
                if !kind.accepts(value) {
                    return Err(Error::Schema.into());
                }
            }
            Field::P256 => {
                let key = input.fixed::<65>()?;
                if key[0] != 4 || !(self.p256_point)(key)? {
                    return Err(Error::Key.into());
                }
            }
            Field::X25519 => {
                if !canonical_x25519(input.fixed()?) {
                    return Err(Error::Key.into());
                }
            }
            Field::WrapKey => {
                let raw = input.bytes(self.max_suite.wrap_key_len())?;
                match raw.len() {
                    32 => {
                        let key: &[u8; 32] = raw.try_into().map_err(|_| Error::Schema)?;
                        if !canonical_x25519(key) {
                            return Err(Error::Key.into());
                        }
                    }
                    XWING_PK_LEN if self.max_suite >= Suite::V2 => {
                        let key: &[u8; XWING_PK_LEN] = raw.try_into().map_err(|_| Error::Schema)?;
                        if !canonical_xwing_pk(key) {
                            return Err(Error::Key.into());
                        }
                    }
                    _ => return Err(Error::Schema.into()),
                }
            }
            Field::WrapEnc => {
                let raw = input.bytes(self.max_suite.encapsulation_len())?;
                match raw.len() {
                    32 => {
                        let key: &[u8; 32] = raw.try_into().map_err(|_| Error::Schema)?;
                        if !canonical_x25519(key) {
                            return Err(Error::Key.into());
                        }
                    }
                    XWING_CT_LEN if self.max_suite >= Suite::V2 => {
                        let ct_x: &[u8; 32] = raw.last_chunk().ok_or(Error::Schema)?;
                        if !canonical_x25519(ct_x) || is_low_order_x25519(ct_x) {
                            return Err(Error::Key.into());
                        }
                    }
                    _ => return Err(Error::Schema.into()),
                }
            }
            Field::Nested(child) => self.form(child, input)?,
            Field::Nullable(inner) => {
                if input.next()? == 0xf6 {
                    input.null()?;
                } else {
                    self.field(form, index, *inner, input)?;
                }
            }
            Field::Choice(first, second) => {
                let mut tag = *input;
                tag.array(first.fields().len().max(second.fields().len()) + 1)?;
                let selected = tag.uint()?;
                let child = if first.tag() == Some(selected) {
                    first
                } else if second.tag() == Some(selected) {
                    second
                } else {
                    return Err(Error::Schema.into());
                };
                self.form(child, input)?;
            }
            Field::List(child, order) => {
                let count = input.array(self.maximum(form, index)?)?;
                let mut previous = None;
                for _ in 0..count {
                    let start = input.remaining();
                    self.form(child, input)?;
                    let row = View::new(child, &start[..start.len() - input.remaining().len()]);
                    let row = if order == ListOrder::Nested {
                        row.named(Name::Source)?.view(Form::InventoryRow)
                    } else {
                        row
                    };
                    let id = row.named(Name::Id)?.bytes()?;
                    if let Some(prev) = previous
                        && prev >= id
                    {
                        let error = if prev == id {
                            Error::Duplicate
                        } else {
                            Error::Order
                        };
                        return Err(error.into());
                    }
                    previous = Some(id);
                }
            }
        }
        Ok(())
    }
}

pub fn next_revision(revision: u32) -> Result<u32, Error> {
    revision.checked_add(1).ok_or(Error::Bound)
}

/// Produce the signed or authenticated bytes only after schema validation.
pub fn encode<'a>(
    codec: &Codec<'_>,
    form: Form,
    output: &'a mut [u8],
    write: impl FnOnce(&mut Encoder<'_>) -> Result<(), Error>,
) -> Result<&'a [u8], Fault> {
    let mut encoder = Encoder::new(output);
    write(&mut encoder)?;
    codec.validate(form, encoder.finish())
}
