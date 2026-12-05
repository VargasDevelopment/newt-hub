mod origin;
#[cfg(all(
    feature = "client-crypto",
    feature = "host-verify",
    not(target_os = "none")
))]
pub(crate) fn origin_host(value: &str) -> Option<&str> {
    origin::host(value)
}
mod schema;
mod view;

use crate::{Decoder, Encoder, Error, canonical_x25519};

use schema::{Field, ListOrder};
pub use schema::{Form, Name};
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
}

impl<'a> Codec<'a> {
    pub fn new(bounds: &'a dyn Bounds, p256_point: P256PointCheck) -> Self {
        Self { bounds, p256_point }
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
        let count = fields.len() + usize::from(tag.is_some());
        if input.array(count)? != count {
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
        let view = View::new(form, &original[..original.len() - input.remaining().len()]);
        Ok(relations(form, view)?)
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

/// What a form's fields require of each other. Out of line: `form` recurses,
/// and every level would carry this frame.
#[inline(never)]
fn relations(form: Form, view: View<'_>) -> Result<(), Error> {
    match form {
        Form::Device | Form::Recovery => same_member(&member(view)?),
        Form::Genesis => {
            if view
                .named(Name::Initial)?
                .view(Form::Device)
                .named(Name::Role)?
                .uint()?
                != 1
            {
                return Err(Error::Schema);
            }
            Ok(())
        }
        Form::Core => roster(view.named(Name::Devices)?, view.named(Name::Recovery)?),
        Form::PairStart => {
            distinguish(
                &member(view.named(Name::PeerA)?.view(Form::Device))?,
                &member(view.named(Name::PeerB)?.view(Form::Device))?,
            )?;
            match_trust(view)
        }
        Form::BackupAnchor | Form::DeviceCredentials => match_trust(view),
        Form::LocalSealedRecord => {
            let purpose = view
                .field(0)?
                .view(Form::LocalSealingHeader)
                .field(3)?
                .uint()?;
            if purpose == 2 && view.named(Name::Sealed)?.bytes()?.len() != 106 {
                return Err(Error::Schema);
            }
            Ok(())
        }
        Form::ManifestRow => check_manifest_row(view),
        Form::ManifestRoot if view.field(1)?.uint()? == 0 => {
            if view.field(2)?.bytes()? != [0; 32] {
                return Err(Error::Schema);
            }
            Ok(())
        }
        Form::RecordHeader => match_migration_source(view),
        _ => Ok(()),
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

struct Member<'a> {
    id: &'a [u8],
    keys: [&'a [u8]; 3],
}

fn member(view: View<'_>) -> Result<Member<'_>, Error> {
    Ok(Member {
        id: view.named(Name::Id)?.bytes()?,
        keys: [
            view.named(Name::Signing)?.bytes()?,
            view.named(Name::Service)?.bytes()?,
            view.named(Name::WrapKey)?.bytes()?,
        ],
    })
}

fn same_member(member: &Member<'_>) -> Result<(), Error> {
    if member.keys[0] == member.keys[1] {
        return Err(Error::Duplicate);
    }
    Ok(())
}

fn distinguish(a: &Member<'_>, b: &Member<'_>) -> Result<(), Error> {
    if a.id == b.id || a.keys.iter().any(|key| b.keys.contains(key)) {
        return Err(Error::Duplicate);
    }
    Ok(())
}

fn roster(devices: Value<'_>, recovery: Value<'_>) -> Result<(), Error> {
    let recovery = if recovery.is_null() {
        None
    } else {
        Some(member(recovery.view(Form::Recovery))?)
    };
    // Revisit validated rows to check cross-slot collisions without a key table.
    let mut authority_count = 0;
    for (index, row) in devices.items()?.enumerate() {
        let row = row?.view(Form::Device);
        let current = member(row)?;
        authority_count += usize::from(row.named(Name::Role)?.uint()? == 1);
        if let Some(recovery) = &recovery {
            distinguish(&current, recovery)?;
        }
        for earlier in devices.items()?.take(index) {
            distinguish(&current, &member(earlier?.view(Form::Device))?)?;
        }
    }
    if authority_count != 1 {
        return Err(Error::Schema);
    }
    Ok(())
}

fn match_trust(view: View<'_>) -> Result<(), Error> {
    let origin = view.named(Name::Origin)?.text()?;
    let trust = view.named(Name::Trust)?;
    let matched = if Some(trust.tag()?) == Form::CaTrust.tag() {
        let value = trust.view(Form::CaTrust).named(Name::Host)?.text()?;
        origin::host(origin) == Some(value)
    } else {
        origin == trust.view(Form::PinTrust).named(Name::Origin)?.text()?
    };
    if !matched {
        return Err(Error::Schema);
    }
    Ok(())
}

// Both outcomes are the source's next revision, so the source needs one.
fn check_manifest_row(view: View<'_>) -> Result<(), Error> {
    let replacement = view.named(Name::Replacement)?;
    let reason = view.named(Name::Reason)?;
    let revision = view
        .named(Name::Source)?
        .view(Form::InventoryRow)
        .named(Name::Revision)?
        .uint()?;
    if replacement.is_null() == reason.is_null() || revision >= u64::from(u32::MAX) {
        return Err(Error::Schema);
    }
    Ok(())
}

fn match_migration_source(view: View<'_>) -> Result<(), Error> {
    let binding = view.named(Name::Binding)?;
    if Some(binding.tag()?) == Form::MigrationBinding.tag() {
        let source = binding.view(Form::MigrationBinding).named(Name::Digest)?;
        if source.encoded() != view.named(Name::Predecessor)?.encoded() {
            return Err(Error::Schema);
        }
    }
    Ok(())
}
