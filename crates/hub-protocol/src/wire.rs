mod origin;
mod schema;

use crate::{Decoder, Encoder, Error, canonical_x25519};

pub use schema::Form;
use schema::{Field, ListOrder};

/// Field indexes are zero-based positions after the purpose tag, if present.
/// Return None for a missing limit. Nested fields use their own form.
pub trait Bounds {
    fn maximum(&self, form: Form, field: usize) -> Option<usize>;
    fn record_bucket(&self) -> usize;
}

/// Use the platform's point validator. The firmware supplies its SDK port.
pub type P256PointCheck = fn(&[u8; 65]) -> bool;

pub struct Codec<'a> {
    bounds: &'a dyn Bounds,
    p256_point: P256PointCheck,
}

impl<'a> Codec<'a> {
    pub fn new(bounds: &'a dyn Bounds, p256_point: P256PointCheck) -> Self {
        Self { bounds, p256_point }
    }

    /// Return the validated original bytes for hashing and authentication.
    /// Re-encoding and comparing each header avoids a second wire-sized buffer.
    pub fn validate<'b>(&self, form: Form, bytes: &'b [u8]) -> Result<&'b [u8], Error> {
        let mut input = Decoder::new(bytes);
        self.form(form, &mut input)?;
        if !input.remaining().is_empty() {
            return Err(Error::NonCanonical);
        }
        Ok(bytes)
    }

    /// Validate the complete shape before exposing a cursor over borrowed fields.
    pub fn decode<'b>(&self, form: Form, bytes: &'b [u8]) -> Result<Decoder<'b>, Error> {
        self.validate(form, bytes).map(Decoder::new)
    }

    pub fn unpad_locator<'b>(&self, bucket: &'b [u8]) -> Result<&'b [u8], Error> {
        if bucket.len() != self.bounds.record_bucket() {
            return Err(Error::Bound);
        }
        let length = bucket.first_chunk().ok_or(Error::Truncated)?;
        let length = usize::from(u16::from_be_bytes(*length));
        let (locator, padding) = bucket[2..].split_at_checked(length).ok_or(Error::Bound)?;
        if padding.iter().any(|&byte| byte != 0) {
            return Err(Error::NonCanonical);
        }
        self.validate(Form::Locator, locator)
    }

    pub fn pad_locator(&self, locator: &[u8], bucket: &mut [u8]) -> Result<(), Error> {
        self.validate(Form::Locator, locator)?;
        let length = u16::try_from(locator.len()).map_err(|_| Error::Bound)?;
        if bucket.len() != self.bounds.record_bucket()
            || bucket.len().saturating_sub(2) < locator.len()
        {
            return Err(Error::Bound);
        }
        bucket[..2].copy_from_slice(&length.to_be_bytes());
        bucket[2..][..locator.len()].copy_from_slice(locator);
        bucket[2 + locator.len()..].fill(0);
        Ok(())
    }

    fn maximum(&self, form: Form, field: usize) -> Result<usize, Error> {
        self.bounds.maximum(form, field).ok_or(Error::Bound)
    }

    fn form(&self, form: Form, input: &mut Decoder<'_>) -> Result<(), Error> {
        if form == Form::Inventory {
            return self.field(
                form,
                0,
                Field::List(Form::InventoryRow, ListOrder::Direct),
                input,
            );
        }
        let original = input.remaining();
        let fields = form.fields();
        let tag = form.tag();
        let count = fields.len() + usize::from(tag.is_some());
        if input.array(count)? != count {
            return Err(Error::Schema);
        }
        if let Some(tag) = tag
            && input.uint()? != tag
        {
            return Err(Error::Schema);
        }

        let relationship = form.checked_fields();
        let mut checked = [&[][..]; 4];
        for (index, &field) in fields.iter().enumerate() {
            let start = input.remaining();
            self.field(form, index, field, input)?;
            if let Some(slot) = relationship.iter().position(|&position| position == index) {
                checked[slot] = &start[..start.len() - input.remaining().len()];
            }
        }
        match form {
            Form::Device | Form::Recovery => {
                same_member(&member(form, &mut Decoder::new(original))?)
            }
            Form::Genesis => {
                if member(Form::Device, &mut Decoder::new(checked[0]))?.role != 1 {
                    return Err(Error::Schema);
                }
                Ok(())
            }
            Form::Core => roster(checked[0], checked[1]),
            Form::PairStart => {
                distinguish(
                    &member(Form::Device, &mut Decoder::new(checked[0]))?,
                    &member(Form::Device, &mut Decoder::new(checked[1]))?,
                )?;
                match_trust(checked[2], checked[3])
            }
            Form::BackupAnchor | Form::DeviceCredentials => match_trust(checked[0], checked[1]),
            Form::ManifestRow => check_manifest_row(checked[0], checked[1], checked[2]),
            Form::RecordHeader => match_migration_source(checked[0], checked[1]),
            _ => Ok(()),
        }
    }

    fn field(
        &self,
        form: Form,
        index: usize,
        field: Field,
        input: &mut Decoder<'_>,
    ) -> Result<(), Error> {
        match field {
            Field::Uint(min, max) => {
                if !(min..=max).contains(&input.uint()?) {
                    return Err(Error::Schema);
                }
            }
            Field::Fixed(size) => {
                if input.bytes(size)?.len() != size {
                    return Err(Error::Schema);
                }
            }
            Field::Bytes => {
                input.bytes(self.maximum(form, index)?)?;
            }
            Field::Bucket => {
                let bucket = self.bounds.record_bucket();
                let limit = self.maximum(form, index)?.min(bucket);
                if input.bytes(limit)?.len() != bucket {
                    return Err(Error::Schema);
                }
            }
            Field::Text(kind) => {
                let value = input.text(self.maximum(form, index)?)?;
                if !kind.accepts(value) {
                    return Err(Error::Schema);
                }
            }
            Field::P256 => {
                let key = input.fixed::<65>()?;
                if key[0] != 4 || !(self.p256_point)(key) {
                    return Err(Error::Key);
                }
            }
            Field::X25519 => {
                if !canonical_x25519(input.fixed()?) {
                    return Err(Error::Key);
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
                    return Err(Error::Schema);
                };
                self.form(child, input)?;
            }
            Field::List(child, order) => {
                let count = input.array(self.maximum(form, index)?)?;
                let mut previous = None;
                for _ in 0..count {
                    let mut row = *input;
                    self.form(child, input)?;
                    row.array(child.fields().len())?;
                    if order == ListOrder::Nested {
                        row.array(3)?;
                    }
                    let id = row.fixed::<16>()?;
                    if let Some(prev) = previous
                        && prev >= id
                    {
                        return Err(if prev == id {
                            Error::Duplicate
                        } else {
                            Error::Order
                        });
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
) -> Result<&'a [u8], Error> {
    let mut encoder = Encoder::new(output);
    write(&mut encoder)?;
    codec.validate(form, encoder.finish())
}

struct Member<'a> {
    id: &'a [u8; 16],
    role: u64,
    keys: [&'a [u8]; 3],
}

fn member<'a>(form: Form, reader: &mut Decoder<'a>) -> Result<Member<'a>, Error> {
    // Within a descriptor the only equal-width slots are signing and service.
    let device = form == Form::Device;
    let count = if device { 5 } else { 4 };
    if reader.array(count)? != count {
        return Err(Error::Schema);
    }
    let id = reader.fixed()?;
    let role = if device { reader.uint()? } else { 3 };
    Ok(Member {
        id,
        role,
        keys: [
            reader.fixed::<65>()?,
            reader.fixed::<65>()?,
            reader.fixed::<32>()?,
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

fn roster(devices: &[u8], recovery: &[u8]) -> Result<(), Error> {
    let mut rows = Decoder::new(devices);
    let count = rows.array(devices.len())?;
    let first = rows;
    let recovery = if recovery == [0xf6] {
        None
    } else {
        Some(member(Form::Recovery, &mut Decoder::new(recovery))?)
    };
    // Revisit validated rows to check cross-slot collisions without a key table.
    let mut authority_count = 0;
    for index in 0..count {
        let current = member(Form::Device, &mut rows)?;
        authority_count += usize::from(current.role == 1);
        if let Some(recovery) = &recovery {
            distinguish(&current, recovery)?;
        }
        let mut earlier = first;
        for _ in 0..index {
            distinguish(&current, &member(Form::Device, &mut earlier)?)?;
        }
    }
    if authority_count != 1 {
        return Err(Error::Schema);
    }
    Ok(())
}

fn match_trust(encoded_origin: &[u8], trust: &[u8]) -> Result<(), Error> {
    let origin = Decoder::new(encoded_origin).text(encoded_origin.len())?;
    let mut reader = Decoder::new(trust);
    reader.array(3)?;
    let tag = reader.uint()?;
    let value = reader.text(trust.len())?;
    let matched = if Some(tag) == Form::CaTrust.tag() {
        origin::host(origin) == Some(value) && value.parse::<core::net::Ipv4Addr>().is_err()
    } else {
        origin == value
    };
    if !matched {
        return Err(Error::Schema);
    }
    Ok(())
}

fn check_manifest_row(source: &[u8], replacement: &[u8], drop: &[u8]) -> Result<(), Error> {
    if (replacement == [0xf6]) == (drop == [0xf6]) {
        return Err(Error::Schema);
    }
    if drop != [0xf6] {
        let mut inventory = Decoder::new(source);
        inventory.array(3)?;
        let mut drop_fields = Decoder::new(drop);
        drop_fields.array(5)?;
        drop_fields.uint()?;
        // Both objects encode the same source tuple with deterministic CBOR.
        if !drop_fields.remaining().starts_with(inventory.remaining()) {
            return Err(Error::Schema);
        }
    }
    Ok(())
}

fn match_migration_source(predecessor: &[u8], binding: &[u8]) -> Result<(), Error> {
    let mut binding = Decoder::new(binding);
    binding.array(6)?;
    if Some(binding.uint()?) == Form::MigrationBinding.tag() {
        binding.uint()?;
        binding.fixed::<32>()?;
        binding.uint()?;
        binding.fixed::<32>()?;
        if binding.remaining() != predecessor {
            return Err(Error::Schema);
        }
    }
    Ok(())
}
