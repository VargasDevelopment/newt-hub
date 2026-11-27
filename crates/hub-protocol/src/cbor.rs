use core::str;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    Type,
    NonCanonical,
    Bound,
    Schema,
    Utf8,
    Space,
    Key,
    Order,
    Duplicate,
}

pub struct Encoder<'a> {
    output: &'a mut [u8],
    offset: usize,
}

impl<'a> Encoder<'a> {
    pub fn new(output: &'a mut [u8]) -> Self {
        Self { output, offset: 0 }
    }

    pub fn finish(self) -> &'a [u8] {
        &self.output[..self.offset]
    }

    fn item(&mut self, major: u8, value: u64, payload: &[u8]) -> Result<(), Error> {
        let (head, size) = header(major, value);
        let remaining = &mut self.output[self.offset..];
        if remaining.len() < size || payload.len() > remaining.len() - size {
            return Err(Error::Space);
        }
        remaining[..size].copy_from_slice(&head[..size]);
        remaining[size..][..payload.len()].copy_from_slice(payload);
        self.offset += size + payload.len();
        Ok(())
    }

    pub fn uint(&mut self, value: u64) -> Result<(), Error> {
        self.item(0, value, &[])
    }

    pub fn array(&mut self, count: usize) -> Result<(), Error> {
        self.item(4, count as u64, &[])
    }

    pub fn bytes(&mut self, value: &[u8]) -> Result<(), Error> {
        self.item(2, value.len() as u64, value)
    }

    pub fn text(&mut self, value: &str) -> Result<(), Error> {
        self.item(3, value.len() as u64, value.as_bytes())
    }

    pub fn null(&mut self) -> Result<(), Error> {
        self.item(7, 22, &[])
    }

    /// Append an item that is already encoded. The caller validates the
    /// finished bytes against their form.
    pub fn raw(&mut self, encoded: &[u8]) -> Result<(), Error> {
        let remaining = &mut self.output[self.offset..];
        remaining
            .get_mut(..encoded.len())
            .ok_or(Error::Space)?
            .copy_from_slice(encoded);
        self.offset += encoded.len();
        Ok(())
    }
}

fn header(major: u8, value: u64) -> ([u8; 9], usize) {
    let mut bytes = [0; 9];
    let (info, count) = match value {
        0..=23 => (value as u8, 0),
        24..=0xff => (24, 1),
        0x100..=0xffff => (25, 2),
        0x1_0000..=0xffff_ffff => (26, 4),
        _ => (27, 8),
    };
    bytes[0] = (major << 5) | info;
    bytes[1..1 + count].copy_from_slice(&value.to_be_bytes()[8 - count..]);
    (bytes, 1 + count)
}

#[derive(Clone, Copy)]
pub struct Decoder<'a> {
    input: &'a [u8],
}

impl<'a> Decoder<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    pub fn remaining(&self) -> &'a [u8] {
        self.input
    }

    pub(crate) fn next(&self) -> Result<u8, Error> {
        self.input.first().copied().ok_or(Error::Truncated)
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let (part, rest) = self.input.split_at_checked(count).ok_or(Error::Truncated)?;
        self.input = rest;
        Ok(part)
    }

    fn read(&mut self, major: u8) -> Result<u64, Error> {
        let original = self.input;
        let first = self.take(1)?[0];
        if first >> 5 != major {
            return Err(Error::Type);
        }
        let value = match first & 31 {
            value @ 0..=23 => u64::from(value),
            info @ 24..=27 if major != 7 => {
                let count = 1 << (info - 24);
                let mut bytes = [0; 8];
                bytes[8 - count..].copy_from_slice(self.take(count)?);
                u64::from_be_bytes(bytes)
            }
            _ => return Err(Error::Type),
        };
        // Compare the re-encoded header before using a decoded length.
        let (encoded, size) = header(major, value);
        if original.get(..size) != Some(&encoded[..size])
            || original.len() - self.input.len() != size
        {
            return Err(Error::NonCanonical);
        }
        Ok(value)
    }

    pub fn uint(&mut self) -> Result<u64, Error> {
        self.read(0)
    }

    fn count(&mut self, major: u8, max: usize) -> Result<usize, Error> {
        let count = usize::try_from(self.read(major)?).map_err(|_| Error::Bound)?;
        if count > max {
            return Err(Error::Bound);
        }
        Ok(count)
    }

    pub fn array(&mut self, max: usize) -> Result<usize, Error> {
        self.count(4, max)
    }

    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let count = self.count(2, max)?;
        self.take(count)
    }

    pub fn fixed<const N: usize>(&mut self) -> Result<&'a [u8; N], Error> {
        self.bytes(N)?.try_into().map_err(|_| Error::Schema)
    }

    pub fn text(&mut self, max: usize) -> Result<&'a str, Error> {
        let count = self.count(3, max)?;
        // The exact UTF-8 bytes are the encoder payload, including combining marks.
        str::from_utf8(self.take(count)?).map_err(|_| Error::Utf8)
    }

    // Only used to project fields from an already schema-validated object.
    pub(crate) fn item(&mut self) -> Result<&'a [u8], Error> {
        let start = self.input;
        match self.next()? >> 5 {
            0 => {
                self.uint()?;
            }
            2 => {
                self.bytes(start.len())?;
            }
            3 => {
                self.text(start.len())?;
            }
            4 => {
                let count = self.array(start.len())?;
                for _ in 0..count {
                    self.item()?;
                }
            }
            7 => self.null()?,
            _ => return Err(Error::Type),
        }
        Ok(&start[..start.len() - self.input.len()])
    }

    pub fn null(&mut self) -> Result<(), Error> {
        if self.read(7)? == 22 {
            Ok(())
        } else {
            Err(Error::Type)
        }
    }
}

/// The protocol uses canonical little-endian encodings even when the
/// underlying X25519 implementation accepts equivalent residues.
pub fn canonical_x25519(key: &[u8; 32]) -> bool {
    const PRIME: [u8; 32] = {
        let mut bytes = [0xff; 32];
        bytes[0] = 0xed;
        bytes[31] = 0x7f;
        bytes
    };
    key.iter().rev().cmp(PRIME.iter().rev()).is_lt()
}
