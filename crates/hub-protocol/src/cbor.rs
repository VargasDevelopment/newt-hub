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

    /// Bounded recursive skip of one canonical CBOR item. The deepest valid
    /// protocol object has array depth 6 (`SignedSuccessor -> SignedBody ->
    /// RotationManifest -> Rows -> ManifestRow -> InventoryRow`), so 16 gives
    /// ample headroom while preventing stack exhaustion on untrusted input.
    pub(crate) fn item(&mut self) -> Result<&'a [u8], Error> {
        const MAX_ITEM_DEPTH: usize = 16;
        self.item_bounded(MAX_ITEM_DEPTH)
    }

    fn item_bounded(&mut self, depth: usize) -> Result<&'a [u8], Error> {
        if depth == 0 {
            return Err(Error::Bound);
        }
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
                    self.item_bounded(depth - 1)?;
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

/// Canonical low-order Curve25519 u-coordinates (`< 2^255 - 19`) that yield an
/// all-zero shared secret under any clamped X25519 scalar.
pub fn is_low_order_x25519(key: &[u8; 32]) -> bool {
    const LOW_ORDER: [[u8; 32]; 5] = [
        [0; 32],
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ];
    LOW_ORDER.iter().any(|point| point == key)
}

/// FIPS 203 Section 7.2 ML-KEM-768 encapsulation key modulus check: every
/// 12-bit little-endian coefficient in the first 1,152 bytes must be `< 3329`.
pub fn canonical_mlkem768_ek(ek: &[u8; 1184]) -> bool {
    const Q: u16 = 3329;
    let mut offset = 0;
    while offset < 1152 {
        let b0 = u16::from(ek[offset]);
        let b1 = u16::from(ek[offset + 1]);
        let b2 = u16::from(ek[offset + 2]);
        let d0 = b0 | ((b1 & 0x0f) << 8);
        let d1 = (b1 >> 4) | (b2 << 4);
        if d0 >= Q || d1 >= Q {
            return false;
        }
        offset += 3;
    }
    true
}

/// X-Wing (`0x647a`) encapsulation key check: canonical FIPS 203 ML-KEM-768
/// key (`1,184 B`) followed by a canonical, non-low-order X25519 key (`32 B`).
pub fn canonical_xwing_pk(key: &[u8; 1216]) -> bool {
    let Some(ek_m) = key.first_chunk::<1184>() else {
        return false;
    };
    let Some(pk_x) = key.last_chunk::<32>() else {
        return false;
    };
    canonical_mlkem768_ek(ek_m) && canonical_x25519(pk_x) && !is_low_order_x25519(pk_x)
}
