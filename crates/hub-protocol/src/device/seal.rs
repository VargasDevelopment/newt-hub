//! Local sealed records (SPEC-WIRE-1 tags 33–35). Each purpose seals under
//! its own HKDF subkey of the dedicated NVS key, with the sealing header as
//! AAD, so a record for one purpose or collection never opens as another.

use zeroize::{Zeroize, Zeroizing};

use super::{Error, codec};
use crate::{
    Decoder, Encoder,
    crypto::{NetworkEntropy, TryCryptoRng, hkdf_sha256, open_record, seal_record},
    record::Hash,
    wire::{Form, Name},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Purpose {
    Credentials = 1,
    CutoverKey = 2,
    Bootstrap = 3,
    Joining = 4,
}

/// The v1 bound on local ciphertext, excluding the tag.
pub const MAX_PLAINTEXT: usize = 874;
/// The largest canonical sealed record: array and tag (3), header (40),
/// nonce (13), ciphertext head (3) and body, and the tag (17).
pub const MAX_RECORD: usize = 3 + 40 + 13 + 3 + MAX_PLAINTEXT + 17;
const CUTOVER_PLAINTEXT: usize = 106;
/// Exact sealed tag-37 size. It fits in the cutover journal's first sector.
pub const CUTOVER_RECORD: usize = 3 + 40 + 13 + 2 + CUTOVER_PLAINTEXT + 17;

/// Bind a fresh content key to the exact signed intent and its rotation
/// core. The caller must confirm the cutover journal write before staging.
pub fn seal_cutover_key(
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    nvs_key: &[u8; 32],
    collection: &Hash,
    intent: &Hash,
    core: &Hash,
    key: &[u8; 32],
    output: &mut [u8; CUTOVER_RECORD],
) -> Result<(), Error> {
    let mut plain = Zeroizing::new([0; CUTOVER_PLAINTEXT]);
    let mut out = Encoder::new(&mut plain[..]);
    out.array(5)?;
    out.uint(Form::CutoverKey as u64)?;
    out.uint(1)?;
    out.bytes(intent)?;
    out.bytes(core)?;
    out.bytes(key)?;
    let sealed = seal(
        entropy,
        nvs_key,
        collection,
        Purpose::CutoverKey,
        &mut plain[..],
        output,
    )?;
    if sealed.len() != CUTOVER_RECORD {
        return Err(Error::Bounds);
    }
    Ok(())
}

/// The resumed cutover can use only the saved key for its exact intent.
/// Always wipe the in-place plaintext after reading it.
pub fn open_cutover_key(
    nvs_key: &[u8; 32],
    collection: &Hash,
    intent: &Hash,
    core: &Hash,
    record: &mut [u8; CUTOVER_RECORD],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let plain = open(nvs_key, collection, Purpose::CutoverKey, record)?;
    let result = (|| {
        let fields = codec().decode(Form::CutoverKey, plain)?;
        if fields.field(1)?.bytes()? != intent || fields.field(2)?.bytes()? != core {
            return Err(Error::Mismatch);
        }
        let key = fields.field(3)?;
        Ok(Zeroizing::new(*Decoder::new(key.encoded()).fixed()?))
    })();
    plain.zeroize();
    result
}

/// Canonical [34, 1, 1, collection, purpose].
fn header(collection: &Hash, purpose: Purpose) -> [u8; 40] {
    let mut out = [0; 40];
    out[..7].copy_from_slice(&[0x85, 0x18, 34, 1, 1, 0x58, 0x20]);
    out[7..39].copy_from_slice(collection);
    out[39] = purpose as u8;
    out
}

fn subkey(nvs_key: &[u8; 32], purpose: Purpose) -> Result<Zeroizing<[u8; 32]>, Error> {
    // Canonical [33, 1, 1, purpose]; HKDF's default salt is the zero salt.
    let info = [0x84, 0x18, 33, 1, 1, purpose as u8];
    let mut key = Zeroizing::new([0; 32]);
    hkdf_sha256(None, nvs_key, &info, &mut key[..])?;
    Ok(key)
}

/// Seal `plaintext` in place and write the canonical record to `output`.
pub fn seal<'a>(
    entropy: &mut NetworkEntropy<impl TryCryptoRng>,
    nvs_key: &[u8; 32],
    collection: &Hash,
    purpose: Purpose,
    plaintext: &mut [u8],
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    if plaintext.len() > MAX_PLAINTEXT
        || (purpose == Purpose::CutoverKey && plaintext.len() != CUTOVER_PLAINTEXT)
    {
        return Err(Error::Bounds);
    }
    let header = header(collection, purpose);
    let sealed = seal_record(entropy, &*subkey(nvs_key, purpose)?, &header, plaintext)?;
    let mut out = Encoder::new(output);
    out.array(5)?;
    out.uint(Form::LocalSealedRecord as u64)?;
    out.raw(&header)?;
    out.bytes(&sealed.nonce)?;
    out.bytes(plaintext)?;
    out.bytes(&sealed.tag)?;
    Ok(codec().validate(Form::LocalSealedRecord, out.finish())?)
}

/// Known tag-35/tag-34 local sealed record naming a version or suite this
/// image does not know.
fn is_newer_sealed(record: &[u8]) -> bool {
    let mut input = Decoder::new(record);
    let Ok(outer) = input.array(record.len()) else {
        return false;
    };
    if outer < 2 || input.uint() != Ok(Form::LocalSealedRecord as u64) {
        return false;
    }
    let header = input.remaining();
    if super::newer_tagged_version(header, Form::LocalSealingHeader) {
        return true;
    }
    let mut header = Decoder::new(header);
    let Ok(count) = header.array(record.len()) else {
        return false;
    };
    count >= 3
        && header.uint() == Ok(Form::LocalSealingHeader as u64)
        && header.uint() == Ok(1)
        && matches!(header.uint(), Ok(suite) if suite != 1)
}

/// The collection a sealed record names, read before any key is loaded.
pub fn collection(record: &[u8]) -> Result<Hash, Error> {
    Ok(describe(record)?.0)
}

pub(crate) fn describe(record: &[u8]) -> Result<(Hash, Purpose), Error> {
    let view = match codec().decode(Form::LocalSealedRecord, record) {
        Ok(view) => view,
        Err(error) => {
            return Err(if is_newer_sealed(record) {
                Error::Newer
            } else {
                error.into()
            });
        }
    };
    let header = view.field(0)?.view(Form::LocalSealingHeader);
    let collection = *Decoder::new(header.field(2)?.encoded()).fixed::<32>()?;
    let purpose = match header.field(3)?.uint()? {
        1 => Purpose::Credentials,
        2 => Purpose::CutoverKey,
        3 => Purpose::Bootstrap,
        4 => Purpose::Joining,
        _ => return Err(Error::Mismatch),
    };
    Ok((collection, purpose))
}

/// Open a record for `purpose` in place, returning the plaintext within
/// `record`; no second copy of the record is held. A wrong key, purpose,
/// collection or any changed byte fails; a failed authentication zeroes the
/// ciphertext. Out of line, so the cipher's and the decoder's buffers never
/// share the caller's frame.
#[inline(never)]
pub fn open<'a>(
    nvs_key: &[u8; 32],
    collection: &Hash,
    purpose: Purpose,
    record: &'a mut [u8],
) -> Result<&'a mut [u8], Error> {
    let expected = header(collection, purpose);
    let (nonce, tag, at, len) = {
        let view = codec().decode(Form::LocalSealedRecord, record)?;
        if view.field(0)?.encoded() != expected {
            return Err(Error::Mismatch);
        }
        let nonce = *Decoder::new(view.field(1)?.encoded()).fixed::<12>()?;
        let ciphertext = view.named(Name::Sealed)?.bytes()?;
        let tag = view.field(3)?.encoded();
        // Canonical order: the ciphertext's bytes end where the tag starts.
        let (len, at) = (
            ciphertext.len(),
            record.len() - tag.len() - ciphertext.len(),
        );
        if record.get(at..at + len) != Some(ciphertext) {
            return Err(Error::Mismatch);
        }
        (nonce, *Decoder::new(tag).fixed::<16>()?, at, len)
    };
    let plaintext = &mut record[at..at + len];
    open_record(
        &*subkey(nvs_key, purpose)?,
        &nonce,
        &expected,
        &tag,
        plaintext,
    )?;
    Ok(plaintext)
}
