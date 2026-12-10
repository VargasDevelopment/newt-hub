use zeroize::Zeroizing;

use crate::{
    crypto::{self, hkdf_sha256, sha256, xwing},
    wire::{Codec, Form},
};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const VERSION: u8 = 1;
const PACKED_LEN: usize = 49;
const PAYLOAD_SYMBOLS: usize = 79;
const GROUPS: usize = 16;
pub const ENTRY_LEN: usize = PAYLOAD_SYMBOLS + GROUPS + (GROUPS - 1);
/// Domain separator for Suite 2 paper Recovery Backup X-Wing seed derivation.
pub const RECOVERY_XWING_V2_INFO: &[u8] = b"newt-hub-recovery-xwing-v2";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Format,
    Check,
    Version,
}

pub struct Backup(Zeroizing<[u8; PACKED_LEN]>);

impl Backup {
    pub fn new(secret: &[u8; 32], anchor_digest: &[u8; 16]) -> Self {
        let mut bytes = Zeroizing::new([0; PACKED_LEN]);
        bytes[0] = VERSION;
        bytes[1..33].copy_from_slice(secret);
        bytes[33..].copy_from_slice(anchor_digest);
        Self(bytes)
    }

    pub fn secret(&self) -> &[u8; 32] {
        self.0[1..].first_chunk().expect("fixed backup secret")
    }

    pub fn anchor_digest(&self) -> &[u8; 16] {
        self.0.last_chunk().expect("fixed anchor digest")
    }

    pub fn matches_anchor(&self, codec: &Codec<'_>, bytes: &[u8]) -> bool {
        codec.validate(Form::BackupAnchor, bytes).is_ok()
            && sha256(bytes).first_chunk() == Some(self.anchor_digest())
    }

    /// Derive the 32-byte Suite 2 X-Wing wrap seed from the unchanged 32-byte
    /// offline paper recovery secret:
    /// `HKDF-SHA256(salt = None, ikm = secret, info = "newt-hub-recovery-xwing-v2")`.
    pub fn xwing_wrap_seed(&self) -> Result<Zeroizing<[u8; xwing::SEED_LEN]>, crypto::Error> {
        let mut seed = Zeroizing::new([0u8; xwing::SEED_LEN]);
        hkdf_sha256(None, self.secret(), RECOVERY_XWING_V2_INFO, &mut seed[..])?;
        Ok(seed)
    }

    /// Derive the 1,216-byte Suite 2 X-Wing wrap public key directly from the
    /// offline paper recovery secret and wipe the transient seed on return.
    pub fn xwing_wrap_public(
        &self,
        scratch: &mut [u8],
    ) -> Result<[u8; xwing::PK_LEN], crypto::Error> {
        let seed = self.xwing_wrap_seed()?;
        xwing::public_key(&seed, scratch)
    }

    /// The returned display bytes contain the secret. Clear other copies after use.
    pub fn encode(&self) -> Zeroizing<[u8; ENTRY_LEN]> {
        let mut out = Zeroizing::new([b'-'; ENTRY_LEN]);
        let mut symbol = 0;
        let mut cursor = 0;
        for group in 1..=GROUPS {
            let mut check = group;
            for position in 1..=group_len(group) {
                let bit = symbol * 5;
                let high = u16::from(self.0[bit / 8]);
                let low = u16::from(self.0.get(bit / 8 + 1).copied().unwrap_or(0));
                let index = usize::from(((high << 8 | low) >> (11 - bit % 8)) & 31);
                out[cursor] = ALPHABET[index];
                check += (2 * position - 1) * index;
                cursor += 1;
                symbol += 1;
            }
            out[cursor] = ALPHABET[check % 32];
            cursor += 2;
        }
        out
    }

    /// Group separators are optional, at most one per group boundary.
    pub fn decode(entry: &[u8]) -> Result<Self, Error> {
        let index_at = |cursor: usize| entry.get(cursor).copied().and_then(symbol_index);
        let mut out = Zeroizing::new([0; PACKED_LEN]);
        let mut symbol = 0;
        let mut cursor = 0;
        for group in 1..=GROUPS {
            let mut check = group;
            for position in 1..=group_len(group) {
                let index = index_at(cursor).ok_or(Error::Format)?;
                cursor += 1;
                check += (2 * position - 1) * index;

                let bit = symbol * 5;
                let value = (index as u16) << (11 - bit % 8);
                out[bit / 8] |= (value >> 8) as u8;
                if let Some(next) = out.get_mut(bit / 8 + 1) {
                    *next |= value as u8;
                } else if value as u8 != 0 {
                    return Err(Error::Format);
                }
                symbol += 1;
            }
            if index_at(cursor) != Some(check % 32) {
                return Err(Error::Check);
            }
            cursor += 1;
            if group != GROUPS && matches!(entry.get(cursor), Some(b'-' | b' ')) {
                cursor += 1;
            }
        }
        if cursor != entry.len() {
            return Err(Error::Format);
        }
        if out[0] != VERSION {
            return Err(Error::Version);
        }
        Ok(Self(out))
    }
}

fn group_len(group: usize) -> usize {
    if group == GROUPS { 4 } else { 5 }
}

fn symbol_index(byte: u8) -> Option<usize> {
    match byte.to_ascii_uppercase() {
        byte @ b'A'..=b'Z' => Some(usize::from(byte - b'A')),
        byte @ b'2'..=b'7' => Some(usize::from(byte - b'2' + 26)),
        _ => None,
    }
}
