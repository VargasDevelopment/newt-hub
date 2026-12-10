//! Protocol cryptographic suites (`V1` classical, `V2` hybrid PQ X-Wing +
//! AES-256-GCM) and agile suite-negotiation sets.

use crate::{Decoder, Encoder, Error};

use super::{Form, Value, View};

/// Wire length of a Suite 2 (`X-Wing 0x647a`) encapsulation key (`ek_M || pk_X`).
pub const XWING_PK_LEN: usize = 1216;
/// Wire length of a Suite 2 (`X-Wing 0x647a`) encapsulation ciphertext (`ct_M || ct_X`).
pub const XWING_CT_LEN: usize = 1120;
/// Maximum canonical CBOR size of a Suite 1 wrap.
pub const MAX_WRAP_V1: usize = 265;
/// Maximum canonical CBOR size of a Suite 2 wrap (with 9-byte u64 counters).
pub const MAX_WRAP_V2: usize = 1354;
/// Maximum number of suite entries allowed in a `PairStart` supported list.
pub const MAX_SUPPORTED_SUITES: usize = 8;

/// Explicit protocol cryptographic suite. Fail closed on `0` or `>= 3`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Suite {
    /// Legacy classical suite: `DHKEM(X25519)` + `AES-128-GCM` wraps.
    V1 = 1,
    /// Post-quantum hybrid suite: `X-Wing (0x647a)` + `AES-256-GCM` wraps.
    V2 = 2,
}

impl Suite {
    pub fn from_u64(value: u64) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            _ => Err(Error::Schema),
        }
    }

    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    pub const fn wrap_key_len(self) -> usize {
        match self {
            Self::V1 => 32,
            Self::V2 => XWING_PK_LEN,
        }
    }

    pub const fn encapsulation_len(self) -> usize {
        match self {
            Self::V1 => 32,
            Self::V2 => XWING_CT_LEN,
        }
    }

    pub const fn max_wrap_len(self) -> usize {
        match self {
            Self::V1 => MAX_WRAP_V1,
            Self::V2 => MAX_WRAP_V2,
        }
    }
}

/// Non-empty strictly ascending set of supported suites committed in agile
/// `PairStart` messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SupportedSuites {
    mask: u8,
}

impl SupportedSuites {
    pub const V1_ONLY: Self = Self { mask: 0b01 };
    pub const V2_ONLY: Self = Self { mask: 0b10 };
    pub const V1_AND_V2: Self = Self { mask: 0b11 };

    pub fn from_slice(suites: &[Suite]) -> Result<Self, Error> {
        if suites.is_empty() || suites.len() > MAX_SUPPORTED_SUITES {
            return Err(Error::Schema);
        }
        let mut mask = 0u8;
        let mut prev = 0u8;
        for &suite in suites {
            let value = suite as u8;
            if value <= prev {
                return Err(if value == prev {
                    Error::Duplicate
                } else {
                    Error::Order
                });
            }
            mask |= 1u8 << (value - 1);
            prev = value;
        }
        Ok(Self { mask })
    }

    pub fn contains(self, suite: Suite) -> bool {
        (self.mask & (1u8 << ((suite as u8) - 1))) != 0
    }

    /// Highest suite supported by both peers, or `None` if disjoint.
    pub fn max_common(self, other: Self) -> Option<Suite> {
        let common = self.mask & other.mask;
        if common & 0b10 != 0 {
            Some(Suite::V2)
        } else if common & 0b01 != 0 {
            Some(Suite::V1)
        } else {
            None
        }
    }

    pub fn len(self) -> usize {
        self.mask.count_ones() as usize
    }

    pub fn is_empty(self) -> bool {
        self.mask == 0
    }

    pub fn encode(self, out: &mut Encoder<'_>) -> Result<(), Error> {
        if self.mask == 0 {
            return Err(Error::Schema);
        }
        out.array(self.len())?;
        if self.contains(Suite::V1) {
            out.uint(Suite::V1.as_u64())?;
        }
        if self.contains(Suite::V2) {
            out.uint(Suite::V2.as_u64())?;
        }
        Ok(())
    }

    pub fn decode(input: &mut Decoder<'_>, max_suite: Suite) -> Result<Self, Error> {
        let count = input.array(MAX_SUPPORTED_SUITES)?;
        if count == 0 {
            return Err(Error::Schema);
        }
        let mut mask = 0u8;
        let mut prev = 0u64;
        for _ in 0..count {
            let value = input.uint()?;
            let suite = Suite::from_u64(value)?;
            if suite > max_suite {
                return Err(Error::Schema);
            }
            if value <= prev {
                return Err(if value == prev {
                    Error::Duplicate
                } else {
                    Error::Order
                });
            }
            mask |= 1u8 << ((suite as u8) - 1);
            prev = value;
        }
        Ok(Self { mask })
    }

    pub fn decode_value(value: Value<'_>, max_suite: Suite) -> Result<Self, Error> {
        let mut decoder = Decoder::new(value.encoded());
        let suites = Self::decode(&mut decoder, max_suite)?;
        if !decoder.remaining().is_empty() {
            return Err(Error::NonCanonical);
        }
        Ok(suites)
    }
}

/// Read `(suite, min_suite)` from a validated `Genesis` view.
/// Suite 1 Genesis carries implicit `min_suite = Suite::V1`; Suite 2 Genesis
/// carries explicit `min_suite` in field 3.
pub fn genesis_suites(view: View<'_>) -> Result<(Suite, Suite), Error> {
    let suite = Suite::from_u64(view.field(1)?.uint()?)?;
    let min_suite = match suite {
        Suite::V1 => Suite::V1,
        Suite::V2 => Suite::from_u64(view.field(3)?.uint()?)?,
    };
    if min_suite > suite {
        return Err(Error::Schema);
    }
    Ok((suite, min_suite))
}

/// Read `(suite, min_suite)` from a validated `Core` view.
/// Suite 1 Core carries implicit `min_suite = Suite::V1`; Suite 2 Core carries
/// explicit `min_suite` in field 9.
pub fn core_suites(view: View<'_>) -> Result<(Suite, Suite), Error> {
    let suite = Suite::from_u64(view.field(1)?.uint()?)?;
    let min_suite = match suite {
        Suite::V1 => Suite::V1,
        Suite::V2 => Suite::from_u64(view.field(9)?.uint()?)?,
    };
    if min_suite > suite {
        return Err(Error::Schema);
    }
    Ok((suite, min_suite))
}

/// Read `(selected_suite, Option<(supported_a, supported_b)>)` from a validated
/// `PairStart` view.
pub fn pair_start_suites(
    view: View<'_>,
) -> Result<(Suite, Option<(SupportedSuites, SupportedSuites)>), Error> {
    let selected = Suite::from_u64(view.field(1)?.uint()?)?;
    let count = view.encoded_item_count()?;
    let agile = match count {
        15 => {
            if selected != Suite::V1 {
                return Err(Error::Schema);
            }
            None
        }
        17 => {
            let a = SupportedSuites::decode_value(view.field(14)?, Suite::V2)?;
            let b = SupportedSuites::decode_value(view.field(15)?, Suite::V2)?;
            if a.max_common(b) != Some(selected) {
                return Err(Error::Schema);
            }
            Some((a, b))
        }
        _ => return Err(Error::Schema),
    };
    Ok((selected, agile))
}

/// Allowed total CBOR array length(s) (including purpose tag) for `form`.
pub(super) fn allowed_counts(form: Form, base_count: usize) -> (usize, usize) {
    match form {
        Form::Genesis => (base_count, base_count + 1),
        Form::Core => (base_count, base_count + 1),
        Form::PairStart => (base_count, base_count + 2),
        _ => (base_count, base_count),
    }
}
