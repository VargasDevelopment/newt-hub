#[cfg(feature = "host-verify")]
pub mod hub;

use newt_hub_protocol::crypto::{NetworkEntropy, TryCryptoRng, TryRng};

/// Returns fixed bytes for a vector, or writes a partial output and fails.
pub struct FixtureEntropy<'a>(pub Option<&'a [u8]>);

impl TryRng for FixtureEntropy<'_> {
    type Error = std::io::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("wrappers use byte draws")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("wrappers use byte draws")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        if let Some(data) = self.0 {
            dst.copy_from_slice(data);
            Ok(())
        } else {
            dst[0] = 1;
            Err(std::io::Error::other("injected entropy failure"))
        }
    }
}

impl TryCryptoRng for FixtureEntropy<'_> {}

pub fn entropy(bytes: &[u8]) -> NetworkEntropy<FixtureEntropy<'_>> {
    NetworkEntropy::from_ready_source(FixtureEntropy(Some(bytes)))
}
