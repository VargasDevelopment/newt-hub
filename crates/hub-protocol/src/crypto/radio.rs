//! Entropy from the reader's live radio. A draw proves nothing about its
//! quality: these checks only refuse a source that is off, dead or stuck.

use core::fmt;

use zeroize::Zeroizing;

use super::{Error, NetworkEntropy, TryCryptoRng, TryRng, sha256};

const BLOCK: usize = 32;

/// The radio as the caller holds it. Its borrow must end before the radio
/// stops.
pub trait RadioPort {
    /// Whether the radio is on and joined now.
    fn up(&self) -> bool;
    /// Fill the block. A draw that cannot run leaves it all zero.
    fn draw(&mut self, block: &mut [u8; BLOCK]);
}

#[derive(Debug)]
pub struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("no live radio entropy")
    }
}

impl core::error::Error for Refused {}

/// One radio draw for each 32 bytes asked. It is the source of a
/// `NetworkEntropy` only, which never draws again after one refusal.
pub struct RadioEntropy<P> {
    port: P,
    /// SHA-256 of the last draw, so no drawn secret stays here.
    last: [u8; 32],
}

impl<P: RadioPort> RadioEntropy<P> {
    /// The first draw is only compared against: it never becomes output, so
    /// a source stuck from the start cannot give even one value.
    pub fn open(mut port: P) -> Result<NetworkEntropy<Self>, Error> {
        let mut block = Zeroizing::new([0; BLOCK]);
        draw(&mut port, &mut block).map_err(|_| Error::Entropy)?;
        let last = sha256(&*block);
        Ok(NetworkEntropy::from_ready_source(Self { port, last }))
    }

    fn fresh(&mut self, block: &mut [u8; BLOCK]) -> Result<(), Refused> {
        draw(&mut self.port, block)?;
        let digest = sha256(block);
        if digest == self.last {
            return Err(Refused);
        }
        self.last = digest;
        Ok(())
    }
}

/// The radio must still be up after the draw, or it may have run without one.
fn draw(port: &mut impl RadioPort, block: &mut [u8; BLOCK]) -> Result<(), Refused> {
    if !port.up() {
        return Err(Refused);
    }
    block.fill(0);
    port.draw(block);
    if !port.up() || *block == [0; BLOCK] {
        return Err(Refused);
    }
    Ok(())
}

impl<P: RadioPort> TryRng for RadioEntropy<P> {
    type Error = Refused;

    fn try_next_u32(&mut self) -> Result<u32, Refused> {
        let mut out = [0; 4];
        self.try_fill_bytes(&mut out)?;
        Ok(u32::from_le_bytes(out))
    }

    fn try_next_u64(&mut self) -> Result<u64, Refused> {
        let mut out = [0; 8];
        self.try_fill_bytes(&mut out)?;
        Ok(u64::from_le_bytes(out))
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), Refused> {
        // One wiped owner for every draw. Returning a populated block by
        // value could leave another copy on the stack.
        let mut block = Zeroizing::new([0; BLOCK]);
        for part in output.chunks_mut(BLOCK) {
            self.fresh(&mut block)?;
            part.copy_from_slice(&block[..part.len()]);
        }
        Ok(())
    }
}

impl<P: RadioPort> TryCryptoRng for RadioEntropy<P> {}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use super::*;
    use crate::crypto::seal_record;

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Draw {
        Good,
        /// The SDK call returned without writing.
        Nothing,
        Repeat,
        /// The link drops while the draw runs.
        Drops,
    }
    use Draw::*;

    /// Draw n fills the block with n, or follows its scripted fault.
    struct Radio {
        up: Cell<bool>,
        draws: Cell<u8>,
        fault: Cell<(u8, Draw)>,
    }

    impl Radio {
        fn new(at: u8, fault: Draw) -> Self {
            Self {
                up: Cell::new(true),
                draws: Cell::new(0),
                fault: Cell::new((at, fault)),
            }
        }
    }

    impl RadioPort for &Radio {
        fn up(&self) -> bool {
            self.up.get()
        }

        fn draw(&mut self, block: &mut [u8; BLOCK]) {
            assert!(self.up(), "a draw with the radio down");
            assert_eq!(*block, [0; BLOCK], "the block starts zero");
            let n = self.draws.get() + 1;
            self.draws.set(n);
            match self.fault.get() {
                (at, Nothing) if at == n => {}
                (at, Repeat) if at == n => block.fill(n - 1),
                (at, Drops) if at == n => {
                    block.fill(n);
                    self.up.set(false);
                }
                _ => block.fill(n),
            }
        }
    }

    #[test]
    fn each_value_is_its_own_draw_and_the_first_is_never_output() {
        let radio = Radio::new(0, Good);
        let mut entropy = RadioEntropy::open(&radio).unwrap();
        assert_eq!(*entropy.key().unwrap(), [2; 32]);
        let sealed = seal_record(&mut entropy, &[9; 32], b"aad", &mut [0; 8]).unwrap();
        assert_eq!(sealed.nonce, [3; 12]);
        let mut long = [0; 40];
        entropy.fill(&mut long).unwrap();
        assert_eq!((long[31], long[32], long[39]), (4, 5, 5));
        assert_eq!(radio.draws.get(), 5);
    }

    #[test]
    fn a_refused_draw_seals_nothing_and_is_never_retried() {
        for fault in [Nothing, Repeat, Drops] {
            let radio = Radio::new(3, fault);
            let mut entropy = RadioEntropy::open(&radio).unwrap();
            entropy.key().unwrap();
            let mut body = [5; 8];
            let refused = seal_record(&mut entropy, &[9; 32], b"aad", &mut body).err();
            assert_eq!(refused, Some(Error::Entropy), "{fault:?}");
            assert_eq!(body, [5; 8], "{fault:?}");
            // The radio recovers; the source stays closed.
            radio.up.set(true);
            assert_eq!(entropy.key().err(), Some(Error::Entropy), "{fault:?}");
            assert_eq!(radio.draws.get(), 3, "{fault:?}");
        }
    }

    #[test]
    fn a_radio_that_is_down_is_never_drawn_from() {
        let radio = Radio::new(0, Good);
        radio.up.set(false);
        assert_eq!(RadioEntropy::open(&radio).err(), Some(Error::Entropy));
        assert_eq!(radio.draws.get(), 0);

        radio.up.set(true);
        let mut entropy = RadioEntropy::open(&radio).unwrap();
        radio.up.set(false);
        assert_eq!(entropy.key().err(), Some(Error::Entropy));
        radio.up.set(true);
        assert_eq!(entropy.key().err(), Some(Error::Entropy));
        assert_eq!(radio.draws.get(), 1);
    }

    #[test]
    fn a_source_that_fails_its_first_draw_never_opens() {
        for fault in [Nothing, Drops] {
            let radio = Radio::new(1, fault);
            assert_eq!(
                RadioEntropy::open(&radio).err(),
                Some(Error::Entropy),
                "{fault:?}"
            );
        }
        // Stuck from the start: the first value asked repeats the baseline.
        let radio = Radio::new(2, Repeat);
        let mut entropy = RadioEntropy::open(&radio).unwrap();
        assert_eq!(entropy.key().err(), Some(Error::Entropy));
    }

    #[test]
    fn a_fault_in_a_later_block_wipes_the_whole_output() {
        let radio = Radio::new(3, Nothing);
        let mut entropy = RadioEntropy::open(&radio).unwrap();
        let mut long = [7; 40];
        assert_eq!(entropy.fill(&mut long), Err(Error::Entropy));
        assert_eq!(long, [0; 40]);
    }
}
