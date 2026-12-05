//! Narrow ABI to the pinned X3 SDK. Native layout assertions accompany it.
use core::ffi::c_int;

#[repr(C, align(4))]
pub(crate) struct Sha256([u8; 116]);

unsafe extern "C" {
    fn nb_hub_sha_init(state: *mut Sha256) -> c_int;
    fn nb_hub_sha_update(state: *mut Sha256, input: *const u8, len: usize) -> c_int;
    fn nb_hub_sha_finish(state: *mut Sha256, output: *mut u8) -> c_int;
    fn nb_hub_sha_free(state: *mut Sha256);
}

impl Default for Sha256 {
    fn default() -> Self {
        let mut state = Self([0; 116]);
        // SAFETY: exclusive, correctly sized storage. The C context has no
        // pointers back into it and can be moved between calls.
        assert!(unsafe { nb_hub_sha_init(&mut state) } == 0);
        state
    }
}

impl Sha256 {
    pub(crate) fn update(&mut self, input: &[u8]) {
        // SAFETY: SDK borrows the initialized context and exact input extent.
        assert!(unsafe { nb_hub_sha_update(self, input.as_ptr(), input.len()) } == 0);
    }

    pub(crate) fn finish(mut self) -> [u8; 32] {
        let mut output = [0; 32];
        // SAFETY: this is the sole context owner and the output is 32 bytes.
        assert!(unsafe { nb_hub_sha_finish(&mut self, output.as_mut_ptr()) } == 0);
        output
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        // SAFETY: the initialized context has one cleanup owner.
        unsafe { nb_hub_sha_free(self) }
    }
}

#[repr(C)]
struct Span {
    data: *const u8,
    length: usize,
}

unsafe extern "C" {
    fn nb_hub_hmac(
        key: *const u8,
        key_len: usize,
        parts: *const Span,
        count: usize,
        output: *mut u8,
    ) -> c_int;
    fn nb_hub_hkdf(
        salt: *const u8,
        salt_len: usize,
        input: *const u8,
        input_len: usize,
        info: *const u8,
        info_len: usize,
        output: *mut u8,
        output_len: usize,
    ) -> c_int;
}

pub(super) fn hmac<const N: usize>(key: &[u8], parts: [&[u8]; N], output: &mut [u8; 32]) {
    let spans = parts.map(|part| Span {
        data: part.as_ptr(),
        length: part.len(),
    });
    // SAFETY: all borrowed slices and the disjoint 32-byte output live
    // throughout the synchronous call. The SDK zeroes and frees its context.
    assert!(
        unsafe {
            nb_hub_hmac(
                key.as_ptr(),
                key.len(),
                spans.as_ptr(),
                spans.len(),
                output.as_mut_ptr(),
            )
        } == 0
    );
}

pub(super) fn hkdf(
    salt: Option<&[u8]>,
    input: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), super::Error> {
    if output.len() > 255 * 32 {
        return Err(super::Error::Bounds);
    }
    let (salt, size) = salt.map_or((core::ptr::null(), 0), |salt| (salt.as_ptr(), salt.len()));
    // SAFETY: pointers match their slice lengths. Null salt requests RFC 5869's
    // zero salt. The SDK neither retains pointers nor publishes partial output.
    let result = unsafe {
        nb_hub_hkdf(
            salt,
            size,
            input.as_ptr(),
            input.len(),
            info.as_ptr(),
            info.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(super::Error::Key)
    }
}

use super::{Blinding, Error};
use core::ffi::c_void;

type Blind = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

unsafe extern "C" {
    fn nb_hub_x25519(
        secret: *const u8,
        peer: *const u8,
        blind: Blind,
        context: *mut c_void,
        output: *mut u8,
    ) -> c_int;
    fn nb_hub_aes128_block(key: *const u8, input: *const u8, output: *mut u8) -> c_int;
}

unsafe extern "C" fn blind(context: *mut c_void, output: *mut u8, size: usize) -> c_int {
    // SAFETY: nb_hub_x25519 borrows the pool and its own output for this
    // callback only. Reject an empty draw and bound the callback's extent.
    let pool = unsafe { &mut *context.cast::<Blinding>() };
    if size == 0 || size > super::BLINDING {
        pool.failed = true;
        return -1;
    }
    let output = unsafe { core::slice::from_raw_parts_mut(output, size) };
    if pool.fill(output).is_ok() { 0 } else { -1 }
}

pub(super) fn x25519(
    secret: &[u8; 32],
    peer: &[u8; 32],
    pool: &mut Blinding,
    output: &mut [u8; 32],
) -> Result<(), Error> {
    // SAFETY: each array is 32 bytes. The native call and callback are
    // synchronous and hold an exclusive borrow of this blinding pool.
    let result = unsafe {
        nb_hub_x25519(
            secret.as_ptr(),
            peer.as_ptr(),
            blind,
            core::ptr::from_mut(pool).cast(),
            output.as_mut_ptr(),
        )
    };
    if pool.failed() || (result == 0 && !pool.used()) {
        return Err(Error::Entropy);
    }
    if result == 0 { Ok(()) } else { Err(Error::Key) }
}

use aes::cipher::{
    Block, BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser,
    ParBlocksSizeUser,
    consts::{U1, U16},
    inout::InOut,
};
use core::cell::Cell;

pub(super) struct Aes128<'a> {
    pub key: &'a [u8; 16],
    pub failed: &'a Cell<bool>,
}

impl BlockSizeUser for Aes128<'_> {
    type BlockSize = U16;
}

impl ParBlocksSizeUser for Aes128<'_> {
    type ParBlocksSize = U1;
}

impl BlockCipherEncrypt for Aes128<'_> {
    fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = U16>) {
        f.call(self);
    }
}

impl BlockCipherEncBackend for Aes128<'_> {
    fn encrypt_block(&self, mut block: InOut<'_, '_, Block<Self>>) {
        let input = block.clone_in();
        let output = block.get_out();
        // SAFETY: key and each block are exactly 16 bytes. The separate
        // output is exclusively borrowed and all pointers are synchronous.
        if self.failed.get()
            || unsafe {
                nb_hub_aes128_block(self.key.as_ptr(), input.as_ptr(), output.as_mut_ptr())
            } != 0
        {
            output.fill(0);
            self.failed.set(true);
        }
    }
}
