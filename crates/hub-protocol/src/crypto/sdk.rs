//! Narrow ABI to the pinned X3 SDK. Native layout assertions accompany it.
use core::ffi::c_int;

#[repr(C, align(4))]
pub(crate) struct Sha256([u8; 116], core::marker::PhantomData<*mut ()>);

unsafe extern "C" {
    fn nb_hub_sha_init(state: *mut Sha256) -> c_int;
    fn nb_hub_sha_update(state: *mut Sha256, input: *const u8, len: usize) -> c_int;
    fn nb_hub_sha_finish(state: *mut Sha256, output: *mut u8) -> c_int;
    fn nb_hub_sha_free(state: *mut Sha256);
}

impl Default for Sha256 {
    fn default() -> Self {
        let mut state = Self([0; 116], core::marker::PhantomData);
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

    pub(crate) fn finish(&mut self) -> [u8; 32] {
        let mut output = [0; 32];
        // Finish in the original owner. Moving a partially filled SDK context
        // can leave an unwiped copy of a short input, including entropy.
        // SAFETY: exclusive context and disjoint fixed 32-byte output.
        assert!(unsafe { nb_hub_sha_finish(self, output.as_mut_ptr()) } == 0);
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

unsafe extern "C" {
    fn nb_hub_aes128_block(key: *const u8, input: *const u8, output: *mut u8) -> c_int;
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
