//! Narrow ABI to the pinned X3 SDK. Native layout assertions accompany it.
use core::ffi::c_int;

#[repr(C, align(4))]
pub(crate) struct Sha256([u8; 116], core::marker::PhantomData<*mut ()>);

// SAFETY: These C symbols are provided by the pinned X3 SDK native shim
// (`hub_crypto.h`), which statically asserts `sizeof(mbedtls_sha256_context)
// == 116` and `alignof(mbedtls_sha256_context) == 4` to match
// `#[repr(C, align(4))] Sha256`. Each function uses the C ABI, does not retain
// caller pointers past return, and only accesses the caller-supplied buffers.
unsafe extern "C" {
    fn nb_hub_sha_init(state: *mut Sha256) -> c_int;
    fn nb_hub_sha_update(state: *mut Sha256, input: *const u8, len: usize) -> c_int;
    fn nb_hub_sha_finish(state: *mut Sha256, output: *mut u8) -> c_int;
    fn nb_hub_sha_free(state: *mut Sha256);
}

impl Default for Sha256 {
    fn default() -> Self {
        let mut state = Self([0; 116], core::marker::PhantomData);
        // SAFETY: `&mut state` is a unique, 4-byte-aligned pointer to 116 bytes
        // of writable storage matching `mbedtls_sha256_context`.
        // `nb_hub_sha_init` placement-constructs and starts the C context
        // synchronously without self-referential pointers, so `state` may be
        // moved on return.
        assert!(unsafe { nb_hub_sha_init(&mut state) } == 0);
        state
    }
}

impl Sha256 {
    pub(crate) fn update(&mut self, input: &[u8]) {
        // SAFETY: `self` is a unique, 4-byte-aligned pointer to a `Sha256`
        // context initialized by `Default::default`. `input` is a valid shared
        // slice of `input.len()` bytes disjoint from `self` (or empty, which
        // the C shim accepts), and both remain live for this synchronous call.
        assert!(unsafe { nb_hub_sha_update(self, input.as_ptr(), input.len()) } == 0);
    }

    pub(crate) fn finish(&mut self) -> [u8; 32] {
        let mut output = [0; 32];
        // Finish in the original owner. Moving a partially filled SDK context
        // can leave an unwiped copy of a short input, including entropy.
        // SAFETY: `self` is a unique, 4-byte-aligned initialized `Sha256`
        // context, and `output` is a disjoint, uniquely borrowed 32-byte
        // writable buffer. Both remain live for this synchronous call.
        assert!(unsafe { nb_hub_sha_finish(self, output.as_mut_ptr()) } == 0);
        output
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        // SAFETY: `self` is a unique, 4-byte-aligned initialized `Sha256`
        // context with one owner; `Drop` frees and zeroizes it once.
        unsafe { nb_hub_sha_free(self) }
    }
}

#[repr(C)]
struct Span {
    data: *const u8,
    length: usize,
}

// SAFETY: `nb_hub_hmac` is provided by the pinned X3 SDK native shim
// (`hub_crypto.h`) with the C ABI. `#[repr(C)] Span` matches `NbHubBytes`
// (`const unsigned char* data; std::size_t length;`). It synchronously reads
// `key[..key_len]` and `parts[..count]`, writes 32 bytes to `output`, retains
// no caller pointers, and zeroizes/frees its local context before returning.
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
    // SAFETY: `key` and every `Span` in `spans` reference valid borrowed byte
    // slices for their exact lengths (empty inputs are skipped or accepted as
    // zero-length by the C shim), `spans` is a valid, aligned `[Span; N]`
    // matching `NbHubBytes`, and `output` is a disjoint, uniquely borrowed
    // 32-byte writable buffer. All pointers stay live for this synchronous call.
    let rc = unsafe {
        nb_hub_hmac(
            key.as_ptr(),
            key.len(),
            spans.as_ptr(),
            spans.len(),
            output.as_mut_ptr(),
        )
    };
    assert!(rc == 0);
}

// SAFETY: `nb_hub_aes128_block` is provided by the pinned X3 SDK native shim
// (`hub_crypto.h`) with the C ABI. It synchronously reads one 16-byte key and
// one 16-byte input block, writes one 16-byte output block, retains no caller
// pointers past return, and frees its local context before returning.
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
        if self.failed.get() {
            output.fill(0);
            return;
        }
        // SAFETY: `self.key` (`&[u8; 16]`) and `input` (owned 16-byte
        // `Block<Self>`) are valid readable 16-byte buffers, and `output`
        // (`&mut Block<Self>`) is a disjoint, uniquely borrowed writable
        // 16-byte buffer. All three pointers stay live for this synchronous call.
        let failed = unsafe {
            nb_hub_aes128_block(self.key.as_ptr(), input.as_ptr(), output.as_mut_ptr()) != 0
        };
        if failed {
            output.fill(0);
            self.failed.set(true);
        }
    }
}
