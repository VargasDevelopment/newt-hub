//! Narrow ABI to the pinned X3 SDK. Native layout assertions accompany it.
#[cfg(target_os = "none")]
use core::ffi::c_int;

#[cfg(target_os = "none")]
#[repr(C, align(4))]
pub(crate) struct Sha256([u8; 116], core::marker::PhantomData<*mut ()>);

// SAFETY: These C symbols are provided by the pinned X3 SDK native shim
// (`hub_crypto.h`), which statically asserts `sizeof(mbedtls_sha256_context)
// == 116` and `alignof(mbedtls_sha256_context) == 4` to match
// `#[repr(C, align(4))] Sha256`. Each function uses the C ABI, does not retain
// caller pointers past return, and only accesses the caller-supplied buffers.
#[cfg(target_os = "none")]
unsafe extern "C" {
    fn nb_hub_sha_init(state: *mut Sha256) -> c_int;
    fn nb_hub_sha_update(state: *mut Sha256, input: *const u8, len: usize) -> c_int;
    fn nb_hub_sha_finish(state: *mut Sha256, output: *mut u8) -> c_int;
    fn nb_hub_sha_free(state: *mut Sha256);
}

#[cfg(target_os = "none")]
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

#[cfg(target_os = "none")]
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

#[cfg(target_os = "none")]
impl Drop for Sha256 {
    fn drop(&mut self) {
        // SAFETY: `self` is a unique, 4-byte-aligned initialized `Sha256`
        // context with one owner; `Drop` frees and zeroizes it once.
        unsafe { nb_hub_sha_free(self) }
    }
}

#[cfg(target_os = "none")]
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
#[cfg(target_os = "none")]
unsafe extern "C" {
    fn nb_hub_hmac(
        key: *const u8,
        key_len: usize,
        parts: *const Span,
        count: usize,
        output: *mut u8,
    ) -> c_int;
}

#[cfg(target_os = "none")]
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
#[cfg(target_os = "none")]
unsafe extern "C" {
    fn nb_hub_aes128_block(key: *const u8, input: *const u8, output: *mut u8) -> c_int;
}

#[cfg(target_os = "none")]
use core::cell::Cell;

#[cfg(any(target_os = "none", test))]
use aes::cipher::{
    Block, BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser,
    ParBlocksSizeUser,
    consts::{U1, U16},
    inout::InOut,
};

#[cfg(target_os = "none")]
pub(super) struct Aes128<'a> {
    pub key: &'a [u8; 16],
    pub failed: &'a Cell<bool>,
}

#[cfg(target_os = "none")]
impl BlockSizeUser for Aes128<'_> {
    type BlockSize = U16;
}

#[cfg(target_os = "none")]
impl ParBlocksSizeUser for Aes128<'_> {
    type ParBlocksSize = U1;
}

#[cfg(target_os = "none")]
impl BlockCipherEncrypt for Aes128<'_> {
    fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = U16>) {
        f.call(self);
    }
}

#[cfg(target_os = "none")]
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

// ---------------------------------------------------------------------------
// Hardware AES-256 (`nb_hub_aes256_block`) and Salamander PQ/FIPS-202 ABI
// ---------------------------------------------------------------------------

// SAFETY: These C symbols match Salamander's pinned native leaves
// (`rust/salamander/board/native/hub_crypto.h` and `native/pq/nb_pq_mlkem.h`).
// Every function uses the C ABI, runs synchronously solely over caller-supplied
// disjoint extents, retains no caller pointers, allocates no heap, wipes its
// internal/scratch state on return, and wipes outputs on error.
#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
unsafe extern "C" {
    fn nb_hub_aes256_block(key: *const u8, input: *const u8, output: *mut u8) -> c_int;
    fn nb_pq_zeroize(ptr: *mut u8, len: usize);
    fn nb_mlkem768_ek_from_seed(
        ek: *mut u8,
        coins: *const u8,
        scratch: *mut u8,
        scratch_len: usize,
    ) -> c_int;
    fn nb_mlkem768_encaps_from_seed(
        ct: *mut u8,
        ss: *mut u8,
        ek: *const u8,
        coins: *const u8,
        scratch: *mut u8,
        scratch_len: usize,
    ) -> c_int;
    fn nb_mlkem768_decaps_from_seed(
        ss: *mut u8,
        ct: *const u8,
        coins: *const u8,
        scratch: *mut u8,
        scratch_len: usize,
    ) -> c_int;
    fn nb_mlkem768_check_pk(ek: *const u8, scratch: *mut u8, scratch_len: usize) -> c_int;
    fn nb_fips202_shake256(out: *mut u8, outlen: usize, input: *const u8, inlen: usize) -> c_int;
    fn nb_fips202_sha3_256(out: *mut u8, input: *const u8, inlen: usize) -> c_int;
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
struct FaultLatch(core::cell::UnsafeCell<bool>);

// SAFETY: X3 (`riscv32imc-unknown-none-elf`) is single-core and Hub crypto runs
// synchronously and non-reentrantly on `loopTask`. `FaultLatch` is only touched
// inside `aes256_latch_op` with compiler barriers.
#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
unsafe impl Sync for FaultLatch {}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
static AES256_LATCH: FaultLatch = FaultLatch(core::cell::UnsafeCell::new(false));

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
fn aes256_latch_op(write: Option<bool>) -> bool {
    // SAFETY: Single-core non-reentrant `loopTask`; no concurrent access or
    // aliasing references outlive this brief read/write.
    unsafe {
        let slot = AES256_LATCH.0.get();
        let prev = core::ptr::read_volatile(slot);
        if let Some(next) = write {
            core::ptr::write_volatile(slot, next);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        prev
    }
}

#[cfg(all(not(target_os = "none"), test))]
mod host_aes256_latch {
    use core::cell::Cell;

    std::thread_local! {
        pub(super) static FAILED: Cell<bool> = const { Cell::new(false) };
        pub(super) static CALLS: Cell<usize> = const { Cell::new(0) };
        /// 1-based block call index to inject a simulated hardware failure (0 = off).
        pub(super) static FAIL_ON_CALL: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn latch_op(write: Option<bool>) -> bool {
        FAILED.with(|cell| {
            let prev = cell.get();
            if let Some(next) = write {
                cell.set(next);
            }
            prev
        })
    }

    pub(super) fn block_call(key: &[u8; 32], input: &[u8; 16], output: &mut [u8; 16]) -> bool {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        let n = CALLS.with(|c| {
            let next = c.get() + 1;
            c.set(next);
            next
        });
        let fail_at = FAIL_ON_CALL.with(Cell::get);
        if fail_at != 0 && n == fail_at {
            output.fill(0);
            return false;
        }
        let cipher = aes::Aes256::new(key.into());
        let mut block = (*input).into();
        cipher.encrypt_block(&mut block);
        output.copy_from_slice(&block);
        true
    }
}

#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
fn aes256_latch(write: Option<bool>) -> bool {
    #[cfg(all(target_os = "none", feature = "sdk-crypto"))]
    {
        aes256_latch_op(write)
    }
    #[cfg(all(not(target_os = "none"), test))]
    {
        host_aes256_latch::latch_op(write)
    }
}

/// Run an AES-256 AEAD operation under the scoped fail-closed hardware fault
/// latch, returning `(result, hardware_failed)`.
#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
pub(crate) fn with_aes256_latch<T>(f: impl FnOnce() -> T) -> (T, bool) {
    let _ = aes256_latch(Some(false));
    let out = f();
    let failed = aes256_latch(Some(false));
    (out, failed)
}

#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
use aes::cipher::{Key, KeyInit, KeySizeUser, consts::U32};
#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Hardware-backed AES-256 block cipher owning key material wiped on `Drop`,
/// failing closed via the scoped fault latch with zero `aes_soft` fallback.
#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
pub(crate) struct Aes256 {
    key: [u8; 32],
}
#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
impl Drop for Aes256 {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
impl ZeroizeOnDrop for Aes256 {}
#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
impl KeySizeUser for Aes256 {
    type KeySize = U32;
}
#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
impl KeyInit for Aes256 {
    fn new(key: &Key<Self>) -> Self {
        let mut owned = [0u8; 32];
        owned.copy_from_slice(key.as_slice());
        Self { key: owned }
    }
}
#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
impl BlockSizeUser for Aes256 {
    type BlockSize = U16;
}
#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
impl ParBlocksSizeUser for Aes256 {
    type ParBlocksSize = U1;
}
#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
impl BlockCipherEncrypt for Aes256 {
    fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = U16>) {
        f.call(self);
    }
}

#[cfg(any(all(target_os = "none", feature = "sdk-crypto"), test))]
impl BlockCipherEncBackend for Aes256 {
    fn encrypt_block(&self, mut block: InOut<'_, '_, Block<Self>>) {
        let input = Zeroizing::new(<[u8; 16]>::from(block.clone_in()));
        let output = block.get_out();
        if aes256_latch(None) {
            output.fill(0);
            return;
        }
        #[cfg(all(target_os = "none", feature = "sdk-crypto"))]
        let ok = {
            // SAFETY: `self.key` (`[u8; 32]`) and `input` (`Zeroizing<[u8; 16]>`)
            // are valid readable extents, and `output` (`&mut Block<Self>`) is a
            // disjoint, uniquely borrowed writable 16-byte extent for this
            // synchronous hardware AES-256 block call.
            unsafe {
                nb_hub_aes256_block(self.key.as_ptr(), input.as_ptr(), output.as_mut_ptr()) == 0
            }
        };
        #[cfg(all(not(target_os = "none"), test))]
        let ok = {
            let mut out = Zeroizing::new([0u8; 16]);
            let ok = host_aes256_latch::block_call(&self.key, &input, &mut out);
            output.copy_from_slice(&*out);
            ok
        };
        if !ok {
            output.fill(0);
            let _ = aes256_latch(Some(true));
        }
    }
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
fn map_pq_status(rc: c_int) -> Result<(), super::Error> {
    match rc {
        0 => Ok(()),
        -2 => Err(super::Error::Bounds),
        -4 => Err(super::Error::Key),
        _ => Err(super::Error::Seal),
    }
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
pub(super) fn pq_zeroize(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    // SAFETY: `buf` is a live, uniquely borrowed, writable byte slice.
    unsafe { nb_pq_zeroize(buf.as_mut_ptr(), buf.len()) }
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
pub(super) fn mlkem768_ek_from_seed(
    seed: &[u8; 64],
    ek: &mut [u8; 1184],
    scratch: &mut [u8],
) -> Result<(), super::Error> {
    // SAFETY: `ek` (1,184 B), `seed` (64 B), and `scratch` are disjoint valid
    // Rust-borrowed extents for this synchronous call; C wipes `scratch`.
    map_pq_status(unsafe {
        nb_mlkem768_ek_from_seed(
            ek.as_mut_ptr(),
            seed.as_ptr(),
            scratch.as_mut_ptr(),
            scratch.len(),
        )
    })
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
pub(super) fn mlkem768_encaps_from_seed(
    ek: &[u8; 1184],
    seed: &[u8; 32],
    ct: &mut [u8; 1088],
    ss: &mut [u8; 32],
    scratch: &mut [u8],
) -> Result<(), super::Error> {
    // SAFETY: `ct` (1,088 B), `ss` (32 B), `ek` (1,184 B), `seed` (32 B), and
    // `scratch` are disjoint valid extents for this synchronous call.
    map_pq_status(unsafe {
        nb_mlkem768_encaps_from_seed(
            ct.as_mut_ptr(),
            ss.as_mut_ptr(),
            ek.as_ptr(),
            seed.as_ptr(),
            scratch.as_mut_ptr(),
            scratch.len(),
        )
    })
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
pub(super) fn mlkem768_decaps_from_seed(
    ct: &[u8; 1088],
    seed: &[u8; 64],
    ss: &mut [u8; 32],
    scratch: &mut [u8],
) -> Result<(), super::Error> {
    // SAFETY: `ss` (32 B), `ct` (1,088 B), `seed` (64 B), and `scratch` are
    // disjoint valid extents for this synchronous call.
    map_pq_status(unsafe {
        nb_mlkem768_decaps_from_seed(
            ss.as_mut_ptr(),
            ct.as_ptr(),
            seed.as_ptr(),
            scratch.as_mut_ptr(),
            scratch.len(),
        )
    })
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
pub(super) fn mlkem768_check_pk(ek: &[u8; 1184], scratch: &mut [u8]) -> Result<(), super::Error> {
    // SAFETY: `ek` (1,184 B) and `scratch` are disjoint valid extents for this
    // synchronous call.
    map_pq_status(unsafe { nb_mlkem768_check_pk(ek.as_ptr(), scratch.as_mut_ptr(), scratch.len()) })
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
pub(super) fn shake256(input: &[u8], output: &mut [u8]) -> Result<(), super::Error> {
    // SAFETY: `input` and `output` are disjoint live slices for this
    // synchronous call; zero lengths are accepted by `nb_fips202_shake256`.
    map_pq_status(unsafe {
        nb_fips202_shake256(
            output.as_mut_ptr(),
            output.len(),
            input.as_ptr(),
            input.len(),
        )
    })
}

#[cfg(all(target_os = "none", feature = "sdk-crypto"))]
pub(super) fn sha3_256(input: &[u8], output: &mut [u8; 32]) -> Result<(), super::Error> {
    // SAFETY: `input` and 32-byte `output` are disjoint live slices for this
    // synchronous call; zero-length `input` is accepted by C.
    map_pq_status(unsafe { nb_fips202_sha3_256(output.as_mut_ptr(), input.as_ptr(), input.len()) })
}

#[cfg(all(not(target_os = "none"), test))]
#[path = "sdk_tests.rs"]
mod tests;
