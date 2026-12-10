#[cfg(all(not(target_os = "none"), test))]
mod inner {
    use super::super::*;
    use aes::cipher::consts::U12;
    use aes_gcm::{AesGcm, aead::AeadInOut};
    use aes_gcm_siv::{AesGcmSiv, Nonce, Tag};

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let b = s.as_bytes();
        assert_eq!(b.len(), 2 * N);
        let mut out = [0u8; N];
        for i in 0..N {
            out[i] = u8::from_str_radix(core::str::from_utf8(&b[2 * i..2 * i + 2]).unwrap(), 16)
                .unwrap();
        }
        out
    }

    fn reset_fault(fail_on_call: usize) {
        host_aes256_latch::CALLS.with(|c| c.set(0));
        host_aes256_latch::FAIL_ON_CALL.with(|c| c.set(fail_on_call));
    }

    #[test]
    fn fips197_aes256_kat_and_zeroize_on_drop() {
        fn requires_zeroize<T: ZeroizeOnDrop>() {}
        requires_zeroize::<Aes256>();

        reset_fault(0);
        // NIST FIPS 197 Appendix C.3 (AES-256).
        let key = hex::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let pt = hex::<16>("00112233445566778899aabbccddeeff");
        let expected = hex::<16>("8ea2b7ca516745bfeafc49904b496089");
        let (ct, failed) = with_aes256_latch(|| {
            let cipher = Aes256::new(&key.into());
            let mut block: Block<Aes256> = pt.into();
            BlockCipherEncrypt::encrypt_block(&cipher, &mut block);
            let out: [u8; 16] = block.into();
            out
        });
        assert!(!failed);
        assert_eq!(ct, expected);
    }

    #[test]
    fn rfc8452_aes256_gcm_siv_kat_and_fault_latch_negative_control() {
        // RFC 8452 Appendix C.2 (AES-256-GCM-SIV, 8-byte plaintext, empty AAD).
        let key = hex::<32>("0100000000000000000000000000000000000000000000000000000000000000");
        let nonce = hex::<12>("030000000000000000000000");
        let aad = b"";
        let plain = hex::<8>("0100000000000000");
        let expected_ct = hex::<8>("c2ef328e5c71c83b");
        let expected_tag = hex::<16>("843122130f7364b761e0b97427e3df28");

        reset_fault(0);
        let mut buf = plain;
        let (tag_res, failed) = with_aes256_latch(|| {
            AesGcmSiv::<Aes256>::new(&key.into()).encrypt_inout_detached(
                &Nonce::from(nonce),
                aad,
                (&mut buf[..]).into(),
            )
        });
        let total_calls = host_aes256_latch::CALLS.with(core::cell::Cell::get);
        assert!(!failed);
        assert!(total_calls >= 6);
        let tag: [u8; 16] = tag_res.unwrap().into();
        assert_eq!(buf, expected_ct);
        assert_eq!(tag, expected_tag);

        // Decrypt KAT.
        reset_fault(0);
        let (dec_res, failed) = with_aes256_latch(|| {
            AesGcmSiv::<Aes256>::new(&key.into()).decrypt_inout_detached(
                &Nonce::from(nonce),
                aad,
                (&mut buf[..]).into(),
                &Tag::from(tag),
            )
        });
        assert!(!failed);
        assert!(dec_res.is_ok());
        assert_eq!(buf, plain);

        // Hardware-fault-latch negative control: failing ANY single AES-256 block
        // call must latch `failed == true` and prevent further hardware calls.
        for fail_idx in 1..=total_calls {
            reset_fault(fail_idx);
            let mut buf = plain;
            let (_res, failed) = with_aes256_latch(|| {
                AesGcmSiv::<Aes256>::new(&key.into()).encrypt_inout_detached(
                    &Nonce::from(nonce),
                    aad,
                    (&mut buf[..]).into(),
                )
            });
            assert!(failed, "GCM-SIV missed hardware fault at block {fail_idx}");
            let calls_after = host_aes256_latch::CALLS.with(core::cell::Cell::get);
            assert_eq!(
                calls_after, fail_idx,
                "fault latch must stop hardware calls after fault {fail_idx}"
            );
        }

        // AES-256-GCM NIST KAT + fault-latch control.
        let gcm_key = [0u8; 32];
        let gcm_nonce = [0u8; 12];
        let mut gcm_buf = [0u8; 16];
        reset_fault(0);
        let (gcm_tag, failed) = with_aes256_latch(|| {
            AesGcm::<Aes256, U12>::new(&gcm_key.into()).encrypt_inout_detached(
                (&gcm_nonce).into(),
                b"",
                (&mut gcm_buf[..]).into(),
            )
        });
        let gcm_calls = host_aes256_latch::CALLS.with(core::cell::Cell::get);
        assert!(!failed);
        assert_eq!(gcm_buf, hex::<16>("cea7403d4d606b6e074ec5d3baf39d18"));
        assert_eq!(
            gcm_tag.unwrap().as_slice(),
            &hex::<16>("d0d1c8a799996bf0265b98b5d48ab919")
        );
        for fail_idx in 1..=gcm_calls {
            reset_fault(fail_idx);
            let mut gcm_buf = [0u8; 16];
            let (_res, failed) = with_aes256_latch(|| {
                AesGcm::<Aes256, U12>::new(&gcm_key.into()).encrypt_inout_detached(
                    (&gcm_nonce).into(),
                    b"",
                    (&mut gcm_buf[..]).into(),
                )
            });
            assert!(
                failed,
                "AES-256-GCM missed hardware fault at block {fail_idx}"
            );
            assert_eq!(
                host_aes256_latch::CALLS.with(core::cell::Cell::get),
                fail_idx
            );
        }
        reset_fault(0);
    }
}
