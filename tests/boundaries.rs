//! Boundary checks for the fixed-width arithmetic and C wire interfaces.

use uov_is_pkc::{ffi::*, gf16, params::*};

#[test]
fn packed_product_is_two_independent_field_products() {
    for byte in 0..=u8::MAX {
        for s in 0..=u8::MAX {
            let expected = gf16::mul(byte, s) | (gf16::mul(byte >> 4, s) << 4);
            assert_eq!(gf16::packed_mul(byte, s), expected);
        }
    }
}

#[test]
#[should_panic(expected = "eliminate needs at most 64 rows")]
fn reject_an_oversized_linear_system_before_dispatch() {
    gf16::eliminate(&mut [[0; 32]; 65], &mut [0; 65], &mut [0; 65], &mut [0; 65]);
}

#[test]
#[should_panic(expected = "compressed public key is 66576 bytes")]
fn expand_public_key_checks_the_wire_length_in_every_profile() {
    let _ = uov_is_pkc::keys::expand_public_key(&[0; PUBLIC_KEY_BYTES - 1]);
}

#[test]
fn zero_width_sums_are_empty_on_all_backends() {
    gf16::madd_run(&mut [], &[1, 2], &[]);
    gf16::madd_run_public(&mut [], &[1, 2], &[]);
}

#[test]
fn reject_aliases_without_modifying_the_backing_storage() {
    let mut bytes = vec![0xa5; SECRET_KEY_BYTES + PUBLIC_KEY_BYTES];
    let out = bytes.as_mut_ptr();
    let seed = [7; SK_SEED_BYTES];
    let salt = [1; SALT_BYTES];
    // All allocated ranges are valid. The last byte of one output is
    // also the first of the other, so no write may be attempted.
    unsafe {
        assert_eq!(
            uov_is_pkc_keypair(
                out,
                PUBLIC_KEY_BYTES,
                out.add(PUBLIC_KEY_BYTES - 1),
                SECRET_KEY_BYTES,
                seed.as_ptr(),
                seed.len()
            ),
            UOV_IS_PKC_INVALID_ARGUMENT
        );
        assert_eq!(
            uov_is_pkc_keypair(
                out,
                PUBLIC_KEY_BYTES,
                out.add(PUBLIC_KEY_BYTES),
                SECRET_KEY_BYTES,
                out.add(PUBLIC_KEY_BYTES),
                SK_SEED_BYTES
            ),
            UOV_IS_PKC_INVALID_ARGUMENT
        );
        assert_eq!(
            uov_is_pkc_keypair(
                out,
                PUBLIC_KEY_BYTES,
                out.add(PUBLIC_KEY_BYTES),
                SECRET_KEY_BYTES,
                out,
                SK_SEED_BYTES
            ),
            UOV_IS_PKC_INVALID_ARGUMENT
        );
        for (msg, sk, s) in [
            (
                out.cast_const(),
                out.add(PUBLIC_KEY_BYTES).cast_const(),
                salt.as_ptr(),
            ),
            (seed.as_ptr(), out.cast_const(), salt.as_ptr()),
            (
                seed.as_ptr(),
                out.add(PUBLIC_KEY_BYTES).cast_const(),
                out.cast_const(),
            ),
        ] {
            assert_eq!(
                uov_is_pkc_sign(
                    out,
                    SIGNATURE_BYTES,
                    msg,
                    1,
                    sk,
                    SECRET_KEY_BYTES,
                    s,
                    SALT_BYTES
                ),
                UOV_IS_PKC_INVALID_ARGUMENT
            );
        }
    }
    assert!(bytes.iter().all(|x| *x == 0xa5));
}

#[test]
fn adjacent_outputs_and_empty_message_are_legal() {
    let mut keys = vec![0; PUBLIC_KEY_BYTES + SECRET_KEY_BYTES];
    let key = keys.as_mut_ptr();
    let mut sig = [0; SIGNATURE_BYTES];
    let salt = [5; SALT_BYTES];
    let seed = [8; SK_SEED_BYTES];
    unsafe {
        let sk = key.add(PUBLIC_KEY_BYTES);
        assert_eq!(
            uov_is_pkc_keypair(
                key,
                PUBLIC_KEY_BYTES,
                sk,
                SECRET_KEY_BYTES,
                seed.as_ptr(),
                seed.len()
            ),
            UOV_IS_PKC_OK
        );
        assert_eq!(
            uov_is_pkc_sign(
                sig.as_mut_ptr(),
                sig.len(),
                std::ptr::null(),
                0,
                sk,
                SECRET_KEY_BYTES,
                salt.as_ptr(),
                salt.len()
            ),
            UOV_IS_PKC_OK
        );
        assert_eq!(
            uov_is_pkc_verify(
                std::ptr::null(),
                0,
                key,
                PUBLIC_KEY_BYTES,
                sig.as_ptr(),
                sig.len()
            ),
            UOV_IS_PKC_OK
        );
    }
}

#[test]
fn exhausted_signing_preserves_the_output() {
    let bad = vec![0; SECRET_KEY_BYTES];
    let mut sig = [0xa5; SIGNATURE_BYTES];
    let salt = [5; SALT_BYTES];
    let code = unsafe {
        uov_is_pkc_sign(
            sig.as_mut_ptr(),
            sig.len(),
            std::ptr::null(),
            0,
            bad.as_ptr(),
            bad.len(),
            salt.as_ptr(),
            salt.len(),
        )
    };
    assert_eq!(code, UOV_IS_PKC_SIGNING_FAILED);
    assert_eq!(sig, [0xa5; SIGNATURE_BYTES]);
}

#[test]
fn elimination_and_substitution_agree_for_every_supported_dimension() {
    for n in 0..=64 {
        let mut rows = vec![[0u8; 32]; n];
        let expected: Vec<u8> = (0..n).map(|i| (i as u8 * 3) & 15).collect();
        let mut rhs = expected.clone();
        for (i, row) in rows.iter_mut().enumerate() {
            gf16::set(row, i, 1);
            if i > 0 {
                gf16::set(row, i - 1, 1);
                rhs[i] ^= expected[i - 1];
            }
        }
        let mut solution = vec![0; n];
        assert_eq!(
            gf16::eliminate(&mut rows, &mut rhs, &mut vec![0; n], &mut vec![0; n]),
            1
        );
        gf16::back_substitute(&rows, &rhs, &mut solution);
        assert_eq!(solution, expected, "dimension {n}");
    }
}
