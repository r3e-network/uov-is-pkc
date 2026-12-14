//! The C ABI under wrong lengths and null pointers.
//!
//! Every buffer handed to the ABI is a real allocation of the wire size; the fuzzer varies only the
//! *declared* length and whether a pointer is null. A declared length that is not the wire size must
//! be refused before any read, so this exercises the validation order without ever giving the
//! sanitizer a genuine out-of-bounds access to find.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use uov_is_pkc::ffi::*;
use uov_is_pkc::params::*;
use uov_is_pkc::{keypair_from_seed, sign, PublicKey, SecretKey, Signature};

static KEY: OnceLock<(PublicKey, SecretKey)> = OnceLock::new();

/// Vary the argument contract while using real storage for each item.
fn declared(choice: u8, n: usize) -> usize {
    match choice % 5 {
        0 => n,
        1 => n - 1,
        2 => n + 1,
        3 => 0,
        _ => usize::MAX,
    }
}

fuzz_target!(|data: &[u8]| {
    let byte = |index| data.get(index).copied().unwrap_or(0u8);
    let flags = byte(1);
    let len = |index, n| declared(byte(index), n);
    let seed = [17; SK_SEED_BYTES];
    let (pk, sk) = KEY.get_or_init(|| keypair_from_seed(&seed));
    let m = data.get(5..).unwrap_or_default();
    let msg = if flags & 1 != 0 {
        std::ptr::null()
    } else {
        m.as_ptr()
    };
    let valid_msg = m.is_empty() || !msg.is_null();
    let salt = [34; SALT_BYTES];
    match byte(0) % 3 {
        0 => {
            let mut public = vec![0xa5; PUBLIC_KEY_BYTES];
            let mut secret = vec![0xa5; SECRET_KEY_BYTES];
            let a = len(2, public.len());
            let b = len(3, secret.len());
            let c = len(4, seed.len());
            let output = if flags & 1 != 0 {
                std::ptr::null_mut()
            } else {
                public.as_mut_ptr()
            };
            let ok = !output.is_null() && a == public.len() && b == secret.len() && c == seed.len();
            let code =
                unsafe { uov_is_pkc_keypair(output, a, secret.as_mut_ptr(), b, seed.as_ptr(), c) };
            if ok {
                assert_eq!(code, UOV_IS_PKC_OK);
                assert_eq!(public, pk.as_bytes());
                assert_eq!(secret, sk.as_bytes());
            } else {
                assert_eq!(code, UOV_IS_PKC_INVALID_ARGUMENT);
                assert!(public.iter().chain(&secret).all(|v| *v == 0xa5));
            }
        }
        1 => {
            let mut sig = [0xa5; SIGNATURE_BYTES];
            let a = len(2, sig.len());
            let b = len(3, sk.as_bytes().len());
            let c = len(4, salt.len());
            let ok = valid_msg && a == sig.len() && b == SECRET_KEY_BYTES && c == salt.len();
            let code = unsafe {
                uov_is_pkc_sign(
                    sig.as_mut_ptr(),
                    a,
                    msg,
                    m.len(),
                    sk.as_bytes().as_ptr(),
                    b,
                    salt.as_ptr(),
                    c,
                )
            };
            if ok {
                assert_eq!(code, UOV_IS_PKC_OK);
                assert_eq!(sig, sign(sk, m, &salt).unwrap().as_bytes());
            } else {
                assert_eq!(code, UOV_IS_PKC_INVALID_ARGUMENT);
                assert_eq!(sig, [0xa5; SIGNATURE_BYTES]);
            }
        }
        _ => {
            let mut bytes = sign(sk, m, &salt).unwrap().as_bytes().to_vec();
            bytes[byte(4) as usize % SIGNATURE_BYTES] ^= flags & 0xf0;
            let a = len(2, PUBLIC_KEY_BYTES);
            let b = len(3, SIGNATURE_BYTES);
            let code = unsafe {
                uov_is_pkc_verify(msg, m.len(), pk.as_bytes().as_ptr(), a, bytes.as_ptr(), b)
            };
            let expected = if !valid_msg || a != PUBLIC_KEY_BYTES || b != SIGNATURE_BYTES {
                UOV_IS_PKC_INVALID_ARGUMENT
            } else if uov_is_pkc::verify(pk, m, &Signature::from_bytes(bytes).unwrap()) {
                UOV_IS_PKC_OK
            } else {
                UOV_IS_PKC_INVALID_SIGNATURE
            };
            assert_eq!(code, expected);
        }
    }
});
