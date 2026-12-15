//! The C ABI.
//!
//! Every entry point takes explicit buffer lengths and validates them before reading, so a caller
//! that passes a short buffer gets `UOV_IS_PKC_INVALID_ARGUMENT` instead of an out-of-bounds read.
//! Unwinding Rust panics are mapped to the internal error code. Key material is read in place from the caller's
//! buffers; verification through this ABI allocates nothing.
//!
//! The header `include/uov_is_pkc.h` is the normative description of this interface.

use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::keys::keypair_from_seed;
use crate::params::{
    PUBLIC_KEY_BYTES, SALT_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES, SK_SEED_BYTES,
};
use crate::sign::sign_wire;
use crate::verify::verify_wire;

/// The operation succeeded; for verification, the signature is valid.
pub const UOV_IS_PKC_OK: i32 = 0;
/// The signature is not valid for the message and key.
pub const UOV_IS_PKC_INVALID_SIGNATURE: i32 = -1;
/// A pointer was null or a buffer was not the exact wire length.
pub const UOV_IS_PKC_INVALID_ARGUMENT: i32 = -2;
/// Signing exhausted every vinegar sample without an invertible oil system.
pub const UOV_IS_PKC_SIGNING_FAILED: i32 = -3;
/// An internal fault was caught; the operation did not run to completion.
pub const UOV_IS_PKC_INTERNAL_ERROR: i32 = -4;

/// Check the address arithmetic required by slice::from_raw_parts. A C
/// caller still has to supply a real allocation valid for the whole range.
fn representable(ptr: *const u8, len: usize) -> bool {
    len == 0
        || (!ptr.is_null() && len <= isize::MAX as usize && ptr.addr().checked_add(len).is_some())
}

/// Validate a nonempty output range against all other arguments before
/// any reference exists. Empty messages never overlap a writable buffer.
fn valid_output(out: *mut u8, len: usize, others: &[(*const u8, usize)]) -> bool {
    representable(out, len)
        && others.iter().all(|&(p, n)| {
            representable(p, n)
                && (n == 0 || out.addr() + len <= p.addr() || p.addr() + n <= out.addr())
        })
}

/// # Safety
///
/// A representable nonempty range must lie in a single live allocation
/// initialized for reads and remain immutable throughout the borrow.
unsafe fn borrow<'a>(pointer: *const u8, length: usize) -> Option<&'a [u8]> {
    if length == 0 {
        return Some(&[]);
    }
    if !representable(pointer, length) {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(pointer, length) })
}

/// Runs `body`, converting a panic into `UOV_IS_PKC_INTERNAL_ERROR`.
fn guarded(body: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or(UOV_IS_PKC_INTERNAL_ERROR)
}

/// The wire size of a compressed public key, 66,576 bytes.
#[unsafe(no_mangle)]
pub extern "C" fn uov_is_pkc_public_key_bytes() -> usize {
    PUBLIC_KEY_BYTES
}

/// The wire size of a secret key, 348,704 bytes.
#[unsafe(no_mangle)]
pub extern "C" fn uov_is_pkc_secret_key_bytes() -> usize {
    SECRET_KEY_BYTES
}

/// The wire size of a signature, 96 bytes.
#[unsafe(no_mangle)]
pub extern "C" fn uov_is_pkc_signature_bytes() -> usize {
    SIGNATURE_BYTES
}

/// The size of the seed a key pair is generated from, 32 bytes.
#[unsafe(no_mangle)]
pub extern "C" fn uov_is_pkc_seed_bytes() -> usize {
    SK_SEED_BYTES
}

/// The size of a signature salt, 16 bytes.
#[unsafe(no_mangle)]
pub extern "C" fn uov_is_pkc_salt_bytes() -> usize {
    SALT_BYTES
}

/// Generates a key pair from `seed`, writing the compressed public key and the secret key.
///
/// Returns `UOV_IS_PKC_OK`, or `UOV_IS_PKC_INVALID_ARGUMENT` when a pointer is null or a buffer is
/// not exactly the wire length.
///
/// # Safety
///
/// Each nonempty, representable range must be valid for its declared
/// length. Inputs must be initialized and immutable during the call.
/// Outputs must be writable and inaccessible to other threads.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uov_is_pkc_keypair(
    public_key: *mut u8,
    public_key_len: usize,
    secret_key: *mut u8,
    secret_key_len: usize,
    seed: *const u8,
    seed_len: usize,
) -> i32 {
    guarded(|| {
        if public_key_len != PUBLIC_KEY_BYTES
            || secret_key_len != SECRET_KEY_BYTES
            || seed_len != SK_SEED_BYTES
            || !valid_output(
                public_key,
                public_key_len,
                &[(secret_key, secret_key_len), (seed, seed_len)],
            )
            || !valid_output(secret_key, secret_key_len, &[(seed, seed_len)])
        {
            return UOV_IS_PKC_INVALID_ARGUMENT;
        }
        let Some(seed) = (unsafe { borrow(seed, seed_len) }) else {
            return UOV_IS_PKC_INVALID_ARGUMENT;
        };
        let seed: &[u8; SK_SEED_BYTES] = seed.try_into().expect("length checked above");
        let (pk, sk) = keypair_from_seed(seed);
        // Raw copies allow ordinary, uninitialized C output storage.
        unsafe {
            public_key.copy_from_nonoverlapping(pk.as_bytes().as_ptr(), PUBLIC_KEY_BYTES);
            secret_key.copy_from_nonoverlapping(sk.as_bytes().as_ptr(), SECRET_KEY_BYTES);
        }
        UOV_IS_PKC_OK
    })
}

/// Signs `message` under `secret_key` with `salt`, writing the 96-byte signature.
///
/// Returns `UOV_IS_PKC_OK`, `UOV_IS_PKC_INVALID_ARGUMENT` or `UOV_IS_PKC_SIGNING_FAILED`.
///
/// # Safety
///
/// Each nonempty, representable range must be valid for its declared
/// length. Inputs must be initialized and immutable during the call.
/// Outputs must be writable and inaccessible to other threads.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uov_is_pkc_sign(
    signature: *mut u8,
    signature_len: usize,
    message: *const u8,
    message_len: usize,
    secret_key: *const u8,
    secret_key_len: usize,
    salt: *const u8,
    salt_len: usize,
) -> i32 {
    guarded(|| {
        if signature_len != SIGNATURE_BYTES
            || secret_key_len != SECRET_KEY_BYTES
            || salt_len != SALT_BYTES
            || !valid_output(
                signature,
                signature_len,
                &[
                    (message, message_len),
                    (secret_key, secret_key_len),
                    (salt, salt_len),
                ],
            )
        {
            return UOV_IS_PKC_INVALID_ARGUMENT;
        }
        let Some(message) = (unsafe { borrow(message, message_len) }) else {
            return UOV_IS_PKC_INVALID_ARGUMENT;
        };
        let Some(secret_key) = (unsafe { borrow(secret_key, secret_key_len) }) else {
            return UOV_IS_PKC_INVALID_ARGUMENT;
        };
        let Some(salt) = (unsafe { borrow(salt, salt_len) }) else {
            return UOV_IS_PKC_INVALID_ARGUMENT;
        };
        let salt: &[u8; SALT_BYTES] = salt.try_into().expect("length checked above");

        match sign_wire(secret_key, message, salt) {
            Ok(signed) => {
                // The validated destination is disjoint from the newly created signature.
                unsafe {
                    signature.copy_from_nonoverlapping(signed.as_bytes().as_ptr(), SIGNATURE_BYTES)
                };
                UOV_IS_PKC_OK
            }
            Err(_) => UOV_IS_PKC_SIGNING_FAILED,
        }
    })
}

/// Verifies that `signature` is a signature of `message` under `public_key`.
///
/// Returns `UOV_IS_PKC_OK` when the signature is valid, `UOV_IS_PKC_INVALID_SIGNATURE` when it is
/// not, and `UOV_IS_PKC_INVALID_ARGUMENT` when a pointer is null or a buffer is the wrong length.
///
/// # Safety
///
/// Each nonempty, representable range must be valid for its declared
/// length. Inputs must be initialized and immutable during the call.
/// Outputs must be writable and inaccessible to other threads.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uov_is_pkc_verify(
    message: *const u8,
    message_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> i32 {
    guarded(|| {
        if public_key_len != PUBLIC_KEY_BYTES || signature_len != SIGNATURE_BYTES {
            return UOV_IS_PKC_INVALID_ARGUMENT;
        }
        let Some(message) = (unsafe { borrow(message, message_len) }) else {
            return UOV_IS_PKC_INVALID_ARGUMENT;
        };
        let Some(public_key) = (unsafe { borrow(public_key, public_key_len) }) else {
            return UOV_IS_PKC_INVALID_ARGUMENT;
        };
        let Some(signature) = (unsafe { borrow(signature, signature_len) }) else {
            return UOV_IS_PKC_INVALID_ARGUMENT;
        };

        // The caller's buffers are read in place: no owned copy of the key is made, so there is
        // nothing to allocate and, for the secret key, no second copy to wipe afterwards.
        if verify_wire(public_key, message, signature) {
            UOV_IS_PKC_OK
        } else {
            UOV_IS_PKC_INVALID_SIGNATURE
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_ranges_must_fit_one_rust_slice() {
        let mut bytes = [0u8; 4];
        let p = bytes.as_mut_ptr();
        assert!(!representable(p, usize::MAX));
        assert!(!representable(p, isize::MAX as usize + 1));
        assert!(!representable(
            std::ptr::without_provenance(usize::MAX - 1),
            2
        ));
        assert!(!valid_output(p, 2, &[(p, usize::MAX)]));
        assert!(valid_output(p, 4, &[(p, 0)]));
        assert!(representable(std::ptr::null(), 0));
        assert!(!representable(std::ptr::null(), 1));
        assert_eq!(
            guarded(|| panic!("caught unwind")),
            UOV_IS_PKC_INTERNAL_ERROR
        );
    }

    #[test]
    fn the_abi_reports_the_wire_sizes() {
        assert_eq!(uov_is_pkc_public_key_bytes(), PUBLIC_KEY_BYTES);
        assert_eq!(uov_is_pkc_secret_key_bytes(), SECRET_KEY_BYTES);
        assert_eq!(uov_is_pkc_signature_bytes(), SIGNATURE_BYTES);
        assert_eq!(uov_is_pkc_seed_bytes(), SK_SEED_BYTES);
        assert_eq!(uov_is_pkc_salt_bytes(), SALT_BYTES);
    }

    #[test]
    fn the_sizes_agree_with_the_macros_in_the_header() {
        // `include/uov_is_pkc.h` publishes these as compile-time macros so a C caller does not have
        // to make a call to learn them. This test is what keeps the two from drifting apart.
        assert_eq!(uov_is_pkc_public_key_bytes(), 66_576);
        assert_eq!(uov_is_pkc_secret_key_bytes(), 348_704);
        assert_eq!(uov_is_pkc_signature_bytes(), 96);
        assert_eq!(uov_is_pkc_seed_bytes(), 32);
        assert_eq!(uov_is_pkc_salt_bytes(), 16);
    }

    #[test]
    fn a_wrong_length_is_an_invalid_argument_and_never_a_read() {
        let mut public_key = vec![0u8; PUBLIC_KEY_BYTES];
        let mut secret_key = vec![0u8; SECRET_KEY_BYTES];
        let seed = [0u8; SK_SEED_BYTES];

        // A public key buffer one byte short is refused before anything is written.
        let code = unsafe {
            uov_is_pkc_keypair(
                public_key.as_mut_ptr(),
                PUBLIC_KEY_BYTES - 1,
                secret_key.as_mut_ptr(),
                SECRET_KEY_BYTES,
                seed.as_ptr(),
                SK_SEED_BYTES,
            )
        };
        assert_eq!(code, UOV_IS_PKC_INVALID_ARGUMENT);

        // A null pointer is refused too.
        let code = unsafe {
            uov_is_pkc_keypair(
                std::ptr::null_mut(),
                PUBLIC_KEY_BYTES,
                secret_key.as_mut_ptr(),
                SECRET_KEY_BYTES,
                seed.as_ptr(),
                SK_SEED_BYTES,
            )
        };
        assert_eq!(code, UOV_IS_PKC_INVALID_ARGUMENT);
    }

    #[test]
    fn the_abi_round_trips_a_key_pair_a_signature_and_a_verification() {
        let mut public_key = vec![0u8; PUBLIC_KEY_BYTES];
        let mut secret_key = vec![0u8; SECRET_KEY_BYTES];
        let seed = [0x42u8; SK_SEED_BYTES];

        assert_eq!(
            unsafe {
                uov_is_pkc_keypair(
                    public_key.as_mut_ptr(),
                    PUBLIC_KEY_BYTES,
                    secret_key.as_mut_ptr(),
                    SECRET_KEY_BYTES,
                    seed.as_ptr(),
                    SK_SEED_BYTES,
                )
            },
            UOV_IS_PKC_OK
        );

        let message = b"the quick brown fox";
        let salt = [0x24u8; SALT_BYTES];
        let mut signature = vec![0u8; SIGNATURE_BYTES];
        assert_eq!(
            unsafe {
                uov_is_pkc_sign(
                    signature.as_mut_ptr(),
                    SIGNATURE_BYTES,
                    message.as_ptr(),
                    message.len(),
                    secret_key.as_ptr(),
                    SECRET_KEY_BYTES,
                    salt.as_ptr(),
                    SALT_BYTES,
                )
            },
            UOV_IS_PKC_OK
        );

        assert_eq!(
            unsafe {
                uov_is_pkc_verify(
                    message.as_ptr(),
                    message.len(),
                    public_key.as_ptr(),
                    PUBLIC_KEY_BYTES,
                    signature.as_ptr(),
                    SIGNATURE_BYTES,
                )
            },
            UOV_IS_PKC_OK
        );

        // A different message is rejected as an invalid signature, not as a fault.
        let other = b"the quick brown fix";
        assert_eq!(
            unsafe {
                uov_is_pkc_verify(
                    other.as_ptr(),
                    other.len(),
                    public_key.as_ptr(),
                    PUBLIC_KEY_BYTES,
                    signature.as_ptr(),
                    SIGNATURE_BYTES,
                )
            },
            UOV_IS_PKC_INVALID_SIGNATURE
        );
    }
}
