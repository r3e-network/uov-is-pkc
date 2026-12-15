//! UOV-Is-pkc, the `OV(16,160,64)-pkc` instance of the Unbalanced Oil and Vinegar signature scheme.
//!
//! This crate is an independent implementation of the parameter set and wire format published by the
//! `pqov` reference implementation, written for use as a native library behind a C ABI as well as
//! from Rust directly.
//!
//! # Sizes
//!
//! | Item | Bytes |
//! |---|---|
//! | compressed public key | 66,576 |
//! | secret key | 348,704 |
//! | signature | 96 |
//! | key-pair seed | 32 |
//! | signature salt | 16 |
//!
//! The public key is *compressed*: it carries a 16-byte seed from which the vinegar parts of the
//! public map are regenerated, which is what keeps it 66,576 bytes instead of 412,160. Verification
//! regenerates those parts from the seed as it goes, through a small window, so it does not need a
//! 412,160-byte buffer.
//!
//! # Example
//!
//! ```
//! use uov_is_pkc::{keypair_from_seed, sign, verify, SALT_BYTES, SK_SEED_BYTES};
//!
//! let (public_key, secret_key) = keypair_from_seed(&[7u8; SK_SEED_BYTES]);
//! let salt = [0x11u8; SALT_BYTES]; // in production, from a cryptographically secure source
//! let signature = sign(&secret_key, b"a message", &salt).unwrap();
//!
//! assert!(verify(&public_key, b"a message", &signature));
//! assert!(!verify(&public_key, b"another message", &signature));
//! ```
//!
//! # Determinism
//!
//! Key generation is a pure function of the 32-byte seed, and signing is a pure function of the
//! secret key, the message and the 16-byte salt. Neither reads a random source, so every vector in
//! the test suite is reproducible.
//!
//! # Security posture
//!
//! Key generation and signing use arithmetic for secret multipliers on every
//! backend. Verification can index tables using public data and compares the
//! final digest with constant-time equality. The signing retry count depends
//! on the sampled system. These design properties are not a timing proof.
//! See [VALIDATION.md](https://github.com/r3e-network/uov-is-pkc/blob/main/VALIDATION.md) for the
//! checked contracts and limits.

#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod ffi;
pub mod gf16;
pub mod hash;
pub mod keys;
pub mod params;
pub mod prng;
pub mod publicmap;
pub mod sign;
pub mod verify;
mod workspace;

pub use keys::{Error, PublicKey, SecretKey, Signature, keypair_from_seed};
pub use params::{
    PK_SEED_BYTES, PUBLIC_KEY_BYTES, SALT_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES, SK_SEED_BYTES,
};
pub use sign::sign;
pub use verify::{verify, verify_expanded};
