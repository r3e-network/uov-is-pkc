//! Determinism and message binding for fixed and generated test keys.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use uov_is_pkc::keys::{PublicKey, SecretKey};
use uov_is_pkc::params::{SALT_BYTES, SK_SEED_BYTES};
use uov_is_pkc::{sign, verify, verify_expanded};

static KEY: OnceLock<(PublicKey, SecretKey)> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let Some((salt, body)) = data.split_first_chunk::<SALT_BYTES>() else {
        return;
    };
    // A single extra selector bit switches to fresh seed material. Most
    // executions still exercise signing without paying for key generation.
    let generated;
    let ((pk, sk), message) = match body.split_first_chunk::<SK_SEED_BYTES>() {
        Some((seed, message)) if salt[0] & 1 == 0 => {
            generated = uov_is_pkc::keypair_from_seed(seed);
            (&generated, message)
        }
        _ => (
            KEY.get_or_init(|| uov_is_pkc::keypair_from_seed(&[0xa3; SK_SEED_BYTES])),
            body,
        ),
    };

    let signature = sign(sk, message, salt).expect("signing succeeds for any message");
    assert!(
        verify(pk, message, &signature),
        "a fresh signature must verify"
    );

    assert!(verify_expanded(&pk.expand(), message, &signature));

    // Determinism: the same inputs give the same bytes.
    let again = sign(sk, message, salt).unwrap();
    assert_eq!(signature.as_bytes(), again.as_bytes());

    // Binding: extending the message must invalidate the signature.
    let mut longer = message.to_vec();
    longer.push(0x00);
    assert!(!verify(pk, &longer, &signature));

    // Binding: a different salt must give a different signature.
    let mut other_salt = *salt;
    other_salt[0] ^= 0x01;
    let other = sign(sk, message, &other_salt).unwrap();
    assert_ne!(signature.as_bytes(), other.as_bytes());
    assert!(verify(pk, message, &other));
});
