//! Verification.
//!
//! A signature `w || salt` is valid for a message under a public key when the public map evaluated
//! at `w` equals `H(message || salt)`. The comparison is constant-time, so a verifier reveals nothing
//! about how much of a signature was right.
//!
//! # Amortising the expansion
//!
//! Regenerating the vinegar parts of the public map from the seed is about two thirds of the
//! cost of a one-shot [`verify`]. A verifier that checks many signatures under one key — a block
//! validator, a batch endpoint — should expand once with [`crate::keys::expand_public_key`] and use
//! [`verify_expanded`] for each signature, which leaves only the map evaluation and one hash.
//!
//! One-shot verification does not expand the key into a buffer. On x86-64 with VAES the keystream
//! is multiplied into the accumulator directly from the encryption registers; the portable path
//! streams the expansion through a fixed 16 KiB window. Either way a verifier that calls it
//! interleaved with other work allocates nothing per signature; see [`crate::publicmap`] for why
//! that matters.

use subtle::ConstantTimeEq;

use crate::hash;
use crate::keys::{PublicKey, Signature};
use crate::params::*;
use crate::publicmap;

/// Answers whether `signature` is a valid signature of `message` under `public_key`.
///
/// Expands the key on every call, without allocating for it. See [`verify_expanded`] when the same
/// key is used repeatedly.
pub fn verify(public_key: &PublicKey, message: &[u8], signature: &Signature) -> bool {
    verify_wire(public_key.as_bytes(), message, signature.as_bytes())
}

/// Answers whether `signature` is a valid signature of `message` under an already-expanded key.
///
/// `expanded` is `P1 || P2 || P3` as produced by [`crate::keys::expand_public_key`]. A buffer of any
/// other length is rejected rather than trusted: this entry point takes caller-supplied bytes, so
/// it validates them instead of relying on the caller having got the size right.
pub fn verify_expanded(expanded: &[u8], message: &[u8], signature: &Signature) -> bool {
    if expanded.len() != EXPANDED_PUBLIC_KEY_BYTES {
        return false;
    }
    let (w, salt) = signature.as_bytes().split_at(N_BYTE);
    matches(publicmap::evaluate(expanded, w), message, salt)
}

/// [`verify`] on the wire form of the key and the signature, for callers that hold raw bytes.
///
/// Both buffers must already be the exact wire length; the C ABI checks before calling.
pub(crate) fn verify_wire(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    assert_eq!(public_key.len(), PUBLIC_KEY_BYTES, "public key size");
    assert_eq!(signature.len(), SIGNATURE_BYTES, "signature size");

    let (seed, p3) = public_key.split_at(PK_SEED_BYTES);
    let (w, salt) = signature.split_at(N_BYTE);
    matches(publicmap::evaluate_compressed(seed, p3, w), message, salt)
}

/// Answers whether the public map's value `evaluated` is the digest the signature claims.
fn matches(evaluated: [u8; M_BYTE], message: &[u8], salt: &[u8]) -> bool {
    let mut expected = [0u8; M_BYTE];
    hash::hash_into(&[message, salt], &mut expected);
    evaluated.as_slice().ct_eq(&expected).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::keypair_from_seed;
    use crate::sign::sign;

    #[test]
    fn a_fresh_signature_verifies() {
        let (pk, sk) = keypair_from_seed(&[1u8; SK_SEED_BYTES]);
        let signature = sign(&sk, b"a message", &[0x2au8; SALT_BYTES]).unwrap();
        assert!(verify(&pk, b"a message", &signature));
    }

    #[test]
    fn another_message_does_not_verify() {
        let (pk, sk) = keypair_from_seed(&[1u8; SK_SEED_BYTES]);
        let signature = sign(&sk, b"a message", &[0x2au8; SALT_BYTES]).unwrap();
        assert!(!verify(&pk, b"another message", &signature));
    }

    #[test]
    fn another_key_does_not_verify() {
        let (_, sk) = keypair_from_seed(&[1u8; SK_SEED_BYTES]);
        let (other, _) = keypair_from_seed(&[2u8; SK_SEED_BYTES]);
        let signature = sign(&sk, b"a message", &[0x2au8; SALT_BYTES]).unwrap();
        assert!(!verify(&other, b"a message", &signature));
    }

    #[test]
    fn the_expanded_entry_point_agrees_with_the_one_shot() {
        let (pk, sk) = keypair_from_seed(&[5u8; SK_SEED_BYTES]);
        let expanded = pk.expand();
        let signature = sign(&sk, b"batched", &[0x3cu8; SALT_BYTES]).unwrap();
        assert!(verify_expanded(&expanded, b"batched", &signature));
        assert!(!verify_expanded(&expanded, b"other", &signature));
        assert_eq!(
            verify(&pk, b"batched", &signature),
            verify_expanded(&expanded, b"batched", &signature)
        );
    }

    #[test]
    fn an_expanded_key_of_the_wrong_length_is_rejected_without_panicking() {
        let (pk, sk) = keypair_from_seed(&[5u8; SK_SEED_BYTES]);
        let signature = sign(&sk, b"batched", &[0x3cu8; SALT_BYTES]).unwrap();
        let expanded = pk.expand();
        for length in [
            0,
            1,
            N_BYTE,
            P1_BYTES,
            expanded.len() - 1,
            expanded.len() + 1,
        ] {
            let mut buffer = expanded.clone();
            buffer.resize(length, 0);
            assert!(
                !verify_expanded(&buffer, b"batched", &signature),
                "length {length}"
            );
        }
    }

    #[test]
    fn the_wire_entry_point_is_the_typed_one() {
        let (pk, sk) = keypair_from_seed(&[9u8; SK_SEED_BYTES]);
        let signature = sign(&sk, b"wire", &[0x1eu8; SALT_BYTES]).unwrap();
        assert!(verify_wire(pk.as_bytes(), b"wire", signature.as_bytes()));
        for message in [b"other".as_slice(), b"", b"wire\0"] {
            assert_eq!(
                verify_wire(pk.as_bytes(), message, signature.as_bytes()),
                verify(&pk, message, &signature),
                "message {message:?}"
            );
        }
    }

    #[test]
    fn every_single_bit_flip_is_rejected() {
        let (pk, sk) = keypair_from_seed(&[1u8; SK_SEED_BYTES]);
        let signature = sign(&sk, b"a message", &[0x2au8; SALT_BYTES]).unwrap();
        for index in 0..SIGNATURE_BYTES {
            for bit in 0..8 {
                let mut bytes = signature.as_bytes().to_vec();
                bytes[index] ^= 1 << bit;
                let tampered = Signature::from_bytes(bytes).unwrap();
                assert!(
                    !verify(&pk, b"a message", &tampered),
                    "byte {index} bit {bit}"
                );
            }
        }
    }
}
