//! Verification.
//!
//! A signature `w || salt` is valid for a message under a public key when the public map evaluated
//! at `w` equals `H(message || salt)`. The comparison is constant-time, so a verifier reveals nothing
//! about how much of a signature was right.

use subtle::ConstantTimeEq;

use crate::hash;
use crate::keys::{PublicKey, Signature};
use crate::params::*;
use crate::publicmap;

/// Answers whether `signature` is a valid signature of `message` under `public_key`.
pub fn verify(public_key: &PublicKey, message: &[u8], signature: &Signature) -> bool {
    let expanded = public_key.expand();
    let bytes = signature.as_bytes();

    let w = &bytes[..N_BYTE];
    let salt = &bytes[N_BYTE..];

    let evaluated = publicmap::evaluate(&expanded, w);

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
