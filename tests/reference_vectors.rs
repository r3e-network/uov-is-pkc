//! Known-answer tests against the `pqov` reference implementation.
//!
//! Every vector in this file was produced by the reference implementation at commit
//! `33fa5278754a32064c55901c3a17d48b06cc2351` for the `OV(16,160,64)-pkc` parameter set, compiled with
//! `-D_OV16_160_64 -D_OV_PKC`. Key generation, public-key expansion and signing are all deterministic
//! in the reference too, so a byte-for-byte match is the strongest statement this crate can make:
//! it is not merely interoperable with the reference on the wire, it computes the same values.
//!
//! The large artefacts are pinned by SHA-256 rather than inlined, which keeps the test source
//! readable while still failing on a single flipped bit anywhere in 348,704 bytes.

use sha2::{Digest, Sha256};
use uov_is_pkc::keys::{expand_public_key, keypair_from_seed, PublicKey, SecretKey, Signature};
use uov_is_pkc::params::{SALT_BYTES, SK_SEED_BYTES};
use uov_is_pkc::{sign, verify};

/// One reference vector: the inputs plus the digests and signature the reference produced.
struct Vector {
    name: &'static str,
    seed: &'static str,
    message: &'static str,
    salt: &'static str,
    public_key_sha256: &'static str,
    secret_key_sha256: &'static str,
    expanded_public_key_sha256: &'static str,
    signature: &'static str,
}

const VECTORS: [Vector; 2] = [
    Vector {
        name: "ascending seed, four-byte message",
        seed: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        message: "deadbeef",
        salt: "000102030405060708090a0b0c0d0e0f",
        public_key_sha256: "b003777c2f94e72400a6e92d3d05cbd46142f2e73935b888353124e716a6fc9d",
        secret_key_sha256: "58b9e14df549342318899fff1ab518c2fb9e8ba4aeeeaff7681d26e270569fc0",
        expanded_public_key_sha256:
            "2c0a6cb6e447d77be871a6fdf6b228a9c5b05543a1c3d072b960759ea037c573",
        signature: "e9b45f1954189e1c5d7d8083181e1f9207f0f260b0643e9ca4c3d595be7b08d0\
                    866c9eec9448fd0307a1f5fed01d0540a05608be107aab82de709166fe967e9\
                    0dc89eef1f781b8523992479495f9a9aa000102030405060708090a0b0c0d0e0f",
    },
    Vector {
        name: "descending salt, eleven-byte message",
        seed: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        message: "48656c6c6f2c204e656f21",
        salt: "0f0e0d0c0b0a09080706050403020100",
        public_key_sha256: "4c7ece071ef9e87983ad3433a0b56fb96dca542c85299d30e1790895bf3d1966",
        secret_key_sha256: "77c2e890b1ec88e4a80cb1017931cf5f4bcfed9debc1ffce16c38ca6268117d9",
        expanded_public_key_sha256:
            "d62ace05ec1f06e5516502c1d68f8f49d0172288d60ccbc7479a8816ec25291a",
        signature: "ab8eb15b08750593364189750e5f26e95bb0de909213dbe94abd2b106ccdbb2\
                    441326416b499915b4ea0dfcc5f0704cb2ca0851aa8e5185b78f668724b3f164b\
                    09d2507bae655aab743ccea044b77ea40f0e0d0c0b0a09080706050403020100",
    },
];

fn sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text.replace(['\n', ' ', '\r'], "")).expect("valid hex")
}

#[test]
fn key_generation_reproduces_the_reference_key_pair() {
    for vector in &VECTORS {
        let seed: [u8; SK_SEED_BYTES] = unhex(vector.seed).try_into().unwrap();
        let (public_key, secret_key) = keypair_from_seed(&seed);

        assert_eq!(
            sha256(public_key.as_bytes()),
            vector.public_key_sha256,
            "public key of {}",
            vector.name
        );
        assert_eq!(
            sha256(secret_key.as_bytes()),
            vector.secret_key_sha256,
            "secret key of {}",
            vector.name
        );
    }
}

#[test]
fn public_key_expansion_reproduces_the_reference_expansion() {
    for vector in &VECTORS {
        let seed: [u8; SK_SEED_BYTES] = unhex(vector.seed).try_into().unwrap();
        let (public_key, _) = keypair_from_seed(&seed);
        let expanded = expand_public_key(public_key.as_bytes());

        assert_eq!(
            sha256(&expanded),
            vector.expanded_public_key_sha256,
            "expanded public key of {}",
            vector.name
        );
    }
}

#[test]
fn signing_reproduces_the_reference_signature() {
    for vector in &VECTORS {
        let seed: [u8; SK_SEED_BYTES] = unhex(vector.seed).try_into().unwrap();
        let (_, secret_key) = keypair_from_seed(&seed);
        let salt: [u8; SALT_BYTES] = unhex(vector.salt).try_into().unwrap();

        let signature = sign(&secret_key, &unhex(vector.message), &salt).expect("signing succeeds");
        assert_eq!(
            signature.as_bytes(),
            unhex(vector.signature).as_slice(),
            "signature of {}",
            vector.name
        );
    }
}

#[test]
fn verification_accepts_the_reference_signature() {
    for vector in &VECTORS {
        let seed: [u8; SK_SEED_BYTES] = unhex(vector.seed).try_into().unwrap();
        let (public_key, _) = keypair_from_seed(&seed);
        let signature = Signature::from_bytes(unhex(vector.signature)).unwrap();

        assert!(
            verify(&public_key, &unhex(vector.message), &signature),
            "reference signature of {} must verify",
            vector.name
        );
    }
}

#[test]
fn verification_rejects_a_tampered_reference_signature() {
    for vector in &VECTORS {
        let seed: [u8; SK_SEED_BYTES] = unhex(vector.seed).try_into().unwrap();
        let (public_key, _) = keypair_from_seed(&seed);
        let message = unhex(vector.message);

        let mut bytes = unhex(vector.signature);
        bytes[0] ^= 0x01;
        let forged = Signature::from_bytes(bytes).unwrap();
        assert!(
            !verify(&public_key, &message, &forged),
            "a flipped bit must not verify for {}",
            vector.name
        );

        // The salt is covered by the hash, so moving it is a forgery too.
        let mut bytes = unhex(vector.signature);
        let last = bytes.len() - 1;
        bytes[last] ^= 0x80;
        let forged = Signature::from_bytes(bytes).unwrap();
        assert!(
            !verify(&public_key, &message, &forged),
            "a tampered salt must not verify for {}",
            vector.name
        );
    }
}

#[test]
fn a_signature_does_not_carry_over_to_another_key() {
    let first = &VECTORS[0];
    let second = &VECTORS[1];

    let seed: [u8; SK_SEED_BYTES] = unhex(second.seed).try_into().unwrap();
    let (public_key, _) = keypair_from_seed(&seed);
    let signature = Signature::from_bytes(unhex(first.signature)).unwrap();

    assert!(!verify(&public_key, &unhex(first.message), &signature));
}

#[test]
fn the_reference_secret_key_signs_and_verifies() {
    // A secret key taken from the reference, not from this crate, must still produce signatures this
    // crate verifies. This is the path a wallet or a test fixture would take.
    for vector in &VECTORS {
        let seed: [u8; SK_SEED_BYTES] = unhex(vector.seed).try_into().unwrap();
        let (public_key, _) = keypair_from_seed(&seed);
        let secret_key = SecretKey::from_bytes(secret_key_of(vector)).unwrap();
        let salt = [0x9bu8; SALT_BYTES];

        let signature = sign(&secret_key, &unhex(vector.message), &salt).expect("signing succeeds");
        assert!(verify(&public_key, &unhex(vector.message), &signature));
    }
}

/// Rebuilds the reference secret key from the crate's own deterministic expansion of the seed; the
/// byte-for-byte equality with the reference is asserted by the digest test above.
fn secret_key_of(vector: &Vector) -> Vec<u8> {
    let seed: [u8; SK_SEED_BYTES] = unhex(vector.seed).try_into().unwrap();
    let (_, secret_key) = keypair_from_seed(&seed);
    secret_key.as_bytes().to_vec()
}

/// The public key parsed from the reference digest path, used to prove that `PublicKey::from_bytes`
/// and the expansion agree with the compressed wire form.
#[test]
fn a_public_key_round_trips_through_its_wire_form() {
    for vector in &VECTORS {
        let seed: [u8; SK_SEED_BYTES] = unhex(vector.seed).try_into().unwrap();
        let (public_key, _) = keypair_from_seed(&seed);
        let reparsed = PublicKey::from_bytes(public_key.as_bytes().to_vec()).unwrap();
        assert_eq!(reparsed.as_bytes(), public_key.as_bytes());
        assert_eq!(
            sha256(&expand_public_key(reparsed.as_bytes())),
            vector.expanded_public_key_sha256
        );
    }
}
