//! Known-answer tests from the standard NIST UOV round 3 KAT procedure.
//!
//! These vectors come from the `OV(16,160,64)-pkc` output of the submission's
//! `Reference_Implementation/nistkat/PQCgenKAT_sign.c` (`PROJ=Is_pkc`), generated from the
//! SHA-256-checked `UOV-R3.zip`. The full run contains 100 cases; this file pins the first four
//! (messages of 33, 66, 99 and 132 bytes) so every regular test run checks the standard NIST
//! pseudo-random inputs, key pairs, signatures and both verifiers.
//!
//! The KAT file calls `randombytes` from the NIST AES-256-CTR DRBG. The resulting `sk` starts with
//! the same 32-byte `sk_seed` this crate consumes, and the signature salt is the last 16 bytes of
//! the 96-byte signature. Those fields are recorded below; the public and secret keys are pinned by
//! SHA-256, matching the large-artefact convention of `reference_vectors.rs`.

use sha2::{Digest, Sha256};
use uov_is_pkc::keys::{PublicKey, SecretKey, Signature, expand_public_key};
use uov_is_pkc::params::{SALT_BYTES, SK_SEED_BYTES};
use uov_is_pkc::{keypair_from_seed, sign, verify, verify_expanded};

struct KatVector {
    count: usize,
    seed: &'static str,
    message: &'static str,
    salt: &'static str,
    signature: &'static str,
    public_key_sha256: &'static str,
    secret_key_sha256: &'static str,
}

const VECTORS: [KatVector; 4] = [
    KatVector {
        count: 0,
        seed: "7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d",
        message: "d81c4d8d734fcbfbeade3d3f8a039faa2a2c9957e835ad55b22e75bf57bb556ac8",
        salt: "8626ed79d451140800e03b59b956f821",
        signature: "a355a5e07ae95394b9d6f2ffd2323583f62d9673b4410d8702c697ee0f36156da6b3e34deb043c63d85c1b9c3cae7c9fa01aca369305a93a592401cc35f807395e99d24b4f54f6be3ec9c0ff1a9017a48626ed79d451140800e03b59b956f821",
        public_key_sha256: "e0f7c8851e0542040e9265964b3079dda4ed6400027172bc9d39bd9625bd85cb",
        secret_key_sha256: "6e886fff4c53143b590b3a219b1d6f3e8b1060861c6ae1e1ffbf4a6fd1b13893",
    },
    KatVector {
        count: 1,
        seed: "4b622de1350119c45a9f2e2ef3dc5df50a759d138cdfbd64c81cc7cc2f513345",
        message: "225d5ce2ceac61930a07503fb59f7c2f936a3e075481da3ca299a80f8c5df9223a073e7b90e02ebf98ca2227eba38c1ab2568209e46dba961869c6f83983b17dcd49",
        salt: "e82fcc97ca60ccb27bf6938c975658ae",
        signature: "4edfb7900eff55bee9242d511d3e682a15a19a48b765176c773dfc849a61dd0fd3c74381508cd3ddbbc3d2d23c199b5dba709aeaa0b05984c6e8b175e2e40377aef4073cff8653aedde5d29fc86b24d6e82fcc97ca60ccb27bf6938c975658ae",
        public_key_sha256: "a99d2a8b7f698aafe787efda143394ae6947d15c243ca4628e2e588d7b799f27",
        secret_key_sha256: "df8b54f63ea8eb439dd2829727dead7708ff2dbfea195fc9f3ccf4a1619a366b",
    },
    KatVector {
        count: 2,
        seed: "1d836e889e46259bcd1ccd2b369583c5b47cfbb919ec2b72c280247cb15a5569",
        message: "2b8c4b0f29363eaee469a7e33524538aa066ae98980eaa19d1f10593203da2143b9e9e1973f7ff0e6c6aaa3c0b900e50d003412efe96deece3046d8c46bc7709228789775abdf56aed6416c90033780cb7a4984815da1b14660dcf34aa34bf82cebbcf",
        salt: "f333d36590910e7a5a6cbe567bcdd154",
        signature: "83b15a20a1bd7628fdade0cc6b114d24246965d420dc8962c1e81ee83682effdb889dad277621025dcd97eea0a628f6848d8c3392f54e844f8d05e900f3d6baa938e8882279f8da564d78a3b23c6d059f333d36590910e7a5a6cbe567bcdd154",
        public_key_sha256: "1922e3ad7b2becb6d4aaa551efc28bb4105b2c39cda92c36199d48d9b7538f5f",
        secret_key_sha256: "259f4f50bbc3a1cd243d3db59f89c689a4b995d9de82dbfcc744b370898fe815",
    },
    KatVector {
        count: 3,
        seed: "539577cb7f2088fbedff1b53f235d607321857db32bba645f8df3a89dd426552",
        message: "2f7af5b52a046471efcd720c9384919be05a61cde8e8b01251c5ab885e820fd36ed9ff6fdf45783ec81a86728cbb74b426adff96123c08fac2bc6c58a9c0dd71761292262c65f20df47751f0831770a6bb7b3760bb7f5efffb6e11ac35f353a6f24400b80b287834e92c9cf0d3c949d6dca31b0b94e0e3312e8bd02174b170c2ca9355fe",
        salt: "f52a43f5358999ddbe311866dedcf629",
        signature: "16e3239ac29c823c02c1752d57f9754aa724cac954d60c3c65d110ef61e1ea624df97ac18f86ab160e578a3271536327ac38182459ec2832d230165465b6e80974c2b9b675a9d9e8990ee1d1eb66dbf8f52a43f5358999ddbe311866dedcf629",
        public_key_sha256: "7370add1300b2a740873f5e20b66b612d95ea746e1f753c38334125cad969406",
        secret_key_sha256: "c4ba1787668b27ba164a8adbbf385ba43fb88445690014e0f0e3a64fd2c9aef7",
    },
];

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn standard_kat_key_pairs_match() {
    for vector in &VECTORS {
        let seed: [u8; SK_SEED_BYTES] = unhex(vector.seed).try_into().unwrap();
        let (public_key, secret_key) = keypair_from_seed(&seed);
        assert_eq!(
            sha256(public_key.as_bytes()),
            vector.public_key_sha256,
            "public key of NIST KAT count {}",
            vector.count
        );
        assert_eq!(
            sha256(secret_key.as_bytes()),
            vector.secret_key_sha256,
            "secret key of NIST KAT count {}",
            vector.count
        );
    }
}

#[test]
fn standard_kat_signatures_verify_and_reproduce() {
    for vector in &VECTORS {
        let seed: [u8; SK_SEED_BYTES] = unhex(vector.seed).try_into().unwrap();
        let (public_key, secret_key) = keypair_from_seed(&seed);
        let message = unhex(vector.message);
        let salt: [u8; SALT_BYTES] = unhex(vector.salt).try_into().unwrap();
        let signature_bytes = unhex(vector.signature);
        let signature = Signature::from_bytes(signature_bytes.clone()).unwrap();

        assert!(
            verify(&public_key, &message, &signature),
            "compressed verifier rejected NIST KAT count {}",
            vector.count
        );
        let expanded = expand_public_key(public_key.as_bytes());
        assert!(
            verify_expanded(&expanded, &message, &signature),
            "expanded verifier rejected NIST KAT count {}",
            vector.count
        );

        let reproduced = sign(&secret_key, &message, &salt).expect("signing succeeds");
        assert_eq!(
            reproduced.as_bytes(),
            signature_bytes.as_slice(),
            "signature mismatch against NIST KAT count {}",
            vector.count
        );

        let parsed_pk = PublicKey::from_bytes(public_key.as_bytes().to_vec()).unwrap();
        assert!(verify(&parsed_pk, &message, &signature));
        let parsed_sk = SecretKey::from_bytes(secret_key.as_bytes().to_vec()).unwrap();
        let re_signed = sign(&parsed_sk, &message, &salt).expect("signing succeeds");
        assert_eq!(re_signed.as_bytes(), signature_bytes.as_slice());

        let mut bad_message = message.clone();
        bad_message[0] ^= 0x01;
        assert!(!verify(&public_key, &bad_message, &signature));
        assert!(!verify_expanded(&expanded, &bad_message, &signature));

        let mut bad_signature = signature_bytes.clone();
        bad_signature[0] ^= 0x01;
        let forged = Signature::from_bytes(bad_signature).unwrap();
        assert!(!verify(&public_key, &message, &forged));
        assert!(!verify_expanded(&expanded, &message, &forged));
    }
}
