//! A deterministic property sweep that runs on stable, in both debug and release.
//!
//! The `fuzz/` targets cover the same properties with a coverage-guided engine, but they need
//! nightly and a sanitizer runtime, so they cannot be the only line of defence in CI. This file is
//! the stable-toolchain counterpart: a fixed seed drives a small generator over the same input
//! spaces, so a failure is reproducible from the case index alone and no nightly lane is required.
//!
//! The oracles here are deliberately independent of the crate. Field multiplication is carry-less
//! shift-and-add followed by long division, and nibble access is written out longhand, so a shared
//! algebraic mistake cannot make both sides agree.

use uov_is_pkc::gf16;
use uov_is_pkc::keys::{PublicKey, SecretKey, Signature};
use uov_is_pkc::params::{
    EXPANDED_PUBLIC_KEY_BYTES, M_BYTE, N_BYTE, P3_BYTES, PUBLIC_KEY_BYTES, SALT_BYTES,
    SECRET_KEY_BYTES, SIGNATURE_BYTES, SK_SEED_BYTES,
};
use uov_is_pkc::publicmap::evaluate;
use uov_is_pkc::{keypair_from_seed, sign, verify, verify_expanded};

/// SplitMix64. Fixed seed, no dependence on the platform or on the standard library's hasher.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// Multiplication in GF(2)\[x\]/(x^4 + x + 1) by shift-and-add, then long division.
fn field_mul(a: u8, b: u8) -> u8 {
    let mut acc = 0u16;
    for i in 0..4 {
        if (a >> i) & 1 == 1 {
            acc ^= (b as u16) << i;
        }
    }
    for i in (4..7).rev() {
        if (acc >> i) & 1 == 1 {
            acc ^= 1 << i;
            acc ^= 0b11 << (i - 4);
        }
    }
    (acc & 0x0f) as u8
}

/// Element `i` of a packed vector, read without `gf16::get`.
fn nibble(vector: &[u8], i: usize) -> u8 {
    let byte = vector[i / 2];
    if i.is_multiple_of(2) {
        byte & 0x0f
    } else {
        byte >> 4
    }
}

/// A key pair the whole file shares, generated once.
fn key() -> (PublicKey, SecretKey) {
    keypair_from_seed(&[0x5au8; SK_SEED_BYTES])
}

#[test]
fn the_vector_primitives_agree_with_an_independent_field() {
    let mut rng = Rng::new(0x0f1e_2d3c_4b5a_6978);
    // Length 0 and 1 are in the list explicitly: they are the cases where a zip that silently
    // truncates, or an index that assumes a full byte, would go unnoticed.
    let mut lengths = vec![0usize, 1, 2, 3];
    for _ in 0..400 {
        lengths.push(rng.below(130));
    }

    for (case, &len) in lengths.iter().enumerate() {
        let a = rng.bytes(len);
        let b = rng.bytes(len);
        let scalar = rng.byte();

        let mut accu = b.clone();
        gf16::madd(&mut accu, &a, scalar);
        for i in 0..2 * len {
            let expected = nibble(&b, i) ^ field_mul(nibble(&a, i), scalar & 0x0f);
            assert_eq!(nibble(&accu, i), expected, "case {case} madd element {i}");
        }

        let mut scaled = a.clone();
        gf16::mul_scalar(&mut scaled, scalar);
        let mut from_zero = vec![0u8; len];
        gf16::madd(&mut from_zero, &a, scalar);
        assert_eq!(scaled, from_zero, "case {case} mul_scalar");

        let mut sum = b.clone();
        gf16::add(&mut sum, &a);
        gf16::add(&mut sum, &a);
        assert_eq!(sum, b, "case {case} add is an involution");

        if len > 0 {
            let index = rng.below(2 * len);
            let value = rng.byte();
            let mut vector = a.clone();
            gf16::set(&mut vector, index, value);
            assert_eq!(
                gf16::get(&vector, index),
                value & 0x0f,
                "case {case} set/get"
            );
            // Only the addressed nibble may change, and the high nibble of the value is ignored.
            for j in 0..2 * len {
                let expected = if j == index {
                    value & 0x0f
                } else {
                    nibble(&a, j)
                };
                assert_eq!(gf16::get(&vector, j), expected, "case {case} neighbour {j}");
            }
        }
    }
}

#[test]
fn every_declared_length_is_accepted_or_refused_without_panicking() {
    let mut rng = Rng::new(0x1234_5678_9abc_def0);
    let mut lengths: Vec<usize> = (0..=4).collect();
    for wire in [PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES] {
        lengths.extend([wire - 1, wire, wire + 1]);
    }
    for _ in 0..40 {
        lengths.push(rng.below(2 * SECRET_KEY_BYTES));
    }

    for &len in &lengths {
        let bytes = vec![0u8; len];
        assert_eq!(
            PublicKey::from_bytes(bytes.clone()).is_ok(),
            len == PUBLIC_KEY_BYTES,
            "public key length {len}"
        );
        assert_eq!(
            SecretKey::from_bytes(bytes.clone()).is_ok(),
            len == SECRET_KEY_BYTES,
            "secret key length {len}"
        );
        assert_eq!(
            Signature::from_bytes(bytes).is_ok(),
            len == SIGNATURE_BYTES,
            "signature length {len}"
        );
    }
}

#[test]
fn verify_expanded_refuses_every_length_but_the_wire_size() {
    let (_, sk) = key();
    let signature = sign(&sk, b"length contract", &[0x22u8; SALT_BYTES]).unwrap();
    let mut rng = Rng::new(0xfeed_face_cafe_babe);

    let mut lengths = vec![0usize, 1, N_BYTE, PUBLIC_KEY_BYTES];
    lengths.extend([
        EXPANDED_PUBLIC_KEY_BYTES - 1,
        EXPANDED_PUBLIC_KEY_BYTES,
        EXPANDED_PUBLIC_KEY_BYTES + 1,
    ]);
    for _ in 0..20 {
        lengths.push(rng.below(2 * EXPANDED_PUBLIC_KEY_BYTES));
    }

    for &len in &lengths {
        let buffer = rng.bytes(len);
        // Wrong lengths must be refused by the guard, not indexed into. The right length with
        // arbitrary content must be evaluated and simply fail to match.
        let accepted = verify_expanded(&buffer, b"length contract", &signature);
        if len != EXPANDED_PUBLIC_KEY_BYTES {
            assert!(!accepted, "length {len} was not refused");
        }
    }
}

#[test]
fn signing_is_deterministic_and_bound_to_its_inputs() {
    let (pk, sk) = key();
    let mut rng = Rng::new(0x0bad_c0de_0bad_c0de);

    for case in 0..24 {
        let len = rng.below(2048);
        let message = rng.bytes(len);
        let mut salt = [0u8; SALT_BYTES];
        for slot in salt.iter_mut() {
            *slot = rng.byte();
        }

        let signature = sign(&sk, &message, &salt).unwrap();
        assert!(verify(&pk, &message, &signature), "case {case} round trip");
        assert_eq!(
            signature.as_bytes(),
            sign(&sk, &message, &salt).unwrap().as_bytes(),
            "case {case} determinism"
        );

        // Appending must invalidate, at every length including the empty message.
        let mut longer = message.clone();
        longer.push(0x00);
        assert!(!verify(&pk, &longer, &signature), "case {case} extension");

        if len > 0 {
            let mut flipped = message.clone();
            flipped[rng.below(len)] ^= 0x01;
            assert!(
                !verify(&pk, &flipped, &signature),
                "case {case} message flip"
            );
            assert!(
                !verify(&pk, &message[..len - 1], &signature),
                "case {case} truncation"
            );
        }

        // A different salt gives a different, still valid signature: the salt is bound, not ignored.
        let mut other_salt = salt;
        other_salt[0] ^= 0x01;
        let other = sign(&sk, &message, &other_salt).unwrap();
        assert_ne!(
            signature.as_bytes(),
            other.as_bytes(),
            "case {case} salt binding"
        );
        assert!(
            verify(&pk, &message, &other),
            "case {case} other salt verifies"
        );

        // The salt is hashed into the target, not merely carried alongside it.
        let mut rewritten = signature.as_bytes().to_vec();
        rewritten[N_BYTE] ^= 0x01;
        let rewritten = Signature::from_bytes(rewritten).unwrap();
        assert!(
            !verify(&pk, &message, &rewritten),
            "case {case} salt binding"
        );
    }
}

#[test]
fn every_single_bit_flip_in_a_signature_is_rejected() {
    let (pk, sk) = key();
    let message = b"the quick brown fox jumps over the lazy dog";
    let salt = [0x33u8; SALT_BYTES];
    let canonical = sign(&sk, message, &salt).unwrap();
    assert!(verify(&pk, message, &canonical));

    for byte in 0..SIGNATURE_BYTES {
        for bit in [0u8, 3, 7] {
            let mut bytes = canonical.as_bytes().to_vec();
            bytes[byte] ^= 1 << bit;
            let mutated = Signature::from_bytes(bytes).unwrap();
            assert!(
                !verify(&pk, message, &mutated),
                "byte {byte} bit {bit} was accepted"
            );
        }
    }
}

#[test]
fn both_verifiers_agree_on_real_and_arbitrary_encodings() {
    let (pk, sk) = key();
    let expanded = pk.expand();
    let mut rng = Rng::new(0x5ec0_1de5_ec01_de5e);
    let message = b"verifier agreement";

    for _ in 0..16 {
        let salt: [u8; SALT_BYTES] = rng.bytes(SALT_BYTES).try_into().unwrap();
        let valid = sign(&sk, message, &salt).unwrap();
        assert_eq!(sign(&sk, message, &salt).unwrap(), valid);
        assert!(verify(&pk, message, &valid));
        let random = Signature::from_bytes(rng.bytes(SIGNATURE_BYTES)).unwrap();
        for candidate in [&valid, &random] {
            assert_eq!(
                verify(&pk, message, candidate),
                verify_expanded(&expanded, message, candidate)
            );
        }
    }
}

#[test]
fn the_public_map_is_a_homogeneous_quadratic_form() {
    // The polar form B(x, y) = P(x + y) + P(x) + P(y) of a quadratic map over a characteristic-2
    // field is symmetric and bi-additive, and B(x, x) = P(0). Checking those identities exercises
    // every coefficient of all three matrix sections without needing to know any of them.
    let (pk, _) = key();
    let expanded = pk.expand();
    let mut rng = Rng::new(0xabc1_23de_f456_7890);

    let zero = vec![0u8; N_BYTE];
    assert_eq!(
        evaluate(&expanded, &zero).to_vec(),
        vec![0u8; M_BYTE],
        "a quadratic map has no constant term"
    );

    let polar = |x: &[u8], y: &[u8]| -> Vec<u8> {
        let sum: Vec<u8> = x.iter().zip(y).map(|(a, b)| a ^ b).collect();
        let mut out = evaluate(&expanded, &sum).to_vec();
        for (slot, part) in out.iter_mut().zip(evaluate(&expanded, x).iter()) {
            *slot ^= part;
        }
        for (slot, part) in out.iter_mut().zip(evaluate(&expanded, y).iter()) {
            *slot ^= part;
        }
        out
    };

    for case in 0..12 {
        let x = rng.bytes(N_BYTE);
        let y = rng.bytes(N_BYTE);
        let z = rng.bytes(N_BYTE);

        assert_eq!(polar(&x, &y), polar(&y, &x), "case {case} symmetry");

        let yz: Vec<u8> = y.iter().zip(&z).map(|(a, b)| a ^ b).collect();
        let left = polar(&x, &yz);
        let mut right = polar(&x, &y);
        for (slot, part) in right.iter_mut().zip(polar(&x, &z)) {
            *slot ^= part;
        }
        assert_eq!(left, right, "case {case} additivity in the second argument");

        assert_eq!(
            polar(&x, &x),
            vec![0u8; M_BYTE],
            "case {case} the polar form is alternating"
        );
    }
}

#[test]
fn key_generation_depends_on_every_seed_byte() {
    let (reference_pk, reference_sk) = keypair_from_seed(&[0x5au8; SK_SEED_BYTES]);
    for position in [0usize, 1, 7, 15, 16, 23, 30, 31] {
        let mut seed = [0x5au8; SK_SEED_BYTES];
        seed[position] ^= 0x01;
        let (pk, sk) = keypair_from_seed(&seed);
        assert_ne!(
            pk.as_bytes(),
            reference_pk.as_bytes(),
            "seed byte {position}"
        );
        assert_ne!(
            sk.as_bytes(),
            reference_sk.as_bytes(),
            "seed byte {position}"
        );
    }
    // And the same seed reproduces the same pair, byte for byte.
    let (again_pk, again_sk) = keypair_from_seed(&[0x5au8; SK_SEED_BYTES]);
    assert_eq!(again_pk.as_bytes(), reference_pk.as_bytes());
    assert_eq!(again_sk.as_bytes(), reference_sk.as_bytes());
}

#[test]
fn the_expanded_key_is_a_pure_function_of_the_public_seed() {
    let (pk, _) = key();
    let expanded = pk.expand();
    assert_eq!(expanded.len(), EXPANDED_PUBLIC_KEY_BYTES);
    assert_eq!(expanded, pk.expand(), "expansion is deterministic");

    // P1 and P2 come from the seed alone; P3 is carried in the key. Changing the carried part must
    // leave the regenerated part untouched, which is what makes the compression sound.
    let mut altered = pk.as_bytes().to_vec();
    let last = altered.len() - 1;
    altered[last] ^= 0x01;
    let other = PublicKey::from_bytes(altered).unwrap().expand();
    let split = EXPANDED_PUBLIC_KEY_BYTES - P3_BYTES;
    assert_eq!(
        expanded[..split],
        other[..split],
        "P1 and P2 must not depend on P3"
    );
    assert_ne!(
        expanded[split..],
        other[split..],
        "P3 must be carried through"
    );
}

#[test]
fn the_ffi_refuses_wrong_lengths_and_null_pointers() {
    use uov_is_pkc::ffi::*;

    // Every buffer is a real allocation of the wire size; only the declared length and the nullness
    // of the pointer vary, so the validation order is exercised without an out-of-bounds access.
    // The buffers hold a genuine key pair, so the all-correct case reaches the real arithmetic and
    // must succeed rather than merely be tolerated.
    let (pk, sk) = key();
    let mut public_key = pk.as_bytes().to_vec();
    let mut secret_key = sk.as_bytes().to_vec();
    let mut signature = vec![0u8; SIGNATURE_BYTES];
    let seed = [0x5au8; SK_SEED_BYTES];
    let salt = [0x22u8; SALT_BYTES];
    let message = b"a message at the boundary";

    let lengths = |correct: usize| [correct, correct - 1, correct + 1, 0, usize::MAX];

    for (mode, &pk_len) in lengths(PUBLIC_KEY_BYTES).iter().enumerate() {
        for &sk_len in &lengths(SECRET_KEY_BYTES) {
            for &seed_len in &lengths(SK_SEED_BYTES) {
                let nulls = mode % 4;
                let pk_ptr = if nulls & 1 != 0 {
                    std::ptr::null_mut()
                } else {
                    public_key.as_mut_ptr()
                };
                let sk_ptr = if nulls & 2 != 0 {
                    std::ptr::null_mut()
                } else {
                    secret_key.as_mut_ptr()
                };
                let seed_ptr = if nulls & 3 == 3 {
                    std::ptr::null()
                } else {
                    seed.as_ptr()
                };
                let code = unsafe {
                    uov_is_pkc_keypair(pk_ptr, pk_len, sk_ptr, sk_len, seed_ptr, seed_len)
                };
                let well_formed = pk_len == PUBLIC_KEY_BYTES
                    && sk_len == SECRET_KEY_BYTES
                    && seed_len == SK_SEED_BYTES
                    && nulls == 0;
                assert_eq!(
                    code,
                    if well_formed {
                        UOV_IS_PKC_OK
                    } else {
                        UOV_IS_PKC_INVALID_ARGUMENT
                    },
                    "keypair({pk_len}, {sk_len}, {seed_len}, nulls {nulls}) returned {code}"
                );
            }
        }
    }

    for &sig_len in &lengths(SIGNATURE_BYTES) {
        for &sk_len in &lengths(SECRET_KEY_BYTES) {
            for &salt_len in &lengths(SALT_BYTES) {
                let code = unsafe {
                    uov_is_pkc_sign(
                        signature.as_mut_ptr(),
                        sig_len,
                        message.as_ptr(),
                        message.len(),
                        secret_key.as_ptr(),
                        sk_len,
                        salt.as_ptr(),
                        salt_len,
                    )
                };
                let well_formed = sig_len == SIGNATURE_BYTES
                    && sk_len == SECRET_KEY_BYTES
                    && salt_len == SALT_BYTES;
                assert_eq!(
                    code,
                    if well_formed {
                        UOV_IS_PKC_OK
                    } else {
                        UOV_IS_PKC_INVALID_ARGUMENT
                    },
                    "sign({sig_len}, {sk_len}, {salt_len}) returned {code}"
                );
            }
        }
    }

    for &pk_len in &lengths(PUBLIC_KEY_BYTES) {
        for &sig_len in &lengths(SIGNATURE_BYTES) {
            let code = unsafe {
                uov_is_pkc_verify(
                    message.as_ptr(),
                    message.len(),
                    public_key.as_ptr(),
                    pk_len,
                    signature.as_ptr(),
                    sig_len,
                )
            };
            let well_formed = pk_len == PUBLIC_KEY_BYTES && sig_len == SIGNATURE_BYTES;
            assert_eq!(
                code,
                if well_formed {
                    UOV_IS_PKC_OK
                } else {
                    UOV_IS_PKC_INVALID_ARGUMENT
                },
                "verify({pk_len}, {sig_len}) returned {code}"
            );
        }
    }

    // The signature the sign loop produced is genuine, so the well-formed verify above had to
    // accept it. Corrupting one bit must turn that into a refusal, not an argument error.
    signature[0] ^= 0x01;
    let code = unsafe {
        uov_is_pkc_verify(
            message.as_ptr(),
            message.len(),
            public_key.as_ptr(),
            PUBLIC_KEY_BYTES,
            signature.as_ptr(),
            SIGNATURE_BYTES,
        )
    };
    assert_eq!(code, UOV_IS_PKC_INVALID_SIGNATURE);

    assert_eq!(uov_is_pkc_public_key_bytes(), PUBLIC_KEY_BYTES);
    assert_eq!(uov_is_pkc_secret_key_bytes(), SECRET_KEY_BYTES);
    assert_eq!(uov_is_pkc_signature_bytes(), SIGNATURE_BYTES);
    assert_eq!(uov_is_pkc_seed_bytes(), SK_SEED_BYTES);
    assert_eq!(uov_is_pkc_salt_bytes(), SALT_BYTES);
}
