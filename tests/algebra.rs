//! Independent algebraic verification of the scheme's defining identities.
//!
//! The known-answer vectors in `reference_vectors.rs` prove this crate computes what the reference
//! computes. They cannot prove that what the reference computes is *UOV*: a shared misunderstanding
//! of the construction would reproduce itself in both. This file closes that gap by re-deriving the
//! mathematics from the definition, with its own field arithmetic, its own nibble packing, its own
//! triangle indexing and its own naive matrix products — none of it shared with the crate.
//!
//! The identities checked are:
//!
//! 1. GF(16) as implemented is the field GF(2)\[x\]/(x^4+x+1), and it is a field.
//! 2. The secret vinegar-oil part is `S = P2 + (P1 + P1^T) O`.
//! 3. The public oil-oil part is `P3 = upper-symmetrised( O^T (P1 O + P2) )`, taken *before* the
//!    transposed product is folded in — the order the reference uses, and the order that makes the
//!    oil-oil terms of the public map cancel.
//! 4. The UOV identity itself: `P(v + O o, o) = v^T P1 v + v^T S o` for every vinegar `v` and oil
//!    `o`. This is what makes signing possible, and it ties key generation, the public map and the
//!    secret key together in one statement.

use uov_is_pkc::keys::{expand_public_key, keypair_from_seed};
use uov_is_pkc::params::*;
use uov_is_pkc::{publicmap, SALT_BYTES, SK_SEED_BYTES};

// ---------------------------------------------------------------------------------------------
// An independent GF(16): polynomials over GF(2) reduced by long division, not by a closed form.
// ---------------------------------------------------------------------------------------------

/// Multiplication in GF(2)\[x\]/(x^4+x+1) by shift-and-add and long division.
fn field_mul(a: u8, b: u8) -> u8 {
    let mut acc = 0u16;
    for i in 0..4 {
        if (a >> i) & 1 == 1 {
            acc ^= (b as u16) << i;
        }
    }
    // x^4 = x + 1, so x^i = x^(i-4) * (x + 1) for i >= 4. Clearing high bits first means every
    // correction lands strictly below the bit being cleared.
    for i in (4..7).rev() {
        if (acc >> i) & 1 == 1 {
            acc ^= 1 << i;
            acc ^= 0b11 << (i - 4);
        }
    }
    (acc & 0x0f) as u8
}

/// Inversion by exhaustive search, which cannot share a bug with a Fermat exponentiation chain.
fn field_inv(a: u8) -> u8 {
    (1..16u8).find(|&b| field_mul(a, b) == 1).unwrap_or(0)
}

/// Element `i` of a packed vector, written out rather than calling the crate.
fn nibble(bytes: &[u8], i: usize) -> u8 {
    let byte = bytes[i / 2];
    if i.is_multiple_of(2) {
        byte & 0x0f
    } else {
        byte >> 4
    }
}

/// Packs elements into the crate's wire layout.
fn pack(elements: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; elements.len().div_ceil(2)];
    for (i, &value) in elements.iter().enumerate() {
        if i % 2 == 0 {
            bytes[i / 2] |= value & 0x0f;
        } else {
            bytes[i / 2] |= (value & 0x0f) << 4;
        }
    }
    bytes
}

/// Start of row `i` of an upper triangle, by adding up the row lengths.
fn row_start(i: usize, dim: usize) -> usize {
    (0..i).map(|r| dim - r).sum()
}

/// Entry `(i, j)` of a batched upper triangle, `j >= i`.
fn tri(i: usize, j: usize, dim: usize) -> usize {
    row_start(i, dim) + (j - i)
}

/// Element `m` of entry `entry` of a batched matrix.
fn batch(buf: &[u8], entry: usize, m: usize) -> u8 {
    nibble(&buf[entry * BATCH..(entry + 1) * BATCH], m)
}

// ---------------------------------------------------------------------------------------------
// The key material, parsed here from the documented wire layout rather than through the crate.
// ---------------------------------------------------------------------------------------------

/// The oil space as `M[i][j]`, element `i` of column `j`: a `V x O` matrix over GF(16).
fn oil_matrix(secret: &[u8]) -> Vec<Vec<u8>> {
    let base = SK_SEED_BYTES;
    (0..V)
        .map(|i| {
            (0..O)
                .map(|j| nibble(&secret[base + j * V_BYTE..base + (j + 1) * V_BYTE], i))
                .collect()
        })
        .collect()
}

/// `P1` for equation `m` as a full `V x V` matrix with zeros below the diagonal.
fn p1_matrix(secret: &[u8], m: usize) -> Vec<Vec<u8>> {
    let base = SK_SEED_BYTES + V_BYTE * O;
    let region = &secret[base..base + P1_BYTES];
    let mut a = vec![vec![0u8; V]; V];
    for (i, row) in a.iter_mut().enumerate() {
        for (j, slot) in row.iter_mut().enumerate().skip(i) {
            *slot = batch(region, tri(i, j, V), m);
        }
    }
    a
}

/// The secret `S` for equation `m` as a `V x O` matrix.
fn s_matrix(secret: &[u8], m: usize) -> Vec<Vec<u8>> {
    let base = SK_SEED_BYTES + V_BYTE * O + P1_BYTES;
    let region = &secret[base..];
    (0..V)
        .map(|i| (0..O).map(|j| batch(region, i * O + j, m)).collect())
        .collect()
}

/// The public `P2` for equation `m` as a `V x O` matrix.
fn p2_matrix(expanded: &[u8], m: usize) -> Vec<Vec<u8>> {
    let region = &expanded[P1_BYTES..P1_BYTES + P2_BYTES];
    (0..V)
        .map(|i| (0..O).map(|j| batch(region, i * O + j, m)).collect())
        .collect()
}

/// The public `P3` for equation `m` as a full `O x O` matrix with zeros below the diagonal.
fn p3_matrix(expanded: &[u8], m: usize) -> Vec<Vec<u8>> {
    let region = &expanded[P1_BYTES + P2_BYTES..];
    let mut a = vec![vec![0u8; O]; O];
    for (i, row) in a.iter_mut().enumerate() {
        for (j, slot) in row.iter_mut().enumerate().skip(i) {
            *slot = batch(region, tri(i, j, O), m);
        }
    }
    a
}

/// A deterministic source of test data, so a failure is always reproducible.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u8 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((self.0 >> 33) & 0x0f) as u8
    }

    fn vector(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next()).collect()
    }
}

// ---------------------------------------------------------------------------------------------
// 1. The field.
// ---------------------------------------------------------------------------------------------

#[test]
fn the_field_multiplication_is_polynomial_multiplication() {
    for a in 0..16u8 {
        for b in 0..16u8 {
            assert_eq!(uov_is_pkc::gf16::mul(a, b), field_mul(a, b), "{a} * {b}");
        }
    }
}

#[test]
fn the_field_satisfies_the_field_axioms() {
    for a in 0..16u8 {
        // Identity, annihilation, commutativity.
        assert_eq!(field_mul(a, 1), a);
        assert_eq!(field_mul(a, 0), 0);
        for b in 0..16u8 {
            assert_eq!(field_mul(a, b), field_mul(b, a));
            // Distributivity over the field's addition, which is XOR.
            for c in 0..16u8 {
                assert_eq!(field_mul(a, b ^ c), field_mul(a, b) ^ field_mul(a, c));
                // Associativity: 4096 triples.
                assert_eq!(field_mul(field_mul(a, b), c), field_mul(a, field_mul(b, c)));
            }
        }
        // Every nonzero element has a two-sided inverse, and squaring agrees with multiplication.
        if a != 0 {
            assert_eq!(field_mul(a, field_inv(a)), 1);
            assert_eq!(field_mul(field_inv(a), a), 1);
        }
        assert_eq!(uov_is_pkc::gf16::squ(a), field_mul(a, a));
        assert_eq!(uov_is_pkc::gf16::inv(a), field_inv(a));
    }
}

#[test]
fn the_modulus_is_primitive() {
    // x generates the whole multiplicative group: its powers run through all fifteen nonzero
    // elements before returning to 1. A reducible or non-primitive modulus would not.
    let mut seen = [false; 16];
    let mut power = 1u8;
    for _ in 0..15 {
        assert!(!seen[power as usize], "x has order less than 15");
        seen[power as usize] = true;
        power = field_mul(power, 2);
    }
    assert_eq!(power, 1);
    assert!(!seen[0]);
    for (element, &was_seen) in seen.iter().enumerate().skip(1) {
        assert!(was_seen, "element {element} is not a power of x");
    }
}

#[test]
fn the_triangle_index_is_the_cumulative_row_length() {
    // Every valid entry of every triangle size the crate uses, against a sum of row lengths.
    for dim in [1usize, 2, 3, 7, 16, 64, 96, 160] {
        let mut expected = 0usize;
        for i in 0..dim {
            for j in i..dim {
                assert_eq!(tri_index(i, j, dim), expected, "dim {dim} entry ({i},{j})");
                assert_eq!(tri_index(i, j, dim), tri(i, j, dim));
                expected += 1;
            }
        }
        assert_eq!(expected, dim * (dim + 1) / 2);
    }
}

// ---------------------------------------------------------------------------------------------
// 2 and 3. The key-generation transforms.
// ---------------------------------------------------------------------------------------------

/// `A * M` for equation `m`, by the definition of a matrix product.
fn times_oil(a: &[Vec<u8>], oil: &[Vec<u8>]) -> Vec<Vec<u8>> {
    (0..V)
        .map(|i| {
            (0..O)
                .map(|j| {
                    let mut acc = 0u8;
                    for k in 0..V {
                        acc ^= field_mul(a[i][k], oil[k][j]);
                    }
                    acc
                })
                .collect()
        })
        .collect()
}

#[test]
fn the_secret_vinegar_oil_part_is_the_symmetrised_product() {
    let (pk, sk) = keypair_from_seed(&[0x42u8; SK_SEED_BYTES]);
    let expanded = expand_public_key(pk.as_bytes());
    let secret = sk.as_bytes();
    let oil = oil_matrix(secret);

    // Every equation, every entry: S = P2 + (P1 + P1^T) O.
    for m in 0..M {
        let a = p1_matrix(secret, m);
        let p2 = p2_matrix(&expanded, m);
        let s = s_matrix(secret, m);
        for i in 0..V {
            for j in 0..O {
                let mut acc = p2[i][j];
                for k in 0..V {
                    // P1 is stored as an upper triangle; reading it as a full matrix means the
                    // entry below the diagonal is zero, so the symmetrised coefficient is the sum.
                    let coefficient = a[i][k] ^ a[k][i];
                    acc ^= field_mul(coefficient, oil[k][j]);
                }
                assert_eq!(s[i][j], acc, "equation {m} entry ({i},{j})");
            }
        }
    }
}

#[test]
fn the_public_oil_part_cancels_the_oil_oil_terms() {
    let (pk, sk) = keypair_from_seed(&[0x42u8; SK_SEED_BYTES]);
    let expanded = expand_public_key(pk.as_bytes());
    let secret = sk.as_bytes();
    let oil = oil_matrix(secret);

    // P3 = upper-symmetrised( O^T (P1 O + P2) ). The product inside is taken with the *intermediate*
    // S, before P1^T O is added; that is what makes the oil-oil terms of the public map vanish.
    for m in (0..M).step_by(5) {
        let a = p1_matrix(secret, m);
        let p2 = p2_matrix(&expanded, m);
        let p3 = p3_matrix(&expanded, m);

        // intermediate = P1 O + P2
        let am = times_oil(&a, &oil);
        let mut intermediate = vec![vec![0u8; O]; V];
        for i in 0..V {
            for j in 0..O {
                intermediate[i][j] = am[i][j] ^ p2[i][j];
            }
        }
        // q = O^T intermediate
        let mut q = vec![vec![0u8; O]; O];
        for i in 0..O {
            for j in 0..O {
                let mut acc = 0u8;
                for k in 0..V {
                    acc ^= field_mul(oil[k][i], intermediate[k][j]);
                }
                q[i][j] = acc;
            }
        }
        for i in 0..O {
            for j in i..O {
                let expected = if i == j { q[i][i] } else { q[i][j] ^ q[j][i] };
                assert_eq!(p3[i][j], expected, "equation {m} entry ({i},{j})");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// 4. The UOV identity: the statement the whole scheme rests on.
// ---------------------------------------------------------------------------------------------

#[test]
fn the_public_map_factors_through_the_central_map() {
    let (pk, sk) = keypair_from_seed(&[0x77u8; SK_SEED_BYTES]);
    let expanded = expand_public_key(pk.as_bytes());
    let secret = sk.as_bytes();
    let oil = oil_matrix(secret);

    let mut rng = Lcg(0x5eed_1234_abcd_0001);
    for case in 0..6 {
        let vinegar = rng.vector(V);
        let oil_vars = rng.vector(O);

        // w = (vinegar + O * oil_vars, oil_vars): the transformation the signer applies.
        let mut w = vec![0u8; N];
        for i in 0..V {
            let mut acc = vinegar[i];
            for j in 0..O {
                acc ^= field_mul(oil[i][j], oil_vars[j]);
            }
            w[i] = acc;
        }
        w[V..].copy_from_slice(&oil_vars);

        // The central map, evaluated directly: v^T P1 v + v^T S o, one equation at a time.
        let mut expected = vec![0u8; M];
        for (m, slot) in expected.iter_mut().enumerate() {
            let a = p1_matrix(secret, m);
            let s = s_matrix(secret, m);
            let mut acc = 0u8;
            for i in 0..V {
                for j in i..V {
                    acc ^= field_mul(a[i][j], field_mul(vinegar[i], vinegar[j]));
                }
                for j in 0..O {
                    acc ^= field_mul(s[i][j], field_mul(vinegar[i], oil_vars[j]));
                }
            }
            *slot = acc;
        }

        let actual = publicmap::evaluate(&expanded, &pack(&w));
        assert_eq!(
            actual.to_vec(),
            pack(&expected),
            "case {case}: P(v + O o, o) must equal the central map at (v, o)"
        );
    }
}

#[test]
fn a_signature_is_a_preimage_of_the_hash_under_the_public_map() {
    // The end-to-end statement, checked without calling `verify`: evaluate the public map at the
    // published signature and compare against a hash computed here from the message and salt.
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    let (pk, sk) = keypair_from_seed(&[0x19u8; SK_SEED_BYTES]);
    let expanded = expand_public_key(pk.as_bytes());
    let message = b"an independent check of the verification equation";
    let salt = [0x5cu8; SALT_BYTES];
    let signature = uov_is_pkc::sign(&sk, message, &salt).unwrap();
    let bytes = signature.as_bytes();

    let mut hasher = sha3::Shake256::default();
    hasher.update(message);
    hasher.update(&salt);
    let mut target = [0u8; M_BYTE];
    hasher.finalize_xof().read(&mut target);

    let evaluated = publicmap::evaluate(&expanded, &bytes[..N_BYTE]);
    assert_eq!(evaluated, target);
}
