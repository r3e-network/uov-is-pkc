//! Evaluation of the public map.
//!
//! The public map is a system of `M = 64` quadratic forms in `N = 160` variables over GF(16). Its
//! coefficients are the three parts of an expanded public key, and the scheme's whole security
//! statement is that finding `w` with `P(w) = y` for a given `y` is hard without the secret key.
//!
//! # One multiplier per monomial
//!
//! Evaluation is the sum over the 12,880 monomials `w_a * w_b` of the coefficient vector scaled by
//! the value of the monomial. It runs in two steps. The values of all the monomials are computed
//! first, from the variables alone: one scaled copy of a row of variables per row of the map, by
//! [`gf16::scale_values`]. The coefficient vectors are then multiplied by these values in one run,
//! [`gf16::madd_run_public`], which keeps eight partial sums in registers instead of writing the
//! accumulator after every term.
//!
//! Every multiplier is used once, so none of them is worth preparing. On processors with GFNI the
//! run reads the 8x8 bit matrix of each value from a table with an entry for every byte, and a monomial then costs one
//! broadcast and one `gf2p8affine` per 32-byte coefficient vector. Reading that table by value is
//! acceptable only because every value here is public; [`mod@crate::sign`] deliberately does not evaluate this way, because
//! its vinegar and oil values are secret. Without GFNI the run groups the coefficient vectors by
//! value first, as the `pqov` reference implementation does, and scales sixteen groups.
//!
//! # Two ways to reach the coefficients
//!
//! An expanded key carries all three parts and [`evaluate`] reads them straight off. A compressed
//! key carries only the seed of `P1 || P2`, and the obvious way to use it is to expand first, into a
//! 412,160-byte heap buffer. That buffer is a liability for a one-shot verifier: it is handed back
//! to the allocator after every call, and an allocator that cannot hand the same block straight back
//! returns the pages to the operating system and has to commit them again on the next call. On
//! Windows that round trip costs about three times the arithmetic of the whole verification, as soon
//! as any other allocation falls between two calls.
//!
//! `evaluate_compressed` never materialises the expansion. It runs the AES-CTR keystream through a
//! fixed 16 KiB window on the stack and consumes each window's coefficient vectors as they appear,
//! with the slice of monomial values that belongs to them, so one-shot verification allocates
//! nothing. It is the same function of the same key: the keystream is position-addressed, and the
//! tests hold the two evaluators to each other.

use crate::gf16;
use crate::params::*;
use crate::prng;

/// How many coefficient vectors the streaming evaluator generates at a time: 512 entries, 16 KiB.
///
/// Small enough for any thread stack, and a multiple of both the AES block and the parallel
/// group of every keystream implementation, so a full window is whole groups.
const WINDOW_ENTRIES: usize = 512;
const WINDOW_BYTES: usize = WINDOW_ENTRIES * BATCH;

/// The number of monomials, which is the number of coefficient vectors: one per entry of the
/// vinegar-vinegar triangle, one per vinegar-oil pair and one per entry of the oil-oil triangle.
const TERMS: usize = TRI_V + V * O + TRI_O;

/// Evaluates `P(w)` for the expanded public key `expanded` and the packed variable vector `w`.
///
/// `expanded` is `P1 || P2 || P3` as produced by [`crate::keys::PublicKey::expand`], and `w` is
/// `N_BYTE` bytes holding `N` GF(16) elements.
///
/// # Panics
///
/// If either buffer is not exactly the size the scheme requires. This is a low-level primitive with
/// a fixed-size contract; [`crate::verify::verify_expanded`] is the entry point that validates
/// caller-supplied bytes and answers `false` instead.
pub fn evaluate(expanded: &[u8], w: &[u8]) -> [u8; M_BYTE] {
    assert_eq!(
        expanded.len(),
        EXPANDED_PUBLIC_KEY_BYTES,
        "expanded public key size"
    );
    assert_eq!(w.len(), N_BYTE, "variable vector size");

    let values = monomial_values(w);
    let mut z = [0u8; M_BYTE];
    gf16::madd_run_public(&mut z, &values, expanded);
    z
}

/// Evaluates `P(w)` for a compressed public key, given as its public `seed` and its `P3` part,
/// without materialising the expansion of `P1 || P2`.
///
/// `seed` is the first `PK_SEED_BYTES` bytes of the wire key and `p3` the rest. The coefficient
/// vectors of `P1 || P2` are generated 512 at a time into a stack window and consumed before the
/// next window is generated, so no buffer larger than 16 KiB exists at any point.
///
/// # Panics
///
/// If `seed`, `p3` or `w` is not exactly the size the scheme requires.
pub(crate) fn evaluate_compressed(seed: &[u8], p3: &[u8], w: &[u8]) -> [u8; M_BYTE] {
    assert_eq!(seed.len(), PK_SEED_BYTES, "public seed size");
    assert_eq!(p3.len(), P3_BYTES, "P3 size");
    assert_eq!(w.len(), N_BYTE, "variable vector size");

    let values = monomial_values(w);
    let mut z = [0u8; M_BYTE];

    let seed: &[u8; PK_SEED_BYTES] = seed.try_into().expect("length checked above");
    let mut keystream = prng::Keystream::new(seed);
    let mut window = [0u8; WINDOW_BYTES];
    let generated_terms = TRI_V + V * O;
    let mut at = 0;
    while at < generated_terms {
        let entries = (generated_terms - at).min(WINDOW_ENTRIES);
        let generated = &mut window[..entries * BATCH];
        keystream.fill(generated);
        gf16::madd_run_public(&mut z, &values[at..at + entries], generated);
        at += entries;
    }
    // The monomials that are left belong to P3, whose coefficients are the ones the key carries.
    gf16::madd_run_public(&mut z, &values[generated_terms..], p3);
    z
}

/// The values of every monomial of the map, in the order the coefficient vectors are stored: the
/// vinegar-vinegar triangle row by row from the diagonal, every vinegar-oil pair row by row, then
/// the oil-oil triangle row by row from the diagonal.
///
/// A row of the map is the products of one variable with a run of the others, so each row is one
/// scaled copy of that run. The value of each monomial is public, like everything else here.
fn monomial_values(w: &[u8]) -> [u8; TERMS] {
    // One element per byte.
    let mut x = [0u8; N];
    for (i, element) in x.iter_mut().enumerate() {
        *element = gf16::get(w, i);
    }

    let mut values = [0u8; TERMS];
    let mut at = 0;
    // The three parts in the order their coefficients are stored. A triangular part starts each
    // row on the diagonal; within a row the columns run from the first to the last.
    for i in 0..V {
        let count = V - i;
        gf16::scale_values(&mut values[at..at + count], &x[i..V], x[i]);
        at += count;
    }
    for i in 0..V {
        gf16::scale_values(&mut values[at..at + O], &x[V..N], x[i]);
        at += O;
    }
    for i in V..N {
        let count = N - i;
        gf16::scale_values(&mut values[at..at + count], &x[i..N], x[i]);
        at += count;
    }
    debug_assert_eq!(at, TERMS, "one value per coefficient vector");
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_zero_vector_maps_to_zero() {
        // Every monomial of the public map is quadratic, so P(0) = 0 whatever the key is.
        let expanded = vec![0xa5u8; EXPANDED_PUBLIC_KEY_BYTES];
        let z = evaluate(&expanded, &[0u8; N_BYTE]);
        assert_eq!(z, [0u8; M_BYTE]);
    }

    #[test]
    fn evaluation_is_deterministic() {
        let expanded: Vec<u8> = (0..EXPANDED_PUBLIC_KEY_BYTES)
            .map(|i| (i % 251) as u8)
            .collect();
        let w: Vec<u8> = (0..N_BYTE).map(|i| (i as u8).wrapping_mul(37)).collect();
        assert_eq!(evaluate(&expanded, &w), evaluate(&expanded, &w));
    }

    #[test]
    fn a_single_monomial_contributes_its_coefficient() {
        // With every coefficient zero except P1's first entry, only w_0 * w_0 can contribute, and
        // it contributes that coefficient scaled by the square of the variable.
        let mut expanded = vec![0u8; EXPANDED_PUBLIC_KEY_BYTES];
        expanded[..BATCH].fill(0x77); // both nibbles are 7, so every equation has coefficient 7
        let mut w = [0u8; N_BYTE];
        gf16::set(&mut w, 0, 5);

        let z = evaluate(&expanded, &w);
        let expected = gf16::mul(7, gf16::mul(5, 5));
        for i in 0..M {
            assert_eq!(gf16::get(&z, i), expected, "element {i}");
        }
    }

    /// The plain sum, one scaled addition per monomial, used as an oracle for the run.
    fn direct_evaluate(expanded: &[u8], w: &[u8]) -> [u8; M_BYTE] {
        let mut x = [0u8; N];
        for (i, element) in x.iter_mut().enumerate() {
            *element = gf16::get(w, i);
        }
        let mut z = [0u8; M_BYTE];
        // Each of the three parts is indexed from its own origin, exactly as `evaluate` does.
        let mut entry = 0usize;
        for i in 0..V {
            for j in i..V {
                gf16::madd(
                    &mut z,
                    &expanded[entry * BATCH..(entry + 1) * BATCH],
                    gf16::mul(x[i], x[j]),
                );
                entry += 1;
            }
        }
        let mut entry = 0usize;
        for i in 0..V {
            for j in 0..O {
                let at = P1_BYTES + entry * BATCH;
                gf16::madd(&mut z, &expanded[at..at + BATCH], gf16::mul(x[i], x[V + j]));
                entry += 1;
            }
        }
        let mut entry = 0usize;
        for i in 0..O {
            for j in i..O {
                let at = P1_BYTES + P2_BYTES + entry * BATCH;
                gf16::madd(
                    &mut z,
                    &expanded[at..at + BATCH],
                    gf16::mul(x[V + i], x[V + j]),
                );
                entry += 1;
            }
        }
        z
    }

    #[test]
    fn the_streaming_evaluator_is_the_expanded_one() {
        // Three keys and several variable vectors, including shapes that make most products zero
        // and shapes that make none zero. `P1` is nine full windows and 48 entries, so a window
        // straddles the boundary between `P1` and `P2`, and the last window is partial.
        use crate::keys::{expand_public_key, keypair_from_seed};

        let mut vectors: Vec<[u8; N_BYTE]> = vec![[0u8; N_BYTE], [0xffu8; N_BYTE]];
        for round in 1..6u8 {
            let mut w = [0u8; N_BYTE];
            for i in 0..N {
                gf16::set(
                    &mut w,
                    i,
                    (i as u8).wrapping_mul(round).wrapping_mul(37) & 0x0f,
                );
            }
            vectors.push(w);
        }

        for seed in [0x00u8, 0x5a, 0xff] {
            let (pk, _) = keypair_from_seed(&[seed; crate::params::SK_SEED_BYTES]);
            let expanded = expand_public_key(pk.as_bytes());
            let (key_seed, p3) = pk.as_bytes().split_at(PK_SEED_BYTES);
            for (index, w) in vectors.iter().enumerate() {
                assert_eq!(
                    evaluate_compressed(key_seed, p3, w),
                    evaluate(&expanded, w),
                    "seed {seed:#x}, vector {index}"
                );
            }
        }
    }

    #[test]
    fn the_run_agrees_with_the_plain_sum() {
        // A deterministic pseudo-random key and several variable vectors, including the all-zero,
        // all-one and single-element shapes.
        let expanded: Vec<u8> = (0..EXPANDED_PUBLIC_KEY_BYTES)
            .map(|i| (i.wrapping_mul(73).wrapping_add(11) % 251) as u8)
            .collect();

        let mut cases: Vec<[u8; N_BYTE]> = vec![[0u8; N_BYTE], [0xffu8; N_BYTE]];
        for element in 0..N {
            let mut w = [0u8; N_BYTE];
            gf16::set(&mut w, element, ((element % 15) + 1) as u8);
            cases.push(w);
        }
        for round in 0..8u8 {
            let mut w = [0u8; N_BYTE];
            for i in 0..N {
                gf16::set(
                    &mut w,
                    i,
                    ((i as u8).wrapping_mul(round).wrapping_mul(37)) & 0x0f,
                );
            }
            cases.push(w);
        }

        for (index, w) in cases.iter().enumerate() {
            assert_eq!(
                evaluate(&expanded, w),
                direct_evaluate(&expanded, w),
                "case {index}"
            );
        }
    }
}
