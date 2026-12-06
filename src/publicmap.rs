//! Evaluation of the public map.
//!
//! The public map is a system of `M = 64` quadratic forms in `N = 160` variables over GF(16). Its
//! coefficients are the three parts of an expanded public key, and the scheme's whole security
//! statement is that finding `w` with `P(w) = y` for a given `y` is hard without the secret key.
//!
//! The reference implementation accumulates the monomials into sixteen buckets indexed by the value
//! of the product and folds the buckets afterwards. That is an optimisation of the plain sum, so
//! this module evaluates the sum directly: for every monomial `w_a * w_b` it adds the coefficient
//! vector scaled by that product. The results are identical.

use crate::gf16;
use crate::params::*;

/// Evaluates `P(w)` for the expanded public key `expanded` and the packed variable vector `w`.
///
/// `expanded` is `P1 || P2 || P3` as produced by [`crate::keys::PublicKey::expand`], and `w` is
/// `N_BYTE` bytes holding `N` GF(16) elements.
pub fn evaluate(expanded: &[u8], w: &[u8]) -> [u8; M_BYTE] {
    debug_assert_eq!(expanded.len(), EXPANDED_PUBLIC_KEY_BYTES);
    debug_assert_eq!(w.len(), N_BYTE);

    let p1 = &expanded[..P1_BYTES];
    let p2 = &expanded[P1_BYTES..P1_BYTES + P2_BYTES];
    let p3 = &expanded[P1_BYTES + P2_BYTES..];

    let mut x = [0u8; N];
    for (i, element) in x.iter_mut().enumerate() {
        *element = gf16::get(w, i);
    }

    let mut z = [0u8; M_BYTE];

    // P1: the vinegar-vinegar forms, upper triangle including the diagonal.
    let mut entry = 0usize;
    for i in 0..V {
        for j in i..V {
            let scalar = gf16::mul(x[i], x[j]);
            if scalar != 0 {
                gf16::madd(&mut z, &p1[entry * BATCH..(entry + 1) * BATCH], scalar);
            }
            entry += 1;
        }
    }

    // P2: the vinegar-oil forms, every pair.
    let mut entry = 0usize;
    for i in 0..V {
        for j in 0..O {
            let scalar = gf16::mul(x[i], x[V + j]);
            if scalar != 0 {
                gf16::madd(&mut z, &p2[entry * BATCH..(entry + 1) * BATCH], scalar);
            }
            entry += 1;
        }
    }

    // P3: the oil-oil forms, upper triangle including the diagonal.
    let mut entry = 0usize;
    for i in 0..O {
        for j in i..O {
            let scalar = gf16::mul(x[V + i], x[V + j]);
            if scalar != 0 {
                gf16::madd(&mut z, &p3[entry * BATCH..(entry + 1) * BATCH], scalar);
            }
            entry += 1;
        }
    }

    z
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
}
