//! Signing.
//!
//! To sign, the signer fixes the vinegar variables, which turns the central map into a linear system
//! in the oil variables, and solves that system. The vinegar values are not chosen freely: they are
//! the SHAKE-256 output of the message, the salt, the secret seed and a counter, so the only
//! randomness a signature needs is its 16-byte salt. A signature is therefore a pure function of
//! `(secret key, message, salt)`, which is what makes known-answer vectors reproducible.

use sha3::digest::Update;
use sha3::Shake256;

use crate::gf16;
use crate::hash;
use crate::keys::{Error, SecretKey, Signature};
use crate::params::*;

/// Signs `message` under `secret_key` with the 16-byte `salt`.
///
/// The salt must come from a cryptographically secure random source and must never repeat for a
/// given key and message; reusing it is not a forgery risk, but it does repeat the signature.
pub fn sign(
    secret_key: &SecretKey,
    message: &[u8],
    salt: &[u8; SALT_BYTES],
) -> Result<Signature, Error> {
    let p1 = secret_key.p1();
    let s = secret_key.s();
    let oil_space = secret_key.oil_space();

    // y = H(message || salt): the value the public map has to hit.
    let mut target = [0u8; M_BYTE];
    hash::hash_into(&[message, salt], &mut target);

    // The vinegar sample of attempt `c` is H(message || salt || sk_seed || c).
    let base: Shake256 = hash::absorb(&[message, salt, secret_key.seed()]);

    let mut vinegar = [0u8; V_BYTE];
    let mut oil = [0u8; O_BYTE];
    let mut solved = false;

    for attempt in 0..MAX_VINEGAR_ATTEMPTS {
        let counter = (attempt & 0xff) as u8;
        let mut state = base.clone();
        state.update(&[counter]);
        hash::squeeze(state, &mut vinegar);

        // The linear system in the oil variables: matrix = sum_k vinegar[k] * S[k].
        let mut matrix = vec![0u8; O * BATCH];
        for k in 0..V {
            let scalar = gf16::get(&vinegar, k);
            if scalar != 0 {
                gf16::madd(&mut matrix, &s[k * O * BATCH..(k + 1) * O * BATCH], scalar);
            }
        }

        // The constant term: the vinegar-vinegar form, plus the target.
        let mut constant = [0u8; M_BYTE];
        let mut entry = 0usize;
        for i in 0..V {
            let xi = gf16::get(&vinegar, i);
            for j in i..V {
                let scalar = gf16::mul(xi, gf16::get(&vinegar, j));
                if scalar != 0 {
                    gf16::madd(
                        &mut constant,
                        &p1[entry * BATCH..(entry + 1) * BATCH],
                        scalar,
                    );
                }
                entry += 1;
            }
        }
        gf16::add(&mut constant, &target);

        if let Some(solution) = solve(&matrix, &constant) {
            for (i, value) in solution.iter().enumerate() {
                gf16::set(&mut oil, i, *value);
            }
            solved = true;
            break;
        }
    }

    if !solved {
        return Err(Error::SigningFailed);
    }

    // w = vinegar || oil, and then the oil part is folded back into the vinegar part through O:
    // the signer works in the central map's coordinates and has to publish the public ones.
    let mut w = [0u8; N_BYTE];
    w[..V_BYTE].copy_from_slice(&vinegar);
    w[V_BYTE..].copy_from_slice(&oil);

    let mut folded = [0u8; V_BYTE];
    for j in 0..O {
        let scalar = gf16::get(&oil, j);
        if scalar != 0 {
            gf16::madd(
                &mut folded,
                &oil_space[j * V_BYTE..(j + 1) * V_BYTE],
                scalar,
            );
        }
    }
    gf16::add(&mut w[..V_BYTE], &folded);

    let mut bytes = Vec::with_capacity(SIGNATURE_BYTES);
    bytes.extend_from_slice(&w);
    bytes.extend_from_slice(salt);
    Signature::from_bytes(bytes)
}

/// Solves `matrix * x = constant` over GF(16) by Gaussian elimination.
///
/// `matrix` holds `O` columns of `BATCH` bytes, so the coefficient of row `r`, column `c` is element
/// `r` of column `c`. `constant` is `O` packed elements. Returns `None` when the matrix is singular.
///
/// The elimination follows the reference implementation in being branch-free: the pivot is found by
/// conditionally folding in the following rows rather than by searching for it, and the singularity
/// flag is accumulated instead of tested, so no step of the computation depends on the secret data
/// in a way a timing observer could read.
fn solve(matrix: &[u8], constant: &[u8]) -> Option<[u8; O]> {
    let mut a = [[0u8; O]; O];
    for c in 0..O {
        let column = &matrix[c * BATCH..(c + 1) * BATCH];
        for (r, row) in a.iter_mut().enumerate() {
            row[c] = gf16::get(column, r);
        }
    }
    let mut b = [0u8; O];
    for (r, value) in b.iter_mut().enumerate() {
        *value = gf16::get(constant, r);
    }

    let mut nonsingular = 1u8;

    for col in 0..O {
        // Constant-time pivot: fold in row after row while the pivot is still zero.
        for row in col + 1..O {
            let need = gf16::is_nonzero(a[col][col]) ^ 1;
            let mask = need * 0x0f;
            let (head, tail) = a.split_at_mut(row);
            let pivot_row = &mut head[col][col..];
            let candidate = &tail[0][col..];
            for (target, source) in pivot_row.iter_mut().zip(candidate) {
                *target ^= *source & mask;
            }
            b[col] ^= b[row] & mask;
        }

        let pivot = a[col][col];
        nonsingular &= gf16::is_nonzero(pivot);

        // Normalise the pivot row, then clear the column below it.
        let inverse = gf16::inv(pivot);
        for value in a[col][col..].iter_mut() {
            *value = gf16::mul(*value, inverse);
        }
        b[col] = gf16::mul(b[col], inverse);
        for row in col + 1..O {
            let factor = a[row][col];
            let (head, tail) = a.split_at_mut(row);
            let pivot_row = &head[col][col..];
            let target = &mut tail[0][col..];
            for (value, source) in target.iter_mut().zip(pivot_row) {
                *value ^= gf16::mul(*source, factor);
            }
            b[row] ^= gf16::mul(b[col], factor);
        }
    }

    if nonsingular == 0 {
        return None;
    }

    // Back substitution on the row-echelon form; the diagonal is 1 after normalisation.
    for row in (0..O).rev() {
        for c in row + 1..O {
            b[row] ^= gf16::mul(a[row][c], b[c]);
        }
    }

    Some(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::keypair_from_seed;

    #[test]
    fn solving_recovers_the_solution_of_an_invertible_system() {
        // Build a system with a known solution: A = identity, so x = constant.
        let mut matrix = vec![0u8; O * BATCH];
        for c in 0..O {
            gf16::set(&mut matrix[c * BATCH..(c + 1) * BATCH], c, 1);
        }
        let mut constant = [0u8; M_BYTE];
        for i in 0..O {
            gf16::set(&mut constant, i, ((i * 7 + 3) % 16) as u8);
        }
        let solution = solve(&matrix, &constant).expect("the identity is invertible");
        for (i, value) in solution.iter().enumerate() {
            assert_eq!(*value, gf16::get(&constant, i));
        }
    }

    #[test]
    fn a_singular_system_is_reported_rather_than_solved() {
        // A zero column makes the system singular.
        let matrix = vec![0u8; O * BATCH];
        assert!(solve(&matrix, &[0u8; M_BYTE]).is_none());
    }

    #[test]
    fn signing_is_a_pure_function_of_key_message_and_salt() {
        let (_, sk) = keypair_from_seed(&[9u8; SK_SEED_BYTES]);
        let salt = [0x11u8; SALT_BYTES];
        let a = sign(&sk, b"neo", &salt).unwrap();
        let b = sign(&sk, b"neo", &salt).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn a_different_salt_gives_a_different_signature() {
        let (_, sk) = keypair_from_seed(&[9u8; SK_SEED_BYTES]);
        let a = sign(&sk, b"neo", &[0x11u8; SALT_BYTES]).unwrap();
        let b = sign(&sk, b"neo", &[0x12u8; SALT_BYTES]).unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
    }
}
