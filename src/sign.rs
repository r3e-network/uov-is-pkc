//! Signing.
//!
//! To sign, the signer fixes the vinegar variables, which turns the central map into a linear system
//! in the oil variables, and solves that system. The vinegar values are not chosen freely: they are
//! the SHAKE-256 output of the message, the salt, the secret seed and a counter, so the only
//! randomness a signature needs is its 16-byte salt. A signature is therefore a pure function of
//! `(secret key, message, salt)`, which is what makes known-answer vectors reproducible.
//!
//! # Secret-dependent behaviour
//!
//! Row operations process every entry using conditional folding. The loop
//! stops at the first invertible system. Its iteration count is observable.

use sha3::digest::Update;
use zeroize::Zeroize;

use crate::gf16;
use crate::hash;
use crate::keys::{self, Error, SecretKey, Signature};
use crate::params::*;
use crate::workspace::Wiped;

/// Signs `message` under `secret_key` with the 16-byte `salt`.
///
/// Signing is deterministic in `(secret_key, message, salt)`. The salt is not secret — it is part of
/// the signature — and must be freshly drawn from a cryptographically secure random source for each
/// signature, as required by the scheme's usage contract. The API does not enforce freshness;
/// repeating the same key, message and salt reproduces the same signature.
pub fn sign(
    secret_key: &SecretKey,
    message: &[u8],
    salt: &[u8; SALT_BYTES],
) -> Result<Signature, Error> {
    sign_wire(secret_key.as_bytes(), message, salt)
}

/// [`sign`] on the wire form of the key, for callers that hold raw bytes.
///
/// `secret_key` must already be the exact wire length; the C ABI checks before calling. Reading the
/// caller's buffer directly also means the C ABI does not have to take a 348,704-byte copy of the
/// key only to wipe that copy again afterwards.
///
/// Forced inline: kept as an out-of-line call behind `sign`, the same body measured about 4%
/// slower per signature on x86-64. Both callers are thin wrappers, so the body is compiled into
/// each of them.
#[inline(always)]
pub(crate) fn sign_wire(
    secret_key: &[u8],
    message: &[u8],
    salt: &[u8; SALT_BYTES],
) -> Result<Signature, Error> {
    assert_eq!(secret_key.len(), SECRET_KEY_BYTES, "secret key size");
    let p1 = keys::p1(secret_key);
    let s = keys::s(secret_key);
    let oil_space = keys::oil_space(secret_key);

    // y = H(message || salt) is the value the public map has to hit, and the base state of
    // attempt `c` is H(message || salt || sk_seed || c). Both start with the same absorption of
    // `message || salt`, so the message is only absorbed once.
    let mut state = hash::absorb(&[message, salt]);
    let target_state = state.clone();
    state.update(&secret_key[..SK_SEED_BYTES]);
    let base = state;
    let mut target = [0u8; M_BYTE];
    hash::squeeze(target_state, &mut target);

    let mut vinegar = [0u8; V_BYTE];
    let mut oil = [0u8; O_BYTE];
    // The system is secret: it is built from the vinegar sample and the secret part of the map.
    // Keeping it in a stack workspace avoids a heap allocation per attempt and wipes it on every
    // exit, including an unwind.
    let mut matrix = Wiped::<{ O * BATCH }>::new();
    let mut constant = [0u8; M_BYTE];
    // The sample with one element per byte, which is what the scaled rows read.
    let mut sample = [0u8; V];
    let mut solved = false;

    for attempt in 0..MAX_VINEGAR_ATTEMPTS {
        let counter = (attempt & 0xff) as u8;
        let mut state = base.clone();
        state.update(&[counter]);
        hash::squeeze(state, &mut vinegar);

        // The sample with one element per byte, which is what the scaled copies of the rows read.
        for (i, value) in sample.iter_mut().enumerate() {
            *value = gf16::get(&vinegar, i);
        }

        // The linear system in the oil variables: matrix = sum_k vinegar[k] * S[k]. Every term is
        // accumulated, including the zero ones, so the work does not depend on the sample.
        matrix[..].fill(0);
        gf16::madd_columns(&mut matrix[..], &sample, s);

        // The constant term: the vinegar-vinegar form, plus the target. The triangle is the
        // quadratic form in the sample, accumulated one weighted row at a time with the prepared
        // matrices of the sample shared across the rows, rather than one term at a time.
        constant.fill(0);
        gf16::quadratic_form(&mut constant, &sample, &p1[..TRI_V * BATCH]);
        gf16::add(&mut constant, &target);

        if let Some(mut solution) = solve(&matrix[..], &constant) {
            for (i, value) in solution.iter().enumerate() {
                gf16::set(&mut oil, i, *value);
            }
            solution.zeroize();
            solved = true;
            break;
        }
    }

    // Never serialize the last unsuccessful sample as a signature.
    sample.zeroize();
    constant.zeroize();
    if !solved {
        vinegar.zeroize();
        oil.zeroize();
        return Err(Error::SigningFailed);
    }

    // w = vinegar || oil, and then the oil part is folded back into the vinegar part through O:
    // the signer works in the central map's coordinates and has to publish the public ones.
    let mut w = [0u8; N_BYTE];
    w[..V_BYTE].copy_from_slice(&vinegar);
    w[V_BYTE..].copy_from_slice(&oil);

    let mut folded = [0u8; V_BYTE];
    let mut oil_scalars = [0u8; O];
    for (j, scalar) in oil_scalars.iter_mut().enumerate() {
        *scalar = gf16::get(&oil, j);
    }
    gf16::madd_run(&mut folded, &oil_scalars, oil_space);
    gf16::add(&mut w[..V_BYTE], &folded);

    let mut bytes = Vec::with_capacity(SIGNATURE_BYTES);
    bytes.extend_from_slice(&w);
    bytes.extend_from_slice(salt);
    vinegar.zeroize();
    oil.zeroize();
    folded.zeroize();
    oil_scalars.zeroize();
    Signature::from_bytes(bytes)
}

/// Solves `matrix * x = constant` over GF(16) by Gaussian elimination.
///
/// `matrix` holds `O` columns of `BATCH` bytes, so the coefficient of row `r`, column `c` is element
/// `r` of column `c`. `constant` is `O` packed elements. Returns `None` when the matrix is singular.
///
/// The elimination is [`gf16::eliminate`], which is branch-free and works on the rows of the
/// system, packed two columns per byte; the system arrives column by column, so it is regrouped
/// into rows first, by [`gf16::transpose`]. The right-hand side is kept one element per byte.
fn solve(matrix: &[u8], constant: &[u8]) -> Option<[u8; O]> {
    debug_assert_eq!(M_BYTE, O_BYTE, "one row of the system per equation");
    let mut a = [[0u8; O_BYTE]; O];
    gf16::transpose(matrix, &mut a);
    let mut b = [0u8; O];
    for (r, value) in b.iter_mut().enumerate() {
        *value = gf16::get(constant, r);
    }
    // Working space of the elimination, one entry per row.
    let mut masks = [0u8; O];
    let mut factors = [0u8; O];

    let nonsingular = gf16::eliminate(&mut a, &mut b, &mut masks, &mut factors);
    if nonsingular == 0 {
        wipe(&mut a, &mut b, &mut masks, &mut factors);
        return None;
    }

    let mut solution = [0u8; O];
    gf16::back_substitute(&a, &b, &mut solution);
    // The working matrix and right-hand side are a secret linear system and its solution; only
    // the solution leaves this function.
    wipe(&mut a, &mut b, &mut masks, &mut factors);
    Some(solution)
}

/// Wipes the working copies of a system, each with one bulk fill: `Zeroize` on an array of
/// arrays stores zero one byte at a time.
fn wipe(a: &mut [[u8; O_BYTE]], b: &mut [u8], masks: &mut [u8], factors: &mut [u8]) {
    a.as_mut().as_flattened_mut().zeroize();
    b.zeroize();
    masks.zeroize();
    factors.zeroize();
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

    // -----------------------------------------------------------------------------------------
    // An independent oracle: textbook elimination with a searched pivot and its own field
    // arithmetic. It is allowed to branch on the data because it is only a test.
    // -----------------------------------------------------------------------------------------

    /// Polynomial multiplication modulo x^4 + x + 1, by shift-and-add and long division.
    fn oracle_mul(a: u8, b: u8) -> u8 {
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

    fn oracle_inv(a: u8) -> u8 {
        (1..16u8).find(|&b| oracle_mul(a, b) == 1).unwrap_or(0)
    }

    /// Solves `a * x = b` by searching for each pivot, destroying `a` and `b`.
    fn oracle_solve(a: &mut [[u8; O]; O], b: &mut [u8; O]) -> Option<[u8; O]> {
        for col in 0..O {
            let pivot = (col..O).find(|&row| a[row][col] != 0)?;
            a.swap(col, pivot);
            b.swap(col, pivot);
            let inverse = oracle_inv(a[col][col]);
            for value in a[col].iter_mut() {
                *value = oracle_mul(*value, inverse);
            }
            b[col] = oracle_mul(b[col], inverse);
            for row in 0..O {
                if row == col {
                    continue;
                }
                let factor = a[row][col];
                let pivot_row = a[col];
                for (target, source) in a[row].iter_mut().zip(pivot_row) {
                    *target ^= oracle_mul(source, factor);
                }
                b[row] ^= oracle_mul(b[col], factor);
            }
        }
        Some(*b)
    }

    /// Unpacks the crate's column-major batched layout into a plain matrix.
    fn unpack_matrix(matrix: &[u8]) -> [[u8; O]; O] {
        let mut a = [[0u8; O]; O];
        for (c, column) in matrix.as_chunks::<BATCH>().0.iter().enumerate() {
            for (r, row) in a.iter_mut().enumerate() {
                row[c] = gf16::get(column, r);
            }
        }
        a
    }

    /// Packs a plain matrix into the crate's layout.
    fn pack_matrix(a: &[[u8; O]; O]) -> Vec<u8> {
        let mut matrix = vec![0u8; O * BATCH];
        for (c, column) in matrix.as_chunks_mut::<BATCH>().0.iter_mut().enumerate() {
            for (r, row) in a.iter().enumerate() {
                gf16::set(column, r, row[c]);
            }
        }
        matrix
    }

    fn unpack_constant(constant: &[u8]) -> [u8; O] {
        let mut b = [0u8; O];
        for (r, value) in b.iter_mut().enumerate() {
            *value = gf16::get(constant, r);
        }
        b
    }

    /// A deterministic pseudo-random matrix and right-hand side.
    fn random_system(state: &mut u64) -> (Vec<u8>, [u8; M_BYTE]) {
        let mut next = || {
            *state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((*state >> 33) & 0x0f) as u8
        };
        let mut a = [[0u8; O]; O];
        for row in a.iter_mut() {
            for value in row.iter_mut() {
                *value = next();
            }
        }
        let mut b = [0u8; O];
        for value in b.iter_mut() {
            *value = next();
        }
        let mut constant = [0u8; M_BYTE];
        for (r, value) in b.iter().enumerate() {
            gf16::set(&mut constant, r, *value);
        }
        (pack_matrix(&a), constant)
    }

    #[test]
    fn the_solver_agrees_with_textbook_elimination() {
        let mut state = 0x1234_5678_9abc_def0u64;
        for round in 0..12 {
            let (matrix, constant) = random_system(&mut state);
            let mut a = unpack_matrix(&matrix);
            let mut b = unpack_constant(&constant);
            let expected = oracle_solve(&mut a, &mut b);
            let actual = solve(&matrix, &constant);
            assert_eq!(actual, expected, "round {round}");
        }
    }

    #[test]
    fn every_solved_system_has_zero_residual() {
        // Independently of any solver: multiply the claimed solution back through the matrix.
        let mut state = 0xfeed_face_cafe_0001u64;
        for round in 0..8 {
            let (matrix, constant) = random_system(&mut state);
            let Some(solution) = solve(&matrix, &constant) else {
                continue;
            };
            let a = unpack_matrix(&matrix);
            let b = unpack_constant(&constant);
            for r in 0..O {
                let mut acc = 0u8;
                for c in 0..O {
                    acc ^= oracle_mul(a[r][c], solution[c]);
                }
                assert_eq!(acc, b[r], "round {round} row {r}");
            }
        }
    }

    #[test]
    fn a_pivot_has_to_be_folded_in_at_every_position() {
        // The identity with rows `c` and `c+1` swapped has a zero diagonal entry at column `c`, so
        // the branch-free pivot fold is exercised at each of the 63 positions in turn.
        for c in 0..O - 1 {
            let mut a = [[0u8; O]; O];
            for (r, row) in a.iter_mut().enumerate() {
                row[r] = 1;
            }
            a.swap(c, c + 1);
            let mut b = [0u8; O];
            for (r, value) in b.iter_mut().enumerate() {
                *value = ((r * 5 + 1) % 16) as u8;
            }
            let mut constant = [0u8; M_BYTE];
            for (r, value) in b.iter().enumerate() {
                gf16::set(&mut constant, r, *value);
            }
            let matrix = pack_matrix(&a);

            let mut expected_a = a;
            let mut expected_b = b;
            let expected = oracle_solve(&mut expected_a, &mut expected_b);
            assert_eq!(solve(&matrix, &constant), expected, "pivot column {c}");
        }
    }

    #[test]
    fn rank_deficient_systems_are_reported_as_singular() {
        let mut state = 0x0bad_c0de_0000_0001u64;
        let (matrix, constant) = random_system(&mut state);
        let base = unpack_matrix(&matrix);
        let b = unpack_constant(&constant);

        // A zero row, a repeated row, and a row that is the sum of two others: each drops the rank.
        for kind in 0..3 {
            let mut a = base;
            match kind {
                0 => a[O - 1] = [0u8; O],
                1 => a[O - 1] = a[0],
                _ => {
                    let (first, second) = (a[0], a[1]);
                    for (target, (x, y)) in a[O - 1].iter_mut().zip(first.iter().zip(second.iter()))
                    {
                        *target = x ^ y;
                    }
                }
            }
            let matrix = pack_matrix(&a);
            let mut expected_a = a;
            let mut expected_b = b;
            assert!(
                oracle_solve(&mut expected_a, &mut expected_b).is_none(),
                "kind {kind}"
            );
            assert!(solve(&matrix, &constant).is_none(), "kind {kind}");
        }
    }
}
