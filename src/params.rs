//! Parameters of OV(16,160,64)-pkc, the UOV-Is-pkc instance of the Unbalanced Oil and Vinegar
//! signature scheme, as published by the `pqov` reference implementation (`src/params.h`).
//!
//! Every constant here is load-bearing for interoperability: the byte lengths are the wire format,
//! and the matrix layouts are the ones the reference implementation reads and writes.

/// Field size of the central map: GF(16) = GF(2)\[x\]/(x^4 + x + 1).
pub const GF_SIZE: usize = 16;

/// `_PUB_N`: total number of variables (vinegar + oil).
pub const N: usize = 160;

/// `_PUB_M`: number of equations, and equally the number of oil variables (`_O`).
pub const M: usize = 64;

/// `_V`: number of vinegar variables.
pub const V: usize = N - M;

/// `_O`: number of oil variables.
pub const O: usize = M;

/// `_V_BYTE`: a vinegar vector packed two GF(16) elements per byte.
pub const V_BYTE: usize = V / 2;

/// `_O_BYTE`: an oil vector packed two GF(16) elements per byte.
pub const O_BYTE: usize = O / 2;

/// `_PUB_N_BYTE`: a full variable vector packed two GF(16) elements per byte.
pub const N_BYTE: usize = N / 2;

/// `_PUB_M_BYTE`: one equation vector packed two GF(16) elements per byte.
pub const M_BYTE: usize = M / 2;

/// `BATCH`: the size of one entry of a batched matrix. A batched matrix holds one vector of
/// `M` GF(16) elements per matrix position, so every entry is `M_BYTE` bytes wide.
pub const BATCH: usize = M_BYTE;

/// `LEN_PKSEED`: the seed a compressed public key expands from.
pub const PK_SEED_BYTES: usize = 16;

/// `LEN_SKSEED`: the seed a key pair is generated from.
pub const SK_SEED_BYTES: usize = 32;

/// `_SALT_BYTE`: the per-signature salt.
pub const SALT_BYTES: usize = 16;

/// `_HASH_LEN`: the digest length of the underlying hash.
pub const HASH_BYTES: usize = 32;

/// `N_TRIANGLE_TERMS(V)`: entries of an upper-triangular V x V matrix.
pub const TRI_V: usize = V * (V + 1) / 2;

/// `N_TRIANGLE_TERMS(O)`: entries of an upper-triangular O x O matrix.
pub const TRI_O: usize = O * (O + 1) / 2;

/// `_PK_P1_BYTE`: the vinegar-vinegar part of a public key, as a batched upper-triangular matrix.
pub const P1_BYTES: usize = BATCH * TRI_V;

/// `_PK_P2_BYTE`: the vinegar-oil part of a public key, as a batched V x O matrix.
pub const P2_BYTES: usize = BATCH * V * O;

/// `_PK_P3_BYTE`: the oil-oil part of a public key, as a batched upper-triangular matrix.
pub const P3_BYTES: usize = BATCH * TRI_O;

/// `_PK_BYTE`: a fully expanded public key.
pub const EXPANDED_PUBLIC_KEY_BYTES: usize = P1_BYTES + P2_BYTES + P3_BYTES;

/// `OV_PK_COMPRESSED_BYTES`: the wire size of a compressed public key, `pk_seed || P3`.
pub const PUBLIC_KEY_BYTES: usize = PK_SEED_BYTES + P3_BYTES;

/// `OV_SK_UNCOMPRESSED_BYTES`: the wire size of a secret key, `sk_seed || O || P1 || S`.
pub const SECRET_KEY_BYTES: usize = SK_SEED_BYTES + V_BYTE * O + P1_BYTES + P2_BYTES;

/// `OV_SIGNATUREBYTES`: the wire size of a signature, `w || salt`.
pub const SIGNATURE_BYTES: usize = N_BYTE + SALT_BYTES;

/// `MAX_ATTEMPT_VINEGAR`: how many vinegar samples signing tries before giving up.
pub const MAX_VINEGAR_ATTEMPTS: usize = 256;

/// Index of entry `(i, j)` of an upper-triangular `dim x dim` batched matrix, `j >= i`.
///
/// Rows are stored consecutively, row `i` holding `dim - i` entries, so row `i` starts after
/// `dim + (dim - 1) + ... + (dim - i + 1)` entries. That sum is `i * (2 * dim - i + 1) / 2`, which
/// is exact because one of `i` and `2 * dim - i + 1` is always even.
///
/// The closed form matters: writing the sum as `i * dim - i * (i - 1) / 2` subtracts `1` from `i`
/// before multiplying by it, which underflows `usize` on the first row. Release builds wrap and
/// happen to give the right answer, but every debug build panics, so the whole crate would be
/// unusable outside `--release`.
#[inline]
pub const fn tri_index(i: usize, j: usize, dim: usize) -> usize {
    debug_assert!(i <= j && j < dim, "entry is inside the upper triangle");
    i * (2 * dim - i + 1) / 2 + (j - i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_sizes_match_the_reference() {
        assert_eq!(V, 96);
        assert_eq!(O, 64);
        assert_eq!(M_BYTE, 32);
        assert_eq!(P1_BYTES, 148_992);
        assert_eq!(P2_BYTES, 196_608);
        assert_eq!(P3_BYTES, 66_560);
        assert_eq!(EXPANDED_PUBLIC_KEY_BYTES, 412_160);
        assert_eq!(PUBLIC_KEY_BYTES, 66_576);
        assert_eq!(SECRET_KEY_BYTES, 348_704);
        assert_eq!(SIGNATURE_BYTES, 96);
    }

    #[test]
    fn triangle_index_walks_rows() {
        // Row 0 holds `dim` entries, row 1 holds `dim - 1`, and so on.
        let dim = 8;
        let mut expected = 0;
        for i in 0..dim {
            for j in i..dim {
                assert_eq!(tri_index(i, j, dim), expected, "entry ({i},{j})");
                expected += 1;
            }
        }
        assert_eq!(expected, dim * (dim + 1) / 2);
    }
}
