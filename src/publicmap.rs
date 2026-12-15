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
//! first, from the variables alone: one scaled copy of a run of variables per row of the map. On
//! x86-64 with AVX2 the packed variables are unpacked into nibbles with vector instructions and
//! each row is one `vpshufb` per 32 values; the portable path computes them with [`gf16::mul`]. The
//! coefficient vectors are then multiplied by these values in
//! one run, [`gf16::madd_run_public`], which keeps eight partial sums in registers instead of
//! writing the accumulator after every term.
//!
//! Every multiplier is used once, so none of them is worth preparing. On processors with GFNI the
//! run reads the 8x8 bit matrix of each value from a table with an entry for every byte, and a
//! monomial then costs one broadcast and one `gf2p8affine` per 32-byte coefficient vector. Reading
//! that table by value is acceptable only because every value here is public;
//! [`mod@crate::sign`] deliberately does not evaluate this way, because its vinegar and oil values
//! are secret. Without GFNI the run groups the coefficient vectors by value first, as the `pqov`
//! reference implementation does, and scales sixteen groups.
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
//! `evaluate_compressed` never materialises the expansion. On x86-64 with VAES the encrypted
//! vectors of a 256-byte group are multiplied into the accumulator directly from the encryption
//! registers, so the keystream is never written to memory at all. The portable path runs the
//! AES-CTR keystream through a fixed 16 KiB window on the stack and consumes each window's
//! coefficient vectors as they appear, with the slice of monomial values that belongs to them, so
//! one-shot verification allocates nothing. It is the same function of the same key: the keystream
//! is position-addressed, and the tests hold the two evaluators to each other.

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

/// Padding behind the monomial buffer so the accelerated row kernel can write whole 32-byte
/// chunks without a scalar tail. Rows are written in increasing order, so a chunk overhangs only
/// rows that are still to be written, and the final overhang lands in this padding.
const MONOMIAL_PADDING: usize = 32;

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

    // Every byte of the first `TERMS` of the buffer is written by `monomial_values` before it is
    // read; the padding is scratch for the row kernel's whole-chunk stores and is never read.
    let mut storage = std::mem::MaybeUninit::<[u8; TERMS + MONOMIAL_PADDING]>::uninit();
    let base = storage.as_mut_ptr().cast::<u8>();
    // SAFETY: `storage` is writable for the whole array, `monomial_values` writes every one of
    // the first `TERMS` bytes, and the slice covers only those bytes.
    let values = unsafe {
        monomial_values(w, base);
        std::slice::from_raw_parts(base, TERMS)
    };
    let mut z = [0u8; M_BYTE];
    gf16::madd_run_public(&mut z, values, expanded);
    z
}

/// Evaluates `P(w)` for a compressed public key, given as its public `seed` and its `P3` part,
/// without materialising the expansion of `P1 || P2`.
///
/// `seed` is the first `PK_SEED_BYTES` bytes of the wire key and `p3` the rest. With VAES the
/// vectors of `P1 || P2` are multiplied into the accumulator straight from the encryption
/// registers; otherwise the coefficient vectors are generated 512 at a time into a stack window
/// and consumed before the next window is generated, so no buffer larger than 16 KiB exists at
/// any point.
///
/// # Panics
///
/// If `seed`, `p3` or `w` is not exactly the size the scheme requires.
pub(crate) fn evaluate_compressed(seed: &[u8], p3: &[u8], w: &[u8]) -> [u8; M_BYTE] {
    assert_eq!(seed.len(), PK_SEED_BYTES, "public seed size");
    assert_eq!(p3.len(), P3_BYTES, "P3 size");
    assert_eq!(w.len(), N_BYTE, "variable vector size");

    let mut storage = std::mem::MaybeUninit::<[u8; TERMS + MONOMIAL_PADDING]>::uninit();
    let base = storage.as_mut_ptr().cast::<u8>();
    // SAFETY: as in `evaluate`: the whole array is writable, the first `TERMS` bytes are written
    // before the slice is formed, and the slice covers only those bytes.
    let values = unsafe {
        monomial_values(w, base);
        std::slice::from_raw_parts(base, TERMS)
    };
    let mut z = [0u8; M_BYTE];

    let seed: &[u8; PK_SEED_BYTES] = seed.try_into().expect("length checked above");
    let mut keystream = prng::Keystream::new(seed);
    let generated_terms = TRI_V + V * O;
    // On x86-64 with VAES the coefficient vectors are multiplied into the accumulator from
    // the encryption registers, so the keystream is never staged in a window. The portable
    // cipher takes the out-of-line window loop, which keeps the 16 KiB window off this stack
    // frame and out of the fast path.
    #[cfg(target_arch = "x86_64")]
    let fused = unsafe {
        // SAFETY: the accumulator is 32 bytes, the slice has one value per 32-byte block, and
        // the matrix table exists on this target.
        keystream.fold_public(&mut z, &values[..generated_terms], gf16::public_matrices())
    };
    #[cfg(not(target_arch = "x86_64"))]
    let fused = false;
    if !fused {
        fold_windows(&mut keystream, &mut z, &values[..generated_terms]);
    }
    // The monomials that are left belong to P3, whose coefficients are the ones the key carries.
    gf16::madd_run_public(&mut z, &values[generated_terms..TERMS], p3);
    z
}

/// Streams the vinegar part of the expansion through the stack window, one window at a time.
///
/// Kept out of line so the fused VAES path, which never stages the keystream in memory, does not
/// reserve the 16 KiB window in the caller's stack frame or probe the stack for it.
#[inline(never)]
fn fold_windows(keystream: &mut prng::Keystream, z: &mut [u8; M_BYTE], values: &[u8]) {
    // The window is overwritten before every read, so it needs no zeroing pass first.
    let mut window = std::mem::MaybeUninit::<[u8; WINDOW_BYTES]>::uninit();
    let mut at = 0;
    while at < values.len() {
        let entries = (values.len() - at).min(WINDOW_ENTRIES);
        let bytes = entries * BATCH;
        // SAFETY: `fill_raw` writes every one of the `bytes` bytes before the slice is formed,
        // and `bytes` is at most `WINDOW_BYTES`; the slice is consumed before the next window.
        unsafe {
            let base = window.as_mut_ptr().cast::<u8>();
            keystream.fill_raw(base, bytes);
            let generated = std::slice::from_raw_parts(base, bytes);
            gf16::madd_run_public(z, &values[at..at + entries], generated);
        }
        at += entries;
    }
}

/// The values of every monomial of the map, in the order the coefficient vectors are stored: the
/// vinegar-vinegar triangle row by row from the diagonal, every vinegar-oil pair row by row, then
/// the oil-oil triangle row by row from the diagonal.
///
/// A row of the map is the products of one variable with a run of the others, so each row is one
/// scaled copy of that run. The value of each monomial is public, like everything else here.
/// `values` is written through `TERMS` and may use the `MONOMIAL_PADDING` bytes behind them as
/// overhang scratch on the accelerated path; callers slice those bytes off before reading.
///
/// # Safety
///
/// `values` must be valid for writes of `TERMS + MONOMIAL_PADDING` bytes. Every byte in the first
/// `TERMS` is written before this returns; the padding is only used as overhang scratch.
unsafe fn monomial_values(w: &[u8], values: *mut u8) {
    #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: AVX2 was checked, `w` is `N_BYTE` bytes by the callers' contract, and `values`
        // has `MONOMIAL_PADDING` writable bytes behind the terms.
        unsafe { monomial_values_avx2(w.as_ptr(), values) };
        return;
    }

    // SAFETY: the caller guarantees the write range; the scalar path writes only the terms.
    unsafe { monomial_values_scalar(w, values) };
}

/// The portable pass over the monomial rows, one scalar product per term.
///
/// Kept out of line so the accelerated dispatcher stays a leaf and does not carry the scalar
/// path's stack and register saves.
///
/// # Safety
///
/// `w` must be `N_BYTE` bytes and `values` must be writable for `TERMS` bytes.
#[inline(never)]
unsafe fn monomial_values_scalar(w: &[u8], values: *mut u8) {
    let mut x = [0u8; N];
    for (i, element) in x.iter_mut().enumerate() {
        *element = gf16::get(w, i);
    }
    let mut at = 0;
    // The three parts in the order their coefficients are stored. A triangular part starts each
    // row on the diagonal; within a row the columns run from the first to the last. Writes go
    // through the raw pointer because the destination is not initialised before this pass.
    // SAFETY: every write lands inside the first `TERMS` of the writable buffer.
    unsafe {
        for i in 0..V {
            let count = V - i;
            for k in 0..count {
                *values.add(at + k) = gf16::mul(x[i], x[i + k]);
            }
            at += count;
        }
        for i in 0..V {
            for k in 0..O {
                *values.add(at + k) = gf16::mul(x[i], x[V + k]);
            }
            at += O;
        }
        for i in V..N {
            let count = N - i;
            for k in 0..count {
                *values.add(at + k) = gf16::mul(x[i], x[i + k]);
            }
            at += count;
        }
    }
    debug_assert_eq!(at, TERMS, "one value per coefficient vector");
}

/// The product table of two GF(16) elements, indexed by the two nibbles. Every value here comes
/// from the public variable vector, so a table read at an address the data selects is allowed.
#[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
const NIBBLE_PRODUCTS: [[u8; 16]; 16] = {
    let mut table = [[0u8; 16]; 16];
    let mut a = 0;
    while a < 16 {
        let mut b = 0;
        while b < 16 {
            table[a][b] = gf16::mul(a as u8, b as u8);
            b += 1;
        }
        a += 1;
    }
    table
};

/// Fills the monomial values with whole 32-byte rows: one `vpshufb` multiplies 32 elements by the
/// public scalar of the row, using the 16-byte product table of that scalar. Rows overhang into
/// the next row, which is written afterwards, and the buffer has 32 bytes of padding behind the
/// last row.
///
/// The packed variables are unpacked into one element per byte inside this function, two nibbles
/// per input byte, so the whole pass stays in vector registers.
///
/// # Safety
///
/// AVX2 must be available. `w` must point to at least `N_BYTE` readable bytes and `values` to at
/// least `TERMS + MONOMIAL_PADDING` writable bytes.
#[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
#[target_feature(enable = "avx2")]
unsafe fn monomial_values_avx2(w: *const u8, values: *mut u8) {
    use std::arch::x86_64::*;

    // One element per byte, plus zero padding for a whole-chunk source read at the end of a row.
    // Every byte is written below before it is read, so the buffer needs no zeroing pass.
    let mut x_storage = std::mem::MaybeUninit::<[u8; N + MONOMIAL_PADDING]>::uninit();
    let x = x_storage.as_mut_ptr().cast::<u8>();

    // SAFETY: `w` has `N_BYTE` = 80 bytes and `x` has `N + MONOMIAL_PADDING` = 192 bytes; the
    // unpack stores cover the first 160 bytes and the final store zeroes the padding.
    unsafe {
        let low_mask = _mm256_set1_epi8(0x0f);
        let mut at = 0usize;
        while at < N_BYTE - 16 {
            let packed = _mm256_loadu_si256(w.add(at).cast::<__m256i>());
            let lo = _mm256_and_si256(packed, low_mask);
            let hi = _mm256_and_si256(_mm256_srli_epi16(packed, 4), low_mask);
            let first = _mm256_unpacklo_epi8(lo, hi);
            let second = _mm256_unpackhi_epi8(lo, hi);
            let elements_lo = _mm256_permute2x128_si256(first, second, 0x20);
            let elements_hi = _mm256_permute2x128_si256(first, second, 0x31);
            _mm256_storeu_si256(x.add(2 * at).cast::<__m256i>(), elements_lo);
            _mm256_storeu_si256(x.add(2 * at + 32).cast::<__m256i>(), elements_hi);
            at += 32;
        }
        let packed = _mm_loadu_si128(w.add(at).cast::<__m128i>());
        let low_mask = _mm_set1_epi8(0x0f);
        let lo = _mm_and_si128(packed, low_mask);
        let hi = _mm_and_si128(_mm_srli_epi16(packed, 4), low_mask);
        _mm_storeu_si128(x.add(2 * at).cast::<__m128i>(), _mm_unpacklo_epi8(lo, hi));
        _mm_storeu_si128(
            x.add(2 * at + 16).cast::<__m128i>(),
            _mm_unpackhi_epi8(lo, hi),
        );
        _mm256_storeu_si256(x.add(N).cast::<__m256i>(), _mm256_setzero_si256());
    }

    macro_rules! scale_row {
        ($at:ident, $from:expr, $len:expr, $scalar:expr) => {{
            let from: usize = $from;
            let len: usize = $len;
            let scalar = ($scalar & 0x0f) as usize;
            // SAFETY: the table row is 16 bytes and AVX2 was checked by the caller; the broadcast
            // puts the same table in both 128-bit lanes.
            let table = unsafe {
                _mm256_broadcastsi128_si256(_mm_loadu_si128(
                    NIBBLE_PRODUCTS[scalar].as_ptr().cast::<__m128i>(),
                ))
            };
            let start = $at;
            let mut offset = 0;
            while offset < len {
                // SAFETY: the source starts at `from` inside `x` and the destination at `start`
                // inside `values`; both have 32 bytes of padding, and the loop writes only whole
                // 32-byte chunks covering the row.
                unsafe {
                    let input = _mm256_loadu_si256(x.add(from + offset).cast::<__m256i>());
                    let product = _mm256_shuffle_epi8(table, input);
                    _mm256_storeu_si256(values.add(start + offset).cast::<__m256i>(), product);
                }
                offset += 32;
            }
            $at += len;
        }};
    }

    let mut at = 0usize;
    for i in 0..V {
        // SAFETY: `i < V < N`, and `x` has at least `N` readable bytes.
        let scalar = unsafe { *x.add(i) };
        scale_row!(at, i, V - i, scalar);
    }
    for i in 0..V {
        // SAFETY: `i < V < N`, and `x` has at least `N` readable bytes.
        let scalar = unsafe { *x.add(i) };
        scale_row!(at, V, O, scalar);
    }
    for i in V..N {
        // SAFETY: `i < N`, and `x` has at least `N` readable bytes.
        let scalar = unsafe { *x.add(i) };
        scale_row!(at, i, N - i, scalar);
    }
    debug_assert_eq!(at, TERMS, "one value per coefficient vector");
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
