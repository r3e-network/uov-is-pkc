//! Arithmetic in GF(16) = GF(2)\[x\]/(x^4 + x + 1), and the packed-vector primitives built on it.
//!
//! A GF(16) vector of `2k` elements occupies `k` bytes: element `i` lives in byte `i >> 1`, in the
//! low nibble when `i` is even and in the high nibble when `i` is odd. Every layout in this crate
//! follows that convention, which is the one the `pqov` reference implementation uses.
//!
//! Portable products and hardware-accelerated products both avoid indexing memory
//! by a secret multiplier. The explicitly public evaluator may group terms by value.

use std::ops::Range;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Multiplication in GF(16).
#[inline]
pub const fn mul(a: u8, b: u8) -> u8 {
    let (a, b) = ((a & 0x0f) as u32, (b & 0x0f) as u32);
    // The carry-less product, before reduction: bit i of `a` contributes `b << i`.
    let mut r8 = (a & 1) * b;
    r8 ^= (a & 2) * b;
    r8 ^= (a & 4) * b;
    r8 ^= (a & 8) * b;
    // x^4 = x + 1, x^5 = x^2 + x, x^6 = x^3 + x^2.
    let mut r4 = r8 ^ (((r8 >> 4) & 5) * 3);
    r4 ^= ((r8 >> 5) & 1) * 6;
    (r4 & 0x0f) as u8
}

/// Squaring in GF(16).
#[inline]
pub const fn squ(a: u8) -> u8 {
    let a = (a & 0x0f) as u32;
    let mut r4 = a & 1; // 1 -> 1
    r4 ^= (a << 1) & 4; // x -> x^2
    r4 ^= ((a >> 2) & 1) * 3; // x^2 -> x^4 -> x + 1
    r4 ^= ((a >> 3) & 1) * 12; // x^3 -> x^6 -> x^3 + x^2
    (r4 & 0x0f) as u8
}

/// Multiplicative inverse in GF(16), by Fermat: a^14 = a^8 * a^4 * a^2.
///
/// `inv(0)` is 0; callers that need a pivot check for zero themselves.
#[inline]
pub const fn inv(a: u8) -> u8 {
    let a2 = squ(a);
    let a4 = squ(a2);
    let a8 = squ(a4);
    mul(a8, mul(a4, a2))
}

/// 1 when `a` is a nonzero GF(16) element and 0 when it is zero, without branching.
#[inline]
pub const fn is_nonzero(a: u8) -> u8 {
    let a4 = (a & 0x0f) as u32;
    let r = 0u32.wrapping_sub(a4);
    ((r >> 4) & 1) as u8
}

/// `MUL_TABLE[scalar][byte]` is `byte` with both of its nibbles multiplied by `scalar`.
///
/// Kept for public data and compatibility. Never index this table with private operands.
const fn build_mul_table() -> [[u8; 256]; 16] {
    let mut table = [[0u8; 256]; 16];
    let mut scalar = 0usize;
    while scalar < 16 {
        let mut byte = 0usize;
        while byte < 256 {
            let low = mul((byte & 0x0f) as u8, scalar as u8);
            let high = mul((byte >> 4) as u8, scalar as u8);
            table[scalar][byte] = low | (high << 4);
            byte += 1;
        }
        scalar += 1;
    }
    table
}

/// The byte-wise multiplication table, built at compile time.
pub static MUL_TABLE: [[u8; 256]; 16] = build_mul_table();

/// Scale both nibbles by the low four bits of a scalar, without indexed loads.
#[inline]
pub const fn packed_mul(byte: u8, scalar: u8) -> u8 {
    // Double both lanes in GF(16). Reduce the top bit in each lane by x + 1.
    const fn double(x: u8) -> u8 {
        ((x & 0x77) << 1) ^ (((x & 0x88) >> 3) * 3)
    }
    let x2 = double(byte);
    let x4 = double(x2);
    let x8 = double(x4);
    (byte & (scalar & 1).wrapping_neg())
        ^ (x2 & ((scalar >> 1) & 1).wrapping_neg())
        ^ (x4 & ((scalar >> 2) & 1).wrapping_neg())
        ^ (x8 & ((scalar >> 3) & 1).wrapping_neg())
}

/// Element `i` of a packed GF(16) vector.
#[inline]
pub fn get(vector: &[u8], i: usize) -> u8 {
    let byte = vector[i >> 1];
    if i & 1 == 1 {
        byte >> 4
    } else {
        byte & 0x0f
    }
}

/// Sets element `i` of a packed GF(16) vector.
#[inline]
pub fn set(vector: &mut [u8], i: usize, value: u8) {
    let byte = &mut vector[i >> 1];
    if i & 1 == 1 {
        *byte = (*byte & 0x0f) | (value << 4);
    } else {
        *byte = (*byte & 0xf0) | (value & 0x0f);
    }
}

/// `accu ^= scalar * a`, element by element.
///
/// Runs for every byte of both operands whatever the scalar, including when it is zero.
///
/// # Panics
///
/// If the two slices differ in length. Zipping would silently process only the common prefix, which
/// turns a layout mistake into a wrong answer rather than a failure, so the contract is checked.
#[inline]
pub fn madd(accu: &mut [u8], a: &[u8], scalar: u8) {
    assert_eq!(accu.len(), a.len(), "madd operands must be the same length");
    let scalar = scalar & 0x0f;
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2 and GFNI, which the called code requires.
        unsafe { vector::madd(accu, a, scalar) };
        return;
    }
    for (target, source) in accu.iter_mut().zip(a.iter()) {
        *target ^= packed_mul(*source, scalar);
    }
}

/// `accu ^= a & mask`, byte by byte, where `mask` is `0x0f` or `0`.
///
/// A conditional XOR that runs identically for both values of the mask. It is what the pivot
/// search of the signing elimination uses to fold a candidate row in without branching on it.
///
/// # Panics
///
/// If the two slices differ in length, for the same reason as [`madd`].
#[inline]
pub fn xor_masked(accu: &mut [u8], a: &[u8], mask: u8) {
    assert_eq!(
        accu.len(),
        a.len(),
        "xor_masked operands must be the same length"
    );
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2 and GFNI, which the called code requires.
        unsafe { vector::xor_masked(accu, a, mask) };
        return;
    }
    for (target, source) in accu.iter_mut().zip(a.iter()) {
        *target ^= source & mask;
    }
}

/// `a *= scalar`, element by element.
#[inline]
pub fn mul_scalar(a: &mut [u8], scalar: u8) {
    let scalar = scalar & 0x0f;
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2 and GFNI, which the called code requires.
        unsafe { vector::mul_scalar(a, scalar) };
        return;
    }
    for byte in a.iter_mut() {
        *byte = packed_mul(*byte, scalar);
    }
}

/// `out[i] = a[i] * scalar`, where `a` holds one element per byte, in the low nibble, and `out`
/// receives one element per byte the same way.
///
/// This is [`mul_scalar`] from another buffer. The packed multiplication treats each nibble on its
/// own, and the high nibble of every byte of `a` is zero, so each product lands in the low nibble
/// and nothing lands in the high one.
///
/// On processors with the vector instructions nothing is copied: the product is read from `a` and
/// written to `out` in one pass, whatever the length of the run.
///
/// # Panics
///
/// If the two slices differ in length, for the same reason as [`madd`].
pub fn scale_values(out: &mut [u8], a: &[u8], scalar: u8) {
    assert_eq!(
        out.len(),
        a.len(),
        "scale_values operands must be the same length"
    );
    let scalar = scalar & 0x0f;
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2 and GFNI; the slices have the same length, so every
        // access of `scale_xor` is inside both.
        unsafe { vector::scale_values(out.as_mut_ptr(), a.as_ptr(), out.len(), scalar) };
        return;
    }
    for (target, source) in out.iter_mut().zip(a.iter()) {
        *target = packed_mul(*source, scalar);
    }
}

/// `accu ^= a`.
///
/// # Panics
///
/// If the two slices differ in length, for the same reason as [`madd`].
#[inline]
pub fn add(accu: &mut [u8], a: &[u8]) {
    assert_eq!(accu.len(), a.len(), "add operands must be the same length");
    for (target, source) in accu.iter_mut().zip(a.iter()) {
        *target ^= *source;
    }
}

/// [`madd`] over a run of consecutive vectors, each with its own scalar, in one dispatch:
/// `accu ^= Σ scalars[i] * vectors[i * accu.len()..][..accu.len()]`.
///
/// The run is what the individual [`madd`] calls would produce; what changes is that the
/// processor-feature check and the call into the vector code happen once for the whole run, and
/// that the vector code prepares the multiplier of every scalar once and then keeps several
/// partial sums in registers instead of writing the accumulator after every term. A 32-byte term
/// is too small to pay for either on its own.
///
/// Every vector is processed whatever its scalar, zero included. The multiplier of every scalar is
/// turned into the form the vector code multiplies by by arithmetic, never by a table lookup at
/// an address a value selects, and on 32-byte vectors it is built and used in registers without
/// being stored.
///
/// # Panics
///
/// Unless `vectors` holds exactly one vector of `accu.len()` bytes per scalar.
pub fn madd_run(accu: &mut [u8], scalars: &[u8], vectors: &[u8]) {
    let len = accu.len();
    assert_eq!(
        vectors.len(),
        scalars
            .len()
            .checked_mul(len)
            .expect("vector length overflow"),
        "madd_run needs one vector per scalar"
    );
    if len == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2 and GFNI, which the called code requires.
        unsafe { vector::madd_run(accu, scalars, vectors) };
        return;
    }
    for (scalar, term) in scalars.iter().zip(vectors.chunks_exact(len)) {
        madd(accu, term, *scalar);
    }
}

/// `accu ^= Σ_{i <= j} values[i] * values[j] * triangle[i, j]`: the weighted sum of the entries of a
/// batched upper-triangular matrix.
///
/// `values` holds `dim` elements, one per byte, and `triangle` holds the `dim * (dim + 1) / 2`
/// entries of an upper-triangular `dim x dim` matrix in the row-major order of
/// [`params::tri_index`](crate::params::tri_index), each a vector of `accu.len()` bytes: row `i`
/// holds the `dim - i` entries `(i, i)` to `(i, dim - 1)` one after the other. Each entry is
/// accumulated once, multiplied by the product of the two elements of `values` that select it,
/// and added to `accu`.
///
/// This is the vinegar-vinegar form of signing. Written as a sum of terms it would compute a
/// `dim * (dim + 1) / 2` scalar products and scale as many vectors; here it is one weighted sum
/// per row: the row is accumulated with the weights `values[j]`, and the finished row is scaled
/// by `values[i]`. Every entry is processed whatever its weights, zero included. The multipliers
/// are built from the values arithmetically, never by a table lookup at an address a value
/// selects, and the prepared form is wiped once the sum is complete, so the values leave no more
/// of a trace than the vectors they scale.
///
/// On processors with the vector instructions a 32-byte entry is accumulated eight rows at a
/// time, sharing the read of each row's multiplier between the eight rows; any other length or a
/// triangle wider than 128 rows falls back to the element-by-element form.
///
/// # Panics
///
/// If `accu` is empty or `triangle` does not hold exactly one vector of `accu.len()` bytes per
/// entry of the upper triangle.
pub fn quadratic_form(accu: &mut [u8], values: &[u8], triangle: &[u8]) {
    let dim = values.len();
    let len = accu.len();
    assert!(len > 0, "quadratic_form needs a non-empty accumulator");
    let entries = dim
        .checked_mul(dim + 1)
        .map(|all| all / 2)
        .and_then(|pairs| pairs.checked_mul(len))
        .expect("quadratic form length overflow");
    assert_eq!(
        triangle.len(),
        entries,
        "quadratic_form needs one vector per triangle entry"
    );
    #[cfg(target_arch = "x86_64")]
    if vector::available() && len == 32 && dim <= 128 {
        // SAFETY: `available` checked AVX2 and GFNI; the lengths are checked above, so every
        // access of the kernel is inside `triangle` and `accu`, and the prepared matrices hold
        // one entry per element of `values`.
        unsafe {
            let mut prepared = vector::PreparedBroadcast::new();
            let view = prepared.as_mut_ptr(dim);
            vector::broadcast_matrices(values, view);
            vector::quadratic_form(accu.as_mut_ptr(), dim, triangle.as_ptr(), prepared.as_ptr());
        }
        return;
    }
    for i in 0..dim {
        let start = i * (2 * dim - i + 1) / 2;
        for (j, at) in (i..dim).zip(start..) {
            let scalar = mul(values[i], values[j]);
            let entry = &triangle[at * len..][..len];
            for (target, &byte) in accu.iter_mut().zip(entry) {
                *target ^= packed_mul(byte, scalar);
            }
        }
    }
}

/// [`madd`] of one vector into every row of a matrix, each with its own scalar, in one dispatch:
/// `targets[r] ^= source * scalars[r]`.
///
/// Every row is processed whatever its scalar, zero included.
///
/// # Panics
///
/// If `source` is not `ROW` bytes long, or there are fewer scalars than rows. Zipping would
/// silently skip the unpaired rows, which would be a wrong answer rather than a failure.
pub fn madd_each<const ROW: usize>(targets: &mut [[u8; ROW]], source: &[u8], scalars: &[u8]) {
    assert_eq!(source.len(), ROW, "madd_each source length");
    assert_eq!(
        targets.len(),
        scalars.len(),
        "madd_each needs one scalar per row"
    );
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2 and GFNI, which the called code requires.
        unsafe { vector::madd_each(targets, source, scalars) };
        return;
    }
    for (target, &scalar) in targets.iter_mut().zip(scalars.iter()) {
        madd(target, source, scalar);
    }
}

/// A run of [`xor_masked`]s into one accumulator, in one dispatch:
/// `accu ^= Σ_r sources[r] & masks[r]`.
///
/// Every mask is `0xff` or `0`, so a row is folded in whole or not at all, and every row is
/// processed with its own mask whatever it is.
///
/// # Panics
///
/// If `accu` is not `ROW` bytes long, or there are fewer masks than rows.
pub fn fold_masked_rows<const ROW: usize>(accu: &mut [u8], sources: &[[u8; ROW]], masks: &[u8]) {
    assert_eq!(accu.len(), ROW, "fold_masked_rows accumulator length");
    assert_eq!(
        sources.len(),
        masks.len(),
        "fold_masked_rows needs one mask per row"
    );
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2 and GFNI, which the called code requires.
        unsafe { vector::fold_masked_rows(accu, sources, masks) };
        return;
    }
    for (source, &mask) in sources.iter().zip(masks.iter()) {
        xor_masked(accu, source, mask);
    }
}

/// A matrix of GF(16) scalars prepared for [`madd_each_run`]: rows of `width` elements, one per
/// byte, in row-major order.
///
/// Key generation multiplies by the 6,144 elements of the oil space over and over, once per row of
/// every product they appear in, so the work of turning an element into something the vector code
/// can multiply by is done here, once per element, instead of once per product. On processors with
/// the vector instructions the prepared form is stored next to the element; without them only the
/// elements are stored.
///
/// Preparing the scalars and multiplying by them is constant-time. What is derived from an element
/// is derived by arithmetic, never read from a table, and the vector code reads the prepared form
/// at positions fixed by the call, whatever the elements are.
///
/// Prepared scalars are wiped when dropped. Scalars that come from a secret key are as secret as
/// the key, and a `Scalars` built from them must be dropped with the same care.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Scalars {
    /// Elements per row.
    width: usize,
    /// The elements, row by row.
    bytes: Vec<u8>,
    /// On x86-64 with GFNI, the 8x8 bit matrix of each element in the order the instruction takes
    /// it, one per element, in the same order as `bytes`. Empty when the vector code is not used.
    #[cfg(target_arch = "x86_64")]
    matrices: Vec<[u8; 8]>,
}

impl Scalars {
    /// Prepares the elements in `scalars`: a whole number of rows of `width` elements each.
    ///
    /// # Panics
    ///
    /// If `width` is zero or `scalars` does not hold a whole number of rows.
    pub fn new(width: usize, scalars: &[u8]) -> Self {
        assert!(width > 0, "Scalars needs a nonzero width");
        assert_eq!(scalars.len() % width, 0, "Scalars needs whole rows");
        let bytes: Vec<u8> = scalars.iter().map(|&s| s & 0x0f).collect();
        #[cfg(target_arch = "x86_64")]
        let matrices = if vector::available() {
            // The preparation writes every matrix, so the allocation needs no zeroing pass first.
            let mut matrices: Vec<[u8; 8]> = Vec::with_capacity(bytes.len());
            // SAFETY: `available` checked AVX2 and GFNI, the capacity is one matrix per element of
            // `bytes`, and `matrices` writes every slot before the length is set.
            unsafe {
                vector::matrices(&bytes, matrices.as_mut_ptr());
                matrices.set_len(bytes.len());
            }
            matrices
        } else {
            Vec::new()
        };
        Self {
            width,
            bytes,
            #[cfg(target_arch = "x86_64")]
            matrices,
        }
    }

    /// Elements per row.
    pub fn width(&self) -> usize {
        self.width
    }

    /// The number of rows.
    pub fn row_count(&self) -> usize {
        self.bytes.len() / self.width
    }
}

/// A run of [`madd_each`]s into the same targets, one source vector per row of scalars, in one
/// dispatch: `targets[t] ^= Σ_k sources[k] * scalars[row k of rows][t]`.
///
/// This is the shape of every product of key generation: a row of the result collects one product
/// per row of an operand, and each product multiplies a source vector into every target. On
/// processors with the vector instructions the targets stay in registers across the whole run, so
/// a product costs one prepared scalar, one affine and one XOR, and the eight products sharing a
/// register group share the read of their source.
///
/// Every source is processed whatever its scalars, zero included.
///
/// # Panics
///
/// Unless `scalars` is as wide as `targets`, `rows` lies inside `scalars`, there is exactly one
/// source per row of `rows`, `targets` is a whole number of `ROW`-byte rows, and every source is
/// `ROW` bytes long. Zipping would silently skip the unpaired work, which would be a wrong answer
/// rather than a failure.
pub fn madd_each_run<const ROW: usize>(
    targets: &mut [u8],
    sources: &[&[u8; ROW]],
    scalars: &Scalars,
    rows: Range<usize>,
) {
    assert_eq!(targets.len() % ROW, 0, "madd_each_run needs whole rows");
    let width = targets.len() / ROW;
    assert_eq!(scalars.width, width, "madd_each_run scalar width");
    assert!(
        rows.end <= scalars.row_count() && rows.start <= rows.end,
        "madd_each_run rows lie outside the scalars"
    );
    assert_eq!(
        sources.len(),
        rows.end - rows.start,
        "madd_each_run needs one source per scalar row"
    );
    #[cfg(target_arch = "x86_64")]
    if vector::available() && ROW == 32 {
        // SAFETY: `available` checked AVX2 and GFNI; the lengths are checked above, so every
        // access of the kernel is inside its operands.
        let prepared = &scalars.matrices[rows.start * width..rows.end * width];
        unsafe {
            vector::madd_each_run(
                targets.as_mut_ptr(),
                sources.as_ptr().cast(),
                sources.len(),
                width,
                prepared.as_ptr(),
            )
        };
        return;
    }
    for (k, source) in sources.iter().enumerate() {
        let row = &scalars.bytes[(rows.start + k) * width..(rows.start + k + 1) * width];
        for (target, &scalar) in targets.as_chunks_mut::<ROW>().0.iter_mut().zip(row) {
            madd(target, &**source, scalar);
        }
    }
}

/// `accu ^= Σ_k scalars[k] * rows[k]`: one scaled addition per row of `rows`, in one dispatch.
///
/// `rows` holds one vector of `accu.len()` bytes per scalar, one after the other, and each scalar
/// is one element. This is the sum that builds the linear system of a signature: one row of the
/// secret map per vinegar variable, each multiplied by the value of the variable. On processors
/// with the vector instructions the targets stay in registers across the whole sum, so a term
/// costs one load of its source, one affine and one XOR, and the eight terms sharing a register
/// group share the read of their multiplier.
///
/// Every row is processed whatever its scalar, zero included. The scalars are turned into the form
/// the vector code multiplies by by arithmetic, never by a table lookup at an address a value
/// selects, and the prepared form is wiped once the sum is complete, so a scalar derived from a
/// secret leaves no more of a trace than the vector it scales.
///
/// # Panics
///
/// Unless `accu` is non-empty and `rows` holds exactly one vector of `accu.len()` bytes per
/// scalar.
pub fn madd_columns(accu: &mut [u8], scalars: &[u8], rows: &[u8]) {
    let len = accu.len();
    assert!(len > 0, "madd_columns needs a non-empty accumulator");
    assert_eq!(
        rows.len(),
        scalars
            .len()
            .checked_mul(len)
            .expect("vector length overflow"),
        "madd_columns needs one row per scalar"
    );
    #[cfg(target_arch = "x86_64")]
    if vector::available() && len.is_multiple_of(32) {
        // SAFETY: `available` checked AVX2 and GFNI; the lengths are checked above, so the targets
        // hold whole 32-byte rows and every source read by the kernel is inside `rows`, and each
        // block of scalars gets its prepared matrices before the kernel reads them.
        unsafe {
            let mut rest = scalars;
            let mut source = rows.as_ptr();
            while !rest.is_empty() {
                let (block, tail) = rest.split_at(rest.len().min(64));
                let mut prepared = vector::Prepared::new();
                let view = prepared.as_mut_ptr(block.len());
                vector::matrices(block, view);
                vector::madd_columns(
                    accu.as_mut_ptr(),
                    source,
                    block.len(),
                    len / 32,
                    prepared.as_ptr(),
                );
                source = source.add(block.len() * len);
                rest = tail;
            }
        }
        return;
    }
    for (&scalar, row) in scalars.iter().zip(rows.chunks(len)) {
        madd(accu, row, scalar);
    }
}

/// `accu ^= a ⊙ b`: the elementwise product of two packed vectors, added to `accu`.
///
/// Both operands hold two elements per byte, and the two nibbles of a byte are multiplied on their
/// own: the product of the low nibbles lands in the low nibble of the byte and the product of the
/// high nibbles in the high one. Each is one `gf2p8mul` on the isolated nibbles, which needs no
/// reduction of its own because the degree stays below seven, followed by the reduction modulo
/// `x^4 + x + 1` that [`mul_scalar`] uses, in place or four bits up. Nothing is read at an address
/// that depends on `a` or `b`, so the signing path may use this product.
///
/// # Panics
///
/// If the three slices differ in length, for the same reason as [`madd`].
pub fn elementwise(accu: &mut [u8], a: &[u8], b: &[u8]) {
    assert_eq!(
        accu.len(),
        a.len(),
        "elementwise operands must be the same length"
    );
    assert_eq!(
        accu.len(),
        b.len(),
        "elementwise operands must be the same length"
    );
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2 and GFNI; the lengths are checked above.
        unsafe { vector::elementwise(accu.as_mut_ptr(), a.as_ptr(), b.as_ptr(), accu.len()) };
        return;
    }
    for ((target, &x), &y) in accu.iter_mut().zip(a.iter()).zip(b.iter()) {
        *target ^= mul(x, y) | (mul(x >> 4, y >> 4) << 4);
    }
}

/// `Σ values[i] & masks[i]`, for vectors that hold one element per byte.
///
/// Every mask is `0xff` or `0`, so each value is folded in whole or not at all, and every value is
/// processed whatever its mask. Nothing is read at an address that depends on the data.
///
/// # Panics
///
/// If the two slices differ in length, for the same reason as [`madd`].
pub fn masked_xor_sum(values: &[u8], masks: &[u8]) -> u8 {
    assert_eq!(
        values.len(),
        masks.len(),
        "masked_xor_sum operands must be the same length"
    );
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2; the lengths are checked above.
        return unsafe { vector::masked_xor_sum(values.as_ptr(), masks.as_ptr(), values.len()) };
    }
    let mut total = 0u8;
    for (&value, &mask) in values.iter().zip(masks.iter()) {
        total ^= value & mask;
    }
    total
}

/// The XOR of every byte of `bytes`.
///
/// A packed vector of `2k` elements has the XOR of its elements in the XOR of its bytes once the
/// high nibble of the result is folded into the low one, which is how a sum over a row of a
/// system is taken after [`elementwise`].
pub fn xor_sum(bytes: &[u8]) -> u8 {
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2; the slice is as long as `bytes.len()`.
        return unsafe { vector::xor_sum(bytes.as_ptr(), bytes.len()) };
    }
    let mut total = 0u8;
    for &byte in bytes.iter() {
        total ^= byte;
    }
    total
}

/// Gaussian elimination of a system given as rows: `rows` rows of 32 bytes with two columns per
/// byte, and the right-hand side `b` with one element per byte, both changed in place.
///
/// On return the rows are in row-echelon form with a diagonal of ones, `b` has had the same row
/// operations applied to it, and the result is 1, or 0 when a pivot was zero all the way down its
/// column, in which case the system is singular and the rows and `b` hold a partial elimination.
/// `masks` and `factors` receive one byte per row each; they are working space, they hold secret
/// data, and the caller wipes them with the rows.
///
/// The elimination follows the reference implementation in being branch-free: the pivot is found
/// by conditionally folding in the following rows rather than by searching for it, and the
/// singularity flag is accumulated instead of tested, so no step of the computation depends on
/// the secret data in a way a timing observer could read.
///
/// Each row operation runs over the whole row rather than over the columns at or right of the
/// pivot: by the time column `col` is processed, every entry left of it has been cleared to
/// exactly zero, so the extra bytes are multiplied and folded as zeros and leave the result
/// unchanged. [`back_substitute`] relies on the same zeros.
///
/// # Panics
///
/// If the square system exceeds 64 rows or `b`, `masks` and `factors` do not have exactly one byte per row.
pub fn eliminate(rows: &mut [[u8; 32]], b: &mut [u8], masks: &mut [u8], factors: &mut [u8]) -> u8 {
    let count = rows.len();
    assert!(count <= 64, "eliminate needs at most 64 rows");
    assert_eq!(
        b.len(),
        count,
        "eliminate needs one right-hand side per row"
    );
    assert_eq!(masks.len(), count, "eliminate needs one mask per row");
    assert_eq!(factors.len(), count, "eliminate needs one factor per row");
    #[cfg(target_arch = "x86_64")]
    // The vector kernel consumes complete 32-byte right-hand-side blocks.
    // Smaller systems have no full block, even when inactive lanes are masked.
    if count >= 32 && vector::available() {
        // SAFETY: 32..=64 rows, equally sized workspaces and all required CPU features.
        return unsafe {
            vector::eliminate(
                rows.as_mut_ptr().cast(),
                b.as_mut_ptr(),
                masks.as_mut_ptr(),
                factors.as_mut_ptr(),
                count,
            )
        };
    }
    eliminate_scalar(rows, b, masks, factors)
}

/// [`eliminate`] without the vector instructions.
fn eliminate_scalar(
    rows: &mut [[u8; 32]],
    b: &mut [u8],
    masks: &mut [u8],
    factors: &mut [u8],
) -> u8 {
    let count = rows.len();
    let mut nonsingular = 1u8;
    for col in 0..count {
        // One entry per row below the pivot: the fold mask of a column, and its elimination
        // factor. Entries at or above the pivot are zero, which keeps the masked sums over the
        // rows below free of stale values without a pass to clear them.
        //
        // Constant-time pivot: when the pivot is zero, fold in the first row below it whose entry
        // in this column is non-zero. Whether row `r` is that row depends only on the pivot and on
        // the rows before `r`, so the masks are decided in one pass and every fold is applied
        // together, which is the same result as folding row after row while watching the pivot,
        // without a serial step per row. The fold changes the pivot row alone, so the entries read
        // here are still the right factors after it.
        let mut none_before = is_nonzero(get(&rows[col], col)) ^ 1;
        for row in col + 1..count {
            let value = get(&rows[row], col);
            masks[row] = none_before.wrapping_neg();
            factors[row] = value;
            none_before &= is_nonzero(value) ^ 1;
        }
        let (head, tail) = rows.split_at_mut(col + 1);
        fold_masked_rows::<32>(&mut head[col], tail, &masks[col + 1..]);
        b[col] ^= masked_xor_sum(&b[col + 1..], &masks[col + 1..]);

        let pivot = get(&rows[col], col);
        nonsingular &= is_nonzero(pivot);

        // Normalise the pivot row, then clear the column below it. The factors were read before
        // the rows change, and the right-hand side is one vector of them multiplied by the
        // normalised pivot value.
        let inverse = inv(pivot);
        mul_scalar(&mut rows[col], inverse);
        b[col] = mul(b[col], inverse);
        let (head, tail) = b.split_at_mut(col + 1);
        madd(tail, &factors[col + 1..], head[col]);
        let (head, tail) = rows.split_at_mut(col + 1);
        madd_each::<32>(tail, &head[col], &factors[col + 1..]);
    }
    nonsingular
}

/// The solution, one element per byte of `solution`, of the triangular system that [`eliminate`]
/// leaves behind: rows with a diagonal of ones and zeros to its left, and their right-hand sides.
///
/// Back substitution from the last row up. The diagonal is 1, so the elementwise product of a row
/// with the solution vector, summed over the row, is the new value of that row's unknown: the
/// diagonal term is the old value and the terms left of it are zero. `rows` and `b` are not
/// changed.
///
/// # Panics
///
/// Unless `b` and `solution` have exactly one byte per row and there are at most 64 rows, which is
/// what a packed row of 32 bytes holds.
pub fn back_substitute(rows: &[[u8; 32]], b: &[u8], solution: &mut [u8]) {
    let count = rows.len();
    assert!(count <= 64, "back_substitute needs at most 64 rows");
    assert_eq!(
        b.len(),
        count,
        "back_substitute needs one right-hand side per row"
    );
    assert_eq!(
        solution.len(),
        count,
        "back_substitute needs one solution byte per row"
    );
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2 and GFNI; the lengths are checked above.
        unsafe {
            vector::back_substitute(
                rows.as_ptr().cast(),
                b.as_ptr(),
                count,
                solution.as_mut_ptr(),
            )
        };
        return;
    }
    let mut x = [0u8; 32];
    for (r, &value) in b.iter().enumerate() {
        set(&mut x, r, value);
    }
    let mut products = [0u8; 32];
    for row in (0..count).rev() {
        products.fill(0);
        elementwise(&mut products, &rows[row], &x);
        let total = xor_sum(&products);
        set(&mut x, row, (total ^ (total >> 4)) & 0x0f);
    }
    for (r, value) in solution.iter_mut().enumerate() {
        *value = get(&x, r);
    }
    x.zeroize();
    products.zeroize();
}

/// The multiplier table [`madd_run_public`] indexes by a public value, for a caller that folds
/// the coefficient vectors as the keystream produces them instead of writing them to a window
/// first. Only public values may index it.
#[cfg(target_arch = "x86_64")]
pub(crate) fn public_matrices() -> *const [u8; 8] {
    vector::MATRICES.as_ptr()
}

/// [`madd_run`] for values that are already public:
/// `accu ^= Σ values[i] * vectors[i * accu.len()..][..accu.len()]`.
///
/// The sum is the one [`madd_run`] computes, and every vector is still processed whatever its
/// value, zero included. What differs is what the vector code may do with the values: on processors
/// with the vector instructions it reads the multiplier of each value from a table at the address
/// the value selects. That is the cheapest way to multiply by a value that is used once, and it
/// tells a timing observer which values were used, which is harmless only because they are public.
/// Call it with values computed from public data, never with a secret.
///
/// Without the vector instructions the vectors are grouped by value first, as in the `pqov`
/// reference implementation: sixteen XORs per byte instead of sixteen table lookups per byte.
///
/// # Panics
///
/// Unless `vectors` holds exactly one vector of `accu.len()` bytes per value.
pub fn madd_run_public(accu: &mut [u8], values: &[u8], vectors: &[u8]) {
    let len = accu.len();
    assert_eq!(
        vectors.len(),
        values
            .len()
            .checked_mul(len)
            .expect("vector length overflow"),
        "madd_run_public needs one vector per value"
    );
    if len == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2 and GFNI, and the lengths are checked above.
        unsafe { vector::madd_run_public(accu, values, vectors) };
        return;
    }
    bucketed_madd_run(accu, values, vectors);
}

/// The 64-equation public map uses 32 bytes per coefficient vector. Keep
/// its sixteen public buckets on the stack, including for partial windows.
fn bucketed_madd_run(accu: &mut [u8], values: &[u8], vectors: &[u8]) {
    if accu.len() != 32 {
        return madd_run(accu, values, vectors);
    }
    let mut buckets = [[0u8; 32]; 16];
    for (&value, vector) in values.iter().zip(vectors.as_chunks::<32>().0) {
        add(&mut buckets[(value & 0x0f) as usize], vector);
    }
    for (scalar, bucket) in buckets.iter().enumerate() {
        madd(accu, bucket, scalar as u8);
    }
}

/// Regroups a system given column by column into its rows.
///
/// `columns` holds `N` blocks of `N / 2` bytes, the `N` elements of one column each packed two per
/// byte, and `rows` receives `N` rows of `N / 2` bytes in which column `2 * k` lies in the low
/// nibble of byte `k` and column `2 * k + 1` in the high one. The transposed bytes overwrite
/// whatever `rows` held.
///
/// The linear system of signing is built in the batched layout of the secret key, one column per
/// oil variable, and the elimination works on rows, so every signature starts with this transpose.
/// On processors with AVX2 it is done eight columns by eight byte-rows at a time; otherwise element
/// by element. The path is a fixed permutation of the bytes and reads nothing at an address that
/// depends on the values.
///
/// # Panics
///
/// Unless `columns` is `64 * 32` bytes and `rows` has `64` rows.
pub fn transpose(columns: &[u8], rows: &mut [[u8; 32]]) {
    assert_eq!(columns.len(), 64 * 32, "transpose column size");
    assert_eq!(rows.len(), 64, "transpose row count");
    #[cfg(target_arch = "x86_64")]
    if vector::available() {
        // SAFETY: `available` checked AVX2; the lengths are checked above.
        unsafe { vector::transpose(columns, rows) };
        return;
    }
    for (r, row) in rows.iter_mut().enumerate() {
        for (k, cell) in row.iter_mut().enumerate() {
            let pair = |c: usize| (columns[c * 32 + r / 2] >> (4 * (r & 1))) & 0x0f;
            *cell = pair(2 * k) | (pair(2 * k + 1) << 4);
        }
    }
}

/// The vector primitives on x86-64 processors with AVX2 and GFNI.
///
/// Multiplying a packed byte by a GF(16) scalar is a GF(2)-linear map on its eight bits, and both
/// GFNI kernels here are such a map.
///
/// `gf2p8affine_epi64_epi8` applies an 8x8 bit matrix to every byte of a vector operand: output
/// bit `i` is the XOR of the input bits selected by row `i`. Multiplication of a packed byte by a
/// scalar is exactly such a map: each nibble is multiplied independently, so the matrix is
/// block-diagonal, with the low-nibble block in rows 0..4 and the same rows shifted to the high
/// nibble in rows 4..8. The matrix of the scalar is assembled from the matrices of `1`, `2`, `4`
/// and `8` by masking each with a bit of the scalar, which is arithmetic rather than a lookup.
/// That is the kernel for long vectors, where one matrix serves many blocks.
///
/// The instruction reads the matrix with its bytes in the opposite order from the rows: bit
/// `8 * i + j` of the 64-bit operand is column `j` of the row for output bit `7 - i`. The matrices
/// built here are laid out in that order, so they can be passed to the instruction as they are.
///
/// For one block the matrix costs more than the product, and the kernel is `gf2p8mul` followed by
/// a fixed `gf2p8affine` instead: see [`vector::product`].
#[cfg(target_arch = "x86_64")]
mod vector {
    use std::arch::is_x86_feature_detected;
    use std::arch::x86_64::*;
    use std::mem::MaybeUninit;

    use zeroize::Zeroize;

    use super::{is_nonzero, mul};

    /// A block of up to 64 prepared matrices, wiped on drop.
    ///
    /// Nothing is written when the block is made: the matrices are the only bytes that ever hold
    /// data, so the block starts out uninitialised and the wipe covers exactly the matrices that
    /// were prepared. `Zeroize` on an array of arrays stores zero one byte at a time, which for a
    /// block of matrices costs more than preparing them, and a block that is zeroed when it is made
    /// and wiped whole costs more than the work it saves on every column of the elimination.
    ///
    /// The storage is never viewed as a slice of initialised bytes: the prepared region is handed
    /// to [`matrices`] as a raw pointer, which writes each matrix before it is read. Forming a
    /// reference to uninitialised memory would be undefined behaviour even for `[u8; 8]`.
    #[repr(C, align(8))]
    pub(super) struct Prepared {
        /// How many of the matrices hold data: the ones from the last call to
        /// [`Self::as_mut_ptr`].
        used: usize,
        data: [MaybeUninit<[u8; 8]>; 64],
    }

    // `repr(C, align(8))` puts `data` at offset 8 on x86-64 and aligns every eight-byte matrix for
    // the `u64` volatile wipe in `Drop`.
    const _: () = assert!(core::mem::align_of::<Prepared>() >= 8);
    const _: () = assert!(core::mem::offset_of!(Prepared, data) % 8 == 0);

    impl Prepared {
        pub(super) fn new() -> Self {
            Self {
                used: 0,
                data: [MaybeUninit::uninit(); 64],
            }
        }

        /// The first `len` matrices, unwritten, for [`matrices`] to fill.
        ///
        /// Returns a raw pointer because the matrices are uninitialised until [`matrices`] writes
        /// them. The pointer stays valid for writes of `len` matrices while the borrow of `self` is
        /// live.
        pub(super) fn as_mut_ptr(&mut self, len: usize) -> *mut [u8; 8] {
            debug_assert!(len <= 64, "at most 64 matrices fit in Prepared");
            self.used = self.used.max(len);
            self.data.as_mut_ptr().cast()
        }

        pub(super) fn as_ptr(&self) -> *const [u8; 8] {
            self.data.as_ptr().cast()
        }
    }

    impl Drop for Prepared {
        fn drop(&mut self) {
            // One volatile store per matrix, not a bulk fill: the bulk fill is a call to `memset`,
            // and a call is more than the wipe of a block of a few matrices.
            for matrix in self.data.iter_mut().take(self.used) {
                // SAFETY: the matrix is one of the prepared ones; the block is still alive and
                // uniquely borrowed here, and the `u64` store is aligned by the layout assertion
                // above and covers exactly the eight bytes of the matrix.
                unsafe { matrix.as_mut_ptr().cast::<u64>().write_volatile(0) };
            }
        }
    }

    /// A 32-byte matrix aligned for a 256-bit store, so that the volatile wipe in the drop of
    /// [`PreparedBroadcast`] can use one aligned store.
    #[repr(C, align(32))]
    struct BroadcastBlock([u8; 32]);

    /// A block of up to 128 prepared multiplier matrices, each copied into every 64-bit lane, and
    /// wiped on drop.
    ///
    /// The affine instruction takes its matrix as a 256-bit operand, so a multiplier that is
    /// reused across many terms is cheaper to read as a full broadcast vector than to broadcast
    /// from its eight-byte form on every term. The layout and wipe follow [`Prepared`].
    #[repr(C, align(32))]
    pub(super) struct PreparedBroadcast {
        /// How many of the matrices hold data: the ones from the last call to
        /// [`Self::as_mut_ptr`].
        used: usize,
        data: [MaybeUninit<BroadcastBlock>; 128],
    }

    const _: () = assert!(core::mem::align_of::<PreparedBroadcast>() >= 32);
    const _: () = assert!(core::mem::offset_of!(PreparedBroadcast, data) % 32 == 0);

    impl PreparedBroadcast {
        pub(super) fn new() -> Self {
            Self {
                used: 0,
                data: [const { MaybeUninit::uninit() }; 128],
            }
        }

        /// The first `len` matrices, unwritten, for [`broadcast_matrices`] to fill.
        pub(super) fn as_mut_ptr(&mut self, len: usize) -> *mut [u8; 32] {
            debug_assert!(len <= 128, "at most 128 matrices fit in PreparedBroadcast");
            self.used = self.used.max(len);
            self.data.as_mut_ptr().cast()
        }

        pub(super) fn as_ptr(&self) -> *const [u8; 32] {
            self.data.as_ptr().cast()
        }
    }

    impl Drop for PreparedBroadcast {
        fn drop(&mut self) {
            for matrix in self.data.iter_mut().take(self.used) {
                // SAFETY: the matrix is one of the prepared ones, aligned by the layout assertion
                // above; one volatile 256-bit store covers exactly its 32 bytes.
                unsafe {
                    matrix
                        .as_mut_ptr()
                        .cast::<__m256i>()
                        .write_volatile(_mm256_setzero_si256())
                };
            }
        }
    }

    /// Whether the `gf2p8affine` path may be used on this processor.
    ///
    /// The standard library caches the CPUID result after the first call, so this is a load and a
    /// comparison on every invocation. The carry-less product reduces the sums of the back
    /// substitution. Check each instruction family, including in virtual machines.
    #[inline]
    pub(super) fn available() -> bool {
        !cfg!(feature = "portable")
            && is_x86_feature_detected!("avx2")
            && is_x86_feature_detected!("ssse3")
            && is_x86_feature_detected!("gfni")
            && is_x86_feature_detected!("pclmulqdq")
    }

    /// The 8x8 matrix of multiplication by `scalar` on a packed byte, as the instruction takes it.
    ///
    /// Output bit `k` (`k < 4`) is bit `k` of `scalar * low_nibble`; output bit `4 + k` is bit `k` of
    /// `scalar * high_nibble`. Bit `j` of the low nibble is the element `x^j`, so it contributes
    /// `scalar * x^j` to the product, and row `k` holds bit `k` of `scalar * x^j` in column `j`.
    pub(super) const fn matrix(scalar: u8) -> u64 {
        let mut rows = [0u8; 4];
        let mut column = 0;
        while column < 4 {
            let product = mul(1 << column, scalar);
            let mut row = 0;
            while row < 4 {
                rows[row] |= ((product >> row) & 1) << column;
                row += 1;
            }
            column += 1;
        }
        let mut matrix = 0u64;
        let mut row = 0;
        while row < 4 {
            let low = rows[row] as u64;
            // The row of output bit `r` lives in byte `7 - r` of the operand.
            matrix |= low << (8 * (7 - row));
            matrix |= (low << 4) << (8 * (3 - row));
            row += 1;
        }
        matrix
    }

    /// The matrices of `1`, `2`, `4` and `8`, the GF(2)-basis of the scalars.
    pub(super) const UNIT: [u64; 4] = [matrix(1), matrix(2), matrix(4), matrix(8)];

    /// The matrix of every scalar, for the values of [`super::madd_run_public`], indexed by the
    /// byte of the value rather than by the value as an element: entry `b` is the matrix of
    /// `b & 15`. One entry per byte lets the kernel select the matrix without masking the value
    /// first, which saves one operation of the six per term.
    ///
    /// A lookup in this table selects a matrix by the value, which is what must never happen to a
    /// secret scalar; for a public one it saves building the matrix or the two-instruction product.
    pub(super) const MATRICES: [[u8; 8]; 256] = {
        let mut matrices = [[0u8; 8]; 256];
        let mut byte = 0;
        while byte < 256 {
            matrices[byte] = matrix((byte & 15) as u8).to_le_bytes();
            byte += 1;
        }
        matrices
    };

    /// The matrix of `scalar`, assembled from its bits.
    ///
    /// Multiplication by `s` is `s_0 M(1) ^ s_1 M(2) ^ s_2 M(4) ^ s_3 M(8)`, because every entry of
    /// the matrix is linear in the bits of `s`. Selecting each term by a mask derived from the bit
    /// keeps the instruction sequence independent of the scalar, unlike a lookup into a table of
    /// sixteen matrices would be.
    #[inline(always)]
    pub(super) fn matrix_of(scalar: u8) -> u64 {
        fn pick(scalar: u8, bit: u32) -> u64 {
            UNIT[bit as usize] & (((scalar >> bit) & 1) as u64).wrapping_neg()
        }
        pick(scalar, 0) ^ pick(scalar, 1) ^ pick(scalar, 2) ^ pick(scalar, 3)
    }

    /// The matrix of the reduction modulo `x^4 + x + 1`, as the instruction takes it, for a
    /// carry-less product of two elements (degree at most 6) in the low nibble, or in the high
    /// nibble when `high`.
    ///
    /// A product bit `p_j` above `x^3` reduces as `x^4 = x + 1`: `p_4` lands on bits 0 and 1, `p_5`
    /// on bits 1 and 2, `p_6` on bits 2 and 3. So output bit `k` is `p_k ^ p_{k+4} ^ p_{k+3}`,
    /// where the second term exists for `k < 3` and the third for `k > 0`.
    const fn reduce_matrix(high: bool) -> u64 {
        let mut matrix = 0u64;
        let mut k = 0;
        while k < 4 {
            // The row of output bit `r` lives in byte `7 - r` of the operand; the high-nibble
            // product is wanted four bits up.
            let row = if high { 3 - k } else { 7 - k };
            let mut j = 0;
            while j < 7 {
                if j == k || (k < 3 && j == k + 4) || (k > 0 && j == k + 3) {
                    matrix |= 1u64 << (8 * row + j);
                }
                j += 1;
            }
            k += 1;
        }
        matrix
    }

    /// The reduction of the low-nibble product, and of the high-nibble product shifted into the
    /// high nibble, so that the two can be OR-ed together.
    pub(super) const REDUCE_LOW: u64 = reduce_matrix(false);
    pub(super) const REDUCE_HIGH: u64 = reduce_matrix(true);

    /// The matrices of the Frobenius powers of a nibble, as the instruction takes them for a byte
    /// holding one element in each nibble: the Frobenius map is linear over GF(2), so `x^k` goes to
    /// `x^(2k)`, `x^(4k)` or `x^(8k)`, and the high nibble maps in the same way four bits up. Row `k`
    /// of the low nibble lists the input bits that output bit `k` sums, in the layout of
    /// [`matrix`]. The inverse `a^14 = a^8 * a^4 * a^2` uses the powers 2, 4 and 8, each one
    /// affine that does not depend on another.
    pub(super) const FROBENIUS: [u64; 4] = [
        frobenius_matrix(1),
        frobenius_matrix(2),
        frobenius_matrix(4),
        frobenius_matrix(8),
    ];

    const fn frobenius_matrix(power: usize) -> u64 {
        const fn times_x(value: u8) -> u8 {
            (value << 1) ^ if value & 0x08 != 0 { 0b0011 } else { 0 }
        }
        let mut matrix = 0u64;
        let mut input = 0;
        while input < 4 {
            // Input bit `input` is `x^input`, which goes to `x^(input * power)`: every output bit
            // of that lists `input`, four bits up as well for the high nibble.
            let mut image = 1u8;
            let mut step = 0;
            while step < input * power {
                image = times_x(image);
                step += 1;
            }
            let mut output = 0;
            while output < 4 {
                if image >> output & 1 == 1 {
                    matrix |= 1u64 << (8 * (7 - output) + input);
                    matrix |= 1u64 << (8 * (3 - output) + 4 + input);
                }
                output += 1;
            }
            input += 1;
        }
        matrix
    }

    /// Both nibbles of every byte of `value`, multiplied by the byte `scalar` (zero to fifteen).
    ///
    /// `gf2p8mul` multiplies its bytes as elements of GF(2^8) modulo the AES polynomial. Two
    /// elements of GF(16) have a carry-less product of degree at most 6, which that modulus never
    /// reaches, so the instruction returns it unchanged; [`REDUCE_LOW`] and [`REDUCE_HIGH`] then
    /// reduce it modulo `x^4 + x + 1`, once in place and once into the high nibble. Nothing here
    /// depends on the value of the scalar except the data: no matrix has to be built from it, and
    /// no table is read.
    #[target_feature(enable = "avx2,gfni")]
    #[inline]
    unsafe fn product(
        value: __m256i,
        scalar: __m256i,
        low_mask: __m256i,
        reduce_low: __m256i,
        reduce_high: __m256i,
    ) -> __m256i {
        let low = _mm256_gf2p8mul_epi8(_mm256_and_si256(value, low_mask), scalar);
        let low = _mm256_gf2p8affine_epi64_epi8(low, reduce_low, 0);
        let high = _mm256_and_si256(_mm256_srli_epi64(value, 4), low_mask);
        let high = _mm256_gf2p8mul_epi8(high, scalar);
        let high = _mm256_gf2p8affine_epi64_epi8(high, reduce_high, 0);
        _mm256_or_si256(low, high)
    }

    /// Multiplies `len` bytes at `a` by `scalar` and combines the product with the bytes at
    /// `accu`: XORed in when `XOR`, written over them otherwise. This is the whole of the work of
    /// [`madd`] and [`mul_scalar`].
    ///
    /// Two kernels. From four blocks up, the matrix of the scalar is built once and every 32-byte
    /// block costs one affine instruction; below that, building the matrix (about twenty operations)
    /// would cost more than the products it saves, and [`product`] multiplies each block directly
    /// instead.
    ///
    /// Both kernels are written to stay leaves: no call, no bounds check and no panic path. That
    /// matters on Windows x64, whose calling convention makes every function that is not a leaf
    /// save all of xmm6 to xmm15 as soon as it touches a 256-bit register, whether or not it uses
    /// them; on a 32-byte product that prologue costs more than the multiplication. The callers
    /// have checked the lengths.
    #[target_feature(enable = "avx2,gfni")]
    #[inline]
    unsafe fn scale_xor<const XOR: bool>(accu: *mut u8, a: *const u8, len: usize, scalar: u8) {
        // A scalar is a GF(16) element in the low nibble. Canonicalise it here so the short
        // `gf2p8mul` kernel and the long affine-matrix kernel agree for any byte a caller passes;
        // the raw byte is not a valid GF(16) multiplier above 15.
        let scalar = scalar & 0x0f;
        // SAFETY: `len` bytes behind `a` are readable and `len` bytes behind `accu` are writable;
        // every access is within `len`.
        unsafe {
            let mut i = 0;
            if len >= 128 {
                let of = matrix_of(scalar);
                let matrix = _mm256_set1_epi64x(of as i64);
                let narrow = _mm_set1_epi64x(of as i64);
                while i + 32 <= len {
                    let value = _mm256_loadu_si256(a.add(i).cast::<__m256i>());
                    let product = _mm256_gf2p8affine_epi64_epi8(value, matrix, 0);
                    let target = accu.add(i).cast::<__m256i>();
                    let combined = if XOR {
                        _mm256_xor_si256(_mm256_loadu_si256(target), product)
                    } else {
                        product
                    };
                    _mm256_storeu_si256(target, combined);
                    i += 32;
                }
                while i + 8 <= len {
                    let value = _mm_loadl_epi64(a.add(i).cast::<__m128i>());
                    let product = _mm_gf2p8affine_epi64_epi8(value, narrow, 0);
                    let target = accu.add(i).cast::<__m128i>();
                    let combined = if XOR {
                        _mm_xor_si128(_mm_loadl_epi64(target), product)
                    } else {
                        product
                    };
                    _mm_storel_epi64(target, combined);
                    i += 8;
                }
                while i < len {
                    let value = _mm_cvtsi32_si128(*a.add(i) as i32);
                    let product =
                        _mm_cvtsi128_si32(_mm_gf2p8affine_epi64_epi8(value, narrow, 0)) as u8;
                    let target = accu.add(i);
                    *target = if XOR { *target ^ product } else { product };
                    i += 1;
                }
                return;
            }
            let broad = _mm256_set1_epi8(scalar as i8);
            let narrow_broad = _mm_set1_epi8(scalar as i8);
            let low_mask = _mm256_set1_epi8(0x0f);
            let narrow_low = _mm_set1_epi8(0x0f);
            let reduce_low = _mm256_set1_epi64x(REDUCE_LOW as i64);
            let reduce_high = _mm256_set1_epi64x(REDUCE_HIGH as i64);
            let narrow_reduce_low = _mm_set1_epi64x(REDUCE_LOW as i64);
            let narrow_reduce_high = _mm_set1_epi64x(REDUCE_HIGH as i64);
            while i + 32 <= len {
                let value = _mm256_loadu_si256(a.add(i).cast::<__m256i>());
                let product = product(value, broad, low_mask, reduce_low, reduce_high);
                let target = accu.add(i).cast::<__m256i>();
                let combined = if XOR {
                    _mm256_xor_si256(_mm256_loadu_si256(target), product)
                } else {
                    product
                };
                _mm256_storeu_si256(target, combined);
                i += 32;
            }
            while i + 8 <= len {
                let value = _mm_loadl_epi64(a.add(i).cast::<__m128i>());
                let low = _mm_gf2p8mul_epi8(_mm_and_si128(value, narrow_low), narrow_broad);
                let low = _mm_gf2p8affine_epi64_epi8(low, narrow_reduce_low, 0);
                let high = _mm_gf2p8mul_epi8(
                    _mm_and_si128(_mm_srli_epi64(value, 4), narrow_low),
                    narrow_broad,
                );
                let high = _mm_gf2p8affine_epi64_epi8(high, narrow_reduce_high, 0);
                let product = _mm_or_si128(low, high);
                let target = accu.add(i).cast::<__m128i>();
                let combined = if XOR {
                    _mm_xor_si128(_mm_loadl_epi64(target), product)
                } else {
                    product
                };
                _mm_storel_epi64(target, combined);
                i += 8;
            }
            while i < len {
                let value = _mm_cvtsi32_si128(*a.add(i) as i32);
                let low = _mm_gf2p8mul_epi8(_mm_and_si128(value, narrow_low), narrow_broad);
                let low = _mm_gf2p8affine_epi64_epi8(low, narrow_reduce_low, 0);
                let high = _mm_gf2p8mul_epi8(
                    _mm_and_si128(_mm_srli_epi64(value, 4), narrow_low),
                    narrow_broad,
                );
                let high = _mm_gf2p8affine_epi64_epi8(high, narrow_reduce_high, 0);
                let product = _mm_cvtsi128_si32(_mm_or_si128(low, high)) as u8;
                let target = accu.add(i);
                *target = if XOR { *target ^ product } else { product };
                i += 1;
            }
        }
    }

    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn madd(accu: &mut [u8], a: &[u8], scalar: u8) {
        // SAFETY: the caller checked AVX2 and GFNI and that the slices have the same length, so
        // every access of `scale_xor` is inside both.
        unsafe {
            scale_xor::<true>(accu.as_mut_ptr(), a.as_ptr(), accu.len(), scalar);
        }
    }

    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn mul_scalar(a: &mut [u8], scalar: u8) {
        // SAFETY: as for `madd`, with one slice.
        unsafe {
            scale_xor::<false>(a.as_mut_ptr(), a.as_ptr(), a.len(), scalar);
        }
    }

    /// [`super::scale_values`]: the product of `a` by `scalar` written to `out`, not combined with
    /// what was there.
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn scale_values(out: *mut u8, a: *const u8, len: usize, scalar: u8) {
        // SAFETY: the caller checked AVX2 and GFNI and that the slices have the same length.
        unsafe { scale_xor::<false>(out, a, len, scalar) }
    }

    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn xor_masked(accu: &mut [u8], a: &[u8], mask: u8) {
        // SAFETY: as for `madd`. The loop is over raw pointers so that the indexing cannot panic,
        // which would make this a non-leaf function and bring back the register saves.
        unsafe {
            let broad = _mm256_set1_epi8(mask as i8);
            let len = accu.len();
            let target = accu.as_mut_ptr();
            let source = a.as_ptr();
            let mut i = 0;
            while i + 32 <= len {
                let value = _mm256_loadu_si256(source.add(i).cast::<__m256i>());
                let sum = _mm256_loadu_si256(target.add(i).cast::<__m256i>());
                _mm256_storeu_si256(
                    target.add(i).cast::<__m256i>(),
                    _mm256_xor_si256(sum, _mm256_and_si256(value, broad)),
                );
                i += 32;
            }
            while i < len {
                *target.add(i) ^= *source.add(i) & mask;
                i += 1;
            }
        }
    }

    /// The run of [`madd`]s of [`super::madd_run`].
    ///
    /// A run of 32-byte vectors, the common case, builds the multiplier matrix of every scalar
    /// arithmetically in registers and applies it right away, in four accumulator registers in
    /// rotation so that the terms do not wait on one another; see [`madd_run_32`]. A run of
    /// vectors of any other length is one scaled addition per term.
    ///
    /// No call and no panic path inside the loops: see [`scale_xor`].
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn madd_run(accu: &mut [u8], scalars: &[u8], vectors: &[u8]) {
        // SAFETY: the caller checked AVX2 and GFNI, and that `vectors` holds exactly one vector of
        // `accu.len()` bytes per scalar; every access below is inside both.
        unsafe {
            let len = accu.len();
            let target = accu.as_mut_ptr();
            if len == 32 {
                madd_run_32(target, scalars, vectors.as_ptr());
                return;
            }
            let mut source = vectors.as_ptr();
            for &scalar in scalars {
                scale_xor::<true>(target, source, len, scalar);
                source = source.add(len);
            }
        }
    }

    /// `accu ^= Σ_k vectors[k * 32..][..32] * scalars[k]` over 32-byte vectors.
    ///
    /// Four scalars at a time: the multiplier matrices of the four are assembled arithmetically in
    /// one 256-bit register, one per 64-bit lane, exactly as [`matrices`] builds them; a permute
    /// then copies each lane into every lane of its own register, and the vector of that term is
    /// multiplied and added into one of four accumulators. Building the matrices in registers and
    /// using them there removes the storage that [`matrices`] and [`Prepared`] would otherwise
    /// write, read back and wipe for every scalar of the run.
    ///
    /// The terms of a last group of fewer than four scalars are multiplied one at a time by the
    /// matrix [`matrix_of`] builds for their scalar.
    ///
    /// No call and no panic path inside: see [`scale_xor`].
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn madd_run_32(accu: *mut u8, scalars: &[u8], vectors: *const u8) {
        // SAFETY: the caller checked AVX2 and GFNI, and that `vectors` holds one 32-byte vector
        // per scalar; every access below is inside both.
        unsafe {
            let target = accu.cast::<__m256i>();
            let mut sums = [
                _mm256_loadu_si256(target),
                _mm256_setzero_si256(),
                _mm256_setzero_si256(),
                _mm256_setzero_si256(),
            ];
            let zero = _mm256_setzero_si256();
            // The lanes of the packed matrices as 32-bit words; a permute copies the two words of
            // one matrix into all four 64-bit lanes of its register.
            let place = [
                _mm256_setr_epi32(0, 1, 0, 1, 0, 1, 0, 1),
                _mm256_setr_epi32(2, 3, 2, 3, 2, 3, 2, 3),
                _mm256_setr_epi32(4, 5, 4, 5, 4, 5, 4, 5),
                _mm256_setr_epi32(6, 7, 6, 7, 6, 7, 6, 7),
            ];
            let units = UNIT.map(|unit| _mm256_set1_epi64x(unit as i64));
            let (blocks, rest) = scalars.as_chunks::<4>();
            let mut source = vectors.cast::<__m256i>();
            for block in blocks {
                let bytes = _mm_cvtsi32_si128(u32::from_le_bytes(*block) as i32);
                let values = _mm256_and_si256(_mm256_cvtepu8_epi64(bytes), _mm256_set1_epi64x(15));
                let mut matrix = zero;
                for (bit, unit) in units.iter().enumerate() {
                    let selected = _mm256_and_si256(values, _mm256_set1_epi64x(1 << bit));
                    let mask = _mm256_sub_epi64(zero, selected);
                    matrix = _mm256_xor_si256(matrix, _mm256_and_si256(*unit, mask));
                }
                for (sum, place) in sums.iter_mut().zip(place) {
                    let matrix = _mm256_permutevar8x32_epi32(matrix, place);
                    *sum = _mm256_xor_si256(
                        *sum,
                        _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(source), matrix, 0),
                    );
                    source = source.add(1);
                }
            }
            for &scalar in rest {
                let matrix = _mm256_set1_epi64x(matrix_of(scalar & 0x0f) as i64);
                sums[0] = _mm256_xor_si256(
                    sums[0],
                    _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(source), matrix, 0),
                );
                source = source.add(1);
            }
            let sum = _mm256_xor_si256(
                _mm256_xor_si256(sums[0], sums[1]),
                _mm256_xor_si256(sums[2], sums[3]),
            );
            _mm256_storeu_si256(target, sum);
        }
    }

    /// The prepared broadcast matrix at `index`.
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn load_broadcast(matrices: *const [u8; 32], index: usize) -> __m256i {
        // SAFETY: the caller passes an index inside the prepared block; the read is 32 bytes.
        unsafe { _mm256_loadu_si256(matrices.add(index).cast::<__m256i>()) }
    }

    /// The weighted triangle sum of [`super::quadratic_form`] over 32-byte entries: `dim` values
    /// and `dim * (dim + 1) / 2` entries in row-major order, with the prepared broadcast matrices
    /// of the values.
    ///
    /// Eight rows are accumulated together. The entries of the eight rows that share a column `j`
    /// are multiplied by the same prepared matrix of `values[j]`, which is read once for the
    /// group, and each row's product is added into its own accumulator, so the rows do not wait
    /// on one another. The entries of a row left of the shared columns, fewer than eight per row,
    /// are accumulated one at a time before the group; after it, each finished row is multiplied
    /// by the prepared matrix of its own weight and added to the accumulator. Rows left over
    /// after the last complete group of eight are accumulated one at a time.
    ///
    /// No call and no panic path inside: see [`scale_xor`].
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn quadratic_form(
        accu: *mut u8,
        dim: usize,
        triangle: *const u8,
        matrices: *const [u8; 32],
    ) {
        // SAFETY: the caller checked that `triangle` holds one 32-byte entry per entry of the
        // upper triangle of `dim` values, that `accu` is 32 bytes and that `matrices` holds `dim`
        // broadcast matrices; every access below is inside them.
        unsafe {
            let zero = _mm256_setzero_si256();
            let mut total = _mm256_loadu_si256(accu.cast::<__m256i>());
            let mut i = 0usize;
            let mut row_start = triangle;
            while i + 8 <= dim {
                // The start of each of the eight rows.
                let mut rows = [triangle; 8];
                let mut start = row_start;
                for (r, row) in rows.iter_mut().enumerate() {
                    *row = start;
                    start = start.add((dim - (i + r)) * 32);
                }
                // The entries of each row before the shared columns, `j` from `i + r` to `i + 6`.
                let mut acc = [zero; 8];
                for (r, sum) in acc.iter_mut().enumerate() {
                    let mut p = rows[r];
                    let mut t = r;
                    while t < 7 {
                        let product = _mm256_gf2p8affine_epi64_epi8(
                            _mm256_loadu_si256(p.cast::<__m256i>()),
                            load_broadcast(matrices, i + t),
                            0,
                        );
                        *sum = _mm256_xor_si256(*sum, product);
                        p = p.add(32);
                        t += 1;
                    }
                    rows[r] = p;
                }
                // The shared columns `j` from `i + 7` to `dim - 1`: one read of the multiplier for
                // all eight rows.
                let mut j = i + 7;
                while j < dim {
                    let matrix = load_broadcast(matrices, j);
                    for (sum, row) in acc.iter_mut().zip(rows.iter_mut()) {
                        let product = _mm256_gf2p8affine_epi64_epi8(
                            _mm256_loadu_si256(row.cast::<__m256i>()),
                            matrix,
                            0,
                        );
                        *sum = _mm256_xor_si256(*sum, product);
                        *row = row.add(32);
                    }
                    j += 1;
                }
                // Each finished row is scaled by its own weight and added to the total.
                for (r, sum) in acc.iter().enumerate() {
                    total = _mm256_xor_si256(
                        total,
                        _mm256_gf2p8affine_epi64_epi8(*sum, load_broadcast(matrices, i + r), 0),
                    );
                }
                // `rows[7]` has advanced past the end of row `i + 7`, which is the start of row
                // `i + 8`.
                row_start = rows[7];
                i += 8;
            }
            // Fewer than eight rows left: each row's entries are accumulated with four partial
            // sums in rotation.
            while i < dim {
                let mut sums = [zero; 4];
                let mut p = row_start;
                let mut j = i;
                while j + 4 <= dim {
                    for (k, sum) in sums.iter_mut().enumerate() {
                        let product = _mm256_gf2p8affine_epi64_epi8(
                            _mm256_loadu_si256(p.add(k * 32).cast::<__m256i>()),
                            load_broadcast(matrices, j + k),
                            0,
                        );
                        *sum = _mm256_xor_si256(*sum, product);
                    }
                    p = p.add(4 * 32);
                    j += 4;
                }
                let mut sum = _mm256_xor_si256(
                    _mm256_xor_si256(sums[0], sums[1]),
                    _mm256_xor_si256(sums[2], sums[3]),
                );
                while j < dim {
                    let product = _mm256_gf2p8affine_epi64_epi8(
                        _mm256_loadu_si256(p.cast::<__m256i>()),
                        load_broadcast(matrices, j),
                        0,
                    );
                    sum = _mm256_xor_si256(sum, product);
                    p = p.add(32);
                    j += 1;
                }
                total = _mm256_xor_si256(
                    total,
                    _mm256_gf2p8affine_epi64_epi8(sum, load_broadcast(matrices, i), 0),
                );
                row_start = p;
                i += 1;
            }
            _mm256_storeu_si256(accu.cast::<__m256i>(), total);
        }
    }

    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn madd_each<const ROW: usize>(
        targets: &mut [[u8; ROW]],
        source: &[u8],
        scalars: &[u8],
    ) {
        // SAFETY: as for `madd`; the caller checked that `source` has `ROW` bytes and that there
        // is a scalar for every row.
        unsafe {
            let source = source.as_ptr();
            for (target, &scalar) in targets.iter_mut().zip(scalars.iter()) {
                scale_xor::<true>(target.as_mut_ptr(), source, ROW, scalar);
            }
        }
    }

    /// The operator that maps a byte with a GF(16) element in its low nibble to row `row` of that
    /// element's multiplication matrix.
    ///
    /// Row `row` of the matrix of `s` has bit `c` equal to bit `row` of `s * 2^c`, which is linear
    /// in the bits of `s`; the `8x8` affine operand puts the coefficient of input bit `j` of output
    /// bit `c` at bit `8 * (7 - c) + j`. The high nibble of the input is ignored and the output has
    /// its high nibble zero.
    const fn row_operator(row: usize) -> u64 {
        let mut operator = 0u64;
        let mut output = 0;
        while output < 4 {
            let mut mask = 0u64;
            let mut input = 0;
            while input < 4 {
                let coefficient = (mul(1 << output, 1 << input) >> row) & 1;
                mask |= (coefficient as u64) << input;
                input += 1;
            }
            operator |= mask << (8 * (7 - output));
            output += 1;
        }
        operator
    }

    /// The row operators for the four rows in the lane order of [`four_matrices`]: row 3 in lane
    /// 0 down to row 0 in lane 3, so that the bytes of a lane read row 3 to row 0.
    const ROW_OPERATORS: [u64; 4] = [
        row_operator(3),
        row_operator(2),
        row_operator(1),
        row_operator(0),
    ];

    /// The matrices of four scalars in one register, one per 64-bit lane, as [`matrices`] builds
    /// them.
    ///
    /// Input bit `b` of a scalar contributes `2^b` to the matrix, so the four rows of the matrix
    /// are linear functions of the scalar's bits: one affine with the four row operators computes
    /// a row of each scalar's matrix in every byte of its lane, and a byte transpose turns the
    /// rows of the four scalars into one matrix per lane. The shift left by four bits makes the
    /// high-nibble rows and the shift left by 32 bits puts the low-nibble rows in the high half of
    /// the lane. Every step is arithmetic or a fixed permutation of the bytes.
    #[target_feature(enable = "avx2,gfni")]
    #[inline]
    unsafe fn four_matrices(block: [u8; 4]) -> __m256i {
        let words = _mm256_set1_epi32(u32::from_le_bytes(block) as i32);
        let operators = _mm256_setr_epi64x(
            ROW_OPERATORS[0] as i64,
            ROW_OPERATORS[1] as i64,
            ROW_OPERATORS[2] as i64,
            ROW_OPERATORS[3] as i64,
        );
        let rows = _mm256_gf2p8affine_epi64_epi8(words, operators, 0);
        // Lane `l` holds the row of each of the four scalars in bytes 0..4; pair the two lanes of
        // each 128-bit half into four 16-bit row pairs, swap the halves, and interleave the pairs
        // into the four column bytes of each scalar. The upper half of the result is not used.
        let pairs = _mm256_shuffle_epi8(
            rows,
            _mm256_setr_epi8(
                0, 8, 1, 9, 2, 10, 3, 11, -1, -1, -1, -1, -1, -1, -1, -1, 0, 8, 1, 9, 2, 10, 3, 11,
                -1, -1, -1, -1, -1, -1, -1, -1,
            ),
        );
        let swapped = _mm256_permute2x128_si256::<0x01>(pairs, pairs);
        let mixed = _mm256_unpacklo_epi16(pairs, swapped);
        let columns = _mm256_cvtepu32_epi64(_mm256_castsi256_si128(mixed));
        let high = _mm256_slli_epi64::<4>(columns);
        let upper = _mm256_slli_epi64::<32>(columns);
        _mm256_or_si256(high, upper)
    }

    /// The matrices of eight scalars in two registers, the first four in the first and the last
    /// four in the second, in the same lane order as [`four_matrices`].
    ///
    /// A 64-bit lane holds eight bytes, so one affine with the row operators computes a row of
    /// all eight matrices in every lane, and a byte transpose turns the four rows into eight
    /// dwords; the two halves of the transpose are then expanded to the two matrix registers.
    #[target_feature(enable = "avx2,gfni")]
    #[inline]
    unsafe fn eight_matrices(block: [u8; 8]) -> (__m256i, __m256i) {
        let words = _mm256_set1_epi64x(u64::from_le_bytes(block) as i64);
        let operators = _mm256_setr_epi64x(
            ROW_OPERATORS[0] as i64,
            ROW_OPERATORS[1] as i64,
            ROW_OPERATORS[2] as i64,
            ROW_OPERATORS[3] as i64,
        );
        let rows = _mm256_gf2p8affine_epi64_epi8(words, operators, 0);
        // Pair the two rows of each 128-bit half into 16-bit words for each scalar: the low half
        // holds the (row 3, row 2) pairs of all eight scalars and the high half the (row 1, row 0)
        // pairs, both in scalar order.
        let pairs = _mm256_shuffle_epi8(
            rows,
            _mm256_setr_epi8(
                0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15, 0, 8, 1, 9, 2, 10, 3, 11, 4,
                12, 5, 13, 6, 14, 7, 15,
            ),
        );
        let low = _mm256_castsi256_si128(pairs);
        let high = _mm256_extracti128_si256::<1>(pairs);
        let first = _mm256_cvtepu32_epi64(_mm_unpacklo_epi16(low, high));
        let second = _mm256_cvtepu32_epi64(_mm_unpackhi_epi16(low, high));
        let first = _mm256_or_si256(
            _mm256_slli_epi64::<4>(first),
            _mm256_slli_epi64::<32>(first),
        );
        let second = _mm256_or_si256(
            _mm256_slli_epi64::<4>(second),
            _mm256_slli_epi64::<32>(second),
        );
        (first, second)
    }

    /// The matrices of [`matrix_of`] for four elements at a time, written to `out`, which has
    /// exactly one matrix per element of `scalars`: a matrix that `out` does not hold is not
    /// written, and one that is left over is left as it is.
    ///
    /// Four matrices of eight bytes fill one 256-bit register, so each element occupies one 64-bit
    /// lane and every one of the four masked basis matrices is combined for all four at once. The
    /// lane mask of a bit is `0 - bit`, which is all ones for a set bit, so the selection stays
    /// arithmetic.
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn matrices(scalars: &[u8], out: *mut [u8; 8]) {
        // SAFETY: `available` was checked by the caller, which is all the intrinsics need; `out`
        // points to `scalars.len()` contiguous writable `[u8; 8]` slots, which may be
        // uninitialised, and every store below writes within that range.
        unsafe {
            let (blocks, rest) = scalars.as_chunks::<4>();
            let mut at = 0usize;
            for block in blocks {
                _mm256_storeu_si256(out.add(at).cast::<__m256i>(), four_matrices(*block));
                at += 4;
            }
            for &scalar in rest {
                out.add(at).write(matrix_of(scalar & 0x0f).to_le_bytes());
                at += 1;
            }
        }
    }

    /// The matrices of [`super::quadratic_form`], each copied into every 64-bit lane: slot `i` of
    /// `out` is the matrix of `scalars[i]` in all four lanes, so the affine instruction can read
    /// it as a 256-bit operand without broadcasting it again for every term.
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn broadcast_matrices(scalars: &[u8], out: *mut [u8; 32]) {
        // SAFETY: `available` was checked by the caller; `out` points to `scalars.len()`
        // contiguous writable `[u8; 32]` slots, which may be uninitialised, and every store below
        // writes within that range.
        unsafe {
            let place = [
                _mm256_setr_epi32(0, 1, 0, 1, 0, 1, 0, 1),
                _mm256_setr_epi32(2, 3, 2, 3, 2, 3, 2, 3),
                _mm256_setr_epi32(4, 5, 4, 5, 4, 5, 4, 5),
                _mm256_setr_epi32(6, 7, 6, 7, 6, 7, 6, 7),
            ];
            let (blocks, rest) = scalars.as_chunks::<4>();
            let mut at = 0usize;
            for block in blocks {
                let matrix = four_matrices(*block);
                for lane in place {
                    _mm256_storeu_si256(
                        out.add(at).cast::<__m256i>(),
                        _mm256_permutevar8x32_epi32(matrix, lane),
                    );
                    at += 1;
                }
            }
            for &scalar in rest {
                let matrix = _mm256_set1_epi64x(matrix_of(scalar & 0x0f) as i64);
                _mm256_storeu_si256(out.add(at).cast::<__m256i>(), matrix);
                at += 1;
            }
        }
    }

    /// The prepared matrix at `matrix`, in every 64-bit lane.
    #[target_feature(enable = "avx2,gfni")]
    #[inline]
    unsafe fn broadcast(matrix: *const [u8; 8]) -> __m256i {
        // SAFETY: every caller passes the address of a matrix of the prepared scalars or of
        // `MATRICES`; the read of eight bytes is inside it.
        unsafe { _mm256_broadcastq_epi64(_mm_loadl_epi64(matrix.cast::<__m128i>())) }
    }

    /// The run of [`madd_each`]s of [`super::madd_each_run`], over `count` sources and `width`
    /// targets of 32 bytes.
    ///
    /// Eight targets at a time are held in registers for the whole run. A product is then one
    /// prepared scalar read, one affine and one XOR, and the eight products of a group share the
    /// read of their source. A last group of fewer than eight targets is accumulated one target at
    /// a time.
    ///
    /// No call and no panic path inside: see [`scale_xor`].
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn madd_each_run(
        targets: *mut u8,
        sources: *const *const u8,
        count: usize,
        width: usize,
        matrices: *const [u8; 8],
    ) {
        // SAFETY: the caller checked that the targets hold `width` rows of 32 bytes, that every
        // source is 32 bytes long and that there are `count * width` matrices; every
        // access below is inside them.
        unsafe {
            let mut group = 0;
            while group + 8 <= width {
                let target = targets.add(group * 32).cast::<__m256i>();
                let mut a0 = _mm256_loadu_si256(target);
                let mut a1 = _mm256_loadu_si256(target.add(1));
                let mut a2 = _mm256_loadu_si256(target.add(2));
                let mut a3 = _mm256_loadu_si256(target.add(3));
                let mut a4 = _mm256_loadu_si256(target.add(4));
                let mut a5 = _mm256_loadu_si256(target.add(5));
                let mut a6 = _mm256_loadu_si256(target.add(6));
                let mut a7 = _mm256_loadu_si256(target.add(7));
                let mut k = 0;
                while k < count {
                    let value = _mm256_loadu_si256((*sources.add(k)).cast::<__m256i>());
                    let row = matrices.add(k * width + group);
                    a0 = _mm256_xor_si256(
                        a0,
                        _mm256_gf2p8affine_epi64_epi8(value, broadcast(row), 0),
                    );
                    a1 = _mm256_xor_si256(
                        a1,
                        _mm256_gf2p8affine_epi64_epi8(value, broadcast(row.add(1)), 0),
                    );
                    a2 = _mm256_xor_si256(
                        a2,
                        _mm256_gf2p8affine_epi64_epi8(value, broadcast(row.add(2)), 0),
                    );
                    a3 = _mm256_xor_si256(
                        a3,
                        _mm256_gf2p8affine_epi64_epi8(value, broadcast(row.add(3)), 0),
                    );
                    a4 = _mm256_xor_si256(
                        a4,
                        _mm256_gf2p8affine_epi64_epi8(value, broadcast(row.add(4)), 0),
                    );
                    a5 = _mm256_xor_si256(
                        a5,
                        _mm256_gf2p8affine_epi64_epi8(value, broadcast(row.add(5)), 0),
                    );
                    a6 = _mm256_xor_si256(
                        a6,
                        _mm256_gf2p8affine_epi64_epi8(value, broadcast(row.add(6)), 0),
                    );
                    a7 = _mm256_xor_si256(
                        a7,
                        _mm256_gf2p8affine_epi64_epi8(value, broadcast(row.add(7)), 0),
                    );
                    k += 1;
                }
                _mm256_storeu_si256(target, a0);
                _mm256_storeu_si256(target.add(1), a1);
                _mm256_storeu_si256(target.add(2), a2);
                _mm256_storeu_si256(target.add(3), a3);
                _mm256_storeu_si256(target.add(4), a4);
                _mm256_storeu_si256(target.add(5), a5);
                _mm256_storeu_si256(target.add(6), a6);
                _mm256_storeu_si256(target.add(7), a7);
                group += 8;
            }
            while group < width {
                let target = targets.add(group * 32).cast::<__m256i>();
                let mut accu = _mm256_loadu_si256(target);
                let mut k = 0;
                while k < count {
                    let value = _mm256_loadu_si256((*sources.add(k)).cast::<__m256i>());
                    accu = _mm256_xor_si256(
                        accu,
                        _mm256_gf2p8affine_epi64_epi8(
                            value,
                            broadcast(matrices.add(k * width + group)),
                            0,
                        ),
                    );
                    k += 1;
                }
                _mm256_storeu_si256(target, accu);
                group += 1;
            }
        }
    }

    /// The sum of [`madd`]s of [`super::madd_columns`]: `rows` rows of `width` 32-byte targets,
    /// each added into the same `width` targets once multiplied by its scalar.
    ///
    /// Eight targets at a time are held in registers for the whole sum. A term is then one load of
    /// its source, one affine and one XOR, and the eight terms of a group share the read of their
    /// multiplier. A last group of fewer than eight targets is accumulated one target at a time.
    ///
    /// No call and no panic path inside: see [`scale_xor`].
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn madd_columns(
        targets: *mut u8,
        sources: *const u8,
        rows: usize,
        width: usize,
        matrices: *const [u8; 8],
    ) {
        // SAFETY: the caller checked that the targets hold `width` rows of 32 bytes, that the
        // sources hold `rows` such rows one after the other and that there are `rows` matrices;
        // every access below is inside them.
        unsafe {
            let mut group = 0;
            while group + 8 <= width {
                let target = targets.add(group * 32).cast::<__m256i>();
                let mut a0 = _mm256_loadu_si256(target);
                let mut a1 = _mm256_loadu_si256(target.add(1));
                let mut a2 = _mm256_loadu_si256(target.add(2));
                let mut a3 = _mm256_loadu_si256(target.add(3));
                let mut a4 = _mm256_loadu_si256(target.add(4));
                let mut a5 = _mm256_loadu_si256(target.add(5));
                let mut a6 = _mm256_loadu_si256(target.add(6));
                let mut a7 = _mm256_loadu_si256(target.add(7));
                let mut k = 0;
                while k < rows {
                    let source = sources.add(k * width * 32 + group * 32).cast::<__m256i>();
                    let matrix = broadcast(matrices.add(k));
                    a0 = _mm256_xor_si256(
                        a0,
                        _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(source), matrix, 0),
                    );
                    a1 = _mm256_xor_si256(
                        a1,
                        _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(source.add(1)), matrix, 0),
                    );
                    a2 = _mm256_xor_si256(
                        a2,
                        _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(source.add(2)), matrix, 0),
                    );
                    a3 = _mm256_xor_si256(
                        a3,
                        _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(source.add(3)), matrix, 0),
                    );
                    a4 = _mm256_xor_si256(
                        a4,
                        _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(source.add(4)), matrix, 0),
                    );
                    a5 = _mm256_xor_si256(
                        a5,
                        _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(source.add(5)), matrix, 0),
                    );
                    a6 = _mm256_xor_si256(
                        a6,
                        _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(source.add(6)), matrix, 0),
                    );
                    a7 = _mm256_xor_si256(
                        a7,
                        _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(source.add(7)), matrix, 0),
                    );
                    k += 1;
                }
                _mm256_storeu_si256(target, a0);
                _mm256_storeu_si256(target.add(1), a1);
                _mm256_storeu_si256(target.add(2), a2);
                _mm256_storeu_si256(target.add(3), a3);
                _mm256_storeu_si256(target.add(4), a4);
                _mm256_storeu_si256(target.add(5), a5);
                _mm256_storeu_si256(target.add(6), a6);
                _mm256_storeu_si256(target.add(7), a7);
                group += 8;
            }
            while group < width {
                let target = targets.add(group * 32).cast::<__m256i>();
                let mut accu = _mm256_loadu_si256(target);
                let mut k = 0;
                while k < rows {
                    let source = _mm256_loadu_si256(
                        sources.add(k * width * 32 + group * 32).cast::<__m256i>(),
                    );
                    accu = _mm256_xor_si256(
                        accu,
                        _mm256_gf2p8affine_epi64_epi8(source, broadcast(matrices.add(k)), 0),
                    );
                    k += 1;
                }
                _mm256_storeu_si256(target, accu);
                group += 1;
            }
        }
    }

    /// Lane `i` to byte `i`: the eight 32-bit lanes of `value` as the first eight bytes.
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn narrow(value: __m256i) -> __m128i {
        // Within each 128-bit half the low bytes of the lanes are 0, 4, 8 and 12; each half then
        // holds its four bytes at its bottom, the high half is copied into the low 128 bits, and a
        // final byte shuffle puts the four pairs of the low half and the four of the high half in a
        // row.
        let pick = _mm256_setr_epi8(
            0, 4, 8, 12, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0, 4, 8, 12, -1, -1, -1,
            -1, -1, -1, -1, -1, -1, -1, -1, -1,
        );
        let keep = _mm_setr_epi8(0, 1, 2, 3, 8, 9, 10, 11, -1, -1, -1, -1, -1, -1, -1, -1);
        let low = _mm256_shuffle_epi8(value, pick);
        let high = _mm256_permute2x128_si256::<0x01>(low, low);
        _mm_shuffle_epi8(
            _mm_unpacklo_epi64(_mm256_castsi256_si128(low), _mm256_castsi256_si128(high)),
            keep,
        )
    }

    /// The running AND over the eight flag bytes of a 128-bit vector, with `0xff` for a set flag:
    /// byte `i` holds the AND of bytes `0..=i`, which the minimum gives.
    ///
    /// Each step aligns the flags one, two and four bytes down; the alignment fills the bytes
    /// before the first with `0xff`, which the minimum leaves alone. Three shifts and three
    /// minimums, with no blend for the lanes that a shift would AND with nothing.
    #[target_feature(enable = "ssse3")]
    #[inline]
    unsafe fn prefix_and_bytes(value: __m128i) -> __m128i {
        let ones = _mm_set1_epi8(-1);
        let mut low = _mm_min_epu8(value, _mm_alignr_epi8(value, ones, 15));
        low = _mm_min_epu8(low, _mm_alignr_epi8(low, ones, 14));
        _mm_min_epu8(low, _mm_alignr_epi8(low, ones, 12))
    }

    /// The XOR of the eight bytes of `value`.
    #[target_feature(enable = "sse2")]
    #[inline]
    unsafe fn xor_bytes(value: __m128i) -> u8 {
        let mut total = _mm_xor_si128(value, _mm_srli_si128::<4>(value));
        total = _mm_xor_si128(total, _mm_srli_si128::<2>(total));
        total = _mm_xor_si128(total, _mm_srli_si128::<1>(total));
        _mm_cvtsi128_si32(total) as u8
    }

    /// One group of eight rows of the elimination's gather: the entries of [`eliminate`]'s
    /// column, read eight rows at a time, give the fold masks and the factors of the rows, which
    /// are written; the masked right-hand sides are added into `sides` and the masked rows into
    /// `sum`. The result is the carry of the group after this one.
    ///
    /// Per group of eight gathered rows the running AND over the gathered lanes is the fold
    /// condition: byte `k` holds the blanks of the group's rows up to `k`, so the bytes from the
    /// second one on are the masks of the rows after the first, and byte 7 the blanks of the whole
    /// group. The blanks of every row before the group are the carry from the groups before it, a
    /// mask in every byte that is ANDed into the masks of the group, so that the carry from one
    /// group to the next does not run through the chain of the prefix: the groups are chained by
    /// one AND and one shuffle, and the processor runs the groups ahead of each other.
    #[target_feature(enable = "avx2,ssse3")]
    #[inline]
    #[allow(clippy::too_many_arguments)] // one argument per operand keeps the kernel a leaf
    unsafe fn gather_group(
        rows: *const u8,
        b: *const u8,
        masks: *mut u8,
        factors: *mut u8,
        row: usize,
        base: __m256i,
        shifts: __m256i,
        strides: __m256i,
        carry: __m128i,
        sum: __m256i,
        sides: __m128i,
    ) -> (__m256i, __m128i, __m128i) {
        // SAFETY: the caller checked that `rows` holds the rows from `row` to `row + 7`, and that
        // `b`, `masks` and `factors` hold eight bytes from `row`; every access below is inside
        // them.
        unsafe {
            // The gather reads the 32-bit word of the entry, so the entry is the nibble at the
            // byte's position in that word as well as in the byte.
            let entries =
                _mm256_i32gather_epi32::<1>(rows.cast::<i32>(), _mm256_add_epi32(strides, base));
            let entries =
                _mm256_and_si256(_mm256_srlv_epi32(entries, shifts), _mm256_set1_epi32(0x0f));
            // The eight entries as eight bytes, which are the factors; all ones for a blank one
            // of them, so that the running AND over the bytes yields the masks directly.
            let values = narrow(entries);
            let local = prefix_and_bytes(_mm_cmpeq_epi8(values, _mm_setzero_si128()));
            // The masks of the group's rows: the blanks before each row, the carry of the groups
            // before it ANDed in. One alignment brings byte `k - 1` to byte `k` and the carry
            // to byte 0.
            let local = _mm_min_epu8(local, carry);
            let selected = _mm_alignr_epi8(local, carry, 15);
            _mm_storel_epi64(masks.add(row).cast(), selected);
            _mm_storel_epi64(factors.add(row).cast(), values);
            let sides = _mm_xor_si128(
                sides,
                _mm_and_si128(_mm_loadl_epi64(b.add(row).cast()), selected),
            );
            // The fold: each row with its own mask, read as a byte and broadcast by the load,
            // which is one instruction per row; the AND takes the row from memory.
            let mut part = [_mm256_setzero_si256(); 2];
            for at in 0..8 {
                part[at & 1] = _mm256_xor_si256(
                    part[at & 1],
                    _mm256_and_si256(
                        _mm256_loadu_si256(rows.add(row * 32 + at * 32).cast()),
                        _mm256_set1_epi8(*masks.add(row + at) as i8),
                    ),
                );
            }
            let sum = _mm256_xor_si256(sum, _mm256_xor_si256(part[0], part[1]));
            // The blanks of the whole group, in every byte: the carry of the next group.
            let carry = _mm_shuffle_epi8(local, _mm_set1_epi8(7));
            (sum, sides, carry)
        }
    }

    /// Requires 32 to 64 rows and one byte per row in each auxiliary buffer.
    /// The elimination of [`super::eliminate`]: `count` rows of 32 bytes and as many right-hand
    /// sides, reduced in place, with one fold mask and one factor written per row.
    ///
    /// One function for the whole elimination, so that nothing is paid per column beyond the work
    /// itself: no call, no processor check and no register save. Per column, the entries of the
    /// rows below are gathered eight at a time, the fold masks come from a running AND over the
    /// gathered lanes, and the fold and the elimination below the pivot each run over four rows at
    /// a time in four accumulators, so that no XOR waits for the one before it. The pivot row
    /// itself stays in a register for the whole column.
    ///
    /// Every row below the pivot is processed whatever its entry, and the masks are decided by
    /// arithmetic: nothing here depends on the data except the data.
    ///
    /// No call and no panic path inside: see [`scale_xor`].
    #[target_feature(enable = "avx2,gfni,ssse3")]
    pub(super) unsafe fn eliminate(
        rows: *mut u8,
        b: *mut u8,
        masks: *mut u8,
        factors: *mut u8,
        count: usize,
    ) -> u8 {
        // SAFETY: the caller checked that `rows` holds `count` rows of 32 bytes and that `b`,
        // `masks` and `factors` hold `count` bytes each. Every access below is inside them: a
        // gathered lane reads the 32-bit word of a row below the pivot, which exists.
        unsafe {
            let zero = _mm256_setzero_si256();
            let strides = _mm256_mullo_epi32(
                _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7),
                _mm256_set1_epi32(32),
            );
            let low_mask = _mm256_set1_epi8(0x0f);
            let reduce_low = _mm256_set1_epi64x(REDUCE_LOW as i64);
            let square = _mm256_set1_epi64x(FROBENIUS[1] as i64);
            let fourth_power = _mm256_set1_epi64x(FROBENIUS[2] as i64);
            let eighth_power = _mm256_set1_epi64x(FROBENIUS[3] as i64);
            // The position of every byte lane of a 256-bit vector, for the right-hand side.
            let indices = _mm256_setr_epi8(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            );
            // The first byte of a vector in every byte, for the carry between groups.
            let eight_rows = _mm256_set1_epi32(8 * 32);
            // The lanes of the prepared matrices as 32-bit words; a permute copies the two words
            // of one matrix into all four 64-bit lanes of its register.
            let place = [
                _mm256_setr_epi32(0, 1, 0, 1, 0, 1, 0, 1),
                _mm256_setr_epi32(2, 3, 2, 3, 2, 3, 2, 3),
                _mm256_setr_epi32(4, 5, 4, 5, 4, 5, 4, 5),
                _mm256_setr_epi32(6, 7, 6, 7, 6, 7, 6, 7),
            ];
            let mut nonsingular = 1u8;

            for col in 0..count {
                let byte = col >> 1;
                let shift = 4 * (col & 1);
                let entry = |row: usize| (*rows.add(row * 32 + byte) >> shift) & 0x0f;

                // Column `col` of the rows below the pivot, gathered eight rows at a time: the
                // entry of each row is its elimination factor, and a row is folded into the pivot
                // row when the pivot and every entry before it are zero.
                //
                // The masks and factors of the rows come from [`gather_group`], eight rows at a
                // time, with the fold of each group added into one of two accumulators over the
                // column, so that no XOR waits for another.
                let pivot = rows.add(col * 32).cast::<__m256i>();
                let mut sum0 = _mm256_loadu_si256(pivot);
                let mut sum1 = zero;
                let mut sides = _mm_setzero_si128();
                let mut row = col + 1;
                // The gather reads the 32-bit word of the entry, so the entry is the nibble at
                // the byte's position in that word as well as in the byte.
                let shifts = _mm256_set1_epi32((8 * (byte & 3) + shift) as i32);
                let mut base = _mm256_set1_epi32((row * 32 + (byte & !3)) as i32);
                // The fold mask of the first row below the pivot, in every byte: all ones when
                // the pivot is blank.
                let mut carry = _mm_set1_epi8(is_nonzero(entry(col)) as i8 - 1);
                // Two groups of eight rows per iteration, one accumulator each, so that both stay
                // in registers and no XOR of a fold waits for the one before it.
                while row + 16 <= count {
                    (sum0, sides, carry) = gather_group(
                        rows, b, masks, factors, row, base, shifts, strides, carry, sum0, sides,
                    );
                    base = _mm256_add_epi32(base, eight_rows);
                    (sum1, sides, carry) = gather_group(
                        rows,
                        b,
                        masks,
                        factors,
                        row + 8,
                        base,
                        shifts,
                        strides,
                        carry,
                        sum1,
                        sides,
                    );
                    base = _mm256_add_epi32(base, eight_rows);
                    row += 16;
                }
                if row + 8 <= count {
                    (sum0, sides, carry) = gather_group(
                        rows, b, masks, factors, row, base, shifts, strides, carry, sum0, sides,
                    );
                    row += 8;
                }
                // The last rows, fewer than a group, one at a time, with their fold; the carry
                // is the blank flag again, the low bit of the mask byte. A non-blank row is kept
                // and ends the fold, so the rows after it are kept as well.
                let mut blank = _mm_cvtsi128_si32(carry) as u8 & 1;
                let mut tail = 0u8;
                while row < count {
                    let value = entry(row);
                    let mask = blank.wrapping_neg();
                    *masks.add(row) = mask;
                    *factors.add(row) = value;
                    tail ^= *b.add(row) & mask;
                    let masked = _mm256_and_si256(
                        _mm256_loadu_si256(rows.add(row * 32).cast()),
                        _mm256_set1_epi8(mask as i8),
                    );
                    sum0 = _mm256_xor_si256(sum0, masked);
                    blank &= is_nonzero(value) ^ 1;
                    row += 1;
                }
                let folded = _mm256_xor_si256(sum0, sum1);
                *b.add(col) ^= xor_bytes(sides) ^ tail;

                // Normalise the pivot row; the normalised row stays in a register and is written
                // below.
                //
                // The pivot is read from the folded register into every byte: its word is brought
                // to every lane, the word is shifted by the column's bit position, which puts the
                // pivot into the low nibble of the lane's first byte, and that byte is copied to
                // every byte and masked to its low nibble.
                let word =
                    _mm256_permutevar8x32_epi32(folded, _mm256_set1_epi32((byte >> 2) as i32));
                let element = _mm256_and_si256(
                    _mm256_shuffle_epi8(_mm256_srlv_epi32(word, shifts), _mm256_setzero_si256()),
                    low_mask,
                );
                nonsingular &= is_nonzero(_mm256_extract_epi8::<0>(element) as u8);
                // The inverse by Fermat, `a^14 = a^8 * a^4 * a^2`, on the vector units, without a
                // detour through a general register: the three powers are one affine each, since
                // the Frobenius map is linear over GF(2), and they do not depend on each other,
                // so all three are ready after one affine; a product of two elements in the low
                // nibble is one `gf2p8mul` and one reduction. The inverse is in every byte, so the
                // right-hand side is scaled by the same product, and the pivot row is scaled
                // through the two-nibble product.
                let squared = _mm256_gf2p8affine_epi64_epi8(element, square, 0);
                let fourth = _mm256_gf2p8affine_epi64_epi8(element, fourth_power, 0);
                let eighth = _mm256_gf2p8affine_epi64_epi8(element, eighth_power, 0);
                let twelfth = _mm256_gf2p8affine_epi64_epi8(
                    _mm256_gf2p8mul_epi8(eighth, fourth),
                    reduce_low,
                    0,
                );
                let inverse = _mm256_gf2p8affine_epi64_epi8(
                    _mm256_gf2p8mul_epi8(twelfth, squared),
                    reduce_low,
                    0,
                );
                let normal_low = _mm256_gf2p8affine_epi64_epi8(
                    _mm256_gf2p8mul_epi8(_mm256_and_si256(folded, low_mask), inverse),
                    reduce_low,
                    0,
                );
                let normal_high = _mm256_gf2p8affine_epi64_epi8(
                    _mm256_gf2p8mul_epi8(
                        _mm256_and_si256(_mm256_srli_epi64::<4>(folded), low_mask),
                        inverse,
                    ),
                    reduce_low,
                    0,
                );
                // The packed normalised pivot row, written below and used to clear the rows under
                // it.
                let normalized = _mm256_or_si256(normal_low, _mm256_slli_epi64::<4>(normal_high));
                _mm256_storeu_si256(pivot, normalized);
                let scaled = _mm256_gf2p8affine_epi64_epi8(
                    _mm256_gf2p8mul_epi8(_mm256_set1_epi8(*b.add(col) as i8), inverse),
                    reduce_low,
                    0,
                );
                *b.add(col) = _mm256_extract_epi8::<0>(scaled) as u8;

                // Clear the column below the pivot: the factor of each row is its entry, read
                // before the fold, and the normalised pivot row is one packed vector. The
                // multipliers of four factors are built together by arithmetic in one register
                // and permuted into place, so a row costs one affine rather than a product of
                // each nibble; no table is read at an address that depends on the factor.
                let mut row = col + 1;
                // Two groups of four rows per iteration: the two matrix constructions are
                // independent, so the processor overlaps their dependency chains.
                while row + 8 <= count {
                    let bytes = factors.add(row).cast::<[u8; 8]>().read_unaligned();
                    let (matrices0, matrices1) = eight_matrices(bytes);
                    let target = rows.add(row * 32).cast::<__m256i>();
                    let a0 = _mm256_xor_si256(
                        _mm256_loadu_si256(target),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices0, place[0]),
                            0,
                        ),
                    );
                    let b0 = _mm256_xor_si256(
                        _mm256_loadu_si256(target.add(1)),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices0, place[1]),
                            0,
                        ),
                    );
                    let c0 = _mm256_xor_si256(
                        _mm256_loadu_si256(target.add(2)),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices0, place[2]),
                            0,
                        ),
                    );
                    let d0 = _mm256_xor_si256(
                        _mm256_loadu_si256(target.add(3)),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices0, place[3]),
                            0,
                        ),
                    );
                    let a1 = _mm256_xor_si256(
                        _mm256_loadu_si256(target.add(4)),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices1, place[0]),
                            0,
                        ),
                    );
                    let b1 = _mm256_xor_si256(
                        _mm256_loadu_si256(target.add(5)),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices1, place[1]),
                            0,
                        ),
                    );
                    let c1 = _mm256_xor_si256(
                        _mm256_loadu_si256(target.add(6)),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices1, place[2]),
                            0,
                        ),
                    );
                    let d1 = _mm256_xor_si256(
                        _mm256_loadu_si256(target.add(7)),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices1, place[3]),
                            0,
                        ),
                    );
                    _mm256_storeu_si256(target, a0);
                    _mm256_storeu_si256(target.add(1), b0);
                    _mm256_storeu_si256(target.add(2), c0);
                    _mm256_storeu_si256(target.add(3), d0);
                    _mm256_storeu_si256(target.add(4), a1);
                    _mm256_storeu_si256(target.add(5), b1);
                    _mm256_storeu_si256(target.add(6), c1);
                    _mm256_storeu_si256(target.add(7), d1);
                    row += 8;
                }
                if row + 4 <= count {
                    let bytes = factors.add(row).cast::<[u8; 4]>().read_unaligned();
                    let matrices = four_matrices(bytes);
                    let target = rows.add(row * 32).cast::<__m256i>();
                    let a = _mm256_xor_si256(
                        _mm256_loadu_si256(target),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices, place[0]),
                            0,
                        ),
                    );
                    let b = _mm256_xor_si256(
                        _mm256_loadu_si256(target.add(1)),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices, place[1]),
                            0,
                        ),
                    );
                    let c = _mm256_xor_si256(
                        _mm256_loadu_si256(target.add(2)),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices, place[2]),
                            0,
                        ),
                    );
                    let d = _mm256_xor_si256(
                        _mm256_loadu_si256(target.add(3)),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices, place[3]),
                            0,
                        ),
                    );
                    _mm256_storeu_si256(target, a);
                    _mm256_storeu_si256(target.add(1), b);
                    _mm256_storeu_si256(target.add(2), c);
                    _mm256_storeu_si256(target.add(3), d);
                    row += 4;
                }
                // The last fewer than four rows: build all their matrices together the same way,
                // with a zero factor for the lanes that are not used, and apply only those rows.
                let remaining = count - row;
                if remaining > 0 {
                    let mut bytes = [0u8; 4];
                    bytes[0] = *factors.add(row);
                    if remaining > 1 {
                        bytes[1] = *factors.add(row + 1);
                    }
                    if remaining > 2 {
                        bytes[2] = *factors.add(row + 2);
                    }
                    let matrices = four_matrices(bytes);
                    let target = rows.add(row * 32).cast::<__m256i>();
                    let first = _mm256_xor_si256(
                        _mm256_loadu_si256(target),
                        _mm256_gf2p8affine_epi64_epi8(
                            normalized,
                            _mm256_permutevar8x32_epi32(matrices, place[0]),
                            0,
                        ),
                    );
                    _mm256_storeu_si256(target, first);
                    if remaining > 1 {
                        let second = _mm256_xor_si256(
                            _mm256_loadu_si256(target.add(1)),
                            _mm256_gf2p8affine_epi64_epi8(
                                normalized,
                                _mm256_permutevar8x32_epi32(matrices, place[1]),
                                0,
                            ),
                        );
                        _mm256_storeu_si256(target.add(1), second);
                    }
                    if remaining > 2 {
                        let third = _mm256_xor_si256(
                            _mm256_loadu_si256(target.add(2)),
                            _mm256_gf2p8affine_epi64_epi8(
                                normalized,
                                _mm256_permutevar8x32_epi32(matrices, place[2]),
                                0,
                            ),
                        );
                        _mm256_storeu_si256(target.add(2), third);
                    }
                }

                // The right-hand side below the pivot, one element per byte: a product of two
                // nibbles, which one `gf2p8mul` and one reduction cover. Complete blocks of 32
                // elements need no masking; the last, shorter block ends at the last row, with
                // the lanes before the pivot row keeping their value. The factors were written by
                // the gather with their high nibble clear, and only the lanes of the last block
                // from the pivot row down are read back into the answer.
                let mut start = col + 1;
                while start + 32 <= count {
                    let product = _mm256_gf2p8affine_epi64_epi8(
                        _mm256_gf2p8mul_epi8(_mm256_loadu_si256(factors.add(start).cast()), scaled),
                        reduce_low,
                        0,
                    );
                    let target = b.add(start).cast::<__m256i>();
                    _mm256_storeu_si256(
                        target,
                        _mm256_xor_si256(_mm256_loadu_si256(target), product),
                    );
                    start += 32;
                }
                if start < count {
                    let load = count - 32;
                    let at = _mm256_add_epi8(indices, _mm256_set1_epi8(load as i8));
                    let inside = _mm256_cmpgt_epi8(at, _mm256_set1_epi8(start as i8 - 1));
                    let product = _mm256_gf2p8affine_epi64_epi8(
                        _mm256_gf2p8mul_epi8(_mm256_loadu_si256(factors.add(load).cast()), scaled),
                        reduce_low,
                        0,
                    );
                    let target = _mm256_loadu_si256(b.add(load).cast());
                    _mm256_storeu_si256(
                        b.add(load).cast(),
                        _mm256_blendv_epi8(target, _mm256_xor_si256(target, product), inside),
                    );
                }
            }
            nonsingular
        }
    }

    /// `0x0f` in byte `c` and zero in the others: the place of one unknown in the registers of
    /// [`back_substitute`], which hold one unknown per byte.
    const SOLO: [[u8; 32]; 32] = {
        let mut table = [[0u8; 32]; 32];
        let mut c = 0;
        while c < 32 {
            table[c][c] = 0x0f;
            c += 1;
        }
        table
    };

    /// The matrix that the affine instruction applies in lane `out` of [`PRODUCTS`] to a byte
    /// holding a constant `c` in its low nibble: the output bit `in` of the lane is bit `out` of
    /// `c * 2^in`, the product of the constant by the basis element `2^in`. Bit `in` is a sum over
    /// the bits `i` of `c` of bit `out` of `2^(i + in)`, which is linear in `c`.
    const fn products_matrix(out: usize) -> u64 {
        let mut matrix = 0u64;
        let mut input = 0;
        while input < 4 {
            let mut bit = 0;
            while bit < 4 {
                if mul(1 << input, 1 << bit) >> out & 1 == 1 {
                    matrix |= 1u64 << (8 * (7 - input) + bit);
                }
                bit += 1;
            }
            input += 1;
        }
        matrix
    }

    /// The four matrices of [`products_matrix`], one per lane: an affine by this, on a byte with a
    /// constant in every lane, leaves in the first byte of lane `out` the nibble whose bit `in` is
    /// bit `out` of `c * 2^in`.
    const PRODUCTS: [u64; 4] = [
        products_matrix(0),
        products_matrix(1),
        products_matrix(2),
        products_matrix(3),
    ];

    /// The matrix of multiplication by `scalar` in every 64-bit lane, built from the scalar by the
    /// vector units: the matrix of [`super::matrix`], which the affine instruction takes.
    ///
    /// The affine by [`PRODUCTS`] gives the four products of the scalar by the basis elements, one
    /// output bit per lane, so that the first byte of lane `out` holds the nibble of output bit
    /// `out` over the four products. The two permutes, the unpack and the shuffle bring the four
    /// nibbles into every lane, in the order of the matrix's bytes, and the two shifts put them four
    /// bits up as well, for the high nibble.
    #[target_feature(enable = "avx2,gfni,ssse3")]
    #[inline]
    pub(super) unsafe fn constant_matrix(scalar: u8) -> __m256i {
        let products = _mm256_gf2p8affine_epi64_epi8(
            _mm256_set1_epi8(scalar as i8),
            _mm256_setr_epi64x(
                PRODUCTS[0] as i64,
                PRODUCTS[1] as i64,
                PRODUCTS[2] as i64,
                PRODUCTS[3] as i64,
            ),
            0,
        );
        let even = _mm256_permutevar8x32_epi32(products, _mm256_setr_epi32(0, 2, 0, 2, 0, 2, 0, 2));
        let odd = _mm256_permutevar8x32_epi32(products, _mm256_setr_epi32(4, 6, 4, 6, 4, 6, 4, 6));
        let gathered = _mm256_unpacklo_epi32(even, odd);
        // After the permutes and the unpack the nibble of output bit `out` is in byte
        // `0, 8, 4, 12` of every 128-bit half; the shuffle puts the four into the bytes `0..4`
        // of each 64-bit lane, `r3, r2, r1, r0` from byte 0. The shift by four bits makes the
        // rows of the high nibble, in the bytes `3 - out`, and the shift by 32 bits the rows of
        // the low nibble, in the bytes `7 - out`; nothing else is set.
        let rows = _mm256_shuffle_epi8(
            gathered,
            _mm256_setr_epi8(
                12, 4, 8, 0, -1, -1, -1, -1, 12, 4, 8, 0, -1, -1, -1, -1, 12, 4, 8, 0, -1, -1, -1,
                -1, 12, 4, 8, 0, -1, -1, -1, -1,
            ),
        );
        _mm256_or_si256(_mm256_slli_epi64::<4>(rows), _mm256_slli_epi64::<32>(rows))
    }

    /// The back substitution of [`super::back_substitute`]: the solution, one element per byte,
    /// of the triangular rows that [`eliminate`] leaves, with their right-hand sides.
    ///
    /// The unknowns are solved from the last row up, as in the scalar kernel, and each one waits
    /// for the one below only through one term. That term is all that stays on the chain from one
    /// unknown to the next: the sum over the unknowns from `row + 2` on depends on nothing that is
    /// still unknown when the row is reached, so the vector units compute it and reduce it while
    /// the unknown `row + 1` is still being found. The term `rows[row][row + 1] * x[row + 1]` is
    /// one affine of the unknown below by the matrix of the entry, which is built from the entry
    /// as soon as the row is reached, and one XOR: two instructions on the chain.
    ///
    /// The unknowns themselves stay in two registers, the even ones in one and the odd ones in the
    /// other, one per byte, which is the form the products take them in; the sum is reduced by one
    /// carry-less product per 64-bit half, whose top byte is the XOR of the eight bytes of the half.
    ///
    /// No call and no panic path inside: see [`scale_xor`].
    #[target_feature(enable = "avx2,gfni,pclmulqdq,ssse3")]
    pub(super) unsafe fn back_substitute(
        rows: *const u8,
        b: *const u8,
        count: usize,
        solution: *mut u8,
    ) {
        // SAFETY: the caller checked that `rows` holds `count` rows of 32 bytes, that `b` and
        // `solution` hold `count` bytes and that `count` is at most 64, which is what the two
        // registers of 32 bytes hold. The matrix of an entry is built by a leaf function, with
        // every operand a constant or a register.
        unsafe {
            if count == 0 {
                return;
            }
            let low_mask = _mm256_set1_epi8(0x0f);
            let reduce_low = _mm256_set1_epi64x(REDUCE_LOW as i64);
            let reduce_high = _mm256_set1_epi64x(REDUCE_HIGH as i64);
            // A carry-less product by this puts the XOR of the eight bytes of a 64-bit half into
            // the top byte of the low half of the product: bit `8 * j + i` of the product is the
            // XOR of bit `i` of the bytes `j` to `7`.
            let every = _mm_set1_epi64x(0x0101_0101_0101_0101);
            // The unknowns, one per byte: the even ones and the odd ones.
            let mut x_low = _mm256_setzero_si256();
            let mut x_high = _mm256_setzero_si256();
            let solo = SOLO.as_ptr().cast::<__m256i>();
            // The last unknown has nothing below it; it is in every byte of the register of the
            // chain.
            let last = count - 1;
            let mut below = _mm256_set1_epi8(*b.add(last) as i8);
            for row in (0..last).rev() {
                // The terms of the row in the unknowns from `row + 2` on, which are all known at
                // this point; the unknown `row + 1` is not in the registers yet.
                let value = _mm256_loadu_si256(rows.add(row * 32).cast::<__m256i>());
                let total = _mm256_or_si256(
                    _mm256_gf2p8affine_epi64_epi8(
                        _mm256_gf2p8mul_epi8(_mm256_and_si256(value, low_mask), x_low),
                        reduce_low,
                        0,
                    ),
                    _mm256_gf2p8affine_epi64_epi8(
                        _mm256_gf2p8mul_epi8(
                            _mm256_and_si256(_mm256_srli_epi64::<4>(value), low_mask),
                            x_high,
                        ),
                        reduce_high,
                        0,
                    ),
                );
                // The unknown of the row below goes into the registers after the products above
                // have read them: it is in the first byte of every lane of the chain register, and
                // one broadcast puts it into every byte, where the mask of its place keeps it.
                let at = solo.add((row + 1) >> 1);
                let known = _mm256_and_si256(
                    _mm256_broadcastb_epi8(_mm256_castsi256_si128(below)),
                    _mm256_loadu_si256(at),
                );
                if row & 1 == 1 {
                    x_low = _mm256_xor_si256(x_low, known);
                } else {
                    x_high = _mm256_xor_si256(x_high, known);
                }
                // The sum: the two halves together, then one carry-less product per 64-bit half of
                // that, and the XOR of the two products has the XOR of every byte in the top byte
                // of its low half. The two nibbles of every byte hold two sums, which the shift by
                // four folds into one element; the right-hand side joins it here.
                let halves = _mm_xor_si128(
                    _mm256_castsi256_si128(total),
                    _mm256_extracti128_si256::<1>(total),
                );
                let bytes = _mm_xor_si128(
                    _mm_clmulepi64_si128::<0x00>(halves, every),
                    _mm_clmulepi64_si128::<0x01>(halves, every),
                );
                let sum = _mm_cvtsi128_si64(bytes) as u64 >> 56;
                let partial = ((sum ^ (sum >> 4)) & 0x0f) as u8 ^ *b.add(row);
                // The term that depends on the unknown below, and the unknown of the row: the
                // unknown is in the first byte of every lane of `below`, so the affine reads it
                // from there and writes its product into the first byte.
                let entry =
                    (*rows.add(row * 32 + ((row + 1) >> 1)) >> (4 * ((row + 1) & 1))) & 0x0f;
                let product = _mm256_gf2p8affine_epi64_epi8(below, constant_matrix(entry), 0);
                below = _mm256_xor_si256(product, _mm256_set1_epi8(partial as i8));
            }
            // The first unknown, into the low register: it is in every byte of the chain register.
            let first = _mm256_and_si256(
                _mm256_broadcastb_epi8(_mm256_castsi256_si128(below)),
                _mm256_loadu_si256(solo),
            );
            x_low = _mm256_xor_si256(x_low, first);
            if count == 64 {
                // The unknowns in the order of the bytes: even and odd interleaved.
                let low = _mm256_unpacklo_epi8(x_low, x_high);
                let high = _mm256_unpackhi_epi8(x_low, x_high);
                let target = solution.cast::<__m256i>();
                _mm256_storeu_si256(target, _mm256_permute2x128_si256::<0x20>(low, high));
                _mm256_storeu_si256(target.add(1), _mm256_permute2x128_si256::<0x31>(low, high));
            } else {
                let mut even = [0u8; 32];
                let mut odd = [0u8; 32];
                _mm256_storeu_si256(even.as_mut_ptr().cast(), x_low);
                _mm256_storeu_si256(odd.as_mut_ptr().cast(), x_high);
                for r in 0..count {
                    *solution.add(r) = if r & 1 == 0 {
                        even[r >> 1]
                    } else {
                        odd[r >> 1]
                    };
                }
                even.zeroize();
                odd.zeroize();
            }
        }
    }

    /// The run of [`madd_run_public`]: eight terms per iteration, each with its multiplier read from
    /// [`MATRICES`] by its value.
    ///
    /// No call and no panic path inside: see [`scale_xor`].
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn madd_run_public(accu: &mut [u8], values: &[u8], vectors: &[u8]) {
        // SAFETY: the caller checked AVX2 and GFNI, and that `vectors` holds exactly one vector of
        // `accu.len()` bytes per value.
        unsafe {
            let len = accu.len();
            let target = accu.as_mut_ptr();
            let mut source = vectors.as_ptr();
            if len != 32 {
                for &value in values {
                    scale_xor::<true>(target, source, len, value);
                    source = source.add(len);
                }
                return;
            }
            let table = MATRICES.as_ptr();
            let mut sums = [_mm256_setzero_si256(); 8];
            for (octet, chunk) in values
                .as_chunks::<8>()
                .0
                .iter()
                .zip(vectors.as_chunks::<256>().0)
            {
                // One 64-bit load for all eight multipliers, then shifts, instead of eight
                // separate byte loads competing for the load ports with the coefficient vectors.
                let word = u64::from_le_bytes(*octet);
                let blocks = chunk.as_ptr().cast::<__m256i>();
                for (lane, sum) in sums.iter_mut().enumerate() {
                    let value = ((word >> (lane * 8)) & 0xff) as usize;
                    // SAFETY: `chunk` is 256 bytes, so each of the eight 32-byte loads is inside
                    // it.
                    let vector = _mm256_loadu_si256(blocks.add(lane));
                    let matrix = broadcast(table.add(value));
                    *sum = _mm256_xor_si256(*sum, _mm256_gf2p8affine_epi64_epi8(vector, matrix, 0));
                }
            }
            let (_, rest) = vectors.split_at(values.len() / 8 * 8 * 32);
            for (chunk, &value) in rest
                .as_chunks::<32>()
                .0
                .iter()
                .zip(values.as_chunks::<8>().1)
            {
                let vector = _mm256_loadu_si256(chunk.as_ptr().cast::<__m256i>());
                let matrix = broadcast(table.add(value as usize));
                sums[0] =
                    _mm256_xor_si256(sums[0], _mm256_gf2p8affine_epi64_epi8(vector, matrix, 0));
            }
            let sum = _mm256_xor_si256(
                _mm256_xor_si256(
                    _mm256_xor_si256(sums[0], sums[1]),
                    _mm256_xor_si256(sums[2], sums[3]),
                ),
                _mm256_xor_si256(
                    _mm256_xor_si256(sums[4], sums[5]),
                    _mm256_xor_si256(sums[6], sums[7]),
                ),
            );
            let target = target.cast::<__m256i>();
            _mm256_storeu_si256(target, _mm256_xor_si256(_mm256_loadu_si256(target), sum));
        }
    }

    /// The run of [`xor_masked`]s of [`super::fold_masked_rows`], accumulated in registers.
    ///
    /// Each 32-byte column of the accumulator is read once, folded with every masked row, and
    /// written once, instead of being written after every row.
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn fold_masked_rows<const ROW: usize>(
        accu: &mut [u8],
        sources: &[[u8; ROW]],
        masks: &[u8],
    ) {
        // SAFETY: as for `madd`; the caller checked the lengths, so every block is inside a row.
        unsafe {
            let target = accu.as_mut_ptr();
            let mut at = 0;
            while at + 32 <= ROW {
                let mut sum = _mm256_loadu_si256(target.add(at).cast::<__m256i>());
                for (source, &mask) in sources.iter().zip(masks.iter()) {
                    let value = _mm256_loadu_si256(source.as_ptr().add(at).cast::<__m256i>());
                    sum = _mm256_xor_si256(
                        sum,
                        _mm256_and_si256(value, _mm256_set1_epi8(mask as i8)),
                    );
                }
                _mm256_storeu_si256(target.add(at).cast::<__m256i>(), sum);
                at += 32;
            }
            while at < ROW {
                for (source, &mask) in sources.iter().zip(masks.iter()) {
                    *target.add(at) ^= *source.as_ptr().add(at) & mask;
                }
                at += 1;
            }
        }
    }

    /// The elementwise product of [`super::elementwise`]: `accu ^= a ⊙ b` over `len` bytes.
    ///
    /// The two nibbles of each byte are multiplied on their own, as in [`product`], except that
    /// both operands vary per byte. The product of the two low nibbles of a byte is one
    /// `gf2p8mul` followed by the reduction in place; the product of the two high nibbles is the
    /// same two instructions on the nibbles shifted down, with the reduction four bits up. The
    /// whole-byte product is not used: a byte holds two independent elements, and multiplying
    /// the bytes would carry the low nibble of one into the high nibble of the other. Twelve
    /// instructions per 32 bytes, none of which depends on the data it processes.
    ///
    /// No call and no panic path inside: see [`scale_xor`].
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn elementwise(accu: *mut u8, a: *const u8, b: *const u8, len: usize) {
        // SAFETY: the caller checked AVX2 and GFNI and that the three buffers hold `len` bytes.
        unsafe {
            let low_mask = _mm256_set1_epi8(0x0f);
            let reduce_low = _mm256_set1_epi64x(REDUCE_LOW as i64);
            let reduce_high = _mm256_set1_epi64x(REDUCE_HIGH as i64);
            let mut i = 0;
            while i + 32 <= len {
                let x = _mm256_loadu_si256(a.add(i).cast::<__m256i>());
                let y = _mm256_loadu_si256(b.add(i).cast::<__m256i>());
                let low = _mm256_gf2p8mul_epi8(
                    _mm256_and_si256(x, low_mask),
                    _mm256_and_si256(y, low_mask),
                );
                let low = _mm256_gf2p8affine_epi64_epi8(low, reduce_low, 0);
                let x_high = _mm256_and_si256(_mm256_srli_epi64::<4>(x), low_mask);
                let y_high = _mm256_and_si256(_mm256_srli_epi64::<4>(y), low_mask);
                let high = _mm256_gf2p8mul_epi8(x_high, y_high);
                let high = _mm256_gf2p8affine_epi64_epi8(high, reduce_high, 0);
                let product = _mm256_or_si256(low, high);
                let sum = _mm256_loadu_si256(accu.add(i).cast::<__m256i>());
                _mm256_storeu_si256(
                    accu.add(i).cast::<__m256i>(),
                    _mm256_xor_si256(sum, product),
                );
                i += 32;
            }
            while i < len {
                let x = *a.add(i);
                let y = *b.add(i);
                *accu.add(i) ^= mul(x, y) | (mul(x >> 4, y >> 4) << 4);
                i += 1;
            }
        }
    }

    /// [`super::masked_xor_sum`] over `len` bytes, and [`super::xor_sum`] when `masks` is null.
    ///
    /// Thirty-two bytes per round; the running sum is folded to one byte at the end by a tree of
    /// shifts. No call and no panic path inside: see [`scale_xor`].
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn masked_xor_sum(values: *const u8, masks: *const u8, len: usize) -> u8 {
        // SAFETY: the caller checked AVX2 and that the buffers hold `len` bytes.
        unsafe {
            let mut sum = _mm256_setzero_si256();
            let mut i = 0;
            while i + 32 <= len {
                let value = _mm256_loadu_si256(values.add(i).cast::<__m256i>());
                let value = if masks.is_null() {
                    value
                } else {
                    _mm256_and_si256(value, _mm256_loadu_si256(masks.add(i).cast()))
                };
                sum = _mm256_xor_si256(sum, value);
                i += 32;
            }
            let mut total = horizontal_xor(sum);
            while i < len {
                total ^= *values.add(i) & if masks.is_null() { 0xff } else { *masks.add(i) };
                i += 1;
            }
            total
        }
    }

    /// [`super::xor_sum`] over `len` bytes: [`masked_xor_sum`] without masks.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn xor_sum(bytes: *const u8, len: usize) -> u8 {
        // SAFETY: as for `masked_xor_sum`, which is called with the lengths it checks.
        unsafe { masked_xor_sum(bytes, std::ptr::null(), len) }
    }

    /// The XOR of the 32 bytes of `value`, in the low byte of the result.
    ///
    /// Lanes first, then halves within the lane. Every shift is a pure register operation.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn horizontal_xor(value: __m256i) -> u8 {
        let swapped = _mm256_permute2x128_si256::<0x01>(value, value);
        let mut total = _mm_xor_si128(
            _mm256_castsi256_si128(value),
            _mm256_castsi256_si128(swapped),
        );
        total = _mm_xor_si128(total, _mm_srli_si128::<8>(total));
        total = _mm_xor_si128(total, _mm_srli_si128::<4>(total));
        total = _mm_xor_si128(total, _mm_srli_si128::<2>(total));
        total = _mm_xor_si128(total, _mm_srli_si128::<1>(total));
        _mm_cvtsi128_si32(total) as u8
    }

    /// The transpose of [`super::transpose`], for 64 columns of 32 bytes.
    ///
    /// The columns are first split into their low and high nibbles, one byte per element, which
    /// turns the nibble transpose into two byte transposes of `N` columns by `N / 2` rows. Those
    /// run eight by eight: a block of eight columns and eight byte-rows is transposed by three
    /// levels of interleaving, and the blocks are written out so that a byte-row of the result is
    /// contiguous. Each byte-row `i` then holds the low nibbles of every column at row `2 * i`, and
    /// packing its even bytes with its odd bytes shifted up gives row `2 * i` of the system; the
    /// high nibbles give row `2 * i + 1` the same way.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn transpose(columns: &[u8], rows: &mut [[u8; 32]]) {
        // SAFETY: the caller checked AVX2 and the sizes; every read and write below is inside
        // `columns`, `rows` or the two stack buffers.
        unsafe {
            let nibble = _mm256_set1_epi8(0x0f);
            let even = _mm256_set_epi8(
                -1, -1, -1, -1, -1, -1, -1, -1, 14, 12, 10, 8, 6, 4, 2, 0, -1, -1, -1, -1, -1, -1,
                -1, -1, 14, 12, 10, 8, 6, 4, 2, 0,
            );
            let odd = _mm256_set_epi8(
                -1, -1, -1, -1, -1, -1, -1, -1, 15, 13, 11, 9, 7, 5, 3, 1, -1, -1, -1, -1, -1, -1,
                -1, -1, 15, 13, 11, 9, 7, 5, 3, 1,
            );

            // The nibbles split: `low[c][i]` and `high[c][i]` are the two nibbles of byte `i` of
            // column `c`, each as a byte of its own.
            let mut low = [[0u8; 32]; 64];
            let mut high = [[0u8; 32]; 64];
            for c in 0..64 {
                let column = _mm256_loadu_si256(columns.as_ptr().add(32 * c).cast::<__m256i>());
                _mm256_storeu_si256(low[c].as_mut_ptr().cast(), _mm256_and_si256(column, nibble));
                _mm256_storeu_si256(
                    high[c].as_mut_ptr().cast(),
                    _mm256_and_si256(_mm256_srli_epi64::<4>(column), nibble),
                );
            }

            // The byte transposes: `low_rows[i][c]` is `low[c][i]`, and likewise for the high
            // nibbles. Eight columns by sixteen byte-rows at a time: one 8x16 transpose, whose
            // pieces each hold two of the sixteen byte-rows, the first eight columns in their low
            // eight bytes and the second eight in their high ones.
            let mut low_rows = [[0u8; 64]; 32];
            let mut high_rows = [[0u8; 64]; 32];
            let transpose_blocks = |from: &[[u8; 32]; 64], to: &mut [[u8; 64]; 32]| {
                for i_group in 0..2 {
                    for c_group in 0..8 {
                        let mut block = [_mm_setzero_si128(); 8];
                        for (c, row) in block.iter_mut().enumerate() {
                            let at = (c_group * 8 + c) * 32 + i_group * 16;
                            *row = _mm_loadu_si128(from.as_flattened().as_ptr().add(at).cast());
                        }
                        let pieces = transpose8(block);
                        for (half, piece) in pieces.as_chunks::<4>().0.iter().enumerate() {
                            for (pair, piece) in piece.iter().enumerate() {
                                let at = (i_group * 16 + half * 8 + 2 * pair) * 64 + c_group * 8;
                                let to = to.as_flattened_mut().as_mut_ptr().add(at);
                                _mm_storel_epi64(to.cast(), *piece);
                                _mm_storel_epi64(
                                    to.add(64).cast(),
                                    _mm_unpackhi_epi64(*piece, *piece),
                                );
                            }
                        }
                    }
                }
            };
            transpose_blocks(&low, &mut low_rows);
            transpose_blocks(&high, &mut high_rows);

            // The packing: a byte-row of the split gives two rows of the system.
            for i in 0..32 {
                let at = i * 64;
                let low = _mm256_loadu_si256(low_rows.as_flattened().as_ptr().add(at).cast());
                let low_rest =
                    _mm256_loadu_si256(low_rows.as_flattened().as_ptr().add(at + 32).cast());
                let high = _mm256_loadu_si256(high_rows.as_flattened().as_ptr().add(at).cast());
                let high_rest =
                    _mm256_loadu_si256(high_rows.as_flattened().as_ptr().add(at + 32).cast());
                _mm256_storeu_si256(
                    rows[2 * i].as_mut_ptr().cast(),
                    pack(low, low_rest, even, odd),
                );
                _mm256_storeu_si256(
                    rows[2 * i + 1].as_mut_ptr().cast(),
                    pack(high, high_rest, even, odd),
                );
            }
        }
    }

    /// Packs the 64 bytes `first` and `rest` into 32: byte `k` of the result is byte `2 * k` of
    /// the input, or byte `2 * k + 1` of it shifted into the high nibble.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn pack(first: __m256i, rest: __m256i, even: __m256i, odd: __m256i) -> __m256i {
        let first = _mm256_or_si256(
            _mm256_shuffle_epi8(first, even),
            _mm256_slli_epi64::<4>(_mm256_shuffle_epi8(first, odd)),
        );
        let rest = _mm256_or_si256(
            _mm256_shuffle_epi8(rest, even),
            _mm256_slli_epi64::<4>(_mm256_shuffle_epi8(rest, odd)),
        );
        // The valid bytes are the low eight of every lane; the two interleavings bring the four
        // pieces of eight bytes into the order of the row.
        let low = _mm256_permute2x128_si256::<0x20>(first, rest);
        let high = _mm256_permute2x128_si256::<0x31>(first, rest);
        _mm256_unpacklo_epi64(low, high)
    }

    /// Transposes eight rows of sixteen bytes, two 8x8 blocks side by side: piece `j` holds row
    /// `j` of the first block in its low eight bytes and row `j` of the second block in its high
    /// ones, a row being eight bytes, one from each input row.
    #[inline]
    #[target_feature(enable = "sse2")]
    unsafe fn transpose8(r: [__m128i; 8]) -> [__m128i; 8] {
        let t0 = _mm_unpacklo_epi8(r[0], r[1]);
        let t1 = _mm_unpackhi_epi8(r[0], r[1]);
        let t2 = _mm_unpacklo_epi8(r[2], r[3]);
        let t3 = _mm_unpackhi_epi8(r[2], r[3]);
        let t4 = _mm_unpacklo_epi8(r[4], r[5]);
        let t5 = _mm_unpackhi_epi8(r[4], r[5]);
        let t6 = _mm_unpacklo_epi8(r[6], r[7]);
        let t7 = _mm_unpackhi_epi8(r[6], r[7]);
        let u0 = _mm_unpacklo_epi16(t0, t2);
        let u1 = _mm_unpackhi_epi16(t0, t2);
        let u2 = _mm_unpacklo_epi16(t1, t3);
        let u3 = _mm_unpackhi_epi16(t1, t3);
        let u4 = _mm_unpacklo_epi16(t4, t6);
        let u5 = _mm_unpackhi_epi16(t4, t6);
        let u6 = _mm_unpacklo_epi16(t5, t7);
        let u7 = _mm_unpackhi_epi16(t5, t7);
        [
            _mm_unpacklo_epi32(u0, u4),
            _mm_unpackhi_epi32(u0, u4),
            _mm_unpacklo_epi32(u1, u5),
            _mm_unpackhi_epi32(u1, u5),
            _mm_unpacklo_epi32(u2, u6),
            _mm_unpackhi_epi32(u2, u6),
            _mm_unpacklo_epi32(u3, u7),
            _mm_unpackhi_epi32(u3, u7),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiplication_matches_the_polynomial_modulus() {
        // x * x = x^2, x^3 * x = x^4 = x + 1, (x+1)^2 = x^2 + 1.
        assert_eq!(mul(2, 2), 4);
        assert_eq!(mul(8, 2), 3);
        assert_eq!(mul(3, 3), 5);
        // 1 is the identity and 0 annihilates.
        for a in 0..16u8 {
            assert_eq!(mul(a, 1), a);
            assert_eq!(mul(1, a), a);
            assert_eq!(mul(a, 0), 0);
        }
    }

    #[test]
    fn multiplication_is_commutative_and_distributive() {
        for a in 0..16u8 {
            for b in 0..16u8 {
                assert_eq!(mul(a, b), mul(b, a));
                for c in 0..16u8 {
                    assert_eq!(mul(a, b ^ c), mul(a, b) ^ mul(a, c));
                }
            }
        }
    }

    #[test]
    fn squaring_agrees_with_multiplication() {
        for a in 0..16u8 {
            assert_eq!(squ(a), mul(a, a));
        }
    }

    #[test]
    fn every_nonzero_element_has_an_inverse() {
        assert_eq!(inv(0), 0);
        for a in 1..16u8 {
            assert_eq!(mul(a, inv(a)), 1, "inverse of {a}");
        }
    }

    #[test]
    fn the_table_agrees_with_nibble_multiplication() {
        for scalar in 0..16u8 {
            for (byte, entry) in MUL_TABLE[scalar as usize].iter().enumerate() {
                let low = mul((byte & 0x0f) as u8, scalar);
                let high = mul((byte >> 4) as u8, scalar);
                assert_eq!(*entry, low | (high << 4));
            }
        }
    }

    #[test]
    fn zero_is_reported_as_zero_and_everything_else_as_one() {
        assert_eq!(is_nonzero(0), 0);
        for a in 1..16u8 {
            assert_eq!(is_nonzero(a), 1, "{a}");
        }
        // The high nibble is ignored: the value is an element, not a byte.
        for a in 1..16u8 {
            assert_eq!(is_nonzero(a | 0xf0), 1);
        }
        assert_eq!(is_nonzero(0xf0), 0);
    }

    #[test]
    fn element_access_round_trips() {
        let mut vector = [0u8; 4];
        for i in 0..8 {
            set(&mut vector, i, (i as u8) + 1);
        }
        for i in 0..8 {
            assert_eq!(get(&vector, i), (i as u8) + 1);
        }
    }

    #[test]
    fn vector_operations_agree_with_element_operations() {
        let a = [0x12u8, 0xef, 0x03, 0xa5];
        let mut accu = [0u8; 4];
        madd(&mut accu, &a, 7);
        for i in 0..8 {
            assert_eq!(get(&accu, i), mul(get(&a, i), 7));
        }

        let mut scaled = a;
        mul_scalar(&mut scaled, 7);
        assert_eq!(scaled, accu);

        let mut sum = a;
        add(&mut sum, &a);
        assert_eq!(sum, [0u8; 4]);
    }

    #[test]
    fn madd_columns_agrees_with_one_scaled_addition_per_row() {
        // Widths on both sides of the eight-target groups and of the 32-byte vector rows, and row
        // counts around the block of prepared multipliers, with a non-zero accumulator to prove
        // the rows are added to it rather than written over it.
        for len in [1, 32, 64, 96, 256] {
            for count in [1, 2, 63, 64, 65, 96] {
                let mut state = 0x1234_5678_9abc_def0u64 ^ (len as u64) ^ ((count as u64) << 32);
                let mut next = || {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    ((state >> 33) & 0x0f) as u8
                };
                let scalars: Vec<u8> = (0..count).map(|_| next()).collect();
                let rows: Vec<u8> = (0..count * len).map(|_| next()).collect();
                let mut expected: Vec<u8> = (0..len).map(|_| next()).collect();
                let mut actual = expected.clone();
                for (&scalar, row) in scalars.iter().zip(rows.chunks(len)) {
                    madd(&mut expected, row, scalar);
                }
                madd_columns(&mut actual, &scalars, &rows);
                assert_eq!(actual, expected, "length {len} rows {count}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "one row per scalar")]
    fn madd_columns_refuses_a_misplaced_row() {
        madd_columns(&mut [0u8; 32], &[1, 2], &[0u8; 32]);
    }

    #[test]
    #[should_panic(expected = "non-empty")]
    fn madd_columns_refuses_an_empty_accumulator() {
        madd_columns(&mut [], &[1], &[]);
    }

    #[test]
    fn every_scalar_and_every_byte_agree_with_nibble_multiplication() {
        // Exhaustive over the whole table: 16 scalars x 256 bytes, checked against `mul` rather than
        // against the table builder, so a mistake in either one is caught.
        for scalar in 0..16u8 {
            for byte in 0..=255u8 {
                let mut accu = [0u8; 1];
                madd(&mut accu, &[byte], scalar);
                let mut scaled = [byte];
                mul_scalar(&mut scaled, scalar);
                let expected = mul(byte & 0x0f, scalar) | (mul(byte >> 4, scalar) << 4);
                assert_eq!(accu[0], expected, "scalar {scalar} byte {byte}");
                assert_eq!(scaled[0], expected, "scalar {scalar} byte {byte}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "same length")]
    fn madd_refuses_mismatched_lengths() {
        madd(&mut [0u8; 4], &[0u8; 3], 1);
    }

    #[test]
    #[should_panic(expected = "same length")]
    fn xor_masked_refuses_mismatched_lengths() {
        xor_masked(&mut [0u8; 4], &[0u8; 5], 0x0f);
    }

    /// Applies the 8x8 bit matrix to one byte, as the instruction does: bit `8 * i + j` of the
    /// operand is column `j` of the row for output bit `7 - i`.
    #[cfg(target_arch = "x86_64")]
    fn apply(matrix: u64, byte: u8) -> u8 {
        let mut out = 0u8;
        for i in 0..8 {
            let mut bit = 0;
            for column in 0..8 {
                bit ^= ((byte >> column) & 1) & (((matrix >> (8 * i + column)) & 1) as u8);
            }
            out |= bit << (7 - i);
        }
        out
    }

    fn expected(byte: u8, scalar: u8) -> u8 {
        mul(byte & 0x0f, scalar) | (mul(byte >> 4, scalar) << 4)
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_affine_matrix_multiplies_both_nibbles_by_the_scalar() {
        // Exhaustive, and checked against `mul` rather than the table, so the instruction's
        // operand is verified independently of the path that feeds it.
        for scalar in 0..16u8 {
            for byte in 0..=255u8 {
                assert_eq!(apply(vector::matrix(scalar), byte), expected(byte, scalar));
            }
        }
        // And the matrix assembled from the bits of the scalar is the scalar's matrix, for every
        // scalar: that identity is what keeps the path free of a lookup indexed by the secret.
        for scalar in 0..16u8 {
            let mut assembled = 0u64;
            for bit in 0..4 {
                let set = ((scalar >> bit) & 1) as u64;
                assembled ^= vector::UNIT[bit] & set.wrapping_neg();
            }
            assert_eq!(assembled, vector::matrix(scalar), "scalar {scalar}");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn prepared_scalars_hold_the_matrix_of_every_element() {
        // Lengths around a block of four, so the tail of the vector builder is covered too, and
        // values above 15 are reduced to elements like everywhere else.
        for len in [0, 1, 2, 3, 4, 5, 7, 8, 9, 33, 64, 97] {
            let scalars: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let prepared = Scalars::new(1, &scalars);
            for (i, matrix) in prepared.matrices.iter().enumerate() {
                assert_eq!(
                    u64::from_le_bytes(*matrix),
                    vector::matrix(scalars[i] & 15),
                    "length {len}, element {i}"
                );
            }
        }
    }

    #[test]
    #[allow(clippy::needless_range_loop)] // the indices name the row and the column under test
    fn transpose_regroups_columns_into_rows() {
        // A system with a distinct value in every entry, so a misplaced nibble cannot hide.
        let mut columns = vec![0u8; 64 * 32];
        for c in 0..64 {
            for r in 0..64 {
                set(&mut columns[c * 32..][..32], r, ((c + 3 * r) & 15) as u8);
            }
        }
        let mut rows = [[0u8; 32]; 64];
        transpose(&columns, &mut rows);
        for r in 0..64 {
            for c in 0..64 {
                assert_eq!(
                    get(&rows[r], c),
                    ((c + 3 * r) & 15) as u8,
                    "row {r}, column {c}"
                );
            }
        }
    }

    #[test]
    fn elementwise_multiplies_nibble_by_nibble() {
        // Lengths around a block of 32, and bytes above 15 on both sides.
        for len in [0, 1, 2, 3, 31, 32, 33, 64, 97] {
            let a: Vec<u8> = (0..len).map(|i| (i * 29 + 11) as u8).collect();
            let b: Vec<u8> = (0..len).map(|i| (i * 151 + 7) as u8).collect();
            let mut accu = vec![0u8; len];
            elementwise(&mut accu, &a, &b);
            for i in 0..len {
                let expected = mul(a[i], b[i]) | (mul(a[i] >> 4, b[i] >> 4) << 4);
                assert_eq!(accu[i], expected, "length {len}, byte {i}");
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_reduction_matrices_reduce_every_carry_less_product() {
        // Every product of two elements, as the seven bits before reduction ...
        for a in 0..16u8 {
            for b in 0..16u8 {
                let mut carry_less = 0u8;
                for i in 0..4 {
                    for j in 0..4 {
                        if ((a >> i) & 1) & ((b >> j) & 1) == 1 {
                            carry_less ^= 1 << (i + j);
                        }
                    }
                }
                // ... reduced in place, and reduced into the high nibble, by `mul`.
                assert_eq!(
                    apply(vector::REDUCE_LOW, carry_less),
                    mul(a, b),
                    "{a} * {b}"
                );
                assert_eq!(
                    apply(vector::REDUCE_HIGH, carry_less),
                    mul(a, b) << 4,
                    "{a} * {b}, high"
                );
                // The two never overlap, so the product of a packed byte is their OR.
                assert_eq!(
                    apply(vector::REDUCE_LOW, carry_less) & apply(vector::REDUCE_HIGH, carry_less),
                    0
                );
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_vector_path_agrees_with_the_table_at_every_length() {
        if !vector::available() {
            return; // The portable path is covered by the scalar tests.
        }
        // A deterministic pseudo-random stream over all byte values, so every nibble pattern
        // appears in every position of a 32-byte block, an 8-byte block and the byte tail.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        };
        let source: Vec<u8> = (0..160).map(|_| next()).collect();
        let lengths = (0..=100usize).chain([159, 160]);
        for length in lengths {
            let a = &source[..length];
            for scalar in 0..16u8 {
                let mut table_accu: Vec<u8> = (0..length).map(|_| next()).collect();
                let mut vector_accu = table_accu.clone();
                for (target, value) in table_accu.iter_mut().zip(a) {
                    *target ^= expected(*value, scalar);
                }
                madd(&mut vector_accu, a, scalar);
                assert_eq!(
                    vector_accu, table_accu,
                    "madd length {length} scalar {scalar}"
                );

                let mut scaled_table = a.to_vec();
                for value in scaled_table.iter_mut() {
                    *value = expected(*value, scalar);
                }
                let mut scaled_vector = a.to_vec();
                mul_scalar(&mut scaled_vector, scalar);
                assert_eq!(
                    scaled_vector, scaled_table,
                    "mul_scalar length {length} scalar {scalar}"
                );

                for mask in [0u8, 0x0f] {
                    let start: Vec<u8> = (0..length).map(|_| next()).collect();
                    let mut folded_table = start.clone();
                    for (target, value) in folded_table.iter_mut().zip(a) {
                        *target ^= value & mask;
                    }
                    let mut folded_vector = start;
                    xor_masked(&mut folded_vector, a, mask);
                    assert_eq!(
                        folded_vector, folded_table,
                        "xor_masked length {length} mask {mask}"
                    );
                }
            }
        }
    }

    /// A deterministic byte stream, shared by the batched-primitive tests.
    fn stream(seed: u64) -> impl FnMut() -> u8 {
        let mut state = seed;
        move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        }
    }

    // The batched primitives must equal the run of single calls they stand for, at every length
    // and with every scalar, including zero. The oracle is `mul`, so the fallback path is held to
    // the same answer as the vector path.
    #[test]
    fn a_run_of_consecutive_vectors_matches_the_individual_products() {
        let mut next = stream(0x0123_4567_89ab_cdef);
        for length in [1usize, 7, 17, 32, 33, 48, 64, 100] {
            for count in [0usize, 1, 2, 5, 33] {
                let start: Vec<u8> = (0..length).map(|_| next()).collect();
                // Every fifth scalar is zero: the term must still run.
                let scalars: Vec<u8> = (0..count)
                    .map(|i| if i % 5 == 4 { 0 } else { next() & 0x0f })
                    .collect();
                let vectors: Vec<u8> = (0..count * length).map(|_| next()).collect();
                let mut reference = start.clone();
                for (scalar, term) in scalars.iter().zip(vectors.chunks_exact(length)) {
                    for (target, value) in reference.iter_mut().zip(term) {
                        *target ^= expected(*value, *scalar);
                    }
                }
                let mut actual = start;
                madd_run(&mut actual, &scalars, &vectors);
                assert_eq!(actual, reference, "length {length} count {count}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "one vector per scalar")]
    fn madd_run_refuses_a_short_run() {
        madd_run(&mut [0u8; 4], &[1, 1], &[0u8; 7]);
    }

    #[test]
    fn quadratic_form_agrees_with_every_triangle_term() {
        let mut next = stream(0x3141_5926_5358_9793);
        for length in [1usize, 7, 32] {
            for dim in [0usize, 1, 2, 3, 4, 7, 8, 9, 16, 17, 96, 128] {
                // Values above 15 are reduced to their low nibble like everywhere else.
                let values: Vec<u8> = (0..dim).map(|_| next()).collect();
                let entries = dim * (dim + 1) / 2;
                let triangle: Vec<u8> = (0..entries * length).map(|_| next()).collect();
                let start: Vec<u8> = (0..length).map(|_| next()).collect();
                let mut expected = start.clone();
                for i in 0..dim {
                    for j in i..dim {
                        let at = i * (2 * dim - i + 1) / 2 + (j - i);
                        let scalar = mul(values[i], values[j]);
                        for (target, &byte) in
                            expected.iter_mut().zip(&triangle[at * length..][..length])
                        {
                            *target ^= mul(byte & 0x0f, scalar) | (mul(byte >> 4, scalar) << 4);
                        }
                    }
                }
                let mut actual = start;
                quadratic_form(&mut actual, &values, &triangle);
                assert_eq!(actual, expected, "length {length} dim {dim}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "one vector per triangle entry")]
    fn quadratic_form_refuses_a_short_triangle() {
        quadratic_form(&mut [0u8; 32], &[1, 2], &[0u8; 32]);
    }

    #[test]
    #[should_panic(expected = "non-empty")]
    fn quadratic_form_refuses_an_empty_accumulator() {
        quadratic_form(&mut [], &[1], &[]);
    }

    // Public scalar parameters are bytes, but a GF(16) element is only the low nibble. Every
    // entry point must canonicalise a high nibble the same way on every vector kernel and length,
    // including the short `gf2p8mul` path where an unmasked byte would be a GF(2^8) multiplier.
    #[test]
    fn arbitrary_scalar_bytes_reduce_to_their_low_nibble_on_every_path() {
        let mut next = stream(0x0f1e_2d3c_4b5a_6978);
        let all: Vec<u8> = (0..=255u8).collect();
        for length in [1usize, 7, 8, 17, 31, 32, 33, 64, 100, 127, 128, 129, 160] {
            for count in [0usize, 1, 2, 5, 33] {
                let start: Vec<u8> = (0..length).map(|_| next()).collect();
                let scalars: Vec<u8> = (0..count).map(|i| all[(i * 37 + 0xa5) & 0xff]).collect();
                let vectors: Vec<u8> = (0..count * length).map(|_| next()).collect();
                let mut reference = start.clone();
                for (scalar, term) in scalars.iter().zip(vectors.chunks_exact(length)) {
                    for (target, value) in reference.iter_mut().zip(term) {
                        *target ^= nibbles(*value, *scalar);
                    }
                }

                let mut actual = start.clone();
                madd_run(&mut actual, &scalars, &vectors);
                assert_eq!(actual, reference, "madd_run length {length} count {count}");

                let mut actual = start.clone();
                madd_run_public(&mut actual, &scalars, &vectors);
                assert_eq!(
                    actual, reference,
                    "madd_run_public length {length} count {count}"
                );

                let mut actual = start;
                bucketed_madd_run(&mut actual, &scalars, &vectors);
                assert_eq!(actual, reference, "bucketed length {length} count {count}");
            }

            let values: Vec<u8> = (0..length).map(|_| next()).collect();
            for scalar in [0x00u8, 0x10, 0x1f, 0xab, 0xf0, 0xff] {
                let mut accu = values.clone();
                madd(&mut accu, &values, scalar);
                let mut canonical = values.clone();
                madd(&mut canonical, &values, scalar & 0x0f);
                assert_eq!(accu, canonical, "madd length {length} scalar {scalar:#x}");

                let mut scaled = values.clone();
                mul_scalar(&mut scaled, scalar);
                let mut scaled_canonical = values.clone();
                mul_scalar(&mut scaled_canonical, scalar & 0x0f);
                assert_eq!(
                    scaled, scaled_canonical,
                    "mul_scalar length {length} scalar {scalar:#x}"
                );

                let mut out = vec![0x5au8; length];
                scale_values(&mut out, &values, scalar);
                let mut out_canonical = vec![0x5au8; length];
                scale_values(&mut out_canonical, &values, scalar & 0x0f);
                assert_eq!(
                    out, out_canonical,
                    "scale_values length {length} scalar {scalar:#x}"
                );
            }
        }
    }

    #[test]
    fn madd_each_reduces_arbitrary_scalar_bytes() {
        fn check<const ROW: usize>() {
            let mut next = stream(0x1111_2222_3333_4444 ^ ROW as u64);
            let source: Vec<u8> = (0..ROW).map(|_| next()).collect();
            let scalars: Vec<u8> = (0..17).map(|i| (i * 29 + 0x80) as u8).collect();
            let mut targets: Vec<[u8; ROW]> = (0..scalars.len())
                .map(|_| {
                    (0..ROW)
                        .map(|_| next())
                        .collect::<Vec<u8>>()
                        .try_into()
                        .unwrap()
                })
                .collect();
            let expected: Vec<Vec<u8>> = targets
                .iter()
                .zip(&scalars)
                .map(|(row, &scalar)| {
                    row.iter()
                        .zip(&source)
                        .map(|(target, value)| *target ^ nibbles(*value, scalar))
                        .collect()
                })
                .collect();
            madd_each::<ROW>(&mut targets, &source, &scalars);
            let actual: Vec<Vec<u8>> = targets.iter().map(|row| row.to_vec()).collect();
            assert_eq!(actual, expected, "ROW {ROW}");
        }
        check::<48>();
        check::<128>();
        check::<160>();
    }

    #[test]
    fn values_are_scaled_element_by_element() {
        // One element per byte, at lengths around the switch between the two vector kernels.
        for length in [1usize, 7, 31, 32, 63, 64, 65, 96, 160] {
            let a: Vec<u8> = (0..length).map(|i| (i * 7 % 16) as u8).collect();
            let source = a.clone();
            let mut out = vec![0xaau8; length];
            scale_values(&mut out, &a, 11);
            for (i, (value, element)) in out.iter().zip(&a).enumerate() {
                assert_eq!(*value, mul(*element, 11), "length {length} element {i}");
            }
            assert_eq!(a, source, "the source is left as it was");
        }
    }

    /// Both nibbles of `byte` multiplied by `scalar`, by `mul` alone.
    fn nibbles(byte: u8, scalar: u8) -> u8 {
        mul(byte & 0x0f, scalar) | (mul(byte >> 4, scalar) << 4)
    }

    // Widths around the register group of the run: a partial group, exactly one, several and a
    // partial last one. The scalar rows used start at row 2, so the range is an offset one.
    #[test]
    fn a_run_of_sources_into_every_row_matches_the_individual_products() {
        let mut next = stream(0x1357_9bdf_2468_ace0);
        for width in [1usize, 3, 8, 9, 64, 70] {
            for rows in [0usize, 1, 2, 5, 17] {
                let total = rows + 4;
                // Every seventh element is zero: the product must still run.
                let elements: Vec<u8> = (0..total * width)
                    .map(|i| if i % 7 == 6 { 0 } else { next() & 0x0f })
                    .collect();
                let scalars = Scalars::new(width, &elements);
                assert_eq!(scalars.width(), width);
                assert_eq!(scalars.row_count(), total);
                let sources: Vec<[u8; 32]> = (0..rows)
                    .map(|_| {
                        let mut source = [0u8; 32];
                        for byte in source.iter_mut() {
                            *byte = next();
                        }
                        source
                    })
                    .collect();
                let sources: Vec<&[u8; 32]> = sources.iter().collect();
                let start: Vec<u8> = (0..width * 32).map(|_| next()).collect();

                let mut reference = start.clone();
                for (k, source) in sources.iter().enumerate() {
                    for (t, target) in reference.as_chunks_mut::<32>().0.iter_mut().enumerate() {
                        let scalar = elements[(2 + k) * width + t];
                        for (target, value) in target.iter_mut().zip(source.iter()) {
                            *target ^= nibbles(*value, scalar);
                        }
                    }
                }
                let mut actual = start;
                madd_each_run::<32>(&mut actual, &sources, &scalars, 2..2 + rows);
                assert_eq!(actual, reference, "width {width} rows {rows}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "one source per scalar row")]
    fn a_run_refuses_another_number_of_sources_than_rows() {
        let scalars = Scalars::new(1, &[1, 2]);
        let source = [0u8; 32];
        madd_each_run::<32>(&mut [0u8; 32], &[&source], &scalars, 0..2);
    }

    #[test]
    #[should_panic(expected = "scalar width")]
    fn a_run_refuses_scalars_of_another_width() {
        let scalars = Scalars::new(2, &[1, 2]);
        let source = [0u8; 32];
        madd_each_run::<32>(&mut [0u8; 32], &[&source], &scalars, 0..1);
    }

    #[test]
    #[should_panic(expected = "lie outside the scalars")]
    fn a_run_refuses_rows_beyond_the_scalars() {
        let scalars = Scalars::new(1, &[1, 2]);
        let source = [0u8; 32];
        madd_each_run::<32>(&mut [0u8; 32], &[&source], &scalars, 2..3);
    }

    #[test]
    #[should_panic(expected = "whole rows")]
    fn a_run_refuses_a_partial_target_row() {
        let scalars = Scalars::new(1, &[1]);
        let source = [0u8; 32];
        madd_each_run::<32>(&mut [0u8; 33], &[&source], &scalars, 0..1);
    }

    #[test]
    #[should_panic(expected = "whole rows")]
    fn scalars_refuse_a_partial_row() {
        Scalars::new(4, &[1, 2, 3]);
    }

    #[test]
    #[should_panic(expected = "nonzero width")]
    fn scalars_refuse_a_zero_width() {
        Scalars::new(0, &[]);
    }

    // Counts around the eight terms of an iteration of the public run.
    #[test]
    fn the_public_run_matches_the_individual_products() {
        let mut next = stream(0x2468_ace0_1357_9bdf);
        for length in [1usize, 7, 32, 33, 64] {
            for count in [0usize, 1, 7, 8, 9, 40] {
                let start: Vec<u8> = (0..length).map(|_| next()).collect();
                let values: Vec<u8> = (0..count).map(|_| next() & 0x0f).collect();
                let vectors: Vec<u8> = (0..count * length).map(|_| next()).collect();
                let mut reference = start.clone();
                for (scalar, term) in values.iter().zip(vectors.chunks_exact(length)) {
                    for (target, value) in reference.iter_mut().zip(term) {
                        *target ^= nibbles(*value, *scalar);
                    }
                }
                let mut actual = start.clone();
                madd_run_public(&mut actual, &values, &vectors);
                assert_eq!(actual, reference, "length {length} count {count}");
                // The grouping by value is what runs without the vector instructions; it is held to
                // the same answer on every processor.
                let mut plain = start;
                bucketed_madd_run(&mut plain, &values, &vectors);
                assert_eq!(plain, reference, "plain, length {length} count {count}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "one vector per value")]
    fn the_public_run_refuses_a_short_run() {
        madd_run_public(&mut [0u8; 4], &[1, 1], &[0u8; 7]);
    }

    #[test]
    fn one_source_into_every_row_matches_the_individual_products() {
        let mut next = stream(0xfedc_ba98_7654_3210);
        for rows in 0usize..=5 {
            for scalar_round in 0..3 {
                let scalars: Vec<u8> = (0..rows)
                    .map(|_| match scalar_round {
                        0 => 0,
                        1 => 1,
                        _ => next() & 0x0f,
                    })
                    .collect();
                let mut expected_rows: Vec<Vec<u8>> = (0..rows)
                    .map(|_| (0..48).map(|_| next()).collect())
                    .collect();
                let mut actual: Vec<[u8; 48]> = expected_rows
                    .iter()
                    .map(|row| row.clone().try_into().unwrap())
                    .collect();
                let source: Vec<u8> = (0..48).map(|_| next()).collect();
                for (row, &scalar) in expected_rows.iter_mut().zip(&scalars) {
                    for (target, value) in row.iter_mut().zip(&source) {
                        *target ^= expected(*value, scalar);
                    }
                }
                madd_each::<48>(&mut actual, &source, &scalars);
                let actual: Vec<Vec<u8>> = actual.iter().map(|row| row.to_vec()).collect();
                assert_eq!(actual, expected_rows, "rows {rows} round {scalar_round}");
            }
        }
    }

    /// The fold of `rows` masked rows into `start`, by plain byte arithmetic, and the same fold
    /// through [`fold_masked_rows`] with rows of `ROW` bytes.
    fn check_masked_fold<const ROW: usize>(next: &mut impl FnMut() -> u8, rows: usize) {
        let start: Vec<u8> = (0..ROW).map(|_| next()).collect();
        let sources: Vec<Vec<u8>> = (0..rows)
            .map(|_| (0..ROW).map(|_| next()).collect())
            .collect();
        let masks: Vec<u8> = (0..rows)
            .map(|_| [0u8, 0x0f][next() as usize & 1])
            .collect();
        let mut expected_accu = start.clone();
        for (source, &mask) in sources.iter().zip(&masks) {
            for (target, value) in expected_accu.iter_mut().zip(source) {
                *target ^= value & mask;
            }
        }
        let sources: Vec<[u8; ROW]> = sources
            .iter()
            .map(|source| source.as_slice().try_into().unwrap())
            .collect();
        let mut actual = start;
        fold_masked_rows::<ROW>(&mut actual, &sources, &masks);
        assert_eq!(actual, expected_accu, "ROW {ROW} rows {rows}");
    }

    #[test]
    fn a_run_of_masked_rows_matches_the_individual_folds() {
        let mut next = stream(0x5555_5555_5555_5555);
        for rows in 0usize..=5 {
            // A row shorter than a block, exactly one block, and one block plus a tail.
            check_masked_fold::<17>(&mut next, rows);
            check_masked_fold::<32>(&mut next, rows);
            check_masked_fold::<48>(&mut next, rows);
            check_masked_fold::<64>(&mut next, rows);
        }
    }

    #[test]
    #[should_panic(expected = "madd_each source length")]
    fn madd_each_refuses_a_source_of_the_wrong_length() {
        madd_each::<4>(&mut [[0u8; 4]; 1], &[0u8; 3], &[0]);
    }

    #[test]
    #[should_panic(expected = "one scalar per row")]
    fn madd_each_refuses_fewer_scalars_than_rows() {
        madd_each::<4>(&mut [[0u8; 4]; 2], &[0u8; 4], &[0]);
    }

    #[test]
    #[should_panic(expected = "fold_masked_rows accumulator length")]
    fn fold_masked_rows_refuses_a_misplaced_accumulator() {
        fold_masked_rows::<4>(&mut [0u8; 3], &[], &[]);
    }

    #[test]
    #[should_panic(expected = "one mask per row")]
    fn fold_masked_rows_refuses_fewer_masks_than_rows() {
        fold_masked_rows::<4>(&mut [0u8; 4], &[[0u8; 4]], &[]);
    }

    #[test]
    #[should_panic(expected = "same length")]
    fn add_refuses_mismatched_lengths() {
        add(&mut [0u8; 4], &[0u8; 5]);
    }

    #[test]
    fn element_access_covers_every_position_and_every_value() {
        // Both nibble positions, all sixteen values, across an odd and an even vector length.
        for length in [1usize, 2, 3, 8, 48, 80] {
            let mut vector = vec![0u8; length];
            for value in 0..16u8 {
                for i in 0..2 * length {
                    set(&mut vector, i, value);
                    assert_eq!(get(&vector, i), value, "length {length} index {i}");
                }
            }
            // Setting one element must leave its neighbours alone.
            vector.fill(0);
            for i in 0..2 * length {
                set(&mut vector, i, 0x0f);
                for j in 0..2 * length {
                    assert_eq!(get(&vector, j), if i == j { 0x0f } else { 0 });
                }
                set(&mut vector, i, 0);
            }
        }
    }
    /// The matrix the kernel builds from a constant on the vector units, against the one the
    /// compile-time path builds, in every lane.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_constant_matrix_is_the_matrix_in_every_lane() {
        if !vector::available() {
            return;
        }
        for c in 0..16u8 {
            let m = unsafe { vector::constant_matrix(c) };
            let mut bytes = [0u8; 32];
            unsafe { std::arch::x86_64::_mm256_storeu_si256(bytes.as_mut_ptr().cast(), m) };
            let want = vector::matrix(c);
            for lane in 0..4 {
                let got = u64::from_le_bytes(bytes[8 * lane..8 * lane + 8].try_into().unwrap());
                assert_eq!(got, want, "scalar {c}, lane {lane}");
            }
        }
    }

    /// The vector back substitution, called directly so that the dispatch of the public entry
    /// point cannot hide it, against the textbook substitution on triangular systems of every
    /// shape the solver meets.
    #[cfg(target_arch = "x86_64")]
    #[test]
    #[allow(clippy::needless_range_loop)] // the textbook substitution is written by indices
    fn the_vector_back_substitution_agrees_with_the_textbook() {
        if !vector::available() {
            return;
        }
        let mut seed = 0x1234_5678u32;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            (seed & 0x0f) as u8
        };
        for count in [1usize, 2, 3, 7, 9, 31, 32, 33, 63, 64] {
            for _ in 0..50 {
                let mut rows = [[0u8; 32]; 64];
                for r in 0..count {
                    for c in 0..64 {
                        set(
                            &mut rows[r],
                            c,
                            if c < r {
                                0
                            } else if c == r {
                                1
                            } else {
                                next()
                            },
                        );
                    }
                }
                let mut b = [0u8; 64];
                for r in 0..count {
                    b[r] = next();
                }
                let mut sol = [0u8; 64];
                // SAFETY: `rows` holds 64 rows of 32 bytes, `b` and `sol` 64 bytes each, and
                // `count` is at most 64.
                unsafe {
                    vector::back_substitute(
                        rows.as_ptr().cast(),
                        b.as_ptr(),
                        count,
                        sol.as_mut_ptr(),
                    );
                }
                let mut x = [0u8; 64];
                for r in (0..count).rev() {
                    let mut acc = b[r];
                    for j in r + 1..count {
                        acc ^= mul(get(&rows[r], j), x[j]);
                    }
                    x[r] = acc;
                }
                assert_eq!(&sol[..count], &x[..count], "count {count}");
            }
        }
    }
}
