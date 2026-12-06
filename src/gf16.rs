//! Arithmetic in GF(16) = GF(2)\[x\]/(x^4 + x + 1), and the packed-vector primitives built on it.
//!
//! A GF(16) vector of `2k` elements occupies `k` bytes: element `i` lives in byte `i >> 1`, in the
//! low nibble when `i` is even and in the high nibble when `i` is odd. Every layout in this crate
//! follows that convention, which is the one the `pqov` reference implementation uses.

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
/// Vector operations are table lookups over whole bytes rather than nibble-by-nibble branches,
/// which is what keeps verification and key generation fast without any architecture-specific code.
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

/// `accu ^= scalar * a`, element by element. `accu` and `a` must be the same length.
#[inline]
pub fn madd(accu: &mut [u8], a: &[u8], scalar: u8) {
    let table = &MUL_TABLE[(scalar & 0x0f) as usize];
    for (target, source) in accu.iter_mut().zip(a.iter()) {
        *target ^= table[*source as usize];
    }
}

/// `a *= scalar`, element by element.
#[inline]
pub fn mul_scalar(a: &mut [u8], scalar: u8) {
    let table = &MUL_TABLE[(scalar & 0x0f) as usize];
    for byte in a.iter_mut() {
        *byte = table[*byte as usize];
    }
}

/// `accu ^= a`. `accu` and `a` must be the same length.
#[inline]
pub fn add(accu: &mut [u8], a: &[u8]) {
    for (target, source) in accu.iter_mut().zip(a.iter()) {
        *target ^= *source;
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
}
