//! The packed-vector primitives against an independent field implementation.
//!
//! The oracle here multiplies by shift-and-add and reduces by long division, so it shares no code
//! and no algebraic shortcut with `gf16::mul`. Any disagreement is a real bug in one of the two, and
//! the vector lengths are attacker-chosen, which is what covers the odd-length and empty cases that
//! a handful of fixed-size unit tests do not.

#![no_main]

use libfuzzer_sys::fuzz_target;
use uov_is_pkc::gf16;

mod field;
use field::{field_mul, nibble};

/// `vector` with element `i` replaced, packed without using `gf16::set`.
fn with_nibble(vector: &[u8], i: usize, value: u8) -> Vec<u8> {
    let mut out = vector.to_vec();
    let shift = 4 * (i % 2);
    out[i / 2] = (out[i / 2] & !(0x0f << shift)) | ((value & 0x0f) << shift);
    out
}

fuzz_target!(|data: &[u8]| {
    let scalar = data.first().copied().unwrap_or(0);
    let body = data.get(1..).unwrap_or(&[]);
    // Two operands of the same length, which is the precondition `madd` and `add` check. An odd
    // trailing byte is dropped rather than handed to a primitive that would refuse it.
    let half = body.len() / 2;
    let left = &body[..half];
    let right = &body[half..2 * half];

    // madd: accu ^= scalar * a, starting from a nonzero accumulator so the XOR is observable.
    let mut accu: Vec<u8> = right.to_vec();
    gf16::madd(&mut accu, left, scalar);
    for i in 0..2 * half {
        let expected = nibble(right, i) ^ field_mul(nibble(left, i), scalar & 0x0f);
        assert_eq!(nibble(&accu, i), expected, "madd element {i}");
    }
    assert_eq!(accu.len(), half);

    // mul_scalar must be madd into a zero accumulator.
    let mut scaled = left.to_vec();
    gf16::mul_scalar(&mut scaled, scalar);
    let mut from_zero = vec![0u8; half];
    gf16::madd(&mut from_zero, left, scalar);
    assert_eq!(scaled, from_zero, "mul_scalar and madd disagree");

    // The unpacked interface operates on one element per byte.
    let input = left.iter().map(|b| b & 15).collect::<Vec<_>>();
    let mut output = vec![0xff; half];
    gf16::scale_values(&mut output, &input, scalar);
    for (&x, &y) in input.iter().zip(&output) {
        assert_eq!(y, field_mul(x, scalar & 15));
    }
    let mut products = vec![0; half];
    gf16::elementwise(&mut products, left, right);
    for i in 0..2 * half {
        assert_eq!(
            nibble(&products, i),
            field_mul(nibble(left, i), nibble(right, i))
        );
    }

    // add is XOR, and is its own inverse.
    let mut sum = right.to_vec();
    gf16::add(&mut sum, left);
    for (i, byte) in sum.iter().enumerate() {
        assert_eq!(*byte, right[i] ^ left[i], "add byte {i}");
    }
    gf16::add(&mut sum, left);
    assert_eq!(sum, right, "adding twice must restore the original");

    // Element access: set must round-trip, must ignore the high nibble of the value, and must not
    // disturb its neighbour in the same byte.
    if half > 0 {
        let index = (scalar as usize) % (2 * half);
        let value = body.last().copied().unwrap_or(0);
        let mut vector = left.to_vec();
        gf16::set(&mut vector, index, value);
        assert_eq!(
            gf16::get(&vector, index),
            value & 0x0f,
            "set/get at {index}"
        );
        assert_eq!(vector, with_nibble(left, index, value), "set at {index}");
        gf16::set(&mut vector, index, value & 0x0f);
        assert_eq!(
            vector,
            with_nibble(left, index, value),
            "high nibble leaked in"
        );
    }

    // The scalar primitives on the raw nibble, including out-of-range inputs.
    let a = scalar & 0x0f;
    let b = body.last().copied().unwrap_or(0) & 0x0f;
    assert_eq!(gf16::mul(scalar, b), field_mul(a, b), "mul {a} * {b}");
    assert_eq!(gf16::squ(scalar), field_mul(a, a), "squ {a}");
    assert_eq!(gf16::is_nonzero(scalar), u8::from(a != 0), "is_nonzero {a}");
    if a != 0 {
        assert_eq!(field_mul(a, gf16::inv(a)), 1, "inv {a}");
    }
});
