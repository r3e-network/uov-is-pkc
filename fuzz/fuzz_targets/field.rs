/// Multiplication in GF(2)[x]/(x^4 + x + 1) by carry-less shift-and-add, then long division.
pub fn field_mul(a: u8, b: u8) -> u8 {
    let mut acc = 0u16;
    for i in 0..4 {
        if (a >> i) & 1 == 1 {
            acc ^= (b as u16) << i;
        }
    }
    // The product has degree at most 6; fold x^4 = x + 1 down from the top.
    for i in (4..7).rev() {
        if (acc >> i) & 1 == 1 {
            acc ^= 1 << i;
            acc ^= 0b11 << (i - 4);
        }
    }
    (acc & 0x0f) as u8
}

/// Element `i` of a packed vector, read without using `gf16::get`.
pub fn nibble(vector: &[u8], i: usize) -> u8 {
    let byte = vector[i / 2];
    if i % 2 == 0 {
        byte & 0x0f
    } else {
        byte >> 4
    }
}
