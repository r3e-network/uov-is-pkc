//! Exercise the published Release crate and emit bytes for the Coq comparison.
use std::io::{self, Write};
use uov_is_pkc::{gf16, params::*};

fn main() -> io::Result<()> {
    assert_eq!((N, V, O, M, GF_SIZE, BATCH), (160, 96, 64, 64, 16, 32));
    assert_eq!((SK_SEED_BYTES, PK_SEED_BYTES, SALT_BYTES), (32, 16, 16));
    assert_eq!((P1_BYTES, P2_BYTES, P3_BYTES), (148992, 196608, 66560));
    assert_eq!((PUBLIC_KEY_BYTES, SECRET_KEY_BYTES), (66576, 348704));
    assert_eq!((SIGNATURE_BYTES, EXPANDED_PUBLIC_KEY_BYTES), (96, 412160));
    for (dim, size) in [(V, P1_BYTES), (O, P3_BYTES)] {
        let mut offset = 0;
        for row in 0..dim {
            for column in row..dim {
                assert_eq!(tri_index(row, column, dim) * BATCH, offset);
                offset += BATCH;
            }
        }
        assert_eq!(offset, size);
    }

    let bytes = std::array::from_fn::<_, 256, _>(|i| i as u8);
    let nibbles = bytes.map(|x| x & 15);
    let mut witness = Vec::new();
    for scalar in 0..=u8::MAX {
        let low = scalar & 15;
        let unary = |a| [gf16::squ(a), gf16::inv(a), gf16::is_nonzero(a)];
        assert_eq!(unary(scalar), unary(low));
        if scalar < 16 {
            witness.extend(unary(scalar));
        }
        let mut scaled = bytes;
        let mut values = [0xff; 256];
        let mut sums = [0xa5; 256];
        gf16::mul_scalar(&mut scaled, scalar);
        gf16::scale_values(&mut values, &nibbles, scalar);
        gf16::madd(&mut sums, &bytes, scalar);
        for byte in 0..=u8::MAX {
            let product = gf16::mul(scalar, byte);
            assert_eq!(product, gf16::mul(low, byte & 15));
            if scalar < 16 && byte < 16 {
                witness.push(product);
            }
            let packed = product | (gf16::mul(low, byte >> 4) << 4);
            assert_eq!(gf16::packed_mul(byte, scalar), packed);
            assert_eq!(scaled[byte as usize], packed);
            assert_eq!(values[byte as usize], product);
            assert_eq!(sums[byte as usize], 0xa5 ^ packed);

            for i in 0..2 {
                let mut buf = [byte];
                gf16::set(&mut buf, i, scalar);
                assert_eq!(gf16::get(&buf, i), low);
                assert_eq!(gf16::get(&buf, 1 - i), (byte >> (4 * (1 - i))) & 15);
            }
        }
    }
    assert_eq!(witness.len(), 16 * (3 + 16));
    io::stdout().lock().write_all(&witness)
}
