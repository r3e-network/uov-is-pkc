//! The SHAKE-256 hash every digest in the scheme is taken with.
//!
//! UOV-Is-pkc hashes with SHAKE-256 and truncates: the message digest that verification compares
//! against is 32 bytes (`_PUB_M_BYTE`), and the vinegar sample of one signing attempt is 48 bytes
//! (`_V_BYTE`). The truncation is what the reference implementation does, so it is not a choice here.

use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

/// A SHAKE-256 state with `parts` absorbed, in order.
pub fn absorb(parts: &[&[u8]]) -> Shake256 {
    let mut state = Shake256::default();
    for part in parts {
        state.update(part);
    }
    state
}

/// Squeezes `out` bytes out of `state`, consuming it.
pub fn squeeze(state: Shake256, out: &mut [u8]) {
    state.finalize_xof().read(out);
}

/// `out = SHAKE-256(parts)` truncated to `out.len()` bytes.
pub fn hash_into(parts: &[&[u8]], out: &mut [u8]) {
    squeeze(absorb(parts), out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absorption_order_matters_and_concatenation_is_equivalent() {
        let mut split = [0u8; 32];
        hash_into(&[b"ab", b"c"], &mut split);
        let mut joined = [0u8; 32];
        hash_into(&[b"abc"], &mut joined);
        assert_eq!(split, joined);

        let mut swapped = [0u8; 32];
        hash_into(&[b"c", b"ab"], &mut swapped);
        assert_ne!(split, swapped);
    }

    #[test]
    fn squeezing_is_a_prefix_of_a_longer_squeeze() {
        let mut long = [0u8; 64];
        hash_into(&[b"x"], &mut long);
        let mut short = [0u8; 32];
        hash_into(&[b"x"], &mut short);
        assert_eq!(&long[..32], &short[..]);
    }

    #[test]
    fn standard_fips_202_shake256_vectors() {
        // FIPS 202, SHAKE256 with 256 bits of output for the empty message and for "abc".
        let mut out = [0u8; 32];
        hash_into(&[b""], &mut out);
        assert_eq!(
            hex::encode(out),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
        hash_into(&[b"abc"], &mut out);
        assert_eq!(
            hex::encode(out),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );
    }
}
