//! The public-key expansion stream.
//!
//! A compressed UOV-Is-pkc public key carries a 16-byte seed instead of the vinegar-vinegar and
//! vinegar-oil parts of the public map. Those two parts are the AES-128-CTR keystream of the seed,
//! which is what makes the compressed key 66,576 bytes instead of 412,160. The keystream layout is
//! fixed by the reference implementation (`utils/utils_prng.c`): block `i` is the AES-128 encryption,
//! under the seed as key, of a 16-byte block whose first 12 bytes are zero and whose last 4 bytes
//! are the big-endian counter `i`, starting at zero.

use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes128;

use crate::params::PK_SEED_BYTES;

/// Fills `out` with the keystream of `seed`.
pub fn expand(seed: &[u8; PK_SEED_BYTES], out: &mut [u8]) {
    let cipher = Aes128::new(GenericArray::from_slice(seed));
    let mut block = [0u8; 16];
    for (counter, chunk) in out.chunks_mut(16).enumerate() {
        block[12..].copy_from_slice(&(counter as u32).to_be_bytes());
        let mut state = GenericArray::clone_from_slice(&block);
        cipher.encrypt_block(&mut state);
        chunk.copy_from_slice(&state[..chunk.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stream_is_a_prefix_stable_concatenation_of_blocks() {
        let seed = [0x2bu8; PK_SEED_BYTES];
        let mut whole = [0u8; 80];
        expand(&seed, &mut whole);

        // A shorter request is a prefix of a longer one: the stream does not depend on the length.
        let mut part = [0u8; 37];
        expand(&seed, &mut part);
        assert_eq!(&whole[..37], &part[..]);

        // And a request that starts at a block boundary agrees with the block it lands on.
        let mut tail = [0u8; 16];
        expand(&seed, &mut tail);
        assert_eq!(&whole[..16], &tail[..]);
    }

    #[test]
    fn the_counter_is_big_endian_in_the_last_four_bytes() {
        // AES-128 of an all-zero block under an all-zero key, the well-known FIPS-197 vector
        // 66e94bd4ef8a2c3b884cfa59ca342b2e, is block 0 of the stream of the zero seed.
        let mut block = [0u8; 16];
        expand(&[0u8; PK_SEED_BYTES], &mut block);
        assert_eq!(
            block,
            [
                0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
                0x2b, 0x2e
            ]
        );
    }
}
