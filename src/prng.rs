//! The public-key expansion stream.
//!
//! A compressed UOV-Is-pkc public key carries a 16-byte seed instead of the vinegar-vinegar and
//! vinegar-oil parts of the public map. Those two parts are the AES-128-CTR keystream of the seed,
//! which is what makes the compressed key 66,576 bytes instead of 412,160. The keystream layout is
//! fixed by the reference implementation (`utils/utils_prng.c`): block `i` is the AES-128 encryption,
//! under the seed as key, of a 16-byte block whose first 12 bytes are zero and whose last 4 bytes
//! are the big-endian counter `i`, starting at zero.
//!
//! The keystream is produced by one of two implementations of the same function. The portable one is
//! the `ctr` crate. On x86-64 processors with VAES, an implementation that encrypts sixteen blocks
//! per group through 256-bit registers takes over; on the processors this crate is developed on it
//! runs the expansion in about half the cycles. Which one runs is decided at run time, and the test
//! suite holds both to the same bytes.

use aes::cipher::{generic_array::GenericArray, KeyIvInit, StreamCipher};
use aes::Aes128;
use ctr::Ctr128BE;

use crate::params::PK_SEED_BYTES;

/// XORs the keystream of `seed` into `out`.
///
/// The stream is a pure function of the seed and the position: block `i` is the AES-128 encryption,
/// under the seed as key, of a 16-byte block whose first 12 bytes are zero and whose last 4 bytes
/// are the big-endian counter `i`. A shorter request is always a prefix of a longer one.
///
/// `out` is XORed rather than overwritten because that is what a stream cipher does, and it lets
/// the keystream be written straight into its destination with no intermediate buffer. Every caller
/// in this crate wants the keystream itself and passes a freshly zeroed allocation; a caller that
/// wants to mask data can pass the data instead.
///
/// # Why the counter mode is the reference's stream
///
/// `Ctr128BE` increments the whole 16-byte block as one big-endian integer starting from zero. The
/// high twelve bytes therefore stay zero until block `2^32`, and the largest stream this crate ever
/// asks for is 21,600 blocks, so block `i` is exactly `0^12 || BE32(i)`. The differential test below
/// checks that against a direct one-block-at-a-time encryption at the full expansion size.
pub fn expand(seed: &[u8; PK_SEED_BYTES], out: &mut [u8]) {
    let mut keystream = Keystream::new(seed);
    keystream.apply(out);
}

/// The expansion keystream of `seed`, positioned at its first byte.
///
/// [`expand`] is this stream applied to a whole buffer at once. A consumer that wants the
/// coefficients in order without holding all of them keeps the stream and calls `apply` or `fill`
/// on successive windows: the counter is position-based, so any split of the stream produces the
/// same bytes as the whole.
#[allow(
    clippy::large_enum_variant,
    reason = "the portable cipher is the large variant; a keystream on the stack is cheaper than a heap allocation per stream"
)]
pub(crate) enum Keystream {
    Portable(Ctr128BE<Aes128>),
    #[cfg(target_arch = "x86_64")]
    Vaes(vaes::Ctr),
}

impl Keystream {
    /// The keystream of `seed`, positioned at its first byte, on the fastest implementation this
    /// processor runs.
    pub(crate) fn new(seed: &[u8; PK_SEED_BYTES]) -> Self {
        #[cfg(target_arch = "x86_64")]
        if vaes::available() {
            return Self::Vaes(vaes::Ctr::new(seed));
        }
        Self::Portable(Ctr128BE::<Aes128>::new(
            seed.into(),
            &GenericArray::default(),
        ))
    }

    /// XORs the next `buf.len()` bytes of the keystream into `buf`.
    pub(crate) fn apply(&mut self, buf: &mut [u8]) {
        match self {
            Self::Portable(stream) => stream.apply_keystream(buf),
            #[cfg(target_arch = "x86_64")]
            Self::Vaes(ctr) => ctr.process::<true>(buf),
        }
    }

    /// Overwrites `buf` with the next `buf.len()` bytes of the keystream.
    pub(crate) fn fill(&mut self, buf: &mut [u8]) {
        match self {
            Self::Portable(stream) => {
                buf.fill(0);
                stream.apply_keystream(buf);
            }
            #[cfg(target_arch = "x86_64")]
            Self::Vaes(ctr) => ctr.process::<false>(buf),
        }
    }
}

/// AES-128-CTR through 256-bit VAES registers, sixteen blocks per group.
///
/// The key is the public seed, so the key schedule needs no consideration of secret-dependent timing.
#[cfg(target_arch = "x86_64")]
mod vaes {
    use std::arch::is_x86_feature_detected;
    use std::arch::x86_64::*;

    /// One group: eight 256-bit registers of two blocks each.
    pub(super) const GROUP: usize = 256;

    /// Whether the VAES path may be used on this processor.
    ///
    /// The standard library caches the CPUID result after the first call.
    pub(super) fn available() -> bool {
        !cfg!(feature = "portable")
            && is_x86_feature_detected!("avx2")
            && is_x86_feature_detected!("vaes")
            && is_x86_feature_detected!("aes")
            && is_x86_feature_detected!("sse4.1")
    }

    /// A positioned keystream.
    ///
    /// The counter is the index of the next block to encrypt. A partial block left over from a
    /// request that was not a multiple of 16 bytes is kept in `carry` and consumed first.
    pub(crate) struct Ctr {
        keys: [__m128i; 11],
        counter: u32,
        carry: [u8; 16],
        carry_len: usize,
    }

    /// The AES-128 key schedule of `key`, as the eleven round keys.
    ///
    /// # Safety
    ///
    /// The caller must have checked that AES-NI is available.
    #[target_feature(enable = "aes,sse2,sse4.1")]
    unsafe fn key_schedule(key: &[u8; 16]) -> [__m128i; 11] {
        // The standard AES-128 expansion: the next key is the previous one XORed into itself,
        // shifted by one word at a time, and XORed with the SubWord/RotWord/RCON of its last word,
        // which `aeskeygenassist` computes and leaves in its highest word. The round constant has
        // to be an immediate operand, so the ten steps are written out.
        macro_rules! next_key {
            ($previous:expr, $rcon:literal) => {{
                let assist = _mm_aeskeygenassist_si128($previous, $rcon);
                let twist = _mm_shuffle_epi32(assist, 0xff);
                let mut key = _mm_xor_si128($previous, _mm_slli_si128($previous, 4));
                key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
                key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
                _mm_xor_si128(key, twist)
            }};
        }
        unsafe {
            let mut keys = [_mm_setzero_si128(); 11];
            keys[0] = _mm_loadu_si128(key.as_ptr().cast::<__m128i>());
            keys[1] = next_key!(keys[0], 0x01);
            keys[2] = next_key!(keys[1], 0x02);
            keys[3] = next_key!(keys[2], 0x04);
            keys[4] = next_key!(keys[3], 0x08);
            keys[5] = next_key!(keys[4], 0x10);
            keys[6] = next_key!(keys[5], 0x20);
            keys[7] = next_key!(keys[6], 0x40);
            keys[8] = next_key!(keys[7], 0x80);
            keys[9] = next_key!(keys[8], 0x1b);
            keys[10] = next_key!(keys[9], 0x36);
            keys
        }
    }

    impl Ctr {
        pub(crate) fn new(seed: &[u8; 16]) -> Self {
            // SAFETY: the caller checked AES-NI through `available`.
            Self {
                keys: unsafe { key_schedule(seed) },
                counter: 0,
                carry: [0; 16],
                carry_len: 0,
            }
        }

        /// The counter block `counter`: twelve zero bytes, then the counter big-endian.
        #[target_feature(enable = "avx2,vaes,aes,sse2,sse4.1")]
        unsafe fn block(counter: u32) -> __m128i {
            _mm_set_epi32(counter.swap_bytes() as i32, 0, 0, 0)
        }

        /// Encrypts block `counter` alone.
        #[target_feature(enable = "avx2,vaes,aes,sse2,sse4.1")]
        unsafe fn encrypt_one(&self, counter: u32) -> __m128i {
            // SAFETY: the caller checked the required features.
            unsafe {
                let keys = &self.keys;
                let mut state = _mm_xor_si128(Self::block(counter), keys[0]);
                for key in &keys[1..10] {
                    state = _mm_aesenc_si128(state, *key);
                }
                _mm_aesenclast_si128(state, keys[10])
            }
        }
        /// Encrypts blocks `counter..counter + 16` into the 256 bytes at `out`, XORing them in
        /// when `XOR` and overwriting otherwise.
        #[target_feature(enable = "avx2,vaes,aes,sse2,sse4.1")]
        unsafe fn encrypt_sixteen<const XOR: bool>(&self, counter: u32, out: *mut u8) {
            // SAFETY: the caller checked the required features, and passes 256 writable bytes.
            unsafe {
                let keys = &self.keys;
                let mut states = [_mm256_setzero_si256(); 8];
                for (lane, state) in states.iter_mut().enumerate() {
                    let low = Self::block(counter + (2 * lane) as u32);
                    let high = Self::block(counter + (2 * lane + 1) as u32);
                    *state = _mm256_xor_si256(
                        _mm256_set_m128i(high, low),
                        _mm256_broadcastsi128_si256(keys[0]),
                    );
                }
                for key in &keys[1..10] {
                    let key = _mm256_broadcastsi128_si256(*key);
                    for state in states.iter_mut() {
                        *state = _mm256_aesenc_epi128(*state, key);
                    }
                }
                let last = _mm256_broadcastsi128_si256(keys[10]);
                for (lane, state) in states.iter_mut().enumerate() {
                    let encrypted = _mm256_aesenclast_epi128(*state, last);
                    let target = out.add(32 * lane).cast::<__m256i>();
                    if XOR {
                        _mm256_storeu_si256(
                            target,
                            _mm256_xor_si256(_mm256_loadu_si256(target), encrypted),
                        );
                    } else {
                        _mm256_storeu_si256(target, encrypted);
                    }
                }
            }
        }
        /// Combines the keystream with `buf` from position `at`, consuming whole blocks.
        ///
        /// With `XOR` the keystream is XORed into `buf`; without it, `buf` is overwritten. In both
        /// cases every store stays inside `buf`: a full 256-byte group is written at once, a run of
        /// fewer blocks is written one 16-byte block at a time, and a partial block goes through
        /// `carry`.
        #[target_feature(enable = "avx2,vaes,aes,sse2,sse4.1")]
        unsafe fn combine<const XOR: bool>(&mut self, buf: &mut [u8], mut at: usize) {
            unsafe {
                let len = buf.len();
                let pointer = buf.as_mut_ptr();
                while at + GROUP <= len {
                    self.encrypt_sixteen::<XOR>(self.counter, pointer.add(at));
                    self.counter += 16;
                    at += GROUP;
                }
                while at + 16 <= len {
                    let keystream = self.encrypt_one(self.counter);
                    let target = pointer.add(at).cast::<__m128i>();
                    if XOR {
                        _mm_storeu_si128(target, _mm_xor_si128(_mm_loadu_si128(target), keystream));
                    } else {
                        _mm_storeu_si128(target, keystream);
                    }
                    self.counter += 1;
                    at += 16;
                }
                if at < len {
                    let keystream = self.encrypt_one(self.counter);
                    self.counter += 1;
                    _mm_storeu_si128(self.carry.as_mut_ptr().cast::<__m128i>(), keystream);
                    self.carry_len = 16;
                    let take = len - at;
                    for (target, key) in buf[at..].iter_mut().zip(&self.carry[..take]) {
                        *target = if XOR { *target ^ key } else { *key };
                    }
                    self.carry.copy_within(take..16, 0);
                    self.carry_len = 16 - take;
                }
            }
        }

        /// Feeds `buf` through the keystream: XORed in when `XOR`, written over it otherwise.
        ///
        /// A partial block left over from an earlier request is consumed first; a partial block
        /// left over from this one is kept for the next request.
        pub(crate) fn process<const XOR: bool>(&mut self, buf: &mut [u8]) {
            // SAFETY: the caller checked the required features through `available`.
            unsafe {
                let mut at = 0;
                if self.carry_len > 0 {
                    let take = self.carry_len.min(buf.len());
                    for (target, key) in buf.iter_mut().zip(&self.carry[..take]) {
                        *target = if XOR { *target ^ key } else { *key };
                    }
                    self.carry.copy_within(take..self.carry_len, 0);
                    self.carry_len -= take;
                    at = take;
                }
                if at < buf.len() {
                    self.combine::<XOR>(buf, at);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockEncrypt, KeyInit};

    /// One AES block.
    type Block = GenericArray<u8, aes::cipher::consts::U16>;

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

    /// The straightforward one-block-at-a-time definition of the stream, used as an oracle.
    fn naive_expand(seed: &[u8; PK_SEED_BYTES], out: &mut [u8]) {
        let cipher = Aes128::new(GenericArray::from_slice(seed));
        for (counter, chunk) in out.chunks_mut(16).enumerate() {
            let mut block = Block::default();
            block[12..].copy_from_slice(&(counter as u32).to_be_bytes());
            cipher.encrypt_block(&mut block);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }

    #[test]
    fn batching_does_not_change_the_stream_at_any_length() {
        // The parallel path and the tail path must agree with the definition everywhere, including
        // the boundaries: a partial block, a partial parallel group, and a whole number of groups.
        let seed = [0x9eu8; PK_SEED_BYTES];
        let mut expected = vec![0u8; 16 * 8 * 3 + 37];
        naive_expand(&seed, &mut expected);

        for length in 0..=expected.len() {
            let mut actual = vec![0u8; length];
            expand(&seed, &mut actual);
            assert_eq!(actual, &expected[..length], "length {length}");
        }
    }

    #[test]
    fn a_stream_consumed_in_windows_is_the_whole_stream() {
        // The public map streams the keystream through a fixed window instead of materialising
        // 345,600 bytes, so the window boundaries must be invisible. Window sizes that are not a
        // multiple of the AES block are included: the stream has to carry a partial block across.
        let seed = [0x77u8; PK_SEED_BYTES];
        let length = 16 * 8 * 20 + 37;
        let mut whole = vec![0u8; length];
        expand(&seed, &mut whole);

        for window in [1, 15, 16, 17, 64, 8_192, 16_384, length, length + 1] {
            let mut keystream = Keystream::new(&seed);
            let mut actual = vec![0u8; length];
            for part in actual.chunks_mut(window) {
                keystream.apply(part);
            }
            assert_eq!(actual, whole, "window {window}");
        }
    }

    #[test]
    fn overwriting_with_the_keystream_is_the_same_as_xoring_it_into_zeros() {
        let seed = [0x0fu8; PK_SEED_BYTES];
        let length = 16 * 16 * 3 + 5;
        let mut whole = vec![0u8; length];
        expand(&seed, &mut whole);
        for window in [1, 15, 16, 17, 255, 256, 257, 8_192, length, length + 1] {
            let mut keystream = Keystream::new(&seed);
            let mut actual = vec![0xa5u8; length];
            for part in actual.chunks_mut(window) {
                keystream.fill(part);
            }
            assert_eq!(actual, whole, "window {window}");
        }
    }

    #[test]
    fn xor_masks_data_and_unmasks_it_again() {
        let seed = [0x4du8; PK_SEED_BYTES];
        let message: Vec<u8> = (0..200u32).map(|i| (i % 251) as u8).collect();
        let mut masked = message.clone();
        expand(&seed, &mut masked);
        assert_ne!(masked, message);
        expand(&seed, &mut masked);
        assert_eq!(masked, message);
    }

    #[test]
    fn the_stream_matches_the_definition_at_the_expansion_size() {
        // The size the public key actually expands to, which is the path every verification takes.
        let seed = [0x31u8; PK_SEED_BYTES];
        let length = crate::params::P1_BYTES + crate::params::P2_BYTES;
        let mut actual = vec![0u8; length];
        let mut expected = vec![0u8; length];
        expand(&seed, &mut actual);
        naive_expand(&seed, &mut expected);
        assert_eq!(actual, expected);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_vaes_implementation_is_the_definition_on_every_implementation_path() {
        if !vaes::available() {
            return; // nothing to compare on a processor without VAES
        }
        // Both combination modes, through a partial-block carry, a partial group, whole groups and a
        // trailing partial block, against the one-block-at-a-time definition rather than against the
        // other implementation, so the two are not checked against each other's mistake.
        for seed in [
            [0x00u8; PK_SEED_BYTES],
            [0x5au8; PK_SEED_BYTES],
            [0xffu8; PK_SEED_BYTES],
        ] {
            let mut expected = vec![0u8; vaes::GROUP * 3 + 37];
            naive_expand(&seed, &mut expected);
            for window in [1, 7, 16, 31, 255, 256, 257, 300, vaes::GROUP * 3 + 37] {
                let mut ctr = vaes::Ctr::new(&seed);
                let mut actual = vec![0u8; expected.len()];
                for part in actual.chunks_mut(window) {
                    ctr.process::<false>(part);
                }
                assert_eq!(actual, expected, "fill window {window}");

                let mut ctr = vaes::Ctr::new(&seed);
                let mut actual = vec![0xffu8; expected.len()];
                for part in actual.chunks_mut(window) {
                    ctr.process::<true>(part);
                }
                for (actual, expected) in actual.iter_mut().zip(&expected) {
                    *actual ^= 0xff;
                    assert_eq!(*actual, *expected, "apply window {window}");
                }
            }
        }
    }
}
