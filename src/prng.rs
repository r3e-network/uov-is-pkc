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
//! suite holds both to the same bytes. The VAES path can also multiply each 32-byte coefficient
//! vector into a public-map accumulator as it is encrypted, without staging it in memory.

use aes::Aes128;
use aes::cipher::{KeyIvInit, StreamCipher, generic_array::GenericArray};
use ctr::Ctr128BE;

use crate::params::PK_SEED_BYTES;

/// XORs the keystream of `seed` into `out`.
///
/// The stream is a pure function of the seed and the position: block `i` is the AES-128 encryption,
/// under the seed as key, of a 16-byte block whose first 12 bytes are zero and whose last 4 bytes
/// are the big-endian counter `i`. A shorter request is always a prefix of a longer one.
///
/// `out` is XORed rather than overwritten because that is what a stream cipher does, and it lets
/// the keystream be written straight into its destination with no intermediate buffer. Callers
/// that want to mask data can pass the data instead; internal callers filling a fresh allocation
/// use the crate-internal `expand_raw` to skip zeroing it first.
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

/// Overwrites `len` bytes at `out` with the keystream of `seed`.
///
/// This is [`expand`] without the requirement that the destination is initialised, so a caller
/// that fills a fresh allocation can skip zeroing it first.
///
/// # Safety
///
/// `out` must be valid for writes of `len` bytes and must not overlap `seed`.
pub(crate) unsafe fn expand_raw(seed: &[u8; PK_SEED_BYTES], out: *mut u8, len: usize) {
    let mut keystream = Keystream::new(seed);
    // SAFETY: the caller guarantees `out` is writable for `len` bytes.
    unsafe { keystream.fill_raw(out, len) };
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

    /// Adds `values[i] * k_i` into `accu` as the next `8 * values.len()` bytes of the
    /// keystream are produced, where `k_i` is the `i`-th 32-byte block of the stream, and
    /// advances the stream past those bytes.
    ///
    /// Returns `false` without consuming the stream when the fused path cannot be used
    /// (the portable cipher, a pending partial block, or a count that is not a multiple of
    /// eight). `matrices` is the 256-entry table of [`crate::gf16::public_matrices`]; every
    /// value is public and only indexes that table.
    ///
    /// # Safety
    ///
    /// `matrices` must point to the 256-entry table and `accu` must be 32 bytes long.
    #[cfg(target_arch = "x86_64")]
    pub(crate) unsafe fn fold_public(
        &mut self,
        accu: &mut [u8; 32],
        values: &[u8],
        matrices: *const [u8; 8],
    ) -> bool {
        #[cfg(target_arch = "x86_64")]
        if let Self::Vaes(ctr) = self {
            // The fused kernel uses GFNI, which the VAES stream itself does not require. A
            // processor with VAES but without GFNI takes the windowed loop instead.
            if !vaes::fold_available() {
                return false;
            }
            // SAFETY: the caller guarantees `matrices` and `accu`, `ctr` only runs on a
            // processor whose features `Keystream::new` checked, and GFNI was checked above.
            return unsafe { ctr.fold_public(accu, values, matrices) };
        }
        let _ = (accu, values, matrices);
        false
    }

    /// XORs the next `buf.len()` bytes of the keystream into `buf`.
    pub(crate) fn apply(&mut self, buf: &mut [u8]) {
        match self {
            Self::Portable(stream) => stream.apply_keystream(buf),
            #[cfg(target_arch = "x86_64")]
            Self::Vaes(ctr) => ctr.process::<true>(buf),
        }
    }

    /// Overwrites `len` bytes at `out` with the next bytes of the keystream.
    ///
    /// # Safety
    ///
    /// `out` must be valid for writes of `len` bytes. The bytes are overwritten, never read.
    pub(crate) unsafe fn fill_raw(&mut self, out: *mut u8, len: usize) {
        match self {
            Self::Portable(stream) => {
                // The portable cipher works on a slice, so stage through a small stack buffer.
                let mut scratch = [0u8; 4096];
                let mut at = 0;
                while at < len {
                    let take = (len - at).min(scratch.len());
                    let chunk = &mut scratch[..take];
                    chunk.fill(0);
                    stream.apply_keystream(chunk);
                    // SAFETY: `out` is valid for `len` bytes and `take <= len - at`.
                    unsafe { std::ptr::copy_nonoverlapping(chunk.as_ptr(), out.add(at), take) };
                    at += take;
                }
            }
            #[cfg(target_arch = "x86_64")]
            // SAFETY: `out` is valid for `len` bytes and the CPU features were checked by
            // `Keystream::new` through `available`.
            Self::Vaes(ctr) => unsafe { ctr.process_raw::<false>(out, len) },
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

    /// Whether the fused public fold may be used on this processor. It needs GFNI in addition to
    /// the features [`available`] checked; a VAES processor without GFNI uses the window loop.
    pub(super) fn fold_available() -> bool {
        is_x86_feature_detected!("gfni")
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
        /// Combines the keystream with `len` bytes at `out` from position zero of `out`,
        /// consuming whole blocks.
        ///
        /// With `XOR` the keystream is XORed into the bytes; without it, they are overwritten.
        /// Every store stays inside the `len` bytes: a full 256-byte group is written at once, a
        /// run of fewer blocks is written one 16-byte block at a time, and a partial block goes
        /// through `carry`.
        ///
        /// # Safety
        ///
        /// `out` must be valid for reads and writes of `len` bytes when `XOR`, and for writes
        /// when not.
        #[target_feature(enable = "avx2,vaes,aes,sse2,sse4.1")]
        unsafe fn combine_raw<const XOR: bool>(&mut self, out: *mut u8, len: usize) {
            unsafe {
                let mut at = 0;
                while at + GROUP <= len {
                    self.encrypt_sixteen::<XOR>(self.counter, out.add(at));
                    self.counter += 16;
                    at += GROUP;
                }
                while at + 16 <= len {
                    let keystream = self.encrypt_one(self.counter);
                    let target = out.add(at).cast::<__m128i>();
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
                    let take = len - at;
                    for (i, &key) in self.carry.iter().take(take).enumerate() {
                        let target = out.add(at + i);
                        *target = if XOR { *target ^ key } else { key };
                    }
                    self.carry.copy_within(take..16, 0);
                    self.carry_len = 16 - take;
                }
            }
        }

        /// Feeds `len` bytes at `out` through the keystream, XORed in when `XOR` and written over
        /// otherwise.
        ///
        /// A partial block left over from an earlier request is consumed first; a partial block
        /// left over from this one is kept for the next request.
        ///
        /// # Safety
        ///
        /// As for `combine_raw`, and `out` must be valid for `len` bytes.
        #[target_feature(enable = "avx2,vaes,aes,sse2,sse4.1")]
        pub(crate) unsafe fn process_raw<const XOR: bool>(&mut self, out: *mut u8, len: usize) {
            // SAFETY: the caller guarantees `out` is valid for `len` bytes.
            unsafe {
                let mut at = 0;
                if self.carry_len > 0 {
                    let take = self.carry_len.min(len);
                    for (i, &key) in self.carry.iter().take(take).enumerate() {
                        let target = out.add(i);
                        *target = if XOR { *target ^ key } else { key };
                    }
                    self.carry.copy_within(take..self.carry_len, 0);
                    self.carry_len -= take;
                    at = take;
                }
                if at < len {
                    self.combine_raw::<XOR>(out.add(at), len - at);
                }
            }
        }

        /// Adds `values[i] * k_i` into `accu` as the next bytes of the stream are produced,
        /// where `k_i` is the `i`-th 32-byte block, without staging the keystream in memory.
        /// Returns `false` without consuming the stream when the request is not a whole
        /// number of 256-byte groups and there is no partial block waiting.
        ///
        /// # Safety
        ///
        /// `accu` is 32 bytes and `matrices` points to the 256-entry public matrix table.
        #[target_feature(enable = "avx2,vaes,aes,gfni,sse2,sse4.1")]
        pub(crate) unsafe fn fold_public(
            &mut self,
            accu: &mut [u8; 32],
            values: &[u8],
            matrices: *const [u8; 8],
        ) -> bool {
            if self.carry_len != 0 || !values.len().is_multiple_of(8) {
                return false;
            }
            // SAFETY: the caller guarantees the accumulator and the table; `self` was built by
            // `new` on a processor whose features `available` checked.
            unsafe { self.fold_public_vaes(accu, values, matrices) };
            true
        }

        /// Encrypts one 256-byte group at a time and multiplies its eight coefficient vectors
        /// into `accu` directly from the encryption registers, so the keystream is never written
        /// to or read from a buffer.
        #[target_feature(enable = "avx2,vaes,aes,gfni,sse2,sse4.1")]
        unsafe fn fold_public_vaes(
            &mut self,
            accu: &mut [u8; 32],
            values: &[u8],
            matrices: *const [u8; 8],
        ) {
            // SAFETY: as for `fold_public`; every read of `matrices` is indexed by a byte, and
            // `values` has one byte per 32-byte block consumed.
            unsafe {
                let keys = &self.keys;
                // Broadcast the round keys once per call, then read each round's key with a
                // volatile load inside the group loop. Without that barrier the optimiser hoists
                // all ten broadcasts out of the loop, runs out of the sixteen vector registers,
                // and spills the eight live encryption states on every group.
                let mut round_keys = [_mm256_setzero_si256(); 11];
                let mut r = 0;
                while r < 11 {
                    round_keys[r] = _mm256_broadcastsi128_si256(keys[r]);
                    r += 1;
                }
                let round_keys = round_keys.as_ptr();
                let mut sums0 = _mm256_setzero_si256();
                let mut sums1 = _mm256_setzero_si256();
                let mut value = values.as_ptr();
                let mut groups = values.len() / 8;
                let mut counter = self.counter;
                // In the common case `counter` is a multiple of sixteen, so the low byte of the
                // counters of a group never carries: every block's counter is the group's base
                // plus a constant added to the top byte of its little-endian word. Three vector
                // operations then build all eight initial states instead of sixteen scalar
                // byte swaps and lane inserts.
                let place = _mm256_setr_epi32(0, 0, 0, -1, 0, 0, 0, -1);
                let delta = _mm256_setr_epi32(0, 0, 0, 0, 0, 0, 0, 1 << 24);
                let step = _mm256_setr_epi32(0, 0, 0, 2 << 24, 0, 0, 0, 2 << 24);
                while groups > 0 {
                    let first = _mm256_broadcastsi128_si256(keys[0]);
                    let mut s0;
                    let mut s1;
                    let mut s2;
                    let mut s3;
                    let mut s4;
                    let mut s5;
                    let mut s6;
                    let mut s7;
                    if counter & 0xff <= 0xf0 {
                        let word = _mm256_set1_epi32(counter.swap_bytes() as i32);
                        let mut raw = _mm256_add_epi32(_mm256_and_si256(word, place), delta);
                        s0 = _mm256_xor_si256(raw, first);
                        raw = _mm256_add_epi32(raw, step);
                        s1 = _mm256_xor_si256(raw, first);
                        raw = _mm256_add_epi32(raw, step);
                        s2 = _mm256_xor_si256(raw, first);
                        raw = _mm256_add_epi32(raw, step);
                        s3 = _mm256_xor_si256(raw, first);
                        raw = _mm256_add_epi32(raw, step);
                        s4 = _mm256_xor_si256(raw, first);
                        raw = _mm256_add_epi32(raw, step);
                        s5 = _mm256_xor_si256(raw, first);
                        raw = _mm256_add_epi32(raw, step);
                        s6 = _mm256_xor_si256(raw, first);
                        raw = _mm256_add_epi32(raw, step);
                        s7 = _mm256_xor_si256(raw, first);
                    } else {
                        // A group whose counters carry across their low byte uses the general
                        // construction; this is only reachable from an unaligned position.
                        macro_rules! scalar_state {
                            ($offset:expr) => {
                                _mm256_xor_si256(
                                    _mm256_set_m128i(
                                        Self::block(counter + ($offset + 1) as u32),
                                        Self::block(counter + $offset as u32),
                                    ),
                                    first,
                                )
                            };
                        }
                        s0 = scalar_state!(0);
                        s1 = scalar_state!(2);
                        s2 = scalar_state!(4);
                        s3 = scalar_state!(6);
                        s4 = scalar_state!(8);
                        s5 = scalar_state!(10);
                        s6 = scalar_state!(12);
                        s7 = scalar_state!(14);
                    }
                    macro_rules! aes_round {
                        ($round:literal) => {{
                            let key = std::ptr::read_volatile(round_keys.add($round));
                            s0 = _mm256_aesenc_epi128(s0, key);
                            s1 = _mm256_aesenc_epi128(s1, key);
                            s2 = _mm256_aesenc_epi128(s2, key);
                            s3 = _mm256_aesenc_epi128(s3, key);
                            s4 = _mm256_aesenc_epi128(s4, key);
                            s5 = _mm256_aesenc_epi128(s5, key);
                            s6 = _mm256_aesenc_epi128(s6, key);
                            s7 = _mm256_aesenc_epi128(s7, key);
                        }};
                    }
                    aes_round!(1);
                    aes_round!(2);
                    aes_round!(3);
                    aes_round!(4);
                    aes_round!(5);
                    aes_round!(6);
                    aes_round!(7);
                    aes_round!(8);
                    aes_round!(9);
                    let last = std::ptr::read_volatile(round_keys.add(10));
                    macro_rules! fold_lane {
                        ($state:expr, $sum:ident) => {{
                            let encrypted = _mm256_aesenclast_epi128($state, last);
                            let matrix = _mm256_broadcastq_epi64(_mm_loadl_epi64(
                                matrices.add(*value as usize).cast::<__m128i>(),
                            ));
                            $sum = _mm256_xor_si256(
                                $sum,
                                _mm256_gf2p8affine_epi64_epi8(encrypted, matrix, 0),
                            );
                            value = value.add(1);
                        }};
                    }
                    fold_lane!(s0, sums0);
                    fold_lane!(s1, sums1);
                    fold_lane!(s2, sums0);
                    fold_lane!(s3, sums1);
                    fold_lane!(s4, sums0);
                    fold_lane!(s5, sums1);
                    fold_lane!(s6, sums0);
                    fold_lane!(s7, sums1);
                    counter += 16;
                    groups -= 1;
                }
                self.counter = counter;
                let target = accu.as_mut_ptr().cast::<__m256i>();
                let sum =
                    _mm256_xor_si256(_mm256_loadu_si256(target), _mm256_xor_si256(sums0, sums1));
                _mm256_storeu_si256(target, sum);
            }
        }

        /// Feeds `buf` through the keystream: XORed in when `XOR`, written over it otherwise.
        pub(crate) fn process<const XOR: bool>(&mut self, buf: &mut [u8]) {
            // SAFETY: `buf` is valid for its length, and the caller checked the required features
            // through `available`.
            unsafe { self.process_raw::<XOR>(buf.as_mut_ptr(), buf.len()) };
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
    fn raw_expansion_matches_the_safe_expansion() {
        let seed = [0x3cu8; PK_SEED_BYTES];
        let length = 16 * 8 * 5 + 37;
        let mut expected = vec![0u8; length];
        expand(&seed, &mut expected);
        let mut actual: Vec<u8> = Vec::with_capacity(length);
        // SAFETY: the capacity is `length` and `expand_raw` initialises all of it before the
        // length is set.
        unsafe {
            expand_raw(&seed, actual.as_mut_ptr(), length);
            actual.set_len(length);
        }
        assert_eq!(actual, expected);
    }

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
                let len = part.len();
                // SAFETY: `part` is valid for writes of `len` bytes.
                unsafe { keystream.fill_raw(part.as_mut_ptr(), len) };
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
    fn public_fold_agrees_with_the_windowed_loop_and_refuses_bad_requests() {
        let seed = [0x42u8; PK_SEED_BYTES];
        let values: Vec<u8> = (0..64u32).map(|i| ((i * 7) & 0x0f) as u8).collect();
        let matrices = crate::gf16::public_matrices();
        let length = values.len() * 32 + 16;
        let mut stream = vec![0u8; length];
        expand(&seed, &mut stream);
        let mut expected = [0u8; 32];
        crate::gf16::madd_run_public(&mut expected, &values, &stream[..values.len() * 32]);

        let mut actual = [0u8; 32];
        let mut keystream = Keystream::new(&seed);
        // SAFETY: `actual` is 32 bytes and `matrices` is the 256-entry table.
        let fused = unsafe { keystream.fold_public(&mut actual, &values, matrices) };
        assert_eq!(fused, vaes::available() && vaes::fold_available());
        if fused {
            assert_eq!(actual, expected);
            let mut next = [0u8; 16];
            keystream.apply(&mut next);
            assert_eq!(next, stream[values.len() * 32..]);
        }

        // Windowed path: generate and consume the same stream in one buffer.
        let mut windowed = [0u8; 32];
        let mut generated = vec![0u8; values.len() * 32];
        let mut fallback_stream = Keystream::new(&seed);
        fallback_stream.apply(&mut generated);
        crate::gf16::madd_run_public(&mut windowed, &values, &generated);
        assert_eq!(windowed, expected);

        // An odd number of values, or a pending partial block, is refused before touching the
        // accumulator or advancing the stream.
        for prefix in [0usize, 5] {
            let mut keystream = Keystream::new(&seed);
            let mut skip = [0u8; 5];
            keystream.apply(&mut skip[..prefix]);
            let mut untouched = [0x5au8; 32];
            let odd = [0u8; 7];
            // SAFETY: both accumulators are 32 bytes and `matrices` is the checked table.
            assert!(!unsafe { keystream.fold_public(&mut untouched, &odd, matrices) });
            assert_eq!(untouched, [0x5au8; 32]);
            let mut next = [0u8; 16];
            keystream.apply(&mut next);
            let mut expected_next = vec![0u8; prefix + 16];
            expand(&seed, &mut expected_next);
            assert_eq!(next, expected_next[prefix..]);
        }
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
