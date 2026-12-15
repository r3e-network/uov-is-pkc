//! Key material: the compressed public key, the secret key, and the transforms between them.
//!
//! A key pair is generated from a 32-byte secret seed. The seed is hashed once with SHAKE-256 to
//! produce the public-key seed and the oil-space matrix `O`; the public-key seed then generates the
//! vinegar-vinegar part `P1` and the vinegar-oil part `P2` of the *central* map as an AES-128-CTR
//! keystream. The public key is finally derived from the central map and `O` by the two transforms
//! at the bottom of this file, which is the whole of UOV key generation.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::gf16;
use crate::hash;
use crate::params::*;
use crate::prng;
use crate::workspace::Wiped;

/// A compressed UOV-Is-pkc public key: `pk_seed || P3`, 66,576 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Wraps `bytes`, rejecting anything that is not exactly one public key.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() != PUBLIC_KEY_BYTES {
            return Err(Error::InvalidLength {
                expected: PUBLIC_KEY_BYTES,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    /// The wire bytes of the key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The 16-byte seed the vinegar parts of the public map are generated from.
    pub fn seed(&self) -> &[u8] {
        &self.0[..PK_SEED_BYTES]
    }

    /// Expands the key into `P1 || P2 || P3`, the 412,160-byte form the public map is evaluated on.
    pub fn expand(&self) -> Vec<u8> {
        expand_public_key(&self.0)
    }
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// A UOV-Is-pkc secret key: `sk_seed || O || P1 || S`, 348,704 bytes.
///
/// The buffer is wiped when the key is dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(Vec<u8>);

impl SecretKey {
    /// Wraps `bytes`, rejecting anything that is not exactly one secret key.
    pub fn from_bytes(mut bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() != SECRET_KEY_BYTES {
            let actual = bytes.len();
            bytes.zeroize();
            return Err(Error::InvalidLength {
                expected: SECRET_KEY_BYTES,
                actual,
            });
        }
        Ok(Self(bytes))
    }

    /// The wire bytes of the key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The 32-byte seed the key pair was generated from.
    pub fn seed(&self) -> &[u8] {
        &self.0[..SK_SEED_BYTES]
    }
}

/// The oil-space matrix `O` of a secret key in wire form: `O` columns of `V` elements, `V_BYTE`
/// bytes each.
pub(crate) fn oil_space(bytes: &[u8]) -> &[u8] {
    &bytes[SK_SEED_BYTES..SK_SEED_BYTES + V_BYTE * O]
}

/// `P1` of a secret key in wire form, the batched upper-triangular vinegar-vinegar part of the
/// central map.
pub(crate) fn p1(bytes: &[u8]) -> &[u8] {
    let start = SK_SEED_BYTES + V_BYTE * O;
    &bytes[start..start + P1_BYTES]
}

/// `S` of a secret key in wire form, the batched `V x O` vinegar-oil part of the central map.
pub(crate) fn s(bytes: &[u8]) -> &[u8] {
    &bytes[SK_SEED_BYTES + V_BYTE * O + P1_BYTES..]
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretKey")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// A UOV-Is-pkc signature: `w || salt`, 96 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Vec<u8>);

impl Signature {
    /// Wraps `bytes`, rejecting anything that is not exactly one signature.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() != SIGNATURE_BYTES {
            return Err(Error::InvalidLength {
                expected: SIGNATURE_BYTES,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    /// The wire bytes of the signature.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signature")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// Why an operation refused to answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A key or signature was not the exact wire length.
    InvalidLength {
        /// The length the scheme requires.
        expected: usize,
        /// The length that was supplied.
        actual: usize,
    },
    /// Signing exhausted every vinegar sample without finding an invertible system.
    ///
    /// The probability of this for a random vinegar sample is about `16^-64`, so it is a
    /// fail-closed guard rather than an expected outcome.
    SigningFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidLength { expected, actual } => {
                write!(f, "expected {expected} bytes, got {actual}")
            }
            Error::SigningFailed => write!(
                f,
                "no invertible oil system in {MAX_VINEGAR_ATTEMPTS} attempts"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Expands a compressed public key into `P1 || P2 || P3`.
///
/// # Panics
///
/// Panics if `compressed` is not exactly [`PUBLIC_KEY_BYTES`] long, in debug and release
/// profiles alike. The C ABI validates lengths before calling this, so no caller outside the
/// crate can reach the panic through the foreign interface.
pub fn expand_public_key(compressed: &[u8]) -> Vec<u8> {
    assert_eq!(
        compressed.len(),
        PUBLIC_KEY_BYTES,
        "compressed public key is {PUBLIC_KEY_BYTES} bytes"
    );
    let seed: &[u8; PK_SEED_BYTES] = compressed[..PK_SEED_BYTES]
        .try_into()
        .expect("the seed is a fixed-size prefix");
    // The allocation is filled directly, without a zeroing pass first: the keystream writes
    // `P1 || P2` and the compressed key's `P3` is copied behind it.
    let mut expanded: Vec<u8> = Vec::with_capacity(EXPANDED_PUBLIC_KEY_BYTES);
    // SAFETY: the capacity is exactly `EXPANDED_PUBLIC_KEY_BYTES`; the keystream writes the
    // first `P1_BYTES + P2_BYTES` bytes and the copy writes the remaining `P3_BYTES`, so every
    // byte is initialised before the length is set.
    unsafe {
        let out = expanded.as_mut_ptr();
        prng::expand_raw(seed, out, P1_BYTES + P2_BYTES);
        std::ptr::copy_nonoverlapping(
            compressed.as_ptr().add(PK_SEED_BYTES),
            out.add(P1_BYTES + P2_BYTES),
            P3_BYTES,
        );
        expanded.set_len(EXPANDED_PUBLIC_KEY_BYTES);
    }
    expanded
}

/// Generates a key pair from a 32-byte secret seed.
///
/// The same seed always produces the same key pair: key generation is a pure function of the seed,
/// which is what lets a wallet store 32 bytes instead of 348,704.
///
/// Both keys are generated where they will live. The secret key's `P1 || S` region starts as the
/// keystream `P1 || P2`, the two triangular transforms accumulate into `S` in place, and every
/// entry of `P3` is written into the public key as soon as it is known, so no second buffer of
/// either size is ever allocated or has to be wiped. `P3` is read off `S` after the first transform
/// only, which is the intermediate value the scheme defines it on. The secret intermediates — the
/// hashed seed and oil space, their temporary flat form, the prepared scalars and the column
/// workspace — live in stack or owned buffers with a wiping drop, and the temporary forms are
/// wiped as soon as their products are built.
pub fn keypair_from_seed(seed: &[u8; SK_SEED_BYTES]) -> (PublicKey, SecretKey) {
    // pk_seed || O = SHAKE-256(sk_seed), 16 + 3,072 bytes. The workspace holds the oil space,
    // which is secret, so it is a wiped stack buffer rather than a heap allocation.
    let mut material = Wiped::<{ PK_SEED_BYTES + V_BYTE * O }>::new();
    hash::hash_into(&[seed], &mut material[..]);
    let (pk_seed, oil_space) = material[..].split_at(PK_SEED_BYTES);

    // The oil space as one row of prepared scalars per vinegar index: row `k` holds `O[i][k]` for
    // every oil row `i`. That is the form every product below multiplies by, and each element is
    // used between 64 and 96 times, so each is prepared once here. The temporary flat form is
    // wiped as soon as the prepared rows exist.
    let oil = {
        let mut elements = Wiped::<{ V * O }>::new();
        for k in 0..V {
            for i in 0..O {
                let packed = &oil_space[i * V_BYTE..(i + 1) * V_BYTE];
                elements[k * O + i] = gf16::get(packed, k);
            }
        }
        gf16::Scalars::new(O, &elements[..])
    };

    // P1 || P2 = the AES-128-CTR keystream of pk_seed, generated straight into the secret key,
    // where the same bytes are P1 and the starting value of S. The allocation is filled
    // directly, with no zeroing pass, since every byte is written here.
    let seed_array: &[u8; PK_SEED_BYTES] = pk_seed.try_into().expect("16-byte prefix");
    let mut secret_bytes: Vec<u8> = Vec::with_capacity(SECRET_KEY_BYTES);
    // SAFETY: the capacity is exactly `SECRET_KEY_BYTES` and the seed, oil space and keystream
    // cover all of it before the length is set.
    let mut sk = unsafe {
        let out = secret_bytes.as_mut_ptr();
        std::ptr::copy_nonoverlapping(seed.as_ptr(), out, SK_SEED_BYTES);
        std::ptr::copy_nonoverlapping(oil_space.as_ptr(), out.add(SK_SEED_BYTES), V_BYTE * O);
        prng::expand_raw(
            seed_array,
            out.add(SK_SEED_BYTES + V_BYTE * O),
            P1_BYTES + P2_BYTES,
        );
        secret_bytes.set_len(SECRET_KEY_BYTES);
        SecretKey(secret_bytes)
    };
    let secret = &mut sk.0;
    let (p1, s) = secret[SK_SEED_BYTES + V_BYTE * O..].split_at_mut(P1_BYTES);

    // S += P1 * O. Entry (i, i + k) of P1, a whole row of the triangle, multiplies oil row i + k
    // into row i of S; the sources of a row are gathered so that the row is one dispatch.
    let mut sources: Vec<&[u8; BATCH]> = Vec::with_capacity(V);
    for i in 0..V {
        let start = tri_index(i, i, V) * BATCH;
        let row = &p1[start..start + (V - i) * BATCH];
        sources.clear();
        sources.extend(row.as_chunks::<BATCH>().0);
        gf16::madd_each_run::<BATCH>(row_of(s, i), &sources, &oil, i..V);
    }

    // P3 = upper(T + T^T) for T = O * S, read off S as it is now: the second transform below
    // changes S and must not be part of this product. Column j of T collects one product per row k
    // of S, the block S[k][j] scaled by oil row k, which is one run; every entry of the column
    // then goes to the public key at once, into the mirrored entry when it lies below the diagonal,
    // so that entry (a, b) of the triangle ends up as T[a][b] + T[b][a].
    let mut public = vec![0u8; PUBLIC_KEY_BYTES];
    public[..PK_SEED_BYTES].copy_from_slice(pk_seed);
    // Every entry of the upper triangle is one fixed-size block; an entry of `P3` receives the
    // column's contribution through its whole block at once, with no length check per add.
    let p3_blocks = public[PK_SEED_BYTES..].as_chunks_mut::<BATCH>().0;
    let mut blocks: Vec<&[u8; BATCH]> = Vec::with_capacity(V);
    {
        let mut column = Wiped::<{ O * BATCH }>::new();
        for j in 0..O {
            column[..].fill(0);
            blocks.clear();
            for k in 0..V {
                let at = (k * O + j) * BATCH;
                blocks.push(s[at..at + BATCH].try_into().expect("one block per row"));
            }
            gf16::madd_each_run::<BATCH>(&mut column[..], &blocks, &oil, 0..V);
            for (i, block) in column.as_chunks::<BATCH>().0.iter().enumerate() {
                let (a, b) = if i <= j { (i, j) } else { (j, i) };
                let target = &mut p3_blocks[tri_index(a, b, O)];
                for (dst, src) in target.iter_mut().zip(block) {
                    *dst ^= *src;
                }
            }
        }
    }

    // S += P1^T * O: entry (k, i) of P1, k <= i, lies in row k of the triangle and multiplies oil
    // row k into row i of S.
    for i in 0..V {
        sources.clear();
        for k in 0..i + 1 {
            let at = tri_index(k, i, V) * BATCH;
            sources.push(p1[at..at + BATCH].try_into().expect("one block per entry"));
        }
        gf16::madd_each_run::<BATCH>(row_of(s, i), &sources, &oil, 0..i + 1);
    }

    (PublicKey(public), sk)
}

/// Row `i` of a batched matrix of `V` rows and `O` blocks of `BATCH` bytes: `O` consecutive blocks.
fn row_of(matrix: &mut [u8], i: usize) -> &mut [u8] {
    &mut matrix[i * O * BATCH..(i + 1) * O * BATCH]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_generation_is_deterministic_in_the_seed() {
        let seed = [7u8; SK_SEED_BYTES];
        let (pk_a, sk_a) = keypair_from_seed(&seed);
        let (pk_b, sk_b) = keypair_from_seed(&seed);
        assert_eq!(pk_a.as_bytes(), pk_b.as_bytes());
        assert_eq!(sk_a.as_bytes(), sk_b.as_bytes());
    }

    #[test]
    fn a_different_seed_gives_a_different_key_pair() {
        let (pk_a, _) = keypair_from_seed(&[7u8; SK_SEED_BYTES]);
        let (pk_b, _) = keypair_from_seed(&[8u8; SK_SEED_BYTES]);
        assert_ne!(pk_a.as_bytes(), pk_b.as_bytes());
    }

    #[test]
    fn the_secret_key_carries_its_seed_and_the_public_key_carries_its_own() {
        let seed = [0x5au8; SK_SEED_BYTES];
        let (pk, sk) = keypair_from_seed(&seed);
        assert_eq!(sk.seed(), &seed);
        assert_eq!(sk.as_bytes().len(), SECRET_KEY_BYTES);
        assert_eq!(pk.as_bytes().len(), PUBLIC_KEY_BYTES);
        // The public seed is the first 16 bytes of SHAKE-256(sk_seed).
        let mut expected = [0u8; PK_SEED_BYTES];
        hash::hash_into(&[&seed], &mut expected);
        assert_eq!(pk.seed(), &expected);
    }

    #[test]
    fn expansion_regenerates_the_public_map_parts() {
        let (pk, _) = keypair_from_seed(&[3u8; SK_SEED_BYTES]);
        let expanded = pk.expand();
        assert_eq!(expanded.len(), EXPANDED_PUBLIC_KEY_BYTES);
        // The oil-oil part is copied verbatim out of the compressed key.
        assert_eq!(
            &expanded[P1_BYTES + P2_BYTES..],
            &pk.as_bytes()[PK_SEED_BYTES..]
        );
        // The vinegar parts are the keystream of the seed.
        let mut keystream = vec![0u8; P1_BYTES + P2_BYTES];
        let seed: &[u8; PK_SEED_BYTES] = pk.seed().try_into().unwrap();
        prng::expand(seed, &mut keystream);
        assert_eq!(&expanded[..P1_BYTES + P2_BYTES], &keystream[..]);
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused() {
        assert_eq!(
            PublicKey::from_bytes(vec![0u8; PUBLIC_KEY_BYTES - 1]),
            Err(Error::InvalidLength {
                expected: PUBLIC_KEY_BYTES,
                actual: PUBLIC_KEY_BYTES - 1
            })
        );
        assert!(SecretKey::from_bytes(vec![0u8; SECRET_KEY_BYTES]).is_ok());
        assert!(Signature::from_bytes(vec![0u8; SIGNATURE_BYTES + 1]).is_err());
    }

    #[test]
    fn debug_formats_report_lengths_without_key_or_signature_bytes() {
        let public_key = PublicKey::from_bytes(vec![0xabu8; PUBLIC_KEY_BYTES]).unwrap();
        let secret_key = SecretKey::from_bytes(vec![0xcdu8; SECRET_KEY_BYTES]).unwrap();
        let signature = Signature::from_bytes(vec![0xefu8; SIGNATURE_BYTES]).unwrap();

        assert_eq!(
            format!("{public_key:?}"),
            format!("PublicKey {{ bytes: {PUBLIC_KEY_BYTES} }}")
        );
        assert_eq!(
            format!("{secret_key:?}"),
            format!("SecretKey {{ bytes: {SECRET_KEY_BYTES} }}")
        );
        assert_eq!(
            format!("{signature:?}"),
            format!("Signature {{ bytes: {SIGNATURE_BYTES} }}")
        );
    }

    #[test]
    fn zeroizing_a_secret_key_clears_it() {
        let (_, mut secret_key) = keypair_from_seed(&[0x42u8; SK_SEED_BYTES]);
        assert!(!secret_key.as_bytes().is_empty());
        secret_key.zeroize();
        // `Vec<u8>` implements `Zeroize` by wiping the allocation and then clearing the vector.
        assert!(secret_key.as_bytes().is_empty());
    }

    #[test]
    fn error_messages_name_the_expected_and_actual_lengths() {
        assert_eq!(
            Error::InvalidLength {
                expected: 96,
                actual: 95
            }
            .to_string(),
            "expected 96 bytes, got 95"
        );
        assert_eq!(
            Error::SigningFailed.to_string(),
            format!("no invertible oil system in {MAX_VINEGAR_ATTEMPTS} attempts")
        );
    }
}
