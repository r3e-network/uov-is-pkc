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
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() != SECRET_KEY_BYTES {
            return Err(Error::InvalidLength {
                expected: SECRET_KEY_BYTES,
                actual: bytes.len(),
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

    /// The oil-space matrix `O`: `O` columns of `V` elements, `V_BYTE` bytes each.
    pub(crate) fn oil_space(&self) -> &[u8] {
        let start = SK_SEED_BYTES;
        &self.0[start..start + V_BYTE * O]
    }

    /// `P1`, the batched upper-triangular vinegar-vinegar part of the central map.
    pub(crate) fn p1(&self) -> &[u8] {
        let start = SK_SEED_BYTES + V_BYTE * O;
        &self.0[start..start + P1_BYTES]
    }

    /// `S`, the batched `V x O` vinegar-oil part of the central map.
    pub(crate) fn s(&self) -> &[u8] {
        let start = SK_SEED_BYTES + V_BYTE * O + P1_BYTES;
        &self.0[start..]
    }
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
pub fn expand_public_key(compressed: &[u8]) -> Vec<u8> {
    debug_assert_eq!(compressed.len(), PUBLIC_KEY_BYTES);
    let mut expanded = vec![0u8; EXPANDED_PUBLIC_KEY_BYTES];
    let seed: &[u8; PK_SEED_BYTES] = compressed[..PK_SEED_BYTES]
        .try_into()
        .expect("the seed is a fixed-size prefix");
    prng::expand(seed, &mut expanded[..P1_BYTES + P2_BYTES]);
    expanded[P1_BYTES + P2_BYTES..].copy_from_slice(&compressed[PK_SEED_BYTES..]);
    expanded
}

/// Generates a key pair from a 32-byte secret seed.
///
/// The same seed always produces the same key pair: key generation is a pure function of the seed,
/// which is what lets a wallet store 32 bytes instead of 348,704.
pub fn keypair_from_seed(seed: &[u8; SK_SEED_BYTES]) -> (PublicKey, SecretKey) {
    // pk_seed || O = SHAKE-256(sk_seed), 16 + 3,072 bytes.
    let mut material = vec![0u8; PK_SEED_BYTES + V_BYTE * O];
    hash::hash_into(&[seed], &mut material);
    let (pk_seed, oil_space) = material.split_at(PK_SEED_BYTES);

    // P1 || P2 = the AES-128-CTR keystream of pk_seed.
    let mut central = vec![0u8; P1_BYTES + P2_BYTES];
    let seed_array: &[u8; PK_SEED_BYTES] = pk_seed.try_into().expect("16-byte prefix");
    prng::expand(seed_array, &mut central);
    let (p1, p2) = central.split_at(P1_BYTES);

    // The two key-generation transforms. `S` starts as `P2` and accumulates both products;
    // `P3` is read off the intermediate value, exactly as the reference does.
    let mut s = p2.to_vec();
    trimat_madd(&mut s, p1, oil_space);
    let mut p3 = vec![0u8; P3_BYTES];
    upper_mat_tr_x_mat(&mut p3, oil_space, &s);
    trimat_tr_madd(&mut s, p1, oil_space);

    let mut public = Vec::with_capacity(PUBLIC_KEY_BYTES);
    public.extend_from_slice(pk_seed);
    public.extend_from_slice(&p3);

    let mut secret = Vec::with_capacity(SECRET_KEY_BYTES);
    secret.extend_from_slice(seed);
    secret.extend_from_slice(oil_space);
    secret.extend_from_slice(p1);
    secret.extend_from_slice(&s);

    (PublicKey(public), SecretKey(secret))
}

/// `C += P1 * O`, where `P1` is a batched upper-triangular `V x V` matrix read as a full matrix
/// with zeros below the diagonal, and `O` is the oil-space matrix stored as `O` columns of `V`
/// elements. `C` is a batched `V x O` matrix in row-major order.
///
/// This is `batch_trimat_madd` of the reference implementation.
fn trimat_madd(c: &mut [u8], trimat: &[u8], oil_space: &[u8]) {
    for i in 0..V {
        for j in 0..O {
            let column = &oil_space[j * V_BYTE..(j + 1) * V_BYTE];
            let target = &mut c[(i * O + j) * BATCH..(i * O + j + 1) * BATCH];
            for k in i..V {
                let entry = tri_index(i, k, V) * BATCH;
                gf16::madd(target, &trimat[entry..entry + BATCH], gf16::get(column, k));
            }
        }
    }
}

/// `C += P1^T * O`, the same product with `P1` transposed.
///
/// This is `batch_trimatTr_madd` of the reference implementation.
fn trimat_tr_madd(c: &mut [u8], trimat: &[u8], oil_space: &[u8]) {
    for i in 0..V {
        for j in 0..O {
            let column = &oil_space[j * V_BYTE..(j + 1) * V_BYTE];
            let target = &mut c[(i * O + j) * BATCH..(i * O + j + 1) * BATCH];
            for k in 0..=i {
                let entry = tri_index(k, i, V) * BATCH;
                gf16::madd(target, &trimat[entry..entry + BATCH], gf16::get(column, k));
            }
        }
    }
}

/// `P3 = upper(O^T * S)`: the upper triangle, diagonal included, of the product of the transposed
/// oil-space matrix with the batched `V x O` matrix `S`. Only the triangle is written, so the
/// result does not depend on what `p3` held beforehand.
///
/// This is `batch_upper_matTr_x_mat` of the reference implementation.
fn upper_mat_tr_x_mat(p3: &mut [u8], oil_space: &[u8], s: &[u8]) {
    let mut row = vec![0u8; O * BATCH];
    for i in 0..O {
        row.fill(0);
        let column = &oil_space[i * V_BYTE..(i + 1) * V_BYTE];
        for k in 0..V {
            let scalar = gf16::get(column, k);
            if scalar == 0 {
                continue;
            }
            gf16::madd(&mut row, &s[k * O * BATCH..(k + 1) * O * BATCH], scalar);
        }
        // The reference walks the triangle from the diagonal outwards: iteration `i` writes row `i`
        // of the upper triangle outright and folds its strict lower half into the mirrored upper
        // positions. An entry therefore ends up as `row_a[b] + row_b[a]`, which is what cancels the
        // oil-oil cross terms of the public map.
        for j in 0..i {
            let entry = tri_index(j, i, O) * BATCH;
            gf16::add(
                &mut p3[entry..entry + BATCH],
                &row[j * BATCH..(j + 1) * BATCH],
            );
        }
        for j in i..O {
            let entry = tri_index(i, j, O) * BATCH;
            p3[entry..entry + BATCH].copy_from_slice(&row[j * BATCH..(j + 1) * BATCH]);
        }
    }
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
}
