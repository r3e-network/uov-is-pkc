# uov-is-pkc

[![crates.io](https://img.shields.io/crates/v/uov-is-pkc.svg)](https://crates.io/crates/uov-is-pkc)
[![docs.rs](https://docs.rs/uov-is-pkc/badge.svg)](https://docs.rs/uov-is-pkc)
[![CI](https://github.com/r3e-network/uov-is-pkc/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/r3e-network/uov-is-pkc/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/r3e-network/uov-is-pkc/blob/main/LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.89-blue.svg)](https://github.com/r3e-network/uov-is-pkc/blob/main/Cargo.toml)

`UOV-Is-pkc` — the `OV(16,160,64)-pkc` instance of the **Unbalanced Oil and Vinegar** post-quantum
signature scheme — implemented in Rust, with a C ABI for foreign callers.

The scheme is a candidate in the NIST **Additional Digital Signatures** standardisation process:
on 14 May 2026 NIST advanced UOV, along with eight other candidates, to the third round. `Is` names
the instance — `OV(16,160,64)` — and `pkc` means *public key compressed*. This crate is an
independent implementation of that instance and its wire format.

## Sizes

| Item | Bytes |
|---|---:|
| compressed public key | 66,576 |
| secret key | 348,704 |
| signature | 96 |
| key-pair seed | 32 |
| signature salt | 16 |
| expanded public key (internal) | 412,160 |

The public key is *compressed*: it carries a 16-byte seed from which the vinegar parts of the public
map are regenerated, which is what keeps it 66,576 bytes instead of 412,160. Verification
regenerates those parts from the seed as it goes, through a 16 KiB window, so it allocates nothing
and a caller never handles the expanded form.

A 96-byte signature is the point of the scheme. It is what makes UOV usable as a blockchain
witness, where every byte of a signature is paid for and replicated.

## Installation

```sh
cargo add uov-is-pkc
```

Or add it to `Cargo.toml` directly:

```toml
[dependencies]
uov-is-pkc = "0.1"
```

The API reference is on [docs.rs](https://docs.rs/uov-is-pkc).

## Using it from Rust

```rust
use uov_is_pkc::{keypair_from_seed, sign, verify, SALT_BYTES, SK_SEED_BYTES};

let (public_key, secret_key) = keypair_from_seed(&[7u8; SK_SEED_BYTES]);
let salt = [0x11u8; SALT_BYTES]; // in production, from a cryptographically secure source
let signature = sign(&secret_key, b"a message", &salt).unwrap();

assert!(verify(&public_key, b"a message", &signature));
assert!(!verify(&public_key, b"another message", &signature));
```

`keypair_from_seed` is a pure function of the 32-byte seed, and `sign` is a pure function of the
secret key, the message and the 16-byte salt. Neither reads a random source, so every vector in the
test suite is reproducible. **In production both the seed and the salt must come from a
cryptographically secure random source**, and the salt must be freshly drawn for every signature.
The salt is not secret — it is carried in the signature — and freshness is the caller's contract;
the API does not enforce it, and repeating the same key, message and salt reproduces the same
signature deterministically.

### Verifying many signatures under one key

`verify` regenerates the vinegar parts of the public map from the seed on every call, and that
regeneration is most of the cost. A verifier that checks a batch under the same key can expand once
and reuse the result:

```rust
use uov_is_pkc::verify_expanded;

let expanded = public_key.expand();
for (message, signature) in batch {
    if !verify_expanded(&expanded, message, signature) {
        // reject
    }
}
```

`verify_expanded` takes the expanded bytes directly and answers `false` for a buffer of the wrong
length rather than panicking, so it is safe to call on caller-supplied data. The two entry points
compute the same function of the same key — one streams the expansion through a 16 KiB window, the
other reads an expansion the caller already holds — and the test suite holds them to the same
answer.

## Using it from C

`include/uov_is_pkc.h` is the normative description of the interface. Every entry point takes
explicit buffer lengths and validates them before dereferencing, so a caller that passes a short
buffer gets `UOV_IS_PKC_INVALID_ARGUMENT` rather than an out-of-bounds access. No entry point lets a
panic escape: an internal fault is reported as `UOV_IS_PKC_INTERNAL_ERROR`, never as an abort. Key
material is read in place from the caller's buffers, and verification allocates nothing.

```c
#include "uov_is_pkc.h"

unsigned char pk[UOV_IS_PKC_PUBLIC_KEY_BYTES];
unsigned char sk[UOV_IS_PKC_SECRET_KEY_BYTES];
unsigned char seed[UOV_IS_PKC_SEED_BYTES];   /* from a CSPRNG */

if (uov_is_pkc_keypair(pk, sizeof pk, sk, sizeof sk, seed, sizeof seed) != UOV_IS_PKC_OK) { /* fault */ }

int code = uov_is_pkc_verify(message, message_len, pk, sizeof pk, signature, sizeof signature);
if (code == UOV_IS_PKC_OK) { /* valid */ }
```

A negative return is never a soft result: treating anything other than `UOV_IS_PKC_OK` as a failure
is always correct.

## Building

```sh
cargo build --release
cargo test --release
cargo test          # debug: overflow and underflow trap here instead of wrapping
```

The crate uses the Rust 2024 edition and needs Rust 1.89 or later: the GFNI and AES intrinsics
it uses were stabilised in that release. Nothing has to be enabled at build time; AVX2, GFNI,
VAES and PCLMULQDQ are detected independently at run time, and each kernel has a fallback when
its feature set is absent: GF(16) multiplication falls back to branch-free portable arithmetic
and the keystream falls back to the portable AES implementation.

The crate produces three artefacts: an `rlib` for Rust callers, a `cdylib` for dynamic linking, and a
`staticlib` for embedding. On Linux the dynamic and static libraries are `libuov_is_pkc.so` and
`libuov_is_pkc.a`; on Windows they are `uov_is_pkc.dll` with import library `uov_is_pkc.dll.lib`,
and `uov_is_pkc.lib` for static linking.

On Windows, build the DLL with an MSVC-hosted toolchain (`x86_64-pc-windows-msvc`). The
`x86_64-pc-windows-gnullvm` target links the DLL against `libunwind.dll`, which is not on the
default DLL search path of .NET or of Python loading a library by full path, so the library fails
to load on a host without llvm-mingw installed. An MSVC-hosted build depends only on the Universal
C Runtime and `VCRUNTIME140.dll`.

## Performance

Measured with `cargo run --release --example bench` on one x86-64 core (a Core Ultra 9 285K with
AVX2, GFNI and VAES). Each figure is the fastest of several runs; the machine is shared, so a run
that lands on a slower core reports more.

| Operation | µs/op |
|---|---:|
| `keypair_from_seed` | 231 |
| `PublicKey::expand` | 11.8 |
| `publicmap::evaluate` | 3.6 |
| `sign` | 6.5 |
| `verify` (end to end) | 12.7 |
| `verify_expanded` | 4.2 |

Regenerating the public map from the seed is about two thirds of one-shot verification, so
amortising the expansion across a batch is a roughly 3.0× win. These choices carry the cost:

- **No heap on the verification path.** The expanded map is 412,160 bytes, and a verifier that
  allocated it on every call would hand the block back to the allocator afterwards. When the next
  call could not reuse the same block — which is the normal condition inside a node, where other
  allocations fall between two verifications — the allocator returned the pages to the operating
  system and had to commit them again, and on Windows that round trip cost up to three times the
  arithmetic of the whole verification. `verify` streams the keystream without materialising the
  expansion: with VAES each 256-byte group of encrypted blocks is multiplied into the accumulator
  directly from the encryption registers, and the portable path runs the same coefficients through
  a fixed 16 KiB stack window, so one-shot verification allocates nothing on either path and the
  fused path does not even write the keystream to memory. `tests/allocations.rs` installs a
  counting allocator and asserts that neither `verify` nor `uov_is_pkc_verify` allocates.
- **Direct-filled key buffers.** `PublicKey::expand` and `keypair_from_seed` fill their fresh `Vec`
  allocations with the keystream through a raw write path instead of zero-initialising hundreds of
  kilobytes first; the prepared scalar matrices and the streaming window start uninitialised and
  are written before they are read. On the signing side, `y = H(message || salt)` and the per-attempt
  vinegar hash share one absorption of `message || salt`, so a long message is absorbed once.
- **GFNI multiplication.** Multiplying a packed vector by a scalar is a GF(2)-linear map on each
  byte, so on a processor with GFNI it is one `gf2p8affine` per 32 bytes, or `gf2p8mul` and two
  affines for a short vector. No table is indexed by the scalar. The kernels are leaf functions that
  index raw pointers, which matters on Windows x64: a non-leaf function that touches a 256-bit
  register saves xmm6 to xmm15, and that prologue costs more than a 32-byte product.
- **Prepared scalars and register accumulators.** Key generation multiplies by the 6,144 elements of
  the oil space between 64 and 96 times each, so each is prepared once as an 8x8 bit matrix
  (`gf16::Scalars`) and a product is then one broadcast, one affine and one XOR. A run keeps eight
  targets in registers for all of its terms. The three products run in place, in the secret and
  public key buffers, so no buffer the size of a key is allocated and wiped; wiping the two
  temporaries the previous version used was about a fifth of the key generation. For the 32-byte
  vectors of signing, the matrices of four secret scalars at a time are assembled arithmetically
  in one register and applied from there (`gf16::madd_run_32`), so a signature scalar never
  occupies a prepared buffer that would be written, read back and wiped.
- **One run for the public map.** Evaluation is `y = Σ (w_a·w_b)·coeff`. The 12,880 monomial values
  are computed first, one scaled copy per row of the map; on AVX2 each row is scaled with
  `vpshufb` against a public table of the sixteen nibble products. Every coefficient vector is
  then multiplied by its value in a single pass (`gf16::madd_run_public`) that keeps eight partial
  sums in registers and reads the matrix of each value from a 256-entry byte-indexed table (each
  entry is the matrix of `value & 15`) — public data only. This replaced a grouping by value that
  took twice as long. Without GFNI the run groups the vectors by value instead, as the `pqov`
  reference does.
- **One AES dispatch per window, fused with evaluation.** Expansion is AES-128-CTR over 21,600
  blocks. On x86-64 with VAES and GFNI the encryption of a 256-byte group and its multiplication
  into the public-map accumulator run in the same loop: the eight encrypted registers of a group
  are the eight coefficient vectors of that group, so they are multiplied by their monomial values
  straight from registers with GFNI affines. The fused fold checks GFNI separately from the VAES
  stream: a processor with VAES but without GFNI still uses VAES for the keystream and walks the
  16 KiB window for evaluation. Without VAES the portable cipher processes each 16 KiB window
  whole, which gives one backend dispatch per window, and the vectors are consumed from the
  window. Byte-identical output on every path.

## Correctness

This implementation is not merely interoperable with the `pqov` reference implementation — it
computes the same values. `tests/reference_vectors.rs` pins, for two independent key pairs, the
SHA-256 of the public key, the secret key and the expanded public key, and the full 96-byte
signature, all produced by the reference implementation at commit
`33fa5278754a32064c55901c3a17d48b06cc2351` compiled with `-D_OV16_160_64 -D_OV_PKC`. A single flipped
bit anywhere in 348,704 bytes of secret key fails the suite.

`tests/abi_smoke.c` compiles against the published header and exercises the real shared library, so
the header cannot drift from the implementation. `tests/nist_kat.rs` pins four cases of the
standard NIST round 3 KAT (`PQCsignKAT_348704.rsp`, generated by the submission's
`PQCgenKAT_sign.c`), and `interop/nist_kat.py` runs all 100 cases through the C ABI. The standard
FIPS 202 SHAKE-256 vectors are pinned in `src/hash.rs`.

`examples/crosscheck.rs` compares this crate against a directory of intermediates dumped by a
reference driver, which is how the per-transform agreement was established:

```sh
cargo run --release --example crosscheck -- <dumpDir>
```

### Algebraic verification

Agreeing with a reference on a handful of vectors shows the two implementations compute the same
thing; it does not show *why*. `tests/algebra.rs` re-derives the scheme from scratch, with its own
GF(16) (carry-less shift-and-add and long division, not a closed form), its own nibble packing, its
own triangular indexing and naive matrix products, so a shared misunderstanding cannot reproduce
itself on both sides:

- the field axioms, exhaustively — all 256 products, all 4,096 associativity triples, distributivity,
  every inverse, and that the modulus is primitive;
- the triangular index against a sum of row lengths, for eight triangle sizes;
- `S = P2 + (P1 + P1ᵀ)·O`;
- `P3 = symmetrise-upper(Oᵀ·(P1·O + P2))`, using the **intermediate** `S` — the order matters, and
  getting it wrong leaves oil-oil terms that do not cancel;
- the UOV identity `P(v + O·o, o) = vᵀP1v + vᵀS o`, which is what makes signing possible at all;
- that a signature is a preimage of the message hash under the public map.

The solver is checked separately against a textbook Gauss-Jordan oracle with a searched pivot: zero
residual on every solved system, pivot folding exercised at all 63 positions, and rank-deficient
systems reported as singular.

### Property sweep and fuzzing

`tests/properties.rs` is a deterministic, stable-toolchain sweep over the same input spaces a fuzzer
would explore: attacker-chosen vector lengths, every wire length around the exact size, message
lengths from 0 to 2 KiB, every single-bit flip in a 96-byte signature, and the C ABI under corrupted
lengths and null pointers. It also checks that the public map is a homogeneous quadratic form via its
polar form, and that any signature which verifies is the canonical one for its salt — a second
verifying signature would be a second preimage of the public map.

[`fuzz/`](https://github.com/r3e-network/uov-is-pkc/tree/main/fuzz) runs the same properties under
coverage-guided mutation and AddressSanitizer. It is run on demand rather than in CI; see
[`fuzz/README.md`](https://github.com/r3e-network/uov-is-pkc/blob/main/fuzz/README.md).

## Security posture

- **No secret-dependent branches or addresses.** Every accumulation in signing and key generation
  runs for every index, including the ones whose scalar is zero. On a processor with GFNI the scalar
  is an operand of the arithmetic and no table is read at an address it selects. The Gaussian
  elimination finds its pivot by conditionally folding rows rather than by searching, and
  accumulates the singularity flag instead of testing it.
- **Constant-time comparison.** The final check against the message hash uses
  `subtle::ConstantTimeEq`, so a verifier leaks nothing about the expected value.
- **Secret hygiene.** `SecretKey` is `Zeroize` + `ZeroizeOnDrop`. Key generation builds the central
  map and the derived `S` in the secret key itself and `P3` in the public key, so no copy of either
  exists to leak; the SHAKE output, the unpacked oil space and its prepared matrices are wiped when
  the function returns (`gf16::Scalars` wipes itself on drop). Signing clears the vinegar sample,
  the oil solution, the linear system and the folded vinegar on every exit path, including the
  failure path. SHAKE-256 states are wiped on drop through the `zeroize` feature of the `sha3`
  crate, so the sponge state seeded with the secret key does not linger on the stack. The library
  cannot clear a caller's buffers.
- **A fail-closed boundary.** Every C entry point validates its declared lengths before dereferencing
  anything, and wraps its body so an internal fault is reported as `UOV_IS_PKC_INTERNAL_ERROR` rather
  than escaping as a panic. `verify_expanded` answers `false` on a wrong-length buffer.
- **Length contracts.** `gf16::madd` and `gf16::add` assert equal lengths. Zipping would silently
  process only the common prefix, turning a layout mistake into a wrong answer instead of a failure.

The unit tests in `src/workspace.rs` check that the wiping workspace starts zeroed and is cleared on
drop (also checked under Miri); the tests in `src/keys.rs` check that `Debug` reports only wire
lengths, that `SecretKey::zeroize` clears the key, and that `Error` messages report both lengths.

The signing retry count is an observable shared with the reference implementation: a singular oil
system advances the counter, so the attempt count depends on secret data, and the reference marks
its success flag defined for Valgrind for the same reason. No table is indexed by a secret scalar
on either backend: the portable path uses branch-free `packed_mul`, the GFNI path builds matrices
with arithmetic, and `MUL_TABLE` is retained only as a public reference table and is not on any
signing or key-generation path. The only value-indexed table in the crate is the one
`madd_run_public` reads for verification, and it is only ever given public values.

These are implementation properties, not a formal machine-level timing proof, and the crate has
not been independently audited. The checked contracts and limits are recorded in
[VALIDATION.md](https://github.com/r3e-network/uov-is-pkc/blob/main/VALIDATION.md); report security
issues privately as described in
[SECURITY.md](https://github.com/r3e-network/uov-is-pkc/blob/main/SECURITY.md).

## Implementation notes

- **Field.** GF(16) = GF(2)[x]/(x⁴ + x + 1). A vector of `2k` elements occupies `k` bytes: element
  `i` lives in byte `i >> 1`, in the low nibble when `i` is even and in the high nibble when `i` is
  odd. Secret-multiplier products are branch-free arithmetic on every processor: byte-wise
  `packed_mul` in the portable fallback, and on x86-64 processors with AVX2 and GFNI either one
  `gf2p8affine` per 32 bytes after building the scalar's matrix arithmetically or a short
  `gf2p8mul` product. Which kernel runs is decided once per call by a cached processor-feature
  check, in `src/gf16.rs`.
- **Constants.** `src/params.rs` holds every size and the triangular-index function, so the wire
  format is stated in exactly one place.
- **Key generation.** The oil space and the public-key seed are squeezed from SHAKE-256 over the
  secret seed; the central map is the AES-128-CTR keystream of the public-key seed; the oil-oil
  block is derived from the oil space and the central map. A key pair is therefore reproducible from
  its 32-byte seed alone. `S = P2 + P1·O + P1ᵀ·O`, and `P3` is read off `S` after the first of
  those two products only, as `upper(O·S + (O·S)ᵀ)`.
- **Signing.** Vinegar values are drawn from SHAKE-256 over the message, the salt, the secret seed
  and an attempt counter. The resulting oil system is solved by Gaussian elimination; a singular
  system simply advances the counter, up to 256 attempts.
- **Verification.** The public map is evaluated over the whole signature and compared against the
  message hash. `publicmap::evaluate` is a low-level primitive with a fixed-size contract and panics
  on a wrong-length input; `verify_expanded` is the entry point that validates caller-supplied bytes.
- **Dependencies.** `aes` + `ctr` for the keystream, `sha3` for SHAKE-256, `subtle` for the
  constant-time comparison, `zeroize` for wiping. AES-NI is detected at run time by the `aes` crate;
  VAES and GFNI are detected at run time by this crate, and every kernel has a portable fallback.

## Attribution

The parameter set, wire format and algorithmic structure follow the `pqov` reference implementation
(<https://github.com/pqov/pqov>), which is published under CC0 OR Apache-2.0. This crate is an
independent implementation of that specification and is released under the MIT licence; see
[LICENSE](https://github.com/r3e-network/uov-is-pkc/blob/main/LICENSE). Release notes are in
[CHANGELOG.md](https://github.com/r3e-network/uov-is-pkc/blob/main/CHANGELOG.md).
