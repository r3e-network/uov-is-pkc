# uov-is-pkc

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
map are regenerated, which is what keeps it 66,576 bytes instead of 412,160. Verifying therefore
begins by expanding the key, which the library does internally — a caller never handles the expanded
form.

A 96-byte signature is the point of the scheme. It is what makes UOV usable as a blockchain
witness, where every byte of a signature is paid for and replicated.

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

## Using it from C

`include/uov_is_pkc.h` is the normative description of the interface. Every entry point takes
explicit buffer lengths and validates them before dereferencing, so a caller that passes a short
buffer gets `UOV_IS_PKC_INVALID_ARGUMENT` rather than an out-of-bounds access. No entry point lets a
panic escape: an internal fault is reported as `UOV_IS_PKC_INTERNAL_ERROR`, never as an abort.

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
```

The crate produces three artefacts: an `rlib` for Rust callers, a `cdylib` for dynamic linking, and a
`staticlib` for embedding. On Linux that is `libuov_is_pkc.so` and `libuov_is_pkc.a`; on Windows,
`uov_is_pkc.dll` and `uov_is_pkc.lib`.

## Correctness

This implementation is not merely interoperable with the `pqov` reference implementation — it
computes the same values. `tests/reference_vectors.rs` pins, for two independent key pairs, the
SHA-256 of the public key, the secret key and the expanded public key, and the full 96-byte
signature, all produced by the reference implementation at commit
`33fa5278754a32064c55901c3a17d48b06cc2351` compiled with `-D_OV16_160_64 -D_OV_PKC`. A single flipped
bit anywhere in 348,704 bytes of secret key fails the suite.

`tests/abi_smoke.c` compiles against the published header and exercises the real shared library, so
the header cannot drift from the implementation.

`examples/crosscheck.rs` compares this crate against a directory of intermediates dumped by a
reference driver, which is how the per-transform agreement was established:

```sh
cargo run --release --example crosscheck -- <dumpDir>
```

## Implementation notes

- **Field.** GF(16) = GF(2)[x]/(x⁴ + x + 1). A vector of `2k` elements occupies `k` bytes: element
  `i` lives in byte `i >> 1`, in the low nibble when `i` is even and in the high nibble when `i` is
  odd. Vector operations are table lookups over whole bytes, so no architecture-specific code is
  needed and there is nothing to dispatch at run time.
- **Constants.** `src/params.rs` holds every size and the triangular-index function, so the wire
  format is stated in exactly one place.
- **Key generation.** The oil space and the public-key seed are squeezed from SHAKE-256 over the
  secret seed; the central map is the AES-128-CTR keystream of the public-key seed; the oil-oil
  block is derived from the oil space and the central map. A key pair is therefore reproducible from
  its 32-byte seed alone.
- **Signing.** Vinegar values are drawn from SHAKE-256 over the message, the salt, the secret seed
  and an attempt counter. The resulting oil system is solved by Gaussian elimination; a singular
  system simply advances the counter, up to 256 attempts.
- **Verification.** The public map is evaluated over the whole signature and compared against the
  message hash in constant time, so a verifier leaks nothing about the expected value.
- **Secret material.** `SecretKey` is `Zeroize` + `ZeroizeOnDrop`, and the library clears its own
  working copies before returning. It cannot clear a caller's buffers, so a caller holding a secret
  key is responsible for clearing it.

## Attribution

The parameter set, wire format and algorithmic structure follow the `pqov` reference implementation
(<https://github.com/pqov/pqov>), which is published under CC0 OR Apache-2.0. This crate is an
independent implementation of that specification and is released under the MIT licence; see
[LICENSE](LICENSE).
