# UOV-Is-pkc validation contract

The release target is OV(16,160,64)-pkc with the round-three wire format.
Key generation consumes a 32-byte seed. Signing consumes a fresh 16-byte salt.
Public keys, expanded secret keys and signatures remain 66,576, 348,704 and
96 bytes. Existing seed backups and signatures require no migration.
Applications must authenticate any imported key material. A size check
alone does not validate the provenance of a secret key or an expanded map.

## Required behavior

* The C ABI validates declared sizes and rejects overlapping outputs,
  address wrap and impossible message lengths with -2 before borrowing
  buffers. Nonempty buffers still require real, live, initialized storage
  for reads and exclusive writable storage for outputs. No size test can
  determine the allocation behind a C pointer. Errors leave outputs alone.
* Each elimination row has room for 64 field elements. An oversized square
  system fails its Rust argument check before dispatch. Check dimension
  products for overflow in both profiles. Empty vector runs are no-ops.
* The portable GF(16) path uses fixed arithmetic for secret multipliers.
  Public evaluation may group by public values. Verification must allocate
  zero bytes on both paths, including through the C interface.
* Every run-time-dispatched kernel checks the complete instruction set it
  executes. The fused VAES public fold requires GFNI in addition to the VAES
  stream's features; a VAES processor without GFNI uses the windowed evaluator.
* An exhausted signer returns -3 without serializing a failed sample.
  Known secret buffers should be wiped on drop, including SHAKE-256 sponge
  states via the `sha3` crate's `zeroize` feature. Retry count remains
  observable. Neither functional tests nor the algebraic proofs certify
  machine-level timing, the compiler, raw pointers or all secret copies.
* Repeating the same signing inputs reproduces the signature. Both verifiers
  check the public equation. They make no uniqueness claim about its preimages.

## Reproduction

Run `cargo test --locked`, `cargo test --release --locked` and
`cargo test --release --locked --features portable`. The portable feature
bypasses this library's GFNI and VAES dispatch. Dependencies can still use
hardware acceleration. Check the C header against the shared library, run the
pinned cross-implementation test, and run `interop/check.py --random COUNT`
against the C reference for deterministic randomized differential cases. Run
`interop/nist_kat.py` against the standard `PQCsignKAT_348704.rsp` for the
full 100-case NIST KAT. Cross-check non-x86 compilation with
`RUSTFLAGS="-D warnings"` for `wasm32-unknown-unknown` and
`aarch64-unknown-linux-gnu`. Test and production toolchains should use the
same lockfile. Run the proof and fuzz commands from their respective
directories as described in the companion guides.
