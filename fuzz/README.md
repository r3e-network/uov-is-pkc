# Bounded fuzzing of UOV-Is-pkc

The harnesses exercise the Rust library and its C ABI on local test inputs with
[libFuzzer](https://github.com/rust-fuzz/cargo-fuzz) and AddressSanitizer.
A passing run describes the inputs and time budget of that run. It cannot
establish unforgeability, constant-time execution or the absence of bugs.

| Target | Checks |
|---|---|
| `gf16_vectors` | Compare packed and unpacked operations with polynomial long division, including empty inputs and vector tails. |
| `gf16_solve` | Check rank and solutions for 0 through 64 equations against independent row swapping and field arithmetic. |
| `ffi_boundary` | Check exact return values, unchanged outputs on argument errors, null and empty messages, and key and signature bytes against Rust. |
| `verify_wire` | Compare compressed, expanded and C verification, require an authentic signature to pass and a known mutation to fail, and check all three wire lengths. |
| `sign_verify_roundtrip` | Vary salts, messages and seeds. Require deterministic signing for fixed inputs, agreement between both verifiers and rejection of a changed message. |

Verification checks the public map against the digest. Signing is deterministic
for a fixed secret key, salt and message. That does not imply a unique valid
signature per salt. Likewise, an expanded key of the correct size may be valid.
The harness rejects wrong lengths and checks exact-size expanded inputs against
the public equation. The ABI tests use real, disjoint allocations large enough
for every non-null pointer's declared size.

## Running

From the repository root on x86-64 Linux, with a C++ compiler and Rustup installed,

```sh
rustup toolchain install nightly-2026-11-21 --profile minimal
cargo +nightly-2026-11-21 install cargo-fuzz --version 0.13.2 --locked
bash fuzz/test_runner.sh
UOV_FUZZ_TOOLCHAIN=nightly-2026-11-21 bash fuzz/run.sh 120
```

The last argument is a positive integer number of seconds per target, with a
default of 120. The script seeds the ignored working corpora before the first
mutation. Seed inputs include a valid verification, a one-bit change, wire
lengths at both key boundaries, full-size signed messages, singular systems
and vector tails. It retains discovered inputs between runs. The fixed test
seeds and salts are public and must never be used for real keys.

Each target reports its execution count. A build failure, timeout on one
input, sanitizer finding or failed assertion makes the script exit nonzero.
To replay an input use the same checkout, toolchain and build settings.

```sh
cargo +nightly-2026-11-21 fuzz run verify_wire --sanitizer address fuzz/artifacts/verify_wire/crash-HASH
```

Replace `crash-HASH` with the filename printed by the failing process.
Keep the input and the complete log until a regression test covers it.
The fuzz workspace uses its own lockfile. Ordinary `cargo test` at the
repository root does not compile these targets.

## Windows with MSVC

The runner selects the MSVC target and locates the AddressSanitizer DLL
using Visual Studio's installation paths. Run it in Git Bash with the
MSVC toolchain and sanitizer runtime installed. Pass
`UOV_FUZZ_TOOLCHAIN=nightly-2026-11-21-x86_64-pc-windows-msvc` to select
a dated MSVC nightly.

The library also builds a C ABI shared object. On MSVC a global
`/include:main` breaks that link. The runner passes `--no-include-main-msvc`
and [build.rs](build.rs) restores the linker flag only for fuzz binaries.
