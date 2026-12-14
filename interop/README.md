# UOV-Is-pkc cross-implementation checks

The [NIST round 3 submission](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV-R3.zip)
includes the C implementation under `UOV-R3/Reference_Implementation/Is_pkc/`.
This test compares its detached API with a specific release of the Rust shared
library. The check uses the full AES-128 counter mode and SHAKE256 with
`OV(16,160,64)-pkc`. It is independent of the fixtures in `tests/reference_vectors.rs`.

## Running the check

Use Linux with Python 3.10+, a C11 compiler, OpenSSL 3 development files and
the Rust toolchain supported by this crate. Run from the crate root.

```sh
cargo build --release --locked
python3 -B interop/check.py --library target/release/libuov_is_pkc.so
```

To use a local copy of the submission, add `--archive /path/to/UOV-R3.zip`.
The script checks SHA-256
`13a1c0e9b3c17022c79e611f27e1210471d7ee0a65b4df6cccb872e8b115c7b9`
before compiling any C source. A changed package requires manual review.
Compilation and execution take place in a temporary directory. On success
the script prints a JSON report including the hash of the tested library.
A compilation error, mismatch or missing case fails the process.

### Checking a deployed binary without the C toolchain

Use the same input cases to compare a Rust binary against a fixed digest of
the C responses, for example on Windows.

```powershell
python -B interop/check.py --library target/release/uov_is_pkc.dll --pinned
```

Generate the digest from the submission by feeding SHA-256 the public key,
secret key and detached signature for each case in order, without delimiters.
All three widths are fixed. The 122 responses have digest
`f9b6726688a859972514c789237c59b5a7306ca5d78d4317438625a5e4e62da4`.
The default run compares bytes directly, tests both verifiers and checks the
digest. Pinned mode checks the Rust verifier alone, including all 854
negative cases, and never downloads or compiles a reference library.

A library built by a `x86_64-pc-windows-gnullvm` toolchain imports
`libunwind.dll` from that toolchain's `bin` directory. Python 3.8 and later
do not search `PATH` for a dependency of a library loaded by full path, so
add the directory first:

```powershell
python -c "import os, runpy, sys; os.add_dll_directory(r'C:\toolchain\bin'); sys.argv=['check.py', '--library', 'target/release/uov_is_pkc.dll', '--pinned']; runpy.run_path('interop/check.py', run_name='__main__')"
```

### Checking the pinned digest against the reference without Rust

`interop/reference_only.py` compiles the submission exactly as the default
mode does, on a host that has a C compiler and OpenSSL but no Rust, runs the
same 122 cases through the reference and checks that its 854 rejections and
its response transcript match. Run it once per pinned digest.

```sh
python3 -B interop/reference_only.py [--archive /path/to/UOV-R3.zip]
```

Together with `check.py --pinned` on the Rust library, the two runs are the
default mode split across two hosts.

## Scope

Each deterministic case compares all bytes of the 66,576-byte public key,
348,704-byte secret key and 96-byte signature. The two verifiers each check
the other implementation's signature with its own public key. Both must
reject changes to the message, vinegar and oil coordinates, salt, public
seed and an active oil-square coefficient. The test also checks the distinct
error codes for a short signature. Inputs include the Neo startup vector
and messages close to SHAKE256 rate boundaries. All seeds and salts are
public test data. Only the test driver supplies the C randomness function.
Never link that function into an application.

The [round 3 specification](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV_Specification_R3.pdf)
allows counters 0 through 255. In the submission's `ov.c`, a successful solve
on the final attempt would still return an error because the attempt count
has already reached 256. Rust follows the inclusive range in the specification.
This test does not force that exceptional case. Agreement on these inputs
does not establish equivalence on all inputs or resistance to side channels.
