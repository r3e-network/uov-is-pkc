# UOV-Is-pkc algebra checks

The [round-three UOV submission](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV_Specification_R3.pdf)
specifies the key transformation and signing equation in section 3. In
characteristic two subtraction is addition. We check one output equation
with arbitrary coefficients, so the result applies independently to each
of the 64 outputs. All field elements are four polynomial coefficients,
low bit first, reduced by `x^4 + x + 1`.

## Reproduce

From the crate root on Linux, run the following with Python 3.10 or newer,
Rust and Cargo 1.89.0 or newer and Coq 8.18.0 (`coqc`, `coqchk`) on PATH.

```sh
python3 formal/check.py
```

The command builds a locked Release library and a small Rust probe in
an isolated directory. It prints a JSON record on success. Save it with
shell redirection if needed. A failed compilation, assertion, dependency
check or proof gives a nonzero exit. The checks make no changes to the
library, key format, protocol parameters or node configuration. No secret
keys or network access are needed once Cargo dependencies are cached.

### Hosts that have Cargo or Coq, not both

`formal/check_split.py` runs the same two halves of `check.py` on separate
machines and hands the 304-byte Rust arithmetic table between them. Every
build, probe, comparison, proof, assumption audit and `coqchk` call is the one
`check.py` makes; only the process boundary moves.

```sh
python3 formal/check_split.py observe arithmetic.bin   # host with Cargo and rustc
python3 formal/check_split.py prove arithmetic.bin     # host with Coq 8.18.0
```

`observe` also refuses when the default and `portable` builds disagree or when
an input file changed while it ran. `prove` fails unless every required
statement is present and closed under the global context.

## What is checked

* The Coq model defines multiplication by polynomial shifts and reduction,
  establishes the field laws, and proves that reflecting a strictly lower
  entry above the diagonal preserves the quadratic form. The diagonal is
  counted once.
* Let `A = P1`, `B = P2`, `Y` be the oil space, `T = B + A Y`,
  `P3 = Upper(Yᵀ T)` and `S = T + Aᵀ Y`. The key generation order matters.
  For arbitrary dimensions, coefficients and inputs, if the oil vector
  solves the linear equation for vinegar vector `v` and target `h`,
  evaluating the public map at `(v + Y o, o)` gives `h`.
* The Rust probe emits multiplication, squaring, inverse and nonzero
  tables for Coq to compare to its field. It checks all 65,536 byte pairs
  for low-nibble normalization, packed multiplication and nibble writes.
  It also checks the byte dimensions, both upper triangle indices, and
  the selected vector implementation on batches containing every byte.
  It runs once in the default configuration and once with `--features portable`.
* The upper triangle index equals the cumulative row length. The model
  bounds the index for all matrix dimensions up to 96. It also proves
  the equivalence of one sum and its split into any consecutive windows,
  including 21 windows of 512 terms, a tail of 48, and the last 2,080
  coefficients read from the key. These statements assume that the stream
  supplies the same inputs in the same order.
* Pivot normalization with a nonzero pivot and addition of a scaled row
  both preserve solutions in the field model.
* Back substitution is proved for an arbitrary upper-triangular system
  with nonzero diagonal: the vector it returns satisfies every row, using
  the field inverse for the diagonal and values already solved below it.
* Coq checks the theorem dependencies and the concrete table agreement.
  A single field-table error and an out-of-order matrix transform have
  concrete negative examples.
  All checks are offline except the optional initial fetch of locked crates.

## Limits

The back-substitution theorem assumes the triangular shape and nonzero
pivots that elimination is meant to produce; it does not establish that the
elimination itself is correct for every input, that a public key came from a
seed, or that the scheme resists forgery. The coefficient equations are a
mathematical model. The bridge exercises compiled arithmetic, not the entire
Rust implementation, the compiler, the FFI, individual SIMD paths, side
channels, SHAKE or AES. Run the independent algebra tests, reference vectors,
ABI tests and fuzz targets as separate checks. Re-run this gate when the code
or compiler changes.
