# Security Policy

## Supported versions

Security fixes are applied to the latest published release on crates.io.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Report it privately through
[GitHub Security Advisories](https://github.com/r3e-network/uov-is-pkc/security/advisories/new)
with the affected version, reproduction steps, and impact. Please allow time for a fix and
coordinated disclosure before publishing details.

## Scope and limitations

This crate is an independent implementation of `OV(16,160,64)-pkc`. It has not been
independently audited. The checked contracts, proof boundaries, and timing limitations are
described in [README.md](README.md) and [VALIDATION.md](VALIDATION.md). Machine-level timing,
compiler behaviour, and caller handling of seeds and salts are outside the guarantees of the
test suite.
