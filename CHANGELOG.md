# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2] - 2026-12-15

### Added

- Unit tests for the wiping workspace: zero initialization, mutable access, and
  zeroization on drop, with the drop test checked under Miri.
- Unit tests for redacted `Debug` formatting of keys and signatures,
  `SecretKey::zeroize`, and `Error` messages.

### Notes

- No library API, cryptographic behaviour, or wire-format changes.

## [0.1.1] - 2026-12-15

### Changed

- Migrated the crate to Rust edition 2024; the declared MSRV remains Rust 1.89.
- Standardised crates.io metadata and documentation: added `authors`, configured
  docs.rs to document all features, excluded repository-only automation from the
  package, added README badges and installation instructions, and added absolute
  repository links plus `CHANGELOG.md` and `SECURITY.md`.
- Linked the crate documentation's validation reference to the repository copy.

### Notes

- No library API, cryptographic behaviour, or wire-format changes.

## [0.1.0] - 2026-12-15

### Added

- Initial release of `UOV-Is-pkc` (`OV(16,160,64)-pkc`): key generation, signing,
  one-shot and expanded-key verification, and a C ABI.
- Runtime-dispatched GFNI, AVX2, VAES and PCLMULQDQ kernels with portable fallbacks.
- Reference vectors, NIST round 3 KAT tests, deterministic randomised interop checks,
  property and allocation tests, fuzz targets, and Coq proofs of the field model,
  key transforms, elimination row operations and upper-triangular back substitution.
