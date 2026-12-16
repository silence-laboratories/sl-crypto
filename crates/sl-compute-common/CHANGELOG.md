# Changelog

All notable changes to `sl-compute-common` are documented in this file.

## [2.0.0-pre.1] - 2026-12-16

### Security

- Upgraded `crypto-bigint` from 0.6 to 0.7 (0.7.12), which fixes timing
  variability in operations intended to be constant-time
  ([RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387)).

### Changed

- **Breaking:** `FieldElement` is now `crypto_bigint::U64` from
  `crypto-bigint` 0.7. Code that passes `crypto-bigint` 0.6 values, or relies
  on 0.6 method signatures through `FieldElement` (for example
  `to_le_bytes()`, which now returns `EncodedUint`), must be updated.
- **Breaking:** the `serde` feature no longer enables `crypto-bigint/serde`.
  No type of this crate serializes a `crypto-bigint` value.
