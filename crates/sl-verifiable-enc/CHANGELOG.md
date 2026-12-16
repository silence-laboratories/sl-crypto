# Changelog

All notable changes to `sl-verifiable-enc` are documented in this file.

## [1.2.1] - 2026-12-16

### Security

- Upgraded `crypto-bigint` from 0.6 to 0.7 (0.7.12), which fixes timing
  variability in operations intended to be constant-time
  ([RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387)).
  This affected the modular multiplication of the secret plaintext in the
  labeled RSA encryption.

### Changed

- Replaced the deprecated `inv_mod` with the constant-time `invert_odd_mod`
  for the label inverse during decryption.
- Dropped the unused `rand_core` feature of `crypto-bigint`.
- The public API and the ciphertext format are unchanged.
