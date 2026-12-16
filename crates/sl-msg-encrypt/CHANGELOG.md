# Changelog

All notable changes to `sl-msg-encrypt` are documented in this file.

## [0.2.0-pre.6] - 2026-12-16

### Added

- Added `ml::Builder::new_from_seed(&[u8; 64])`, which creates a builder from
  a FIPS 203 key generation seed `d ‖ z` (`ML-KEM.KeyGen_internal(d, z)`).
  The same seed always yields the same key pair, so a caller can store the
  seed instead of the key pair and recreate the builder later. The seed is as
  secret as the decapsulation key. Given the same 64 bytes, it produces the
  same key pair as `Builder::new` with an RNG that returns those bytes.

### Changed

- Enabled the `deterministic` feature of `ml-kem` (with the `ml-kem` feature).
