# Changelog

All notable changes to `sl-verifiable-enc` are documented in this file.

## [2.0.0] - Unreleased

This release contains breaking API changes. The serialized proof format is
unchanged: proofs produced by 1.2.0 deserialize, verify and decrypt with
2.0.0 

### Security

- `decrypt` now verifies the proof before decrypting. In 1.2.0 it decrypted
  the ciphertexts of an unverified proof.
- Every RSA private-key operation in `decrypt` is blinded with the RNG passed
  by the caller.
- Upgraded to `rsa 0.10`, whose private-key arithmetic is built on
  `crypto-bigint` instead of `num-bigint-dig`. RUSTSEC-2023-0071 (Marvin)
  no longer applies.
- Upgraded the crate's own big-integer arithmetic to `crypto-bigint 0.7.12`,
  which contains the constant-time fixes for RUSTSEC-2026-0387.
- RSA moduli below 2048 bits are rejected by the prover, the verifier and the
  decryptor with `RsaError::InvalidSecurityParam`. In 1.2.0 no minimum was
  enforced.
- Groups whose scalar encoding is not 32 bytes, and hash functions with an
  output longer than 32 bytes, are rejected with `RsaError::InvalidSizeParam`.
  With such parameters 1.2.0 produced proofs that verified but could not be
  decrypted.
- The prover wipes its random scalars, the blinded scalars, the per-round
  seeds and the RSA plaintext buffers when `encrypt_with_proof` returns.
- Malformed RSA inputs return errors instead of panicking.
- If a ciphertext of a verified proof fails to decrypt, `decrypt` tries the
  next round instead of aborting.

### Changed

- **Breaking:** `decrypt` takes a required RNG argument:
  `decrypt(q_point, rsa_privkey, label, rng)`. The RNG must be
  cryptographically secure.
- **Breaking:** `encrypt_with_proof` requires `G::Scalar: zeroize::Zeroize`.
  `k256::Scalar` implements it, and `curve25519_dalek::Scalar` implements it
  with the `zeroize` feature.
- **Breaking:** the re-exported `rsa` crate is now 0.10. Its key types are
  `rsa::PublicKey` and `rsa::PrivateKey`. `RsaPublicKey` and `RsaPrivateKey`
  remain as deprecated aliases in `rsa`.
- **Breaking:** RSA key generation with `rsa 0.10` needs a `rand_core 0.10`
  RNG, or `rsa::Generate` (`PrivateKey::generate()`: OS RNG via the default
  `getrandom` feature of `rsa`, 3072-bit keys).
  The RNG arguments of this crate are still `rand_core 0.6` generators, the
  version used by `ff`/`group` 0.13.
- **Breaking:** `HashFunction` is now based on `digest 0.11`, and the default
  hash `H = Sha256` is `sha2 0.11`'s `Sha256`. Pass `Sha256` from `sha2 0.11`
  (or rely on the default) when naming `H` explicitly.

### Removed

- **Breaking:** the unblinded `decrypt(q_point, rsa_privkey, label)` of 1.x.
  Use `decrypt` with an RNG.

### Migration from 1.x

```rust
// 1.x
let x = proof.decrypt(&q_point, &rsa_private_key, label)?;

// 2.0
let x = proof.decrypt(&q_point, &rsa_private_key, label, &mut rng)?;
```

```rust
// 1.x
use rsa::RsaPrivateKey;
let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048)?;

// 2.0 (rsa 0.10)
use rsa::{Generate, PrivateKey};
let rsa_private_key = PrivateKey::generate();
```

## [1.2.0] - 2026-11-04

This release was published as a minor version, but it is not compatible with
1.1.0: the proof format, the RSA padding and parts of the public API changed.
Proofs produced by 1.1.0 cannot be deserialized or verified by 1.2.0.

### Security

- RSA encryption uses OAEP with the proof's hash function instead of
  PKCS#1 v1.5.
- Each round uses its own pair of seeds instead of one seed shared by every
  round, and `verify` rejects proofs that repeat a commitment `g^r`.
- `verify` checks every round before returning instead of stopping at the
  first failing round, so its timing does not reveal which round failed.
- The label multiplication and inversion use `crypto-bigint` Montgomery
  arithmetic instead of `num-bigint-dig`, and the RSA plaintext has a fixed
  length of 64 bytes.

### Added

- `HashFunction` trait and the hash type parameter
  `VerifiableRsaEncryption<G, H = Sha256>`.
- Accessors `seeds()`, `proofs()`, `open_scalars()` and `security_param()`.
- `RsaError::UnsupportedVersion`.

### Changed

- The serialized format starts with a version byte (`2`) and stores the
  opened seed of every round.
- `security_param` is a `u16` and must be between
  `H::COLLISION_RESISTANCE_BITS` and `H::MAX_SECURITY_PARAM` (128 and 256 for
  SHA-256). An out-of-range value returns `RsaError::InvalidSecurityParam`
  instead of `RsaError::InvalidSizeParam`.

### Removed

- The public `SECURITY_PARAM` constant (replaced by
  `HashFunction::DEFAULT_SECURITY_PARAM`).
- Public access to the `seed`, `proofs` and `open_scalars` fields (use the
  accessors).

## [1.1.0] - 2026-01-13

### Added

- Initial published release of `sl-verifiable-enc`.
