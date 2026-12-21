# Changelog

All notable changes to `sl-verifiable-enc` are documented in this file.

## [2.0.0] - Unreleased

This release contains breaking API changes. The serialized proof format is
unchanged: proofs produced by 1.2.1 deserialize, verify and decrypt with
2.0.0

### Security

- `decrypt` now verifies the proof before decrypting. In 1.2.1 it decrypted
  the ciphertexts of an unverified proof.
- Every RSA private-key operation in `decrypt` is blinded with the RNG passed
  by the caller.
- Upgraded to `rsa 0.10`, whose private-key arithmetic is built on
  `crypto-bigint` instead of `num-bigint-dig`. RUSTSEC-2023-0071 (Marvin)
  no longer applies.
- RSA moduli below 2048 bits are rejected by the prover, the verifier and the
  decryptor with `RsaError::InvalidSecurityParam`. In 1.2.1 no minimum was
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
