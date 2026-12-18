## `sl-verifiable-enc`: Verifiable encryption library

This library provides a generic implementation of verifiable RSA encryption. It allows for the encryption of scalar values from various elliptic curves while providing proofs of correct encryption. This is particularly useful in cryptographic protocols where you need to prove that an encrypted value corresponds to a public key without revealing the private key.

We use the verifiable encryption scheme from https://eprint.iacr.org/1999/008

### Features

- Generic over elliptic curves
- Uses RSA to be HSM-friendly

## Usage

Here's a basic example of how to use the library with the `secp256k1` curve:

```rust
use k256::{ProjectivePoint, Scalar};
use rand::SeedableRng;
use rsa::{Generate, PrivateKey};
use sha2::Sha256;
use sl_verifiable_enc::VerifiableRsaEncryption;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = rand::thread_rng();

    // Generate keys
    let private_key = Scalar::generate_vartime(&mut rng);
    let public_key = ProjectivePoint::GENERATOR * private_key;
    // `rsa` 0.10 takes `rand_core` 0.10 generators; `generate` uses the OS RNG
    // (`getrandom` feature of `rsa`) and creates a 3072-bit key.
    let rsa_private_key = PrivateKey::generate();
    let rsa_public_key = rsa_private_key.to_public_key();

    // Encrypt with proof
    let label = b"example-label";
    let verifiable_rsa: VerifiableRsaEncryption<ProjectivePoint, Sha256> = 
        VerifiableRsaEncryption::encrypt_with_proof(
            &private_key,
            &rsa_public_key,
            label,
            None,
            &mut rng,
        )?;

    // Verify the proof
    verifiable_rsa.verify(&public_key, &rsa_public_key, label)?;

    // Decrypt (the RNG blinds the RSA private-key operation)
    let decrypted_key =
        verifiable_rsa.decrypt(&public_key, &rsa_private_key, label, &mut rng)?;
    assert_eq!(private_key, decrypted_key);

    Ok(())
}
```

## Using with Different Curves

The library is generic over the curve type. Here's an example using the `curve25519`:

```rust
use curve25519_dalek::{EdwardsPoint, Scalar};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rsa::{Generate, PrivateKey};
use sha2::Sha256;
use sl_verifiable_enc::VerifiableRsaEncryption;
use group::Group;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = ChaCha20Rng::from_entropy();

    // Generate keys
    let private_key = Scalar::random(&mut rng);
    let public_key = EdwardsPoint::generator() * private_key;
    // `rsa` 0.10 takes `rand_core` 0.10 generators; `generate` uses the OS RNG
    // (`getrandom` feature of `rsa`) and creates a 3072-bit key.
    let rsa_private_key = PrivateKey::generate();
    let rsa_public_key = rsa_private_key.to_public_key();

    // Encrypt with proof
    let label = b"example-label";
    let verifiable_rsa: VerifiableRsaEncryption<EdwardsPoint, Sha256> = 
        VerifiableRsaEncryption::encrypt_with_proof(
            &private_key,
            &rsa_public_key,
            label,
            None,
            &mut rng,
        )?;

    // Verify the proof
    verifiable_rsa.verify(&public_key, &rsa_public_key, label)?;

    // Decrypt (the RNG blinds the RSA private-key operation)
    let decrypted_key =
        verifiable_rsa.decrypt(&public_key, &rsa_private_key, label, &mut rng)?;
    assert_eq!(private_key, decrypted_key);

    Ok(())
}
```


## Security Considerations

- The library uses constant-time operations where possible to mitigate timing attacks.
- The security parameter is derived from the hash function's collision resistance (default 128 bits for SHA-256) and can be adjusted up to the hash function's maximum output size.
- The security parameter is automatically validated to ensure it matches the hash function's security properties.
- Only groups with a 32-byte scalar encoding and hash functions with an output of at most 32 bytes are supported. Other instantiations are rejected with `RsaError::InvalidSizeParam`.
- RSA keys with a modulus below 2048 bits are rejected with `RsaError::InvalidSecurityParam` by the prover, the verifier and the decryptor.
- Always use cryptographically secure random number generators in production environments.
- The prover wipes its unopened scalars and seeds on return, so `encrypt_with_proof` requires the scalar type to implement `zeroize::Zeroize`.
- `decrypt` blinds every RSA private-key operation with the supplied RNG. Since 2.0 the RNG is a required argument; the unblinded `decrypt(q_point, rsa_privkey, label)` of 1.x no longer exists.
- Since 2.0 the crate is built on `rsa` 0.10, whose private-key arithmetic uses `crypto-bigint` instead of `num-bigint-dig`; [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) (Marvin) does not apply to it. A decryptor that accepts untrusted input should still not expose fine-grained response timing.
- The RNG arguments of this crate are `rand_core` 0.6 generators (the version used by `ff`/`group` 0.13). RSA keys for `rsa` 0.10 are generated with `rand_core` 0.10 generators or `rsa::Generate`.

## License

You can find the license [here](../../LICENSE)
