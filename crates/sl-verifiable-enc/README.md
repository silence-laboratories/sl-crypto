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
use rsa::RsaPrivateKey;
use sha2::Sha256;
use sl_verifiable_enc::VerifiableRsaEncryption;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = rand::thread_rng();

    // Generate keys
    let private_key = Scalar::generate_vartime(&mut rng);
    let public_key = ProjectivePoint::GENERATOR * private_key;
    let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048)?;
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
        verifiable_rsa.decrypt_blinded(&public_key, &rsa_private_key, label, &mut rng)?;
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
use rsa::RsaPrivateKey;
use sha2::Sha256;
use sl_verifiable_enc::VerifiableRsaEncryption;
use group::Group;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = ChaCha20Rng::from_entropy();

    // Generate keys
    let private_key = Scalar::random(&mut rng);
    let public_key = EdwardsPoint::generator() * private_key;
    let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048)?;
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
        verifiable_rsa.decrypt_blinded(&public_key, &rsa_private_key, label, &mut rng)?;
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
- Decrypt with `decrypt_blinded`. It blinds every RSA private-key operation with the supplied RNG. The older `decrypt` is deprecated because it runs the private-key operation unblinded.
- Blinding does not make the underlying `rsa` 0.9 arithmetic constant time ([RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)). A decryptor that accepts untrusted input should be rate limited or run offline, and should not expose fine-grained response timing.

## License

You can find the license [here](../../LICENSE)
