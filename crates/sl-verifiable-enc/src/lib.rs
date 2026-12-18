// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.
//

//! # Verifiable RSA Encryption This crate provides a simple
//! implementation of verifiable RSA encryption. The implementation is
//! based on the paper [Verifiable RSA
//! Encryption](https://eprint.iacr.org/1999/008)
//
#[doc = include_str!("../README.md")]
//
use core::{marker::PhantomData, mem::size_of, ops::Index};

use crypto_bigint::BoxedUint;
use digest::{Digest, OutputSizeUser};
use ff::{Field, PrimeField};
use group::{Group, GroupEncoding};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rand_core::CryptoRngCore;
use rsa::{traits::PublicKeyParts, Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

const VERSION: u8 = 2;

/// Byte length of the scalar encoding supported by this implementation.
const SCALAR_BYTES: usize = 32;

/// Maximum byte length of the label hash supported by this implementation.
const LABEL_HASH_MAX_BYTES: usize = 32;

/// Byte length of the RSA-OAEP plaintext: the low bytes of (m * label) mod n.
///
/// The product is not reduced by a 2048-bit (or larger) modulus and fits
/// in this many bytes only while m is at most [`SCALAR_BYTES`] and the label
/// hash at most [`LABEL_HASH_MAX_BYTES`] long. [`check_sizes`] enforces that.
const PLAINTEXT_FIXED_LEN: usize = SCALAR_BYTES + LABEL_HASH_MAX_BYTES;

/// Minimum accepted RSA modulus size in bits.
const MIN_RSA_MODULUS_BITS: usize = 2048;

/// Reject instantiations whose scalar encoding or hash output does not match
/// the fixed plaintext layout.
///
/// With a longer scalar or hash the plaintext would be a truncation of
/// (m * label): the verifier truncates the same way, so the proof would
/// verify while the ciphertext could not be decrypted to the scalar.
const fn check_sizes(
    scalar_len: usize,
    hash_len: usize,
) -> Result<(), RsaError> {
    if scalar_len != SCALAR_BYTES || hash_len > LABEL_HASH_MAX_BYTES {
        return Err(RsaError::InvalidSizeParam);
    }
    Ok(())
}

/// Trait for hash functions used in verifiable RSA encryption.
///
/// This trait defines the security properties of a hash function:
/// - `COLLISION_RESISTANCE_BITS`: The collision resistance in bits (typically output_size / 2)
/// - `MAX_SECURITY_PARAM`: Maximum security parameter (hash output size in bits)
/// - `DEFAULT_SECURITY_PARAM`: Default security parameter (collision resistance)
pub trait HashFunction:
    Digest
    + OutputSizeUser
    + digest::FixedOutputReset
    + digest::DynDigest
    + Send
    + Sync
    + 'static
    + Clone
{
    /// Collision resistance in bits (birthday bound).
    /// For most hash functions, this is OUTPUT_SIZE_BITS / 2.
    const COLLISION_RESISTANCE_BITS: u16;

    /// Maximum security parameter in bits (hash output size).
    /// This is the maximum number of bits we can extract from the hash output.
    const MAX_SECURITY_PARAM: u16;

    /// Default security parameter (collision resistance).
    /// This is the recommended security parameter for the hash function.
    const DEFAULT_SECURITY_PARAM: u16 = Self::COLLISION_RESISTANCE_BITS;
}

impl HashFunction for Sha256 {
    /// SHA-256 has 128 bits of collision resistance (birthday bound).
    const COLLISION_RESISTANCE_BITS: u16 = 128;

    /// SHA-256 outputs 256 bits, so we can extract up to 256 bits.
    const MAX_SECURITY_PARAM: u16 = 256;
}

// Re-Exports
pub use rsa;

// Intentionally not giving too much information about the error
#[derive(Debug, Error)]
pub enum RsaError {
    #[error("Error during encryption")]
    EncError,
    #[error("Error during decryption")]
    DecError,
    #[error("Invalid label inverse")]
    InvalidLabel,
    #[error("Verification failed")]
    VerificationFailed,
    #[error("Invalid SIZE parameter: the scalar encoding must be 32 bytes and the hash output at most 32 bytes")]
    InvalidSizeParam,
    #[error("(de)Serialization error")]
    SerdeError(String),
    #[error("Invalid Security Parameter: must be at least the hash function's collision resistance and not exceed its maximum output size")]
    InvalidSecurityParam,
    #[error("Unsupported version")]
    UnsupportedVersion,
}

pub struct ProofData<G: Group + GroupEncoding> {
    g_r: G::Repr,
    enc_x_r: Vec<u8>,
    enc_r: Vec<u8>,
}

pub struct VerifiableRsaEncryption<G, H = Sha256>
where
    G: Group + GroupEncoding + ConstantTimeEq,
    G::Scalar: ConditionallySelectable,
    H: HashFunction,
{
    proofs: Vec<ProofData<G>>,
    open_scalars: Vec<G::Scalar>,
    seeds: Vec<[u8; 32]>,
    security_param: u16,
    _phantom: PhantomData<H>,
}

impl<G, H> VerifiableRsaEncryption<G, H>
where
    G: Group + GroupEncoding + ConstantTimeEq,
    G::Scalar: ConditionallySelectable,
    H: HashFunction,
{
    /// Check that `G::Scalar` and `H` fit the fixed plaintext layout.
    fn check_instantiation() -> Result<(), RsaError> {
        check_sizes(
            size_of::<<G::Scalar as PrimeField>::Repr>(),
            <H as Digest>::output_size(),
        )
    }

    pub fn encrypt_with_proof<R: CryptoRngCore>(
        x: &G::Scalar,
        rsa_pubkey: &RsaPublicKey,
        label: &[u8],
        security_param: Option<usize>,
        rng: &mut R,
    ) -> Result<Self, RsaError>
    where
        G::Scalar: Zeroize,
    {
        Self::check_instantiation()?;

        let security_param: u16 = security_param
            .map(|s| s as u16)
            .unwrap_or(H::DEFAULT_SECURITY_PARAM);

        if security_param < H::COLLISION_RESISTANCE_BITS {
            return Err(RsaError::InvalidSecurityParam);
        }

        if security_param > H::MAX_SECURITY_PARAM {
            return Err(RsaError::InvalidSecurityParam);
        }

        if rsa_pubkey.n().bits() < MIN_RSA_MODULUS_BITS {
            return Err(RsaError::InvalidSecurityParam);
        }

        let q_point = G::generator() * x;

        let r_list: Zeroizing<Vec<G::Scalar>> = Zeroizing::new(
            (0..security_param as usize)
                .map(|_| G::Scalar::random(&mut *rng))
                .collect(),
        );

        let x_plus_r_list: Zeroizing<Vec<G::Scalar>> =
            Zeroizing::new(r_list.iter().map(|r| *x + r).collect());

        let seed_0_list: Zeroizing<Vec<[u8; 32]>> = Zeroizing::new(
            (0..security_param as usize).map(|_| rng.gen()).collect(),
        );

        let seed_1_list: Zeroizing<Vec<[u8; 32]>> = Zeroizing::new(
            (0..security_param as usize).map(|_| rng.gen()).collect(),
        );

        let mut proofs = Vec::with_capacity(security_param as usize);
        for i in 0..security_param as usize {
            let r = &r_list[i];
            let x_plus_r = &x_plus_r_list[i];

            let g_r = G::generator() * r;
            let enc_r = rsa_encrypt_with_label::<H>(
                r.to_repr(),
                label,
                rsa_pubkey,
                seed_0_list[i],
            )?;
            let enc_x_plus_r = rsa_encrypt_with_label::<H>(
                x_plus_r.to_repr(),
                label,
                rsa_pubkey,
                seed_1_list[i],
            )?;

            proofs.push(ProofData {
                g_r: g_r.to_bytes(),
                enc_x_r: enc_x_plus_r,
                enc_r,
            });
        }
        let challenge = Self::challenge(&q_point, label, &proofs);
        let mut open_scalars = Vec::with_capacity(security_param as usize);
        let mut seeds = Vec::with_capacity(security_param as usize);
        for i in 0..security_param as usize {
            let choice_bit = challenge.extract_bit(i);
            let selected = G::Scalar::conditional_select(
                &r_list[i],
                &x_plus_r_list[i],
                choice_bit,
            );
            open_scalars.push(selected);
            let selected_seed = <[u8; 32]>::conditional_select(
                &seed_0_list[i],
                &seed_1_list[i],
                choice_bit,
            );
            seeds.push(selected_seed);
        }

        Ok(Self {
            open_scalars,
            proofs,
            seeds,
            security_param,
            _phantom: PhantomData,
        })
    }

    /// Get a reference to the seeds.
    pub fn seeds(&self) -> &[[u8; 32]] {
        &self.seeds
    }

    /// Get a reference to the proofs.
    pub fn proofs(&self) -> &[ProofData<G>] {
        &self.proofs
    }

    /// Get a reference to the open scalars.
    pub fn open_scalars(&self) -> &[G::Scalar] {
        &self.open_scalars
    }

    /// Get the security parameter.
    pub fn security_param(&self) -> u16 {
        self.security_param
    }

    /// Get mutable access to proofs (for testing only).
    #[cfg(test)]
    pub fn proofs_mut(&mut self) -> &mut Vec<ProofData<G>> {
        &mut self.proofs
    }

    pub fn verify(
        &self,
        q_point: &G,
        rsa_pubkey: &RsaPublicKey,
        label: &[u8],
    ) -> Result<(), RsaError> {
        Self::check_instantiation()?;

        // Validate that proofs and open_scalars have the correct length
        if self.proofs.len() != self.security_param as usize {
            return Err(RsaError::VerificationFailed);
        }
        if self.open_scalars.len() != self.security_param as usize {
            return Err(RsaError::VerificationFailed);
        }
        if rsa_pubkey.n().bits() < MIN_RSA_MODULUS_BITS {
            return Err(RsaError::InvalidSecurityParam);
        }

        // Check proof uniqueness to prevent nonce reuse attacks
        // Allowing early return as there is no leakage of sensitive information
        for (i, proof) in self.proofs.iter().enumerate() {
            let gr = proof.g_r.as_ref();
            if let Some(rest) = self.proofs.get(i + 1..) {
                if rest.iter().any(|p| p.g_r.as_ref() == gr) {
                    return Err(RsaError::VerificationFailed);
                }
            }
        }

        let challenge = Self::challenge(q_point, label, &self.proofs);
        let mut verified = Choice::from(1u8);
        for i in 0..self.security_param as usize {
            let proof = &self.proofs[i];
            let open_scalar = &self.open_scalars[i];
            let scalar_expo = G::generator() * open_scalar;
            let choice_bit = challenge.extract_bit(i);
            let enc_open_scalar = rsa_encrypt_with_label::<H>(
                open_scalar.to_repr(),
                label,
                rsa_pubkey,
                self.seeds[i],
            )?;

            let g_r_option = G::from_bytes(&proof.g_r);
            verified &= g_r_option.is_some();

            let g_r = if g_r_option.is_some().unwrap_u8() == 1 {
                g_r_option.unwrap()
            } else {
                G::identity()
            };

            // If choice bit is 0
            let cond_a = {
                let cond1 = g_r.ct_eq(&scalar_expo);
                let cond2 = proof.enc_r.ct_eq(&enc_open_scalar);
                cond1 & cond2
            };
            // If choice bit is 1
            let cond_b = {
                let calc_scalar_expo = *q_point + g_r;
                let cond1 = calc_scalar_expo.ct_eq(&scalar_expo);
                let cond2 = proof.enc_x_r.ct_eq(&enc_open_scalar);
                cond1 & cond2
            };

            let is_valid_proof =
                Choice::conditional_select(&cond_a, &cond_b, choice_bit);

            verified &= is_valid_proof;
        }

        if bool::from(verified) {
            Ok(())
        } else {
            Err(RsaError::VerificationFailed)
        }
    }

    /// Verify the proof and decrypt the scalar, without blinding the RSA
    /// private-key operation.
    ///
    /// The `rsa` 0.9 private-key operation is not constant time
    /// (RUSTSEC-2023-0071). Without blinding its running time depends
    /// directly on the ciphertext, part of which is chosen by the prover
    /// even for a proof that verifies. Use [`Self::decrypt_blinded`].
    #[deprecated(
        since = "1.2.0",
        note = "RSA private-key operation is not blinded (RUSTSEC-2023-0071); use decrypt_blinded"
    )]
    pub fn decrypt(
        &self,
        q_point: &G,
        rsa_privkey: &RsaPrivateKey,
        label: &[u8],
    ) -> Result<G::Scalar, RsaError> {
        self.decrypt_inner(
            q_point,
            rsa_privkey,
            label,
            Option::<&mut ChaCha20Rng>::None,
        )
    }

    /// Verify the proof and decrypt the scalar, blinding every RSA
    /// private-key operation with randomness from `rng`.
    ///
    /// `rng` must be a cryptographically secure generator; the blinding
    /// factors must be unpredictable to the party that supplied the
    /// ciphertexts.
    ///
    /// Blinding decorrelates the running time of the private-key operation
    /// from the ciphertext. It does not make the underlying `rsa` 0.9
    /// arithmetic constant time (RUSTSEC-2023-0071), so a decryptor that
    /// processes untrusted input should additionally be rate limited or run
    /// offline.
    pub fn decrypt_blinded<R: CryptoRngCore>(
        &self,
        q_point: &G,
        rsa_privkey: &RsaPrivateKey,
        label: &[u8],
        rng: &mut R,
    ) -> Result<G::Scalar, RsaError> {
        self.decrypt_inner(q_point, rsa_privkey, label, Some(rng))
    }

    fn decrypt_inner<R: CryptoRngCore>(
        &self,
        q_point: &G,
        rsa_privkey: &RsaPrivateKey,
        label: &[u8],
        mut rng: Option<&mut R>,
    ) -> Result<G::Scalar, RsaError> {
        Self::check_instantiation()?;

        if self.proofs.len() != self.security_param as usize {
            return Err(RsaError::VerificationFailed);
        }

        self.verify(q_point, &rsa_privkey.to_public_key(), label)?;

        for proof in &self.proofs {
            let enc_r = &proof.enc_r;
            let enc_x_r = &proof.enc_x_r;

            let Ok(r) = rsa_decrypt_with_label::<H, R>(
                enc_r,
                label,
                rsa_privkey,
                rng.as_deref_mut(),
            ) else {
                continue;
            };

            // If r is not a valid scalar, continue. We expect at least one of the proofs to be valid, assuming the proofs are verified.
            let r = if let Some(r) = decode_scalar::<G::Scalar>(&r) {
                r
            } else {
                continue;
            };

            let Ok(x_plus_r) = rsa_decrypt_with_label::<H, R>(
                enc_x_r,
                label,
                rsa_privkey,
                rng.as_deref_mut(),
            ) else {
                continue;
            };

            let x_plus_r = if let Some(x_plus_r) =
                decode_scalar::<G::Scalar>(&x_plus_r)
            {
                x_plus_r
            } else {
                continue;
            };

            let x = x_plus_r - r;
            let calc_public_point = G::generator() * x;
            if calc_public_point == *q_point {
                return Ok(x);
            }
        }

        Err(RsaError::DecError)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        // Validate invariants before serialization
        // These checks ensure the struct is in a valid state
        debug_assert_eq!(
            self.proofs.len(),
            self.security_param as usize,
            "proofs length must match security_param"
        );
        debug_assert_eq!(
            self.open_scalars.len(),
            self.security_param as usize,
            "open_scalars length must match security_param"
        );
        debug_assert_eq!(
            self.seeds.len(),
            self.security_param as usize,
            "seeds length must match security_param"
        );
        debug_assert!(!self.proofs.is_empty(), "proofs must not be empty");

        // In release builds, if invariants are violated, we still try to serialize
        // but the result may be invalid. This is a defensive measure.
        if self.proofs.is_empty() {
            return Vec::new();
        }

        let mut bytes = Vec::new();
        bytes.push(VERSION);
        // Adding the sizes
        // Security parameter, g_r size, enc_x_r size (will be same as enc_r size) and scalar size
        bytes.extend_from_slice(&self.security_param.to_be_bytes());
        bytes.extend_from_slice(
            &(self.proofs[0].g_r.as_ref().len() as u16).to_be_bytes(),
        );
        bytes.extend_from_slice(
            &(self.proofs[0].enc_x_r.len() as u16).to_be_bytes(),
        );
        bytes.extend_from_slice(
            &(size_of::<<G::Scalar as PrimeField>::Repr>() as u16)
                .to_be_bytes(),
        );
        for proof in &self.proofs {
            bytes.extend_from_slice(proof.g_r.as_ref());
            bytes.extend_from_slice(proof.enc_x_r.as_ref());
            bytes.extend_from_slice(proof.enc_r.as_ref());
        }
        for scalar in &self.open_scalars {
            bytes.extend_from_slice(scalar.to_repr().as_ref());
        }
        for seed in &self.seeds {
            bytes.extend_from_slice(seed);
        }

        bytes
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, RsaError> {
        if data.len() < 1 + 32 + 8 {
            // 1 (version) + 32 (seed) + 8 (4 * u16 sizes)
            return Err(RsaError::SerdeError(
                "Input data too short".to_string(),
            ));
        }

        // Check version
        if data[0] != VERSION {
            return Err(RsaError::UnsupportedVersion);
        }

        let res = || {
            let mut offset = 1;
            // Read sizes
            let security_param =
                u16::from_be_bytes([data[offset], data[offset + 1]]);
            offset += 2;
            let g_r_size =
                u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
            offset += 2;
            let enc_size =
                u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
            offset += 2;
            let scalar_size =
                u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
            offset += 2;

            if scalar_size
                != core::mem::size_of::<<G::Scalar as PrimeField>::Repr>()
            {
                return Err("Inconsistent scalar size");
            }

            if g_r_size != core::mem::size_of::<G::Repr>() {
                return Err("Inconsistent g_r size");
            }

            // Calculate number of proofs and open scalars
            let proof_size = g_r_size + 2 * enc_size;
            let remaining_data = data.len() - offset;
            let num_proofs = remaining_data / (proof_size + scalar_size + 32);

            if security_param < H::COLLISION_RESISTANCE_BITS {
                return Err("Security param must be at least the hash function's collision resistance");
            }
            if security_param > H::MAX_SECURITY_PARAM {
                return Err("Security param exceeds hash function's maximum output size");
            }

            if num_proofs != security_param as usize {
                return Err("Inconsistent number of proofs, must be equal to the security parameter");
            }

            if remaining_data % (proof_size + scalar_size + 32) != 0 {
                return Err("Inconsistent data length");
            }

            // Read proofs
            let mut proofs = Vec::with_capacity(num_proofs);
            for _ in 0..num_proofs {
                if offset + proof_size > data.len() {
                    return Err(
                        "Unexpected end of data while reading proofs",
                    );
                }

                let mut g_r = G::Repr::default();
                g_r.as_mut()
                    .copy_from_slice(&data[offset..offset + g_r_size]);

                offset += g_r_size;
                let enc_x_r = data[offset..offset + enc_size].to_vec();
                offset += enc_size;

                let enc_r = data[offset..offset + enc_size].to_vec();
                offset += enc_size;

                proofs.push(ProofData {
                    g_r,
                    enc_x_r,
                    enc_r,
                });
            }

            // Read open scalars
            let mut open_scalars = Vec::with_capacity(num_proofs);
            let scalar_size = size_of::<<G::Scalar as PrimeField>::Repr>();
            for _ in 0..num_proofs {
                if offset + scalar_size > data.len() {
                    return Err(
                        "Unexpected end of data while reading scalars",
                    );
                }
                let scalar =
                    decode_scalar(&data[offset..offset + scalar_size])
                        .ok_or("Invalid scalar")?;
                offset += scalar_size;
                open_scalars.push(scalar);
            }

            // Read seeds
            let mut seeds = Vec::with_capacity(num_proofs);
            for _ in 0..num_proofs {
                if offset + 32 > data.len() {
                    return Err(
                        "Unexpected end of data while reading scalars",
                    );
                }
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&data[offset..offset + 32]);
                offset += 32;
                seeds.push(seed);
            }

            // Final validation: ensure lengths match security_param
            if proofs.len() != security_param as usize {
                return Err(
                    "Proofs length does not match security parameter",
                );
            }
            if open_scalars.len() != security_param as usize {
                return Err(
                    "Open scalars length does not match security parameter",
                );
            }
            if seeds.len() != security_param as usize {
                return Err("Seeds length does not match security parameter");
            }

            Ok(Self {
                proofs,
                open_scalars,
                seeds,
                security_param,
                _phantom: PhantomData,
            })
        };
        res().map_err(|e| RsaError::SerdeError(e.to_string()))
    }

    fn challenge(
        q_point: &G,
        label: &[u8],
        proofs: &[ProofData<G>],
    ) -> Vec<u8> {
        let mut hasher = H::new();
        Digest::update(&mut hasher, b"Verified-RSA-encryption");
        Digest::update(&mut hasher, q_point.to_bytes());
        for proof in proofs {
            Digest::update(&mut hasher, proof.g_r);
            Digest::update(&mut hasher, &proof.enc_x_r);
            Digest::update(&mut hasher, &proof.enc_r);
        }
        Digest::update(&mut hasher, label);
        hasher.finalize().to_vec()
    }
}

fn rsa_encrypt_with_label<H: HashFunction>(
    m: impl AsRef<[u8]>,
    label: &[u8],
    rsa_pubkey: &RsaPublicKey,
    seed: [u8; 32],
) -> Result<Vec<u8>, RsaError> {
    let mut rng = ChaCha20Rng::from_seed(seed);

    // Convert modulus n to BoxedUint
    let n = rsa_pubkey.n();
    let n_bytes = n.to_bytes_be();
    let n_uint = BoxedUint::from_be_slice(&n_bytes, n.bits() as u32)
        .map_err(|_| RsaError::EncError)?;

    // Montgomery reduction (which makes constant-time modulo possible) mathematically
    // requires the modulus n to be coprime to the "base" used for representation
    // (typically a power of 2). Since the base is a power of 2, n must not share any factors with 2.
    // Therefore, n must be odd.
    let n_odd = n_uint.to_odd().into_option().ok_or(RsaError::EncError)?;

    // Convert message m to BoxedUint
    let m_int = BoxedUint::from_be_slice(m.as_ref(), n.bits() as u32)
        .map_err(|_| RsaError::EncError)?;

    // Convert label to BoxedUint
    let label_int = label_int_from_bytes::<H>(label, n.bits() as u32)
        .ok_or(RsaError::EncError)?;

    // Compute plaintext = (m * label) % n
    let plaintext = m_int.mul_mod(&label_int, &n_odd);

    let plaintext_bytes = Zeroizing::new(plaintext.to_be_bytes());
    // (m * label) mod n is at most 64 bytes and is always in the least significant
    // bytes of the full-width representation.
    // Extract the last 64 bytes in constant time.

    //len is the length of the plaintext in bytes which is the mod size.
    let len = plaintext_bytes.len();
    if len < PLAINTEXT_FIXED_LEN {
        return Err(RsaError::EncError);
    }
    let start = len - PLAINTEXT_FIXED_LEN;
    let mut fixed_plaintext = Zeroizing::new([0u8; PLAINTEXT_FIXED_LEN]);
    fixed_plaintext.copy_from_slice(&plaintext_bytes[start..]);

    let padding = Oaep::new::<H>();
    rsa_pubkey
        .encrypt(&mut rng, padding, fixed_plaintext.as_slice())
        .map_err(|_| RsaError::EncError)
}

fn rsa_decrypt_with_label<H: HashFunction, R: CryptoRngCore>(
    ciphertext: &[u8],
    label: &[u8],
    rsa_privkey: &RsaPrivateKey,
    rng: Option<&mut R>,
) -> Result<Vec<u8>, RsaError> {
    let padding = Oaep::new::<H>();
    // With an RNG the private-key operation is blinded; without one it runs
    // directly on the caller-supplied ciphertext (legacy `decrypt` path).
    let plaintext_bytes = match rng {
        Some(rng) => rsa_privkey.decrypt_blinded(rng, padding, ciphertext),
        None => rsa_privkey.decrypt(padding, ciphertext),
    }
    .map_err(|_| RsaError::DecError)?;

    let n = rsa_privkey.n();
    let n_bytes = n.to_bytes_be();
    // Using n bits precision
    let n_uint = BoxedUint::from_be_slice(&n_bytes, n.bits() as u32)
        .map_err(|_| RsaError::DecError)?;

    let n_odd = n_uint.to_odd().into_option().ok_or(RsaError::DecError)?;

    let label_int = label_int_from_bytes::<H>(label, n.bits() as u32)
        .ok_or(RsaError::DecError)?;

    // Calculate label inverse; fails if the label hash is not invertible
    // modulo n.
    let label_inv = label_int
        .inv_mod(&n_odd)
        .into_option()
        .ok_or(RsaError::InvalidLabel)?;

    // Pad plaintext_bytes to n_size for full-width representation
    let n_size = n_bytes.len();
    let mut padded_plaintext = vec![0u8; n_size];
    if plaintext_bytes.len() <= n_size {
        padded_plaintext[n_size - plaintext_bytes.len()..]
            .copy_from_slice(&plaintext_bytes);
    } else {
        // This shouldn't happen, but handle it gracefully
        return Err(RsaError::DecError);
    }

    let plaintext_int =
        BoxedUint::from_be_slice(&padded_plaintext, n.bits() as u32)
            .map_err(|_| RsaError::DecError)?;

    let message = plaintext_int.mul_mod(&label_inv, &n_odd);

    // Extract the least-significant 32 bytes (scalar size) in constant-time.
    // The copy length is fixed and depends only on the public modulus size.
    let msg_bytes = message.to_be_bytes();
    // len in the mod size. Not supporting mod <32 bytes.
    let len = msg_bytes.len();
    if len < SCALAR_BYTES {
        return Err(RsaError::DecError);
    }
    let start = len - SCALAR_BYTES;
    let mut fixed = [0u8; SCALAR_BYTES];
    fixed.copy_from_slice(&msg_bytes[start..]);
    Ok(fixed.to_vec())
}

/// Hash the label to an integer with `bits_precision` bits of precision.
fn label_int_from_bytes<H: HashFunction>(
    label: &[u8],
    bits_precision: u32,
) -> Option<BoxedUint> {
    let mut hasher = H::new();
    Digest::update(&mut hasher, b"SL-label-for-RSA");
    Digest::update(&mut hasher, label);
    let digest = hasher.finalize();
    BoxedUint::from_be_slice(digest.as_slice(), bits_precision).ok()
}

/// Simple trait to extract a bit from a byte array.
pub trait ExtractBit: Index<usize, Output = u8> {
    /// Extract a bit at given index (in little endian order) from a byte array.
    fn extract_bit(&self, idx: usize) -> Choice {
        let byte_idx = idx >> 3;
        let bit_idx = idx & 0x7;
        if byte_idx >= self.len() {
            return Choice::from(0u8);
        }
        let byte = self[byte_idx];
        let mask = 1 << bit_idx;
        Choice::from(((byte & mask) != 0) as u8)
    }

    /// Get the length of the byte array.
    fn len(&self) -> usize;

    /// Check whether the byte array is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<const N: usize> ExtractBit for [u8; N] {
    fn len(&self) -> usize {
        N
    }
}

impl ExtractBit for Vec<u8> {
    fn len(&self) -> usize {
        self.len()
    }
}

fn decode_scalar<S: PrimeField>(bytes: &[u8]) -> Option<S> {
    let mut encoding = S::Repr::default();
    if bytes.len() != encoding.as_mut().len() {
        return None;
    }
    encoding.as_mut().copy_from_slice(bytes);
    S::from_repr(encoding).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    use curve25519_dalek::EdwardsPoint;
    use k256::{ProjectivePoint, Scalar};

    #[test]
    fn test_verifiable_rsa_ecdsa() -> Result<(), RsaError> {
        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::generate_vartime(&mut rng);

        let public_key = ProjectivePoint::GENERATOR * private_key;
        let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048)
            .expect("Failed to generate RSA private key");
        let rsa_public_key = rsa_private_key.to_public_key();
        let label = b"test-label";
        let verifiable_rsa: VerifiableRsaEncryption<ProjectivePoint, Sha256> =
            VerifiableRsaEncryption::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                label,
                None,
                &mut rng,
            )?;

        verifiable_rsa.verify(&public_key, &rsa_public_key, label)?;

        let decrypted_x = verifiable_rsa.decrypt_blinded(
            &public_key,
            &rsa_private_key,
            label,
            &mut rng,
        )?;

        assert_eq!(private_key, decrypted_x);

        Ok(())
    }

    #[test]
    fn test_verifiable_rsa_25519() -> Result<(), RsaError> {
        use curve25519_dalek::Scalar;
        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::random(&mut rng);
        let public_key = EdwardsPoint::generator() * private_key;
        let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048)
            .expect("Failed to generate RSA private key");
        let rsa_public_key = rsa_private_key.to_public_key();
        let label = b"test-label";
        let verifiable_rsa: VerifiableRsaEncryption<EdwardsPoint, Sha256> =
            VerifiableRsaEncryption::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                label,
                None,
                &mut rng,
            )?;
        let bytes = verifiable_rsa.to_bytes();

        let deserialized: VerifiableRsaEncryption<EdwardsPoint, Sha256> =
            VerifiableRsaEncryption::from_bytes(&bytes).unwrap();

        deserialized.verify(&public_key, &rsa_public_key, label)?;

        verifiable_rsa.verify(&public_key, &rsa_public_key, label)?;
        let decrypted_x = verifiable_rsa.decrypt_blinded(
            &public_key,
            &rsa_private_key,
            label,
            &mut rng,
        )?;
        assert_eq!(private_key, decrypted_x);

        Ok(())
    }

    #[test]
    fn test_serde_k256() -> Result<(), RsaError> {
        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::generate_vartime(&mut rng);

        let public_key = ProjectivePoint::GENERATOR * private_key;
        let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048)
            .expect("Failed to generate RSA private key");
        let rsa_public_key = rsa_private_key.to_public_key();
        let label = b"test-label";
        let verifiable_rsa: VerifiableRsaEncryption<ProjectivePoint, Sha256> =
            VerifiableRsaEncryption::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                label,
                None,
                &mut rng,
            )?;

        let bytes = verifiable_rsa.to_bytes();
        let deserialized: VerifiableRsaEncryption<ProjectivePoint, Sha256> =
            VerifiableRsaEncryption::from_bytes(&bytes).unwrap();
        deserialized.verify(&public_key, &rsa_public_key, label)?;

        let decrypted_x = deserialized.decrypt_blinded(
            &public_key,
            &rsa_private_key,
            label,
            &mut rng,
        )?;
        assert_eq!(private_key, decrypted_x);

        Ok(())
    }

    #[test]
    fn test_serde_25519() -> Result<(), RsaError> {
        use curve25519_dalek::Scalar;
        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::random(&mut rng);
        let public_key = EdwardsPoint::generator() * private_key;
        let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048)
            .expect("Failed to generate RSA private key");
        let rsa_public_key = rsa_private_key.to_public_key();
        let label = b"test-label";
        let verifiable_rsa: VerifiableRsaEncryption<EdwardsPoint, Sha256> =
            VerifiableRsaEncryption::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                label,
                None,
                &mut rng,
            )?;

        let bytes = verifiable_rsa.to_bytes();
        let deserialized: VerifiableRsaEncryption<EdwardsPoint, Sha256> =
            VerifiableRsaEncryption::from_bytes(&bytes).unwrap();
        deserialized.verify(&public_key, &rsa_public_key, label)?;

        let decrypted_x = deserialized.decrypt_blinded(
            &public_key,
            &rsa_private_key,
            label,
            &mut rng,
        )?;
        assert_eq!(private_key, decrypted_x);

        Ok(())
    }

    #[test]
    fn test_serde_rsa_4096() -> Result<(), RsaError> {
        // Using key-size of 4096 bits to test if the de/serialization works for larger keys
        use curve25519_dalek::Scalar;
        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::random(&mut rng);
        let public_key = EdwardsPoint::generator() * private_key;
        let rsa_private_key = RsaPrivateKey::new(&mut rng, 4096)
            .expect("Failed to generate RSA private key");
        let rsa_public_key = rsa_private_key.to_public_key();
        let label = b"test-label";
        let verifiable_rsa: VerifiableRsaEncryption<EdwardsPoint, Sha256> =
            VerifiableRsaEncryption::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                label,
                None,
                &mut rng,
            )?;

        let bytes = verifiable_rsa.to_bytes();
        let deserialized: VerifiableRsaEncryption<EdwardsPoint, Sha256> =
            VerifiableRsaEncryption::from_bytes(&bytes).unwrap();
        deserialized.verify(&public_key, &rsa_public_key, label)?;

        let decrypted_x = deserialized.decrypt_blinded(
            &public_key,
            &rsa_private_key,
            label,
            &mut rng,
        )?;
        assert_eq!(private_key, decrypted_x);

        Ok(())
    }

    #[test]
    fn test_verify_fails_wrong_public_key() {
        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::generate_vartime(&mut rng);

        let wrong_private_key = Scalar::generate_vartime(&mut rng);
        let wrong_public_key = ProjectivePoint::GENERATOR * wrong_private_key;

        let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_public_key = rsa_private_key.to_public_key();

        let proof: VerifiableRsaEncryption<ProjectivePoint, Sha256> =
            VerifiableRsaEncryption::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                b"label",
                None,
                &mut rng,
            )
            .unwrap();

        assert!(matches!(
            proof.verify(&wrong_public_key, &rsa_public_key, b"label"),
            Err(RsaError::VerificationFailed)
        ));
    }

    #[test]
    fn test_verify_fails_wrong_label() {
        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::generate_vartime(&mut rng);
        let public_key = ProjectivePoint::GENERATOR * private_key;
        let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_public_key = rsa_private_key.to_public_key();

        let proof: VerifiableRsaEncryption<ProjectivePoint, Sha256> =
            VerifiableRsaEncryption::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                b"label",
                None,
                &mut rng,
            )
            .unwrap();

        assert!(matches!(
            proof.verify(&public_key, &rsa_public_key, b"wrong-label"),
            Err(RsaError::VerificationFailed)
        ));
    }

    #[test]
    fn test_verify_fails_tampered_proof() {
        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::generate_vartime(&mut rng);
        let public_key = ProjectivePoint::GENERATOR * private_key;
        let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_public_key = rsa_private_key.to_public_key();

        let mut proof: VerifiableRsaEncryption<ProjectivePoint, Sha256> =
            VerifiableRsaEncryption::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                b"label",
                None,
                &mut rng,
            )
            .unwrap();

        proof.proofs_mut()[0].enc_r[0] ^= 1;

        assert!(matches!(
            proof.verify(&public_key, &rsa_public_key, b"label"),
            Err(RsaError::VerificationFailed)
        ));
    }

    #[test]
    fn test_decrypt_fails_wrong_public_point() {
        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::generate_vartime(&mut rng);
        let public_key = ProjectivePoint::GENERATOR * private_key;
        let wrong_public_key =
            ProjectivePoint::GENERATOR * Scalar::generate_vartime(&mut rng);

        let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_public_key = rsa_private_key.to_public_key();

        let proof: VerifiableRsaEncryption<ProjectivePoint, Sha256> =
            VerifiableRsaEncryption::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                b"label",
                None,
                &mut rng,
            )
            .unwrap();

        proof
            .verify(&public_key, &rsa_public_key, b"label")
            .unwrap();

        assert!(matches!(
            proof.decrypt_blinded(
                &wrong_public_key,
                &rsa_private_key,
                b"label",
                &mut rng
            ),
            Err(RsaError::VerificationFailed)
        ));
    }

    #[test]
    fn test_decrypt_fails_wrong_rsa_key() {
        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::generate_vartime(&mut rng);
        let public_key = ProjectivePoint::GENERATOR * private_key;

        let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_public_key = rsa_private_key.to_public_key();
        let wrong_rsa_private_key =
            RsaPrivateKey::new(&mut rng, 2048).unwrap();

        let proof: VerifiableRsaEncryption<ProjectivePoint, Sha256> =
            VerifiableRsaEncryption::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                b"label",
                None,
                &mut rng,
            )
            .unwrap();

        assert!(matches!(
            proof.decrypt_blinded(
                &public_key,
                &wrong_rsa_private_key,
                b"label",
                &mut rng
            ),
            Err(RsaError::VerificationFailed)
        ));
    }

    #[test]
    fn test_serde_fails_corrupted_data() {
        let corrupted = vec![0u8; 100];
        assert!(matches!(
            VerifiableRsaEncryption::<ProjectivePoint>::from_bytes(
                &corrupted
            ),
            Err(RsaError::UnsupportedVersion)
        ));
    }

    #[test]
    fn test_serde_fails_empty_data() {
        let empty = vec![];
        assert!(matches!(
            VerifiableRsaEncryption::<ProjectivePoint>::from_bytes(&empty),
            Err(RsaError::SerdeError(_))
        ));
    }

    #[test]
    fn test_extract_bit() {
        let array: [u8; 1] = [0b0100_1110];

        // Check each bit
        assert!(
            array.extract_bit(0).ct_eq(&Choice::from(0)).unwrap_u8() == 1
        );
        assert!(
            array.extract_bit(1).ct_eq(&Choice::from(1)).unwrap_u8() == 1
        );
        assert!(
            array.extract_bit(2).ct_eq(&Choice::from(1)).unwrap_u8() == 1
        );
        assert!(
            array.extract_bit(3).ct_eq(&Choice::from(1)).unwrap_u8() == 1
        );
        assert!(
            array.extract_bit(4).ct_eq(&Choice::from(0)).unwrap_u8() == 1
        );
        assert!(
            array.extract_bit(5).ct_eq(&Choice::from(0)).unwrap_u8() == 1
        );
        assert!(
            array.extract_bit(6).ct_eq(&Choice::from(1)).unwrap_u8() == 1
        );
        assert!(
            array.extract_bit(7).ct_eq(&Choice::from(0)).unwrap_u8() == 1
        );
    }

    #[test]
    fn test_verify_fails_duplicate_proofs() {
        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::generate_vartime(&mut rng);
        let public_key = ProjectivePoint::GENERATOR * private_key;
        let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_public_key = rsa_private_key.to_public_key();

        let mut proof: VerifiableRsaEncryption<ProjectivePoint, Sha256> =
            VerifiableRsaEncryption::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                b"label",
                None,
                &mut rng,
            )
            .unwrap();

        // Duplicate the first proof to simulate nonce reuse
        let proofs = proof.proofs_mut();
        proofs[1] = ProofData {
            g_r: proofs[0].g_r,
            enc_x_r: proofs[0].enc_x_r.clone(),
            enc_r: proofs[0].enc_r.clone(),
        };

        assert!(matches!(
            proof.verify(&public_key, &rsa_public_key, b"label"),
            Err(RsaError::VerificationFailed)
        ));
    }

    /// The deprecated unblinded path must stay compatible with the blinded
    /// one: both recover the same scalar from the same proof.
    #[test]
    #[allow(deprecated)]
    fn test_decrypt_blinded_matches_legacy_decrypt() {
        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::generate_vartime(&mut rng);
        let public_key = ProjectivePoint::GENERATOR * private_key;
        let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_public_key = rsa_private_key.to_public_key();

        let proof: VerifiableRsaEncryption<ProjectivePoint, Sha256> =
            VerifiableRsaEncryption::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                b"label",
                None,
                &mut rng,
            )
            .unwrap();

        let blinded = proof
            .decrypt_blinded(
                &public_key,
                &rsa_private_key,
                b"label",
                &mut rng,
            )
            .unwrap();
        let legacy = proof
            .decrypt(&public_key, &rsa_private_key, b"label")
            .unwrap();

        assert_eq!(blinded, private_key);
        assert_eq!(legacy, private_key);
    }

    #[test]
    fn test_check_sizes() {
        // Supported: 32-byte scalar, hash output up to 32 bytes.
        assert!(check_sizes(32, 32).is_ok());
        assert!(check_sizes(32, 28).is_ok());

        // 48-byte scalar (e.g. P-384).
        assert!(matches!(
            check_sizes(48, 32),
            Err(RsaError::InvalidSizeParam)
        ));
        // Scalar shorter than the fixed decryption width.
        assert!(matches!(
            check_sizes(28, 32),
            Err(RsaError::InvalidSizeParam)
        ));
        // 64-byte hash (e.g. SHA-512).
        assert!(matches!(
            check_sizes(32, 64),
            Err(RsaError::InvalidSizeParam)
        ));
    }

    impl HashFunction for sha2::Sha512 {
        const COLLISION_RESISTANCE_BITS: u16 = 256;
        const MAX_SECURITY_PARAM: u16 = 512;
    }

    /// A hash wider than 32 bytes would truncate (m * label): the proof
    /// would verify but not decrypt. Every entry point must refuse it.
    #[test]
    fn test_wide_hash_is_rejected() {
        type Wide = VerifiableRsaEncryption<ProjectivePoint, sha2::Sha512>;

        let mut rng = ChaCha20Rng::from_entropy();
        let private_key = Scalar::generate_vartime(&mut rng);
        let public_key = ProjectivePoint::GENERATOR * private_key;
        let rsa_private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_public_key = rsa_private_key.to_public_key();

        assert!(matches!(
            Wide::encrypt_with_proof(
                &private_key,
                &rsa_public_key,
                b"label",
                None,
                &mut rng,
            ),
            Err(RsaError::InvalidSizeParam)
        ));

        let proof = Wide {
            proofs: Vec::new(),
            open_scalars: Vec::new(),
            seeds: Vec::new(),
            security_param: 0,
            _phantom: PhantomData,
        };

        assert!(matches!(
            proof.verify(&public_key, &rsa_public_key, b"label"),
            Err(RsaError::InvalidSizeParam)
        ));
        assert!(matches!(
            proof.decrypt_blinded(
                &public_key,
                &rsa_private_key,
                b"label",
                &mut rng
            ),
            Err(RsaError::InvalidSizeParam)
        ));
    }
}
