// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

//! Adapter from `rand_core` 0.6 RNGs to the `rand_core` 0.10 traits that
//! `rsa` 0.10 requires.
//!
//! The public API of this crate keeps accepting `rand_core` 0.6 generators
//! (the version used by `ff`/`group` 0.13 and the `k256`/`curve25519-dalek`
//! ecosystem this crate is generic over). Every request is forwarded to the
//! wrapped generator unchanged, so the output, and the deterministic
//! `ChaCha20Rng` stream derived from a proof seed, is exactly that of the
//! wrapped `CryptoRngCore`.

use core::convert::Infallible;

use rand_core::CryptoRngCore;
use rand_core_010::{TryCryptoRng, TryRng};

pub(crate) struct RngCompat<'a, R: CryptoRngCore + ?Sized>(
    pub(crate) &'a mut R,
);

impl<R: CryptoRngCore + ?Sized> TryRng for RngCompat<'_, R> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.0.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.0.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}

// The wrapped generator is a `CryptoRngCore`, i.e. cryptographically secure.
impl<R: CryptoRngCore + ?Sized> TryCryptoRng for RngCompat<'_, R> {}
