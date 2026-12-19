// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! ML-DSA-44 key generation from a seed.

use crate::{ffi, Error, PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SEED_BYTES};

/// Deterministically derives an ML-DSA-44 key pair from the 32-byte seed `ξ` (FIPS 204
/// `ML-DSA.KeyGen_internal`), writing the public key and the expanded secret key.
///
/// The caller is responsible for zeroizing `sk` (and `seed`) when no longer needed;
/// mldsa-native zeroizes its own temporaries.
pub fn keypair_from_seed(
    seed: &[u8; SEED_BYTES],
    pk: &mut [u8; PUBLIC_KEY_BYTES],
    sk: &mut [u8; SECRET_KEY_BYTES],
) -> Result<(), Error> {
    // SAFETY: the pointers come from references to arrays of exactly the sizes mldsa-native
    // writes (pk, sk) or reads (seed); `pk` and `sk` are distinct `&mut` borrows, so no buffers
    // overlap. mldsa-native keeps no pointers after returning.
    let rc = unsafe { ffi::keypair_internal(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
    // Nonzero codes need MLD_CONFIG_CUSTOM_ALLOC_FREE or MLD_CONFIG_KEYGEN_PCT, both rejected by
    // the configuration.
    match rc {
        0 => Ok(()),
        rc => Err(Error::Unexpected(rc)),
    }
}
