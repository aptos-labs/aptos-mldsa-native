// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! ML-DSA-44 verification (pure ML-DSA, with a context string).

use crate::{
    ffi::{self, c_ptr},
    Error, MAX_CONTEXT_BYTES, MLD_ERR_INVALID_SIGNATURE, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};

/// Verifies `sig` on `msg` under the context string `ctx` and the public key `pk`, with pure
/// ML-DSA-44 (FIPS 204 `ML-DSA.Verify`).
///
/// Every public key and signature of the right length is accepted as input; all structural
/// checks (hint encoding, `‖z‖∞` bound, challenge) are part of verification. Never allocates.
/// Any nonzero mldsa-native return code is a rejection; see the crate documentation for why
/// [`Error::InvalidSignature`] is the only one that can occur.
pub fn verify(
    sig: &[u8; SIGNATURE_BYTES],
    msg: &[u8],
    ctx: &[u8],
    pk: &[u8; PUBLIC_KEY_BYTES],
) -> Result<(), Error> {
    // mldsa-native would return MLD_ERR_INVALID_ARG; reject here so that code is unreachable.
    if ctx.len() > MAX_CONTEXT_BYTES {
        return Err(Error::ContextTooLong);
    }
    // SAFETY: `sig` and `pk` are references to arrays of exactly the sizes mldsa-native reads;
    // `msg` and `ctx` are valid for their lengths (see `c_ptr` for empty ones). All are only
    // read, and mldsa-native keeps no pointers after returning.
    let rc = unsafe {
        ffi::verify(
            sig.as_ptr(),
            c_ptr(msg),
            msg.len(),
            c_ptr(ctx),
            ctx.len(),
            pk.as_ptr(),
        )
    };
    match rc {
        0 => Ok(()),
        MLD_ERR_INVALID_SIGNATURE => Err(Error::InvalidSignature),
        rc => Err(Error::Unexpected(rc)),
    }
}
