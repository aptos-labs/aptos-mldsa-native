// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! ML-DSA-44 signing (pure ML-DSA, with a context string).

use crate::{
    ffi::{self, c_ptr},
    Error, MAX_CONTEXT_BYTES, RND_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES,
};

/// Signs `msg` under the context string `ctx` with pure ML-DSA-44 (FIPS 204 `ML-DSA.Sign`), using
/// the caller-supplied randomness `rnd`: fresh random bytes give the default *randomized* signing,
/// which FIPS 204 §3.4 calls the "hedged" variant; all zeros give *deterministic* signing.
///
/// `sk` must be an expanded secret key produced by
/// [`keypair_from_seed`](crate::keypair_from_seed) (it is not validated). On error, `sig` is
/// zeroized.
pub fn sign(
    sig: &mut [u8; SIGNATURE_BYTES],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; RND_BYTES],
    sk: &[u8; SECRET_KEY_BYTES],
) -> Result<(), Error> {
    // FIPS 204 Algorithm 2, line 10: M' = IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) || ctx
    // || M. mldsa-native hashes `pre || msg`, so only the prefix is assembled here.
    let Ok(ctx_len) = u8::try_from(ctx.len()) else {
        sig.fill(0);
        return Err(Error::ContextTooLong);
    };
    let mut pre = [0u8; 2 + MAX_CONTEXT_BYTES];
    pre[1] = ctx_len;
    let pre_len = 2 + ctx.len();
    pre[2..pre_len].copy_from_slice(ctx);

    // SAFETY: `sig`, `rnd` and `sk` are references to arrays of exactly the sizes mldsa-native
    // writes or reads; `msg` and `pre[..pre_len]` are valid for `msg.len()` and `pre_len` bytes
    // (see `c_ptr` for empty messages). `sig` is a `&mut` borrow, so it overlaps no input.
    // mldsa-native keeps no pointers after returning.
    let rc = unsafe {
        ffi::signature_internal(
            sig.as_mut_ptr(),
            c_ptr(msg),
            msg.len(),
            pre.as_ptr(),
            pre_len,
            rnd.as_ptr(),
            sk.as_ptr(),
            0,
        )
    };
    // The only nonzero code reachable with this configuration is MLD_ERR_SIGN_ATTEMPTS_EXHAUSTED,
    // which has probability < 2^-256 with the default (FIPS 204 compliant) attempt bound.
    match rc {
        0 => Ok(()),
        rc => Err(Error::Unexpected(rc)),
    }
}
