// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Calls into this crate's API that fail the test on anything but success or a genuine rejection.

use aptos_mldsa_native::{
    keypair_from_seed, sign, verify, Error, MAX_CONTEXT_BYTES, PUBLIC_KEY_BYTES, RND_BYTES,
    SECRET_KEY_BYTES, SEED_BYTES, SIGNATURE_BYTES,
};

/// Returns the public key and the expanded secret key derived from `seed`.
pub fn keypair(seed: &[u8; SEED_BYTES]) -> ([u8; PUBLIC_KEY_BYTES], [u8; SECRET_KEY_BYTES]) {
    let mut pk = [0u8; PUBLIC_KEY_BYTES];
    let mut sk = [0u8; SECRET_KEY_BYTES];
    keypair_from_seed(seed, &mut pk, &mut sk).expect("key generation");
    (pk, sk)
}

/// Verifies `sig` on `msg` under the context `ctx` and the public key `pk`. Inputs of the wrong
/// length cannot even be represented, i.e., they are rejected. Panics on anything but acceptance
/// or a genuine rejection.
pub fn verifies(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <&[u8; PUBLIC_KEY_BYTES]>::try_from(pk),
        <&[u8; SIGNATURE_BYTES]>::try_from(sig),
    ) else {
        return false;
    };
    match verify(sig, msg, ctx, pk) {
        Ok(()) => true,
        Err(Error::InvalidSignature) if ctx.len() <= MAX_CONTEXT_BYTES => false,
        Err(Error::ContextTooLong) if ctx.len() > MAX_CONTEXT_BYTES => false,
        Err(e) => panic!("verify returned {:?} for a {}-byte context", e, ctx.len()),
    }
}

/// Signs `msg` under the context `ctx` with the expanded secret key `sk` and the signing
/// randomness `rnd`. Returns `None` iff the context is too long.
pub fn sign_or_none(
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; RND_BYTES],
) -> Option<[u8; SIGNATURE_BYTES]> {
    let sk = <&[u8; SECRET_KEY_BYTES]>::try_from(sk).expect("expanded secret key length");
    let mut sig = [0u8; SIGNATURE_BYTES];
    match sign(&mut sig, msg, ctx, rnd, sk) {
        Ok(()) => Some(sig),
        Err(Error::ContextTooLong) if ctx.len() > MAX_CONTEXT_BYTES => None,
        Err(e) => panic!("sign returned {:?} for a {}-byte context", e, ctx.len()),
    }
}

pub fn signature(
    sk: &[u8; SECRET_KEY_BYTES],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; RND_BYTES],
) -> [u8; SIGNATURE_BYTES] {
    let mut sig = [0u8; SIGNATURE_BYTES];
    sign(&mut sig, msg, ctx, rnd, sk).expect("signing");
    sig
}

/// Asserts that a pure ML-DSA, empty-context signature is accepted if `expected`, and otherwise
/// genuinely rejected (`Error::InvalidSignature`).
pub fn assert_verifies(
    pk: &[u8; PUBLIC_KEY_BYTES],
    msg: &[u8],
    sig: &[u8; SIGNATURE_BYTES],
    expected: bool,
    what: &str,
) {
    let expected = if expected {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    };
    assert_eq!(verify(sig, msg, b"", pk), expected, "{}", what);
}
