// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Context strings: the empty one is pure ML-DSA, and ones over 255 bytes are rejected in Rust.

use super::{keypair, signature};
use crate::{sign, verify, Error, MAX_CONTEXT_BYTES, RND_BYTES, SIGNATURE_BYTES};

#[test]
fn empty_context_is_pure_ml_dsa() {
    // The empty context and an absent one are the same thing in FIPS 204; a one-byte zero
    // context is not.
    let (pk, _) = keypair();
    let sig = signature(b"msg", b"", &[0u8; RND_BYTES]);
    assert_eq!(verify(&sig, b"msg", &[], &pk), Ok(()));
    assert_eq!(
        verify(&sig, b"msg", &[0u8], &pk),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn context_too_long_is_rejected_before_c() {
    let (pk, sk) = keypair();
    let long = [0u8; MAX_CONTEXT_BYTES + 1];
    let mut sig = [0xFF; SIGNATURE_BYTES];
    assert_eq!(
        sign(&mut sig, b"msg", &long, &[0u8; RND_BYTES], &sk),
        Err(Error::ContextTooLong)
    );
    assert_eq!(sig, [0u8; SIGNATURE_BYTES]);
    let sig = signature(b"msg", b"", &[0u8; RND_BYTES]);
    assert_eq!(verify(&sig, b"msg", &long, &pk), Err(Error::ContextTooLong));
    // A 256-byte context must not wrap around to the empty one.
    assert_eq!(
        verify(&sig, b"msg", &[0u8; 256], &pk),
        Err(Error::ContextTooLong)
    );
}
