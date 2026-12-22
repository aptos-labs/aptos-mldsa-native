// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! The mldsa-native functions this crate calls, and how byte strings are passed to them.

use std::os::raw::c_int;

// Declared identically in src/aptos_mldsa44.c, which fails to compile if the vendored
// definitions differ. Array arguments are passed as pointers to arrays of exactly the sizes
// mldsa-native reads/writes (enforced by the safe wrappers' parameter types).
unsafe extern "C" {
    /// FIPS 204 Algorithm 6, `ML-DSA.KeyGen_internal(ξ)`.
    #[link_name = "APTOS_MLDSA44_keypair_internal"]
    pub fn keypair_internal(pk: *mut u8, sk: *mut u8, seed: *const u8) -> c_int;

    /// FIPS 204 Algorithm 7, `ML-DSA.Sign_internal(sk, M', rnd)` with `M' = pre || m` (for
    /// `externalmu == 0`).
    #[link_name = "APTOS_MLDSA44_signature_internal"]
    pub fn signature_internal(
        sig: *mut u8,
        m: *const u8,
        mlen: usize,
        pre: *const u8,
        prelen: usize,
        rnd: *const u8,
        sk: *const u8,
        externalmu: c_int,
    ) -> c_int;

    /// FIPS 204 Algorithm 3, `ML-DSA.Verify(pk, M, σ, ctx)` (pure ML-DSA).
    #[link_name = "APTOS_MLDSA44_verify"]
    pub fn verify(
        sig: *const u8,
        m: *const u8,
        mlen: usize,
        ctx: *const u8,
        ctxlen: usize,
        pk: *const u8,
    ) -> c_int;
}

#[cfg(all(test, aptos_mldsa_ct_testing))]
unsafe extern "C" {
    #[link_name = "APTOS_MLDSA44_ct_secret"]
    pub fn ct_secret(p: *const u8, n: usize);

    #[link_name = "APTOS_MLDSA44_ct_declassify"]
    pub fn ct_declassify(p: *const u8, n: usize);
}

/// A valid, non-null pointer for possibly-empty byte strings. Rust's pointer for an empty slice
/// may be dangling; C code is only guaranteed to accept valid pointers (or, in some places,
/// `NULL`), so empty inputs point at this byte instead (it is never read: the length is 0).
static EMPTY: [u8; 1] = [0];

pub(crate) fn c_ptr(bytes: &[u8]) -> *const u8 {
    if bytes.is_empty() {
        EMPTY.as_ptr()
    } else {
        bytes.as_ptr()
    }
}
