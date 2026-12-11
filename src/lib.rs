// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! ML-DSA-44 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) key generation, signing and
//! verification, backed by a vendored, unmodified copy of
//! [mldsa-native](https://github.com/pq-code-package/mldsa-native) (see [`MLDSA_NATIVE_TAG`],
//! [`MLDSA_NATIVE_COMMIT`] and `PROVENANCE`), compiled as portable C.
//!
//! This is a thin, allocation-free wrapper: fixed-size inputs and outputs are passed as arrays,
//! so the C code can only ever see buffers of the sizes it expects. Higher-level types (keys,
//! encodings, zeroization of secrets held by Rust) live in `aptos_crypto::ml_dsa_44` in
//! [aptos-core](https://github.com/aptos-labs/aptos-core).
//!
//! # Build configuration
//!
//! See `src/aptos_mldsa_native_config.h`. In short: ML-DSA-44 only; portable C only (no native
//! assembly/intrinsics backends, no runtime CPU-feature dispatch, so every machine runs the same
//! code); no randomized API (the key-generation seed and the signing randomness `rnd` come from
//! the caller, so the C code needs no RNG); all temporaries on the stack (no heap allocation, so
//! verification cannot fail for environmental reasons); exported symbols prefixed with
//! `APTOS_MLDSA44_`.
//!
//! # Stack usage
//!
//! mldsa-native keeps its temporaries on the stack. With the portable C backend and `-O3`, the
//! largest frames are about 25 KB for [`verify`] (about 30 KB peak including callees), about
//! 49 KB for [`sign`] (about 55 KB peak), and about 30 KB peak for [`keypair_from_seed`]. Callers
//! must run these on threads with a correspondingly large stack (Rust's default of 2 MiB is
//! plenty).
//!
//! # Return codes
//!
//! With this configuration, the only nonzero code mldsa-native v2.1.0's `verify` can return is
//! `MLD_ERR_INVALID_SIGNATURE` (a genuine rejection): `MLD_ERR_OUT_OF_MEMORY` needs
//! `MLD_CONFIG_CUSTOM_ALLOC_FREE`, which the configuration rejects at compile time, and
//! `MLD_ERR_INVALID_ARG` needs a context longer than 255 bytes, which [`verify`] rejects before
//! calling into C. [`verify`] nevertheless treats *any* nonzero code as a rejection.

use std::os::raw::c_int;

/// The upstream mldsa-native release tag the vendored sources are taken from.
pub const MLDSA_NATIVE_TAG: &str = "v2.1.0";
/// The upstream mldsa-native commit [`MLDSA_NATIVE_TAG`] points to.
pub const MLDSA_NATIVE_COMMIT: &str = "c9999d77599a9f0f0281ad745ad59a83f177b22c";

/// Length of an ML-DSA-44 public key (`pkEncode`).
pub const PUBLIC_KEY_BYTES: usize = 1_312;
/// Length of an ML-DSA-44 expanded secret key (`skEncode`).
pub const SECRET_KEY_BYTES: usize = 2_560;
/// Length of an ML-DSA-44 signature (`sigEncode`).
pub const SIGNATURE_BYTES: usize = 2_420;
/// Length of the key-generation seed `ξ`.
pub const SEED_BYTES: usize = 32;
/// Length of the per-signature randomness `rnd` (all zeros for deterministic signing).
pub const RND_BYTES: usize = 32;
/// Maximum length of an ML-DSA context string.
pub const MAX_CONTEXT_BYTES: usize = 255;

// Return codes of mldsa-native v2.1.0 (`mldsa_native.h`). `src/aptos_mldsa44.c` fails to compile
// if the vendored values differ.
const MLD_ERR_INVALID_SIGNATURE: c_int = -6;

/// Errors returned by this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// `verify` rejected the signature (`MLD_ERR_INVALID_SIGNATURE`).
    InvalidSignature,
    /// The context string is longer than [`MAX_CONTEXT_BYTES`]; rejected before calling into C.
    ContextTooLong,
    /// mldsa-native returned a code that cannot occur with this crate's configuration (see the
    /// crate documentation). Kept distinct so tests can tell it apart from a genuine rejection.
    Unexpected(c_int),
}

mod ffi {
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
}

/// A valid, non-null pointer for possibly-empty byte strings. Rust's pointer for an empty slice
/// may be dangling; C code is only guaranteed to accept valid pointers (or, in some places,
/// `NULL`), so empty inputs point at this byte instead (it is never read: the length is 0).
static EMPTY: [u8; 1] = [0];

fn c_ptr(bytes: &[u8]) -> *const u8 {
    if bytes.is_empty() {
        EMPTY.as_ptr()
    } else {
        bytes.as_ptr()
    }
}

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

/// Signs `msg` under the context string `ctx` with pure ML-DSA-44 (FIPS 204 `ML-DSA.Sign`), using
/// the caller-supplied randomness `rnd`: fresh random bytes give the default *hedged* variant,
/// all zeros give the *deterministic* variant.
///
/// `sk` must be an expanded secret key produced by [`keypair_from_seed`] (it is not validated).
/// On error, `sig` is zeroized.
pub fn sign(
    sig: &mut [u8; SIGNATURE_BYTES],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; RND_BYTES],
    sk: &[u8; SECRET_KEY_BYTES],
) -> Result<(), Error> {
    // FIPS 204 Algorithm 2, line 10: M' = IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) || ctx
    // || M. mldsa-native hashes `pre || msg`, so only the prefix is assembled here.
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::ContextTooLong)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; SEED_BYTES] = [7u8; SEED_BYTES];

    fn keypair() -> (Box<[u8; PUBLIC_KEY_BYTES]>, Box<[u8; SECRET_KEY_BYTES]>) {
        let mut pk = Box::new([0u8; PUBLIC_KEY_BYTES]);
        let mut sk = Box::new([0u8; SECRET_KEY_BYTES]);
        keypair_from_seed(&SEED, &mut pk, &mut sk).expect("key generation");
        (pk, sk)
    }

    fn signature(msg: &[u8], ctx: &[u8], rnd: &[u8; RND_BYTES]) -> Box<[u8; SIGNATURE_BYTES]> {
        let (_, sk) = keypair();
        let mut sig = Box::new([0u8; SIGNATURE_BYTES]);
        sign(&mut sig, msg, ctx, rnd, &sk).expect("signing");
        sig
    }

    #[test]
    fn keygen_is_deterministic() {
        let (pk1, sk1) = keypair();
        let (pk2, sk2) = keypair();
        assert_eq!(pk1, pk2);
        assert_eq!(sk1, sk2);
        // skEncode starts with rho, which is also the start of pkEncode.
        assert_eq!(pk1[..32], sk1[..32]);

        let mut pk3 = [0u8; PUBLIC_KEY_BYTES];
        let mut sk3 = [0u8; SECRET_KEY_BYTES];
        keypair_from_seed(&[8u8; SEED_BYTES], &mut pk3, &mut sk3).expect("key generation");
        assert_ne!(pk1[..], pk3[..]);
    }

    #[test]
    fn sign_verify_round_trip() {
        let (pk, _) = keypair();
        for msg in [&b""[..], b"m", &[0xAB; 1000]] {
            for ctx in [&b""[..], b"ctx", &[1u8; MAX_CONTEXT_BYTES]] {
                for rnd in [[0u8; RND_BYTES], [0x5Au8; RND_BYTES]] {
                    let sig = signature(msg, ctx, &rnd);
                    assert_eq!(verify(&sig, msg, ctx, &pk), Ok(()));

                    // Wrong message, context, signature or key: a genuine rejection, never
                    // another error code.
                    let mut other_msg = msg.to_vec();
                    other_msg.push(0);
                    assert_eq!(
                        verify(&sig, &other_msg, ctx, &pk),
                        Err(Error::InvalidSignature)
                    );
                    assert_eq!(
                        verify(&sig, msg, b"other", &pk),
                        Err(Error::InvalidSignature)
                    );
                    let mut bad_sig = sig.clone();
                    bad_sig[0] ^= 1;
                    assert_eq!(
                        verify(&bad_sig, msg, ctx, &pk),
                        Err(Error::InvalidSignature)
                    );
                    let mut bad_pk = pk.clone();
                    bad_pk[100] ^= 1;
                    assert_eq!(
                        verify(&sig, msg, ctx, &bad_pk),
                        Err(Error::InvalidSignature)
                    );
                }
            }
        }
    }

    #[test]
    fn deterministic_signing_is_deterministic_and_rnd_matters() {
        let zero = signature(b"msg", b"", &[0u8; RND_BYTES]);
        assert_eq!(zero, signature(b"msg", b"", &[0u8; RND_BYTES]));
        assert_ne!(zero, signature(b"msg", b"", &[1u8; RND_BYTES]));
    }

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
        let mut sig = [0u8; SIGNATURE_BYTES];
        assert_eq!(
            sign(&mut sig, b"msg", &long, &[0u8; RND_BYTES], &sk),
            Err(Error::ContextTooLong)
        );
        let sig = signature(b"msg", b"", &[0u8; RND_BYTES]);
        assert_eq!(verify(&sig, b"msg", &long, &pk), Err(Error::ContextTooLong));
        // A 256-byte context must not wrap around to the empty one.
        assert_eq!(
            verify(&sig, b"msg", &[0u8; 256], &pk),
            Err(Error::ContextTooLong)
        );
    }

    #[test]
    fn garbage_inputs_are_genuine_rejections() {
        // All-zero, all-one and all-0xFF keys and signatures (structurally invalid hints and
        // out-of-range z included) are rejected with MLD_ERR_INVALID_SIGNATURE only.
        let (pk, _) = keypair();
        let good_sig = signature(b"msg", b"", &[0u8; RND_BYTES]);
        for fill in [0x00u8, 0x01, 0x7F, 0x80, 0xFF] {
            let sig = [fill; SIGNATURE_BYTES];
            let bad_pk = [fill; PUBLIC_KEY_BYTES];
            assert_eq!(verify(&sig, b"msg", b"", &pk), Err(Error::InvalidSignature));
            assert_eq!(
                verify(&good_sig, b"msg", b"", &bad_pk),
                Err(Error::InvalidSignature)
            );
            assert_eq!(
                verify(&sig, b"", b"", &bad_pk),
                Err(Error::InvalidSignature)
            );
        }
    }

    #[test]
    fn verify_works_on_a_small_stack() {
        // Peak stack use of verification is about 30 KB; make sure it runs in a thread with a
        // modest (but explicit) stack.
        let (pk, _) = keypair();
        let sig = signature(b"msg", b"", &[0u8; RND_BYTES]);
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || verify(&sig, b"msg", b"", &pk))
            .expect("spawn")
            .join()
            .expect("join")
            .expect("valid signature");
    }
}
