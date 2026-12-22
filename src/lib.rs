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
//! # Targets
//!
//! Only 64-bit targets are supported. The mldsa-native proofs assume buffers of at most
//! `SIZE_MAX >> 12` bytes. That is just under 1 MiB on 32-bit targets and just under 4 PiB on
//! 64-bit targets. Callers of [`sign`] and [`verify`] must keep messages within this bound.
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

#[cfg(not(target_pointer_width = "64"))]
compile_error!(
    "aptos-mldsa-native supports 64-bit targets only: mldsa-native's proofs assume buffers of at \
     most SIZE_MAX >> 12 bytes (just under 1 MiB on 32-bit targets), and `sign`/`verify` do not \
     bound the message length"
);

mod ffi;
mod keygen;
mod signing;
#[cfg(test)]
mod unit_tests;
mod verification;

pub use keygen::keypair_from_seed;
pub use signing::sign;
use std::os::raw::c_int;
pub use verification::verify;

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
