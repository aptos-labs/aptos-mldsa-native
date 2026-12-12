// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Where the fields of an ML-DSA-44 signature `sigEncode(c̃, z, h)` are.

use aptos_mldsa_native::SIGNATURE_BYTES;

/// ML-DSA-44 parameters used to locate fields inside `sigEncode(c̃, z, h)`.
pub const C_TILDE_LENGTH: usize = 32; // λ/4
pub const Z_LENGTH: usize = 4 * 576; // ℓ * 32 * (1 + bitlen(γ1 - 1))
pub const OMEGA: usize = 80;
pub const K: usize = 4;
/// Size of the hint section of a signature: ω indices followed by k cumulative counts.
pub const HINTS_LENGTH: usize = OMEGA + K;

const _: () = assert!(C_TILDE_LENGTH + Z_LENGTH + HINTS_LENGTH == SIGNATURE_BYTES);
