// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Signatures forged for `t1 = 0` public keys, with `z = 0` and any hint section.
//!
//! For a public key ρ ‖ t1 with t1 = 0 and a signature with z = 0, verification computes
//! w'_approx = A·z - c·t1·2^d = 0 whatever c̃ and ρ are, so w'1 = UseHint(h, 0) depends only on the
//! decoded hints h: UseHint(1, 0) = (0 - 1) mod 44 = 43 (Decompose(0) = (0, 0), and r0 = 0 is
//! not positive) and UseHint(0, 0) = 0. Anyone can therefore compute the c̃ = H(μ ‖ w1Encode(w'1))
//! that makes (c̃, z = 0, h) valid for *any* hint vector h. (FIPS 204 does not validate public
//! keys, so this is expected: such a key is not the output of KeyGen, and only its owner's account
//! is affected.)
//!
//! That lets us build signatures whose hint section is, byte for byte, whatever we want, with a c̃
//! that matches what a decoder would decode from it. A strict decoder (FIPS 204 HintBitUnpack,
//! Algorithm 21) must reject every malformed encoding even though c̃ matches what a lenient decoder
//! would decode, and must accept every well-formed one (including exactly ω hints).

use super::{
    hints::Hints,
    layout::{C_TILDE_LENGTH, HINTS_LENGTH, K, Z_LENGTH},
};
use aptos_mldsa_native::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES};

/// Number of bytes of w1Encode(w1) for ML-DSA-44: k polynomials of 256 six-bit coefficients.
const W1_ENCODED_LENGTH: usize = K * 256 * 6 / 8;

fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    use sha3::{
        digest::{ExtendableOutput, Update, XofReader},
        Shake256,
    };
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize_xof().read(out);
}

/// pkEncode(ρ, t1 = 0).
pub fn zero_t1_public_key(rho: &[u8; 32]) -> [u8; PUBLIC_KEY_BYTES] {
    let mut pk = [0u8; PUBLIC_KEY_BYTES];
    pk[..32].copy_from_slice(rho);
    pk
}

/// w1Encode(UseHint(h, 0)): coefficient 43 where a hint is set, 0 elsewhere; six bits per
/// coefficient, least-significant bit first.
fn w1_encode_of_hints(h: &Hints) -> [u8; W1_ENCODED_LENGTH] {
    const W1_WHERE_HINTED: usize = 43;
    let mut out = [0u8; W1_ENCODED_LENGTH];
    for (i, poly) in h.iter().enumerate() {
        for (j, &set) in poly.iter().enumerate() {
            if !set {
                continue;
            }
            let first_bit = (i * 256 + j) * 6;
            for b in 0..6 {
                if (W1_WHERE_HINTED >> b) & 1 == 1 {
                    let bit = first_bit + b;
                    out[bit / 8] |= 1 << (bit % 8);
                }
            }
        }
    }
    out
}

/// The z part of sigEncode for z = 0: BitPack(z, γ1 - 1, γ1) stores γ1 - z = 2^17 in 18 bits per
/// coefficient, least-significant bit first.
pub fn zero_z_encoding() -> [u8; Z_LENGTH] {
    let mut out = [0u8; Z_LENGTH];
    for coefficient in 0..(Z_LENGTH * 8 / 18) {
        let bit = coefficient * 18 + 17;
        out[bit / 8] |= 1 << (bit % 8);
    }
    out
}

/// The signature (c̃, z = 0, hint section `y`) on `msg` (pure ML-DSA, empty context), with c̃
/// computed so that it is valid under `pk` (which must have t1 = 0) iff `y` decodes to `h`.
pub fn forge(
    pk: &[u8; PUBLIC_KEY_BYTES],
    msg: &[u8],
    h: &Hints,
    y: &[u8; HINTS_LENGTH],
) -> [u8; SIGNATURE_BYTES] {
    let mut tr = [0u8; 64];
    shake256(&[pk], &mut tr);
    // μ = H(tr ‖ M', 64) with M' = 0 ‖ |ctx| = 0 ‖ ctx = ε ‖ msg.
    let mut mu = [0u8; 64];
    shake256(&[&tr, &[0, 0], msg], &mut mu);
    let mut c_tilde = [0u8; C_TILDE_LENGTH];
    shake256(&[&mu, &w1_encode_of_hints(h)], &mut c_tilde);

    let mut sig = [0u8; SIGNATURE_BYTES];
    sig[..C_TILDE_LENGTH].copy_from_slice(&c_tilde);
    sig[C_TILDE_LENGTH..C_TILDE_LENGTH + Z_LENGTH].copy_from_slice(&zero_z_encoding());
    sig[C_TILDE_LENGTH + Z_LENGTH..].copy_from_slice(y);
    sig
}
