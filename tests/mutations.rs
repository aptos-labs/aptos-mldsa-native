// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Mutation tests for ML-DSA-44 verification: random bit flips, out-of-range `z` coefficients and
//! hint-section tweaks applied to honest signatures must be rejected (strong unforgeability), as
//! must the honest signatures under another message, context or public key.
//!
//! Every rejection is checked to be a genuine one (`Error::InvalidSignature`), never
//! `Error::Unexpected`.

mod common;

use aptos_mldsa_native::{
    verify, Error, MAX_CONTEXT_BYTES, PUBLIC_KEY_BYTES, RND_BYTES, SEED_BYTES, SIGNATURE_BYTES,
};
use common::{
    api::{keypair, signature},
    layout::{C_TILDE_LENGTH, K, OMEGA, Z_LENGTH},
};
use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

/// Offset of the hint section (ω + k bytes).
const HINTS: usize = C_TILDE_LENGTH + Z_LENGTH;
/// Offset of the k cumulative hint counts.
const COUNTS: usize = HINTS + OMEGA;

/// Honest signatures verify; mutated copies of them, and the same signatures under a different
/// message, context or public key, are genuinely rejected (strong unforgeability: no other
/// encoding of a valid signature is accepted).
#[test]
fn mutated_signatures_are_rejected() {
    // Fixed RNG seed so that any failure is reproducible.
    let mut rng = StdRng::seed_from_u64(0x4D4C_2D44_5341_3434);
    let (mut sigs, mut mutants) = (0, 0);

    for i in 0..24 {
        let mut seed = [0u8; SEED_BYTES];
        rng.fill_bytes(&mut seed);
        let (pk, sk) = keypair(&seed);
        let mut msg = vec![0u8; [0, 1, 32, 100, 1000][i % 5]];
        rng.fill_bytes(&mut msg);
        let mut rnd = [0u8; RND_BYTES];
        rng.fill_bytes(&mut rnd);
        // Shorter than the maximum, so that appending a byte keeps it valid.
        let mut ctx = vec![0u8; rng.gen_range(1, MAX_CONTEXT_BYTES)];
        rng.fill_bytes(&mut ctx);

        // Deterministic and randomized signatures with the empty context, and a randomized one
        // with a non-empty context.
        for (ctx, rnd) in [(&[][..], [0u8; RND_BYTES]), (&[][..], rnd), (&ctx[..], rnd)] {
            let sig = signature(&sk, &msg, ctx, &rnd);
            assert_eq!(verify(&sig, &msg, ctx, &pk), Ok(()));
            sigs += 1;
            mutants += assert_mutants_and_other_inputs_rejected(&sig, &msg, ctx, &pk, &mut rng);
        }
    }
    assert_eq!(sigs, 24 * 3);
    assert!(mutants > sigs * 10, "only {} mutants", mutants);
}

/// Checks that mutated copies of `sig` are rejected, and so is `sig` under a different message,
/// context or public key. Returns the number of mutants.
fn assert_mutants_and_other_inputs_rejected(
    sig: &[u8; SIGNATURE_BYTES],
    msg: &[u8],
    ctx: &[u8],
    pk: &[u8; PUBLIC_KEY_BYTES],
    rng: &mut StdRng,
) -> usize {
    let mutants = mutate_signature(sig, rng);
    for m in &mutants {
        assert_eq!(
            verify(m, msg, ctx, pk),
            Err(Error::InvalidSignature),
            "mutated signature {}",
            hex::encode(m)
        );
    }

    let mut other_msg = msg.to_vec();
    other_msg.push(0);
    assert_eq!(
        verify(sig, &other_msg, ctx, pk),
        Err(Error::InvalidSignature)
    );
    let mut other_ctx = ctx.to_vec();
    other_ctx.push(0);
    assert_eq!(
        verify(sig, msg, &other_ctx, pk),
        Err(Error::InvalidSignature)
    );
    let mut other_pk = *pk;
    other_pk[rng.gen_range(0, PUBLIC_KEY_BYTES)] ^= 1 << rng.gen_range(0, 8);
    assert_eq!(
        verify(sig, msg, ctx, &other_pk),
        Err(Error::InvalidSignature)
    );
    mutants.len()
}

/// Returns mutated copies of `sig` that differ from it in at least one byte: random bit flips
/// in each region, targeted out-of-range `z` coefficients, and hint-section tweaks (counts,
/// order, padding).
fn mutate_signature(sig: &[u8; SIGNATURE_BYTES], rng: &mut StdRng) -> Vec<[u8; SIGNATURE_BYTES]> {
    let mut out = bit_flips(sig, rng);
    out.extend(out_of_range_z(sig));
    out.extend(hint_count_mutations(sig, rng));
    out.extend(hint_index_mutations(sig));
    out.retain(|m| m != sig);
    out
}

/// Random single-bit flips in c̃, z, the hint indices and the hint counts.
fn bit_flips(sig: &[u8; SIGNATURE_BYTES], rng: &mut StdRng) -> Vec<[u8; SIGNATURE_BYTES]> {
    let mut out = vec![];
    for (start, end) in [
        (0, C_TILDE_LENGTH),
        (C_TILDE_LENGTH, HINTS),
        (HINTS, COUNTS),
        (COUNTS, SIGNATURE_BYTES),
    ] {
        for _ in 0..2 {
            let mut m = *sig;
            m[rng.gen_range(start, end)] ^= 1 << rng.gen_range(0, 8);
            out.push(m);
        }
    }
    out
}

/// z[0][0] encoded as 0 (i.e., z = γ1) and as 2^18 - 1 (i.e., z = -γ1 + 1): both violate
/// ‖z‖∞ < γ1 - β. Coefficients are 18-bit little-endian packed.
fn out_of_range_z(sig: &[u8; SIGNATURE_BYTES]) -> Vec<[u8; SIGNATURE_BYTES]> {
    let mut out = vec![];
    for all_ones in [false, true] {
        let mut m = *sig;
        let i = C_TILDE_LENGTH;
        if all_ones {
            m[i] = 0xFF;
            m[i + 1] = 0xFF;
            m[i + 2] |= 0x03;
        } else {
            m[i] = 0;
            m[i + 1] = 0;
            m[i + 2] &= !0x03;
        }
        out.push(m);
    }
    out
}

/// Hint counts: bump one, exceed ω, make them decrease.
fn hint_count_mutations(
    sig: &[u8; SIGNATURE_BYTES],
    rng: &mut StdRng,
) -> Vec<[u8; SIGNATURE_BYTES]> {
    let mut bumped = *sig;
    let j = COUNTS + rng.gen_range(0, K);
    bumped[j] = bumped[j].wrapping_add(1);
    let mut above_omega = *sig;
    above_omega[SIGNATURE_BYTES - 1] = (OMEGA + 1) as u8;
    let mut decreasing = *sig;
    decreasing[COUNTS] = decreasing[SIGNATURE_BYTES - 1].wrapping_add(1);
    vec![bumped, above_omega, decreasing]
}

/// Hint indices: swap the first two (breaks the strictly-increasing order), duplicate the
/// first one, and set a padding slot (after the last used index) to a non-zero value.
fn hint_index_mutations(sig: &[u8; SIGNATURE_BYTES]) -> Vec<[u8; SIGNATURE_BYTES]> {
    let mut out = vec![];
    let used = sig[SIGNATURE_BYTES - 1] as usize;
    if used >= 2 {
        let mut m = *sig;
        m.swap(HINTS, HINTS + 1);
        out.push(m);
        let mut m = *sig;
        m[HINTS + 1] = m[HINTS];
        out.push(m);
    }
    if used < OMEGA {
        let mut m = *sig;
        m[HINTS + OMEGA - 1] = 0xFF;
        out.push(m);
    }
    out
}
