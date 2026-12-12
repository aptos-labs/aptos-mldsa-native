// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Forged-hint tests for ML-DSA-44 verification: signatures forged for `t1 = 0` public keys with
//! `z = 0`, whose hint section can be set byte by byte (see `common/forgery.rs`), must be accepted
//! exactly when FIPS 204's HintBitUnpack accepts the encoding: exactly ω and ω+1 hints, unsorted
//! or duplicate indices, non-zero padding, bad counts, and random hint sections.
//!
//! Every rejection is checked to be a genuine one (`Error::InvalidSignature`), never
//! `Error::Unexpected`.

mod common;

use aptos_mldsa_native::PUBLIC_KEY_BYTES;
use common::{
    api::assert_verifies,
    forgery::{forge, zero_t1_public_key},
    hints::{hint_bit_pack, hint_bit_unpack, hint_count, hints_from, lenient_hint_unpack, Hints},
    layout::{HINTS_LENGTH, K, OMEGA},
};
use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

/// Some ρ values, including all-zero (the all-zero public key) and all-ones.
fn test_rhos() -> Vec<[u8; 32]> {
    let mut rng = StdRng::seed_from_u64(0x7431_3D30);
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    vec![[0u8; 32], [0xFF; 32], random]
}

/// Well-formed hint vectors, each with a description. Cases 3 to 5 have exactly ω hints.
fn well_formed_hints() -> Vec<(&'static str, Hints)> {
    let spread: Vec<Vec<usize>> = (0..K)
        .map(|i| (0..OMEGA / K).map(|n| n * 12 + i).collect())
        .collect();
    let all_80: Vec<usize> = (0..OMEGA).collect();
    let last_80: Vec<usize> = (256 - OMEGA..256).collect();
    vec![
        ("no hints", hints_from([&[], &[], &[], &[]])),
        ("one hint", hints_from([&[0], &[], &[], &[]])),
        ("one hint at index 255", hints_from([&[], &[], &[], &[255]])),
        (
            "exactly ω hints, all in the first polynomial",
            hints_from([&all_80, &[], &[], &[]]),
        ),
        (
            "exactly ω hints, all in the last polynomial, up to index 255",
            hints_from([&[], &[], &[], &last_80]),
        ),
        (
            "exactly ω hints, spread over all polynomials",
            hints_from([&spread[0], &spread[1], &spread[2], &spread[3]]),
        ),
        (
            "indices decreasing across polynomials (allowed)",
            hints_from([&[200, 255], &[3], &[], &[0, 1]]),
        ),
    ]
}

#[test]
fn forged_well_formed_hints_are_accepted() {
    let cases = well_formed_hints();
    for rho in test_rhos() {
        let pk = zero_t1_public_key(&rho);
        for msg in [&b""[..], b"aptos"] {
            for (what, h) in &cases {
                let y = hint_bit_pack(h);
                assert_eq!(hint_bit_unpack(&y), Some(*h), "{}", what);
                assert_eq!(lenient_hint_unpack(&y), *h, "{}", what);
                let sig = forge(&pk, msg, h, &y);
                assert_verifies(&pk, msg, &sig, true, what);

                // Only for t1 = 0, and only for this message.
                let mut other_msg = msg.to_vec();
                other_msg.push(0);
                assert_verifies(&pk, &other_msg, &sig, false, what);
                let mut t1_not_zero = pk;
                t1_not_zero[PUBLIC_KEY_BYTES - 1] = 1;
                assert_verifies(&t1_not_zero, msg, &sig, false, what);
            }
        }
    }
    // The exactly-ω cases really have ω hints.
    assert!(cases[3..6].iter().all(|(_, h)| hint_count(h) == OMEGA));
}

/// Malformed hint sections built byte by byte: (description, ω index bytes (rest zero), k counts).
const MALFORMED_HINT_SECTIONS: [(&str, &[u8], [u8; K]); 10] = [
    ("unsorted indices", &[5, 3], [2, 2, 2, 2]),
    ("duplicate index", &[5, 5], [2, 2, 2, 2]),
    ("unsorted indices, 255 first", &[255, 0], [0, 0, 0, 2]),
    ("unsorted indices in the second polynomial", &[1, 9, 8], [
        1, 3, 3, 3,
    ]),
    ("non-zero padding, no hints", &[1], [0, 0, 0, 0]),
    ("non-zero first padding", &[1, 2, 3, 7], [3, 3, 3, 3]),
    ("decreasing counts", &[1, 2, 3, 4], [3, 2, 4, 4]),
    (
        "decreasing last count (an alternative encoding of valid hints)",
        &[1, 2, 3, 4],
        [3, 4, 4, 3],
    ),
    ("last count above ω", &[1], [1, 1, 1, 81]),
    ("count 255", &[1], [1, 1, 1, 255]),
];

/// [`MALFORMED_HINT_SECTIONS`], plus the malformed hint sections that are computed rather than
/// written out.
fn malformed_hint_sections() -> Vec<(&'static str, Vec<u8>, [u8; K])> {
    let mut cases: Vec<(&str, Vec<u8>, [u8; K])> = MALFORMED_HINT_SECTIONS
        .iter()
        .map(|&(what, indices, counts)| (what, indices.to_vec(), counts))
        .collect();
    // Non-zero last padding byte (like Wycheproof PR 296).
    let mut last_padding = vec![0u8; OMEGA];
    last_padding[..3].copy_from_slice(&[1, 2, 3]);
    last_padding[OMEGA - 1] = 1;
    cases.push(("non-zero last padding byte", last_padding, [3, 3, 3, 3]));
    // ω + 1 hints in the first polynomial: indices 0..=79, and the 81st index is the first count
    // byte itself (81), which keeps the indices strictly increasing.
    cases.push((
        "ω + 1 hints, the last index being the first count",
        (0..OMEGA as u8).collect(),
        [81, 81, 81, 81],
    ));
    // ω + 1 hints with the extra one overlapping the first count (like Wycheproof PR 295):
    // 79 hints in the first polynomial, then 2 in the last one, y[79] = 5 and y[80] = 79.
    let mut overlap: Vec<u8> = (0..79).collect();
    overlap.push(5);
    cases.push((
        "ω + 1 hints, the extra one overlapping the first count",
        overlap,
        [79, 79, 79, 81],
    ));
    cases
}

#[test]
fn forged_malformed_hints_are_rejected() {
    let cases = malformed_hint_sections();
    for rho in test_rhos() {
        let pk = zero_t1_public_key(&rho);
        for msg in [&b""[..], b"aptos"] {
            for (what, indices, counts) in &cases {
                let mut y = [0u8; HINTS_LENGTH];
                y[..indices.len()].copy_from_slice(indices);
                y[OMEGA..].copy_from_slice(counts);
                assert_eq!(hint_bit_unpack(&y), None, "{}", what);

                // c̃ is right for the hints a lenient decoder would see, so only the encoding
                // check can reject this...
                let lenient = lenient_hint_unpack(&y);
                assert_verifies(&pk, msg, &forge(&pk, msg, &lenient, &y), false, what);

                // ... and it would be accepted if encoded properly (when that is possible).
                if hint_count(&lenient) <= OMEGA {
                    let proper = hint_bit_pack(&lenient);
                    assert_verifies(&pk, msg, &forge(&pk, msg, &lenient, &proper), true, what);
                } else {
                    assert_eq!(hint_count(&lenient), OMEGA + 1, "{}", what);
                }
            }
        }
    }
}

/// Random hint sections, mostly well-formed ones with a few random perturbations, checked
/// against the reference HintBitUnpack: verification accepts iff it decodes.
#[test]
fn forged_random_hint_sections() {
    let mut rng = StdRng::seed_from_u64(0x6869_6E74_7321);
    let (mut accepted, mut rejected) = (0, 0);
    for _ in 0..300 {
        let mut rho = [0u8; 32];
        rng.fill_bytes(&mut rho);
        let pk = zero_t1_public_key(&rho);
        let mut msg = vec![0u8; rng.gen_range(0, 64)];
        rng.fill_bytes(&mut msg);

        let mut y = hint_bit_pack(&random_hints(&mut rng));
        perturb(&mut y, &mut rng);

        let lenient = lenient_hint_unpack(&y);
        let expected = match hint_bit_unpack(&y) {
            Some(strict) => {
                assert_eq!(strict, lenient);
                accepted += 1;
                true
            },
            None => {
                rejected += 1;
                false
            },
        };
        let what = format!("hints {}", hex::encode(y));
        assert_verifies(&pk, &msg, &forge(&pk, &msg, &lenient, &y), expected, &what);
    }
    assert!(
        accepted >= 50,
        "only {} well-formed hint sections",
        accepted
    );
    assert!(rejected >= 50, "only {} malformed hint sections", rejected);
}

/// A random hint vector with up to ω hints (exactly ω a quarter of the time).
fn random_hints(rng: &mut StdRng) -> Hints {
    let mut h = [[false; 256]; K];
    let count = match rng.gen_range(0, 4) {
        0 => OMEGA,
        _ => rng.gen_range(0, OMEGA + 1),
    };
    while hint_count(&h) < count {
        h[rng.gen_range(0, K)][rng.gen_range(0, 256)] = true;
    }
    h
}

/// Applies up to three random perturbations to the hint section `y`.
fn perturb(y: &mut [u8; HINTS_LENGTH], rng: &mut StdRng) {
    let used = usize::from(y[HINTS_LENGTH - 1]);
    for _ in 0..rng.gen_range(0, 4) {
        match rng.gen_range(0, 7) {
            // Swap two index bytes.
            0 if used >= 2 => {
                let i = rng.gen_range(0, used - 1);
                y.swap(i, i + 1);
            },
            // Duplicate an index.
            1 if used >= 2 => {
                let i = rng.gen_range(1, used);
                y[i] = y[i - 1];
            },
            // Non-zero padding.
            2 if used < OMEGA => y[rng.gen_range(used, OMEGA)] = rng.gen_range(1, 256) as u8,
            // Nudge a count.
            3 => {
                let i = OMEGA + rng.gen_range(0, K);
                y[i] = if rng.r#gen() {
                    y[i].wrapping_add(1)
                } else {
                    y[i].wrapping_sub(1)
                };
            },
            // Set a count to anything up to ω + 2.
            4 => y[OMEGA + rng.gen_range(0, K)] = rng.gen_range(0, OMEGA as u8 + 3),
            // Any byte, any value.
            5 => y[rng.gen_range(0, HINTS_LENGTH)] = rng.r#gen(),
            _ => {},
        }
    }
}
