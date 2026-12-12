// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! C2SP Wycheproof known-answer tests: the vendored mldsa-native C code, through this crate's API,
//! must reproduce the ML-DSA-44 Wycheproof vectors byte for byte: verification of malformed hint
//! encodings, out-of-range `z`, wrong lengths, contexts longer than 255 bytes, etc. (i.e., the
//! strong-unforgeability edge cases), including the cases added by C2SP/wycheproof pull requests
//! that were still open when the files were generated (`vectors/wycheproof/verify_unmerged.json`);
//! and key generation plus signing from a seed.
//!
//! The vector files (`vectors/wycheproof/*.json`) are trimmed copies of the upstream files; see
//! `source` in each file and `vectors/trim/main.py`. Outputs that are recomputed here (public
//! keys, signatures) are stored as SHA-256 digests.
//!
//! Every rejection is checked to be a genuine one (`Error::InvalidSignature`, or
//! `Error::ContextTooLong` for contexts over 255 bytes), never `Error::Unexpected`.

mod common;

use aptos_mldsa_native::{
    verify, Error, MAX_CONTEXT_BYTES, PUBLIC_KEY_BYTES, SEED_BYTES, SIGNATURE_BYTES,
};
use common::{
    api::{keypair, sign_or_none, verifies},
    vectors::{hex_field, opt_hex_field, parse, rnd_or_zero, sha256_hex, str_field, tc_id},
};
use serde_json::Value;

const WYCHEPROOF_VERIFY: &str = include_str!("vectors/wycheproof/verify.json");
const WYCHEPROOF_SIGN_SEED: &str = include_str!("vectors/wycheproof/sign_seed.json");
const WYCHEPROOF_VERIFY_UNMERGED: &str = include_str!("vectors/wycheproof/verify_unmerged.json");

/// Checks every case of a (trimmed) Wycheproof ML-DSA-44 verify file. Returns (number of cases,
/// number of valid ones, number with an empty context).
fn check_wycheproof_verify(v: &Value) -> (usize, usize, usize) {
    let (mut total, mut valid, mut empty_context) = (0, 0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        let pk = hex_field(g, "publicKey");
        for t in g["tests"].as_array().unwrap() {
            let id = tc_id(t);
            let comment = str_field(t, "comment");
            let expected = match str_field(t, "result") {
                "valid" => true,
                "invalid" => false,
                other => panic!("unexpected result {} in tcId {}", other, id),
            };
            let (msg, ctx, sig) = (
                hex_field(t, "msg"),
                opt_hex_field(t, "ctx"),
                hex_field(t, "sig"),
            );
            total += 1;
            valid += expected as usize;
            empty_context += ctx.is_empty() as usize;

            assert_eq!(
                verifies(&pk, &msg, &ctx, &sig),
                expected,
                "tcId {} ({})",
                id,
                comment
            );
        }
    }
    (total, valid, empty_context)
}

#[test]
fn wycheproof_verify() {
    let (total, valid, empty_context) = check_wycheproof_verify(&parse(WYCHEPROOF_VERIFY));
    assert_eq!(total, 88);
    assert!(valid > 0 && valid < total);
    // All but 7 cases use the empty context.
    assert_eq!(empty_context, total - 7);
}

/// The ML-DSA-44 verify cases added by C2SP/wycheproof pull requests that were still open when
/// the file was generated (#291: contexts longer than 255 bytes, `z` at the norm bound; #295: ω+1
/// hints overlapping the first hint count; #296: non-zero hint padding). Each group records the
/// pull request and commit it comes from.
#[test]
fn wycheproof_verify_unmerged() {
    let v = parse(WYCHEPROOF_VERIFY_UNMERGED);
    let (total, valid, empty_context) = check_wycheproof_verify(&v);
    assert_eq!(total, 9);
    assert_eq!(valid, 3);
    // All but the 257-, 1- and 512-byte context cases.
    assert_eq!(empty_context, 6);

    // Contexts longer than 255 bytes are rejected up front, before reaching the C code.
    let mut too_long = 0;
    for g in v["testGroups"].as_array().unwrap() {
        let pk = <[u8; PUBLIC_KEY_BYTES]>::try_from(hex_field(g, "publicKey")).unwrap();
        for t in g["tests"].as_array().unwrap() {
            let ctx = opt_hex_field(t, "ctx");
            if ctx.len() > MAX_CONTEXT_BYTES {
                let sig = <[u8; SIGNATURE_BYTES]>::try_from(hex_field(t, "sig")).unwrap();
                assert_eq!(
                    verify(&sig, &hex_field(t, "msg"), &ctx, &pk),
                    Err(Error::ContextTooLong)
                );
                too_long += 1;
            }
        }
    }
    assert_eq!(too_long, 2);
}

#[test]
fn wycheproof_sign_seed() {
    let v = parse(WYCHEPROOF_SIGN_SEED);
    let (mut signed, mut bad_seeds) = (0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        let seed = hex_field(g, "privateSeed");
        let tests = g["tests"].as_array().unwrap();

        let Ok(seed) = <[u8; SEED_BYTES]>::try_from(seed) else {
            // Wrong-length seeds cannot even be passed to `keypair_from_seed`, which takes a
            // `&[u8; 32]`.
            assert!(tests.iter().all(|t| t["result"] == "invalid"));
            bad_seeds += 1;
            continue;
        };

        // Key generation from the seed agrees with the vector.
        let (pk, sk) = keypair(&seed);
        assert_eq!(sha256_hex(&pk), str_field(g, "pk_sha256"));
        for t in tests {
            signed += check_sign_seed_case(&pk, &sk, t) as usize;
        }
    }
    assert_eq!(bad_seeds, 3);
    assert!(signed >= 70, "only {} signing vectors", signed);
}

/// Checks a sign-from-seed case under the key pair (`pk`, `sk`) derived from its group's seed.
/// Returns whether the case is a valid one, i.e., whether it produced a signature.
fn check_sign_seed_case(pk: &[u8], sk: &[u8], t: &Value) -> bool {
    let id = tc_id(t);
    let comment = str_field(t, "comment");
    let (msg, ctx) = (hex_field(t, "msg"), opt_hex_field(t, "ctx"));
    let sig = sign_or_none(sk, &msg, &ctx, &rnd_or_zero(t, "rnd"));

    match str_field(t, "result") {
        "invalid" => {
            // E.g., a context longer than 255 bytes.
            assert!(sig.is_none(), "tcId {} ({})", id, comment);
            false
        },
        "valid" => {
            // The expected signature is reproduced byte for byte, and verifies.
            let sig = sig.unwrap_or_else(|| panic!("failed to sign tcId {} ({})", id, comment));
            assert_eq!(
                sha256_hex(&sig),
                str_field(t, "sig_sha256"),
                "tcId {} ({})",
                id,
                comment
            );
            assert!(verifies(pk, &msg, &ctx, &sig), "tcId {} ({})", id, comment);
            true
        },
        other => panic!("unexpected result {} in tcId {}", other, id),
    }
}
