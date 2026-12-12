// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! NIST ACVP known-answer tests: the vendored mldsa-native C code, through this crate's API, must
//! reproduce the ML-DSA-44 vectors of NIST's ACVP-Server byte for byte: key generation from a
//! seed, deterministic and randomized signing (with the vector's `rnd`), and verification, with and
//! without a context string.
//!
//! The vector files (`vectors/acvp/*.json`) are trimmed copies of the upstream files; see `source`
//! in each file and `vectors/trim/main.py`. Outputs that are recomputed here (public keys,
//! expanded secret keys, signatures) are stored as SHA-256 digests.
//!
//! Every rejection is checked to be a genuine one (`Error::InvalidSignature`), never
//! `Error::Unexpected`.

mod common;

use aptos_mldsa_native::SEED_BYTES;
use common::{
    api::{keypair, sign_or_none, verifies},
    vectors::{hex_field, parse, rnd_or_zero, sha256_hex, str_field, tc_id},
};
use serde_json::Value;

const ACVP_KEYGEN: &str = include_str!("vectors/acvp/keygen.json");
const ACVP_SIGGEN: &str = include_str!("vectors/acvp/siggen.json");
const ACVP_SIGVER: &str = include_str!("vectors/acvp/sigver.json");

fn seed_array(seed: &[u8]) -> [u8; SEED_BYTES] {
    <[u8; SEED_BYTES]>::try_from(seed).expect("seed must be 32 bytes")
}

#[test]
fn acvp_keygen() {
    let v = parse(ACVP_KEYGEN);
    let tests = v["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 25);
    for t in tests {
        let (pk, sk) = keypair(&seed_array(&hex_field(t, "seed")));
        assert_eq!(
            sha256_hex(&pk),
            str_field(t, "pk_sha256"),
            "tcId {}",
            tc_id(t)
        );
        // The expanded secret key is byte-exact too.
        assert_eq!(
            sha256_hex(&sk),
            str_field(t, "sk_sha256"),
            "tcId {}",
            tc_id(t)
        );
    }
}

#[test]
fn acvp_siggen() {
    let v = parse(ACVP_SIGGEN);
    let tests = v["tests"].as_array().unwrap();
    let (mut deterministic, mut randomized, mut empty_context) = (0, 0, 0);
    for t in tests {
        let is_deterministic = t["deterministic"].as_bool().unwrap();
        assert_eq!(is_deterministic, t.get("rnd").is_none());
        if is_deterministic {
            deterministic += 1;
        } else {
            randomized += 1;
        }
        if hex_field(t, "context").is_empty() {
            empty_context += 1;
        }
        check_siggen_case(t);
    }
    assert!(deterministic >= 4 && randomized >= 4);
    // Both groups (deterministic and randomized) have an empty-context case.
    assert_eq!(empty_context, 2);
}

/// Checks that the NIST signature of a signature-generation case is reproduced byte for byte
/// (deterministic, or randomized with the given rnd), and verifies.
fn check_siggen_case(t: &Value) {
    let id = tc_id(t);
    let (msg, ctx, pk, sk) = (
        hex_field(t, "message"),
        hex_field(t, "context"),
        hex_field(t, "pk"),
        hex_field(t, "sk"),
    );
    let rnd = rnd_or_zero(t, "rnd");
    let sig =
        sign_or_none(&sk, &msg, &ctx, &rnd).unwrap_or_else(|| panic!("failed to sign tcId {}", id));
    assert_eq!(
        sha256_hex(&sig),
        str_field(t, "signature_sha256"),
        "tcId {}",
        id
    );

    // `sig` *is* the expected signature, which must verify.
    assert!(verifies(&pk, &msg, &ctx, &sig), "tcId {}", id);
}

#[test]
fn acvp_sigver() {
    let v = parse(ACVP_SIGVER);
    let tests = v["tests"].as_array().unwrap();
    let (mut passed, mut failed, mut empty_context) = (0, 0, 0);
    for t in tests {
        let id = tc_id(t);
        let expected = t["testPassed"].as_bool().unwrap();
        let (pk, msg, ctx, sig) = (
            hex_field(t, "pk"),
            hex_field(t, "message"),
            hex_field(t, "context"),
            hex_field(t, "signature"),
        );
        if expected {
            passed += 1;
        } else {
            failed += 1;
        }
        if ctx.is_empty() {
            empty_context += 1;
        }

        assert_eq!(
            verifies(&pk, &msg, &ctx, &sig),
            expected,
            "tcId {} ({})",
            id,
            str_field(t, "reason")
        );
    }
    assert!(passed >= 1 && failed >= 4);
    assert_eq!(empty_context, 2);
}
