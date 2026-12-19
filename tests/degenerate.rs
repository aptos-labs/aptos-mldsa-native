// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Degenerate public keys and signatures for ML-DSA-44 verification: `z = 0` under a real key,
//! `t1 = 0` or all-1023 keys, and constant keys and signatures must be rejected, without any
//! unexpected return code.
//!
//! Every rejection is checked to be a genuine one (`Error::InvalidSignature`), never
//! `Error::Unexpected`.

mod common;

use aptos_mldsa_native::{PUBLIC_KEY_BYTES, RND_BYTES, SEED_BYTES, SIGNATURE_BYTES};
use common::{
    api::{assert_verifies, keypair, signature},
    forgery::{forge, zero_t1_public_key, zero_z_encoding},
    hints::{hint_bit_pack, hints_from},
    layout::{C_TILDE_LENGTH, Z_LENGTH},
};
use rand::{rngs::StdRng, RngCore, SeedableRng};

#[test]
fn degenerate_public_keys_and_signatures() {
    let mut rng = StdRng::seed_from_u64(0x64_6567_656E);
    let mut seed = [0u8; SEED_BYTES];
    rng.fill_bytes(&mut seed);
    let mut rnd = [0u8; RND_BYTES];
    rng.fill_bytes(&mut rnd);
    let (pk, sk) = keypair(&seed);
    let msg = b"degenerate";
    let sig = signature(&sk, msg, b"", &rnd);
    assert_verifies(&pk, msg, &sig, true, "honest signature");

    // z = 0 under a real key.
    let mut zero_z = sig;
    zero_z[C_TILDE_LENGTH..C_TILDE_LENGTH + Z_LENGTH].copy_from_slice(&zero_z_encoding());
    assert_verifies(&pk, msg, &zero_z, false, "real key, z = 0");

    // A forgery for the same ρ with t1 = 0 is valid under ρ ‖ 0, not under the real key.
    let rho = <[u8; 32]>::try_from(&pk[..32]).unwrap();
    let pk_t1_zero = zero_t1_public_key(&rho);
    let none = hints_from([&[], &[], &[], &[]]);
    let forged = forge(&pk_t1_zero, msg, &none, &hint_bit_pack(&none));
    assert_verifies(&pk_t1_zero, msg, &forged, true, "forgery, t1 = 0");
    assert_verifies(&pk, msg, &forged, false, "forgery, real key");

    assert_degenerate_keys_reject(&pk, &pk_t1_zero, msg, &sig, &zero_z);
    assert_constant_signatures_rejected(&pk, &pk_t1_zero, msg);
}

/// The honest signature `sig` and its z = 0 variant `zero_z` under ρ ‖ 0 (`pk_t1_zero`), under t1
/// with every coefficient 2^10 - 1, and under all-ones / all-zero keys: rejected (and no panic or
/// unexpected return code).
fn assert_degenerate_keys_reject(
    pk: &[u8; PUBLIC_KEY_BYTES],
    pk_t1_zero: &[u8; PUBLIC_KEY_BYTES],
    msg: &[u8],
    sig: &[u8; SIGNATURE_BYTES],
    zero_z: &[u8; SIGNATURE_BYTES],
) {
    let mut pk_t1_max = *pk;
    pk_t1_max[32..].fill(0xFF);
    for (what, key) in [
        ("t1 = 0", *pk_t1_zero),
        ("t1 coefficients all 1023", pk_t1_max),
        ("all-ones key", [0xFF; PUBLIC_KEY_BYTES]),
        ("all-zero key", [0; PUBLIC_KEY_BYTES]),
    ] {
        assert_verifies(&key, msg, sig, false, what);
        assert_verifies(&key, msg, zero_z, false, what);
    }
}

/// All-zero and all-ones signatures (z = γ1 or -γ1 + 1, out of range; malformed hints), under the
/// real key `pk` and under `pk_t1_zero`.
fn assert_constant_signatures_rejected(
    pk: &[u8; PUBLIC_KEY_BYTES],
    pk_t1_zero: &[u8; PUBLIC_KEY_BYTES],
    msg: &[u8],
) {
    for fill in [0x00, 0xFF] {
        let bogus = [fill; SIGNATURE_BYTES];
        assert_verifies(pk, msg, &bogus, false, "constant signature");
        assert_verifies(pk_t1_zero, msg, &bogus, false, "constant signature, t1 = 0");
    }
}
