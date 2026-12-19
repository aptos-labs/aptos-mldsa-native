// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Key generation and deterministic signing are deterministic; the signing randomness matters.

use super::{keypair, signature};
use crate::{keypair_from_seed, PUBLIC_KEY_BYTES, RND_BYTES, SECRET_KEY_BYTES, SEED_BYTES};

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
fn deterministic_signing_is_deterministic_and_rnd_matters() {
    let zero = signature(b"msg", b"", &[0u8; RND_BYTES]);
    assert_eq!(zero, signature(b"msg", b"", &[0u8; RND_BYTES]));
    assert_ne!(zero, signature(b"msg", b"", &[1u8; RND_BYTES]));
}
