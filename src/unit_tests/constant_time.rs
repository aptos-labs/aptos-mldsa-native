// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Valgrind Memcheck tracks secret bytes as undefined until upstream declassifies public values.

use super::SEED;
use crate::{
    ffi, keypair_from_seed, sign, verify, PUBLIC_KEY_BYTES, RND_BYTES, SECRET_KEY_BYTES,
    SIGNATURE_BYTES,
};

// The internal C entry points take caller-provided randomness, so we supply the annotations
// that upstream's randomized wrappers normally apply. Only mark the local copy.
fn with_secret<const N: usize>(bytes: [u8; N], f: impl FnOnce(&[u8; N])) {
    // SAFETY: both annotations cover exactly the live array and only update Valgrind metadata.
    unsafe { ffi::ct_secret(bytes.as_ptr(), N) };
    f(&bytes);
    // SAFETY: the local copy is still live. Derived values retain their own annotations.
    unsafe { ffi::ct_declassify(bytes.as_ptr(), N) };
}

#[test]
fn keygen_and_sign_do_not_branch_on_secrets() {
    let mut pk = [0u8; PUBLIC_KEY_BYTES];
    let mut sk = [0u8; SECRET_KEY_BYTES];
    with_secret(SEED, |seed| {
        keypair_from_seed(seed, &mut pk, &mut sk).expect("key generation");
    });

    // Let Memcheck propagate secrecy from the seed. Parts of sk, such as rho, are public.
    for len in [0, 1, 1_000, 100_000] {
        let msg = vec![0xAB; len];
        for ctx in [&b""[..], b"ctx"] {
            for rnd in [[0u8; RND_BYTES], [0x5A; RND_BYTES]] {
                let mut sig = [0u8; SIGNATURE_BYTES];
                with_secret(rnd, |rnd| {
                    sign(&mut sig, &msg, ctx, rnd, &sk).expect("signing");
                });
                verify(&sig, &msg, ctx, &pk).expect("verification");
            }
        }
    }
}

#[test]
#[ignore = "deliberately triggers a Memcheck error"]
fn negative_control_branch_on_secret() {
    with_secret([0u8], |x| {
        if std::hint::black_box(x)[0] == 0 {
            println!("zero");
        }
    });
}
