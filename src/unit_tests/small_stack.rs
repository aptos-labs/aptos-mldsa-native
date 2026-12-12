// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Verification runs on a thread with a modest stack.

use super::{keypair, signature};
use crate::{verify, RND_BYTES};

#[test]
fn verify_works_on_a_small_stack() {
    // Peak stack use of verification is about 30 KB; make sure it runs in a thread with a
    // modest (but explicit) stack.
    let (pk, _) = keypair();
    let sig = signature(b"msg", b"", &[0u8; RND_BYTES]);
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || verify(&sig, b"msg", b"", &pk))
        .expect("spawn")
        .join()
        .expect("join")
        .expect("valid signature");
}
