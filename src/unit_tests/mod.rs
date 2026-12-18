// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Unit tests of the safe wrappers, one topic per module, and the helpers they share.

#[cfg(aptos_mldsa_ct_testing)]
mod constant_time;
mod context;
mod determinism;
mod garbage_inputs;
mod round_trip;
mod small_stack;

use crate::{
    keypair_from_seed, sign, PUBLIC_KEY_BYTES, RND_BYTES, SECRET_KEY_BYTES, SEED_BYTES,
    SIGNATURE_BYTES,
};

pub(super) const SEED: [u8; SEED_BYTES] = [7u8; SEED_BYTES];

pub(super) fn keypair() -> (Box<[u8; PUBLIC_KEY_BYTES]>, Box<[u8; SECRET_KEY_BYTES]>) {
    let mut pk = Box::new([0u8; PUBLIC_KEY_BYTES]);
    let mut sk = Box::new([0u8; SECRET_KEY_BYTES]);
    keypair_from_seed(&SEED, &mut pk, &mut sk).expect("key generation");
    (pk, sk)
}

pub(super) fn signature(
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; RND_BYTES],
) -> Box<[u8; SIGNATURE_BYTES]> {
    let (_, sk) = keypair();
    let mut sig = Box::new([0u8; SIGNATURE_BYTES]);
    sign(&mut sig, msg, ctx, rnd, &sk).expect("signing");
    sig
}
