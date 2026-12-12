// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! ML-DSA-44 benchmarks through this crate's public API: key generation from a seed, and signing
//! and verification of 32-byte messages with the empty context. Inputs are generated outside the
//! timed part.

use aptos_mldsa_native::{
    keypair_from_seed, sign, verify, PUBLIC_KEY_BYTES, RND_BYTES, SECRET_KEY_BYTES, SEED_BYTES,
    SIGNATURE_BYTES,
};
use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use rand::{thread_rng, RngCore};
use std::hint::black_box;

const MESSAGE_BYTES: usize = 32;

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    thread_rng().fill_bytes(&mut bytes);
    bytes
}

fn ml_dsa_44(c: &mut Criterion) {
    let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_BYTES], [0u8; SECRET_KEY_BYTES]);
    keypair_from_seed(&random(), &mut pk, &mut sk).unwrap();
    let mut sig = [0u8; SIGNATURE_BYTES];
    let mut group = c.benchmark_group("ml_dsa_44");

    // What loading a private key costs: callers store only the seed.
    let (mut pk_out, mut sk_out) = ([0u8; PUBLIC_KEY_BYTES], [0u8; SECRET_KEY_BYTES]);
    group.bench_function("keypair_from_seed", |b| {
        b.iter_batched(
            random::<SEED_BYTES>,
            |seed| keypair_from_seed(&seed, &mut pk_out, &mut sk_out).unwrap(),
            BatchSize::SmallInput,
        )
    });

    // Randomized signing: a fresh random message and `rnd` for every signature.
    group.bench_function("sign", |b| {
        b.iter_batched(
            || (random::<MESSAGE_BYTES>(), random::<RND_BYTES>()),
            |(msg, rnd)| sign(&mut sig, &msg, b"", &rnd, &sk).unwrap(),
            BatchSize::SmallInput,
        )
    });

    let msg = random::<MESSAGE_BYTES>();
    sign(&mut sig, &msg, b"", &random(), &sk).unwrap();
    group.bench_function("verify", |b| {
        b.iter(|| verify(black_box(&sig), black_box(&msg), b"", black_box(&pk)).unwrap())
    });
    group.finish();
}

criterion_group!(benches, ml_dsa_44);
criterion_main!(benches);
