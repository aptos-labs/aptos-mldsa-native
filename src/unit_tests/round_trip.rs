// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Signatures verify, and are genuinely rejected under another message, context or key.

use super::{keypair, signature};
use crate::{verify, Error, MAX_CONTEXT_BYTES, RND_BYTES};

#[test]
fn sign_verify_round_trip() {
    let (pk, _) = keypair();
    for msg in [&b""[..], b"m", &[0xAB; 1000]] {
        for ctx in [&b""[..], b"ctx", &[1u8; MAX_CONTEXT_BYTES]] {
            for rnd in [[0u8; RND_BYTES], [0x5Au8; RND_BYTES]] {
                let sig = signature(msg, ctx, &rnd);
                assert_eq!(verify(&sig, msg, ctx, &pk), Ok(()));

                // Wrong message, context, signature or key: a genuine rejection, never
                // another error code.
                let mut other_msg = msg.to_vec();
                other_msg.push(0);
                assert_eq!(
                    verify(&sig, &other_msg, ctx, &pk),
                    Err(Error::InvalidSignature)
                );
                assert_eq!(
                    verify(&sig, msg, b"other", &pk),
                    Err(Error::InvalidSignature)
                );
                let mut bad_sig = sig.clone();
                bad_sig[0] ^= 1;
                assert_eq!(
                    verify(&bad_sig, msg, ctx, &pk),
                    Err(Error::InvalidSignature)
                );
                let mut bad_pk = pk.clone();
                bad_pk[100] ^= 1;
                assert_eq!(
                    verify(&sig, msg, ctx, &bad_pk),
                    Err(Error::InvalidSignature)
                );
            }
        }
    }
}
