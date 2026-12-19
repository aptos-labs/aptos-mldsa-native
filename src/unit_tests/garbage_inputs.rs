// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Constant keys and signatures are genuine rejections, never another error code.

use super::{keypair, signature};
use crate::{verify, Error, PUBLIC_KEY_BYTES, RND_BYTES, SIGNATURE_BYTES};

#[test]
fn garbage_inputs_are_genuine_rejections() {
    // All-zero, all-one and all-0xFF keys and signatures (structurally invalid hints and
    // out-of-range z included) are rejected with MLD_ERR_INVALID_SIGNATURE only.
    let (pk, _) = keypair();
    let good_sig = signature(b"msg", b"", &[0u8; RND_BYTES]);
    for fill in [0x00u8, 0x01, 0x7F, 0x80, 0xFF] {
        let sig = [fill; SIGNATURE_BYTES];
        let bad_pk = [fill; PUBLIC_KEY_BYTES];
        assert_eq!(verify(&sig, b"msg", b"", &pk), Err(Error::InvalidSignature));
        assert_eq!(
            verify(&good_sig, b"msg", b"", &bad_pk),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            verify(&sig, b"", b"", &bad_pk),
            Err(Error::InvalidSignature)
        );
    }
}
