// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Reading the trimmed known-answer vector files in `tests/vectors/`.

use aptos_mldsa_native::RND_BYTES;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn parse(json: &str) -> Value {
    serde_json::from_str(json).expect("vector file must be valid JSON")
}

pub fn hex_field(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(
        v[key]
            .as_str()
            .unwrap_or_else(|| panic!("missing field {}", key)),
    )
    .unwrap_or_else(|_| panic!("field {} must be hex", key))
}

/// Like [`hex_field`], with an absent field read as empty.
pub fn opt_hex_field(v: &Value, key: &str) -> Vec<u8> {
    v.get(key).map(|_| hex_field(v, key)).unwrap_or_default()
}

pub fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing field {}", key))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn tc_id(v: &Value) -> u64 {
    v["tcId"].as_u64().expect("tcId")
}

pub fn rnd_or_zero(v: &Value, key: &str) -> [u8; RND_BYTES] {
    match v.get(key) {
        Some(_) => <[u8; RND_BYTES]>::try_from(hex_field(v, key)).expect("rnd must be 32 bytes"),
        None => [0u8; RND_BYTES],
    }
}
