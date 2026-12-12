// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Hint vectors and their encoding in a signature's hint section: FIPS 204's HintBitPack and
//! HintBitUnpack, and what a decoder without HintBitUnpack's checks would decode.

use super::layout::{HINTS_LENGTH, K, OMEGA};

/// A hint vector h ∈ {0,1}^(k×256).
pub type Hints = [[bool; 256]; K];

/// Builds a hint vector from the list of set coefficients of each polynomial.
pub fn hints_from(per_poly: [&[usize]; K]) -> Hints {
    let mut h = [[false; 256]; K];
    for (poly, indices) in h.iter_mut().zip(per_poly) {
        for &j in indices {
            poly[j] = true;
        }
    }
    h
}

pub fn hint_count(h: &Hints) -> usize {
    h.iter().flatten().filter(|&&set| set).count()
}

/// FIPS 204 HintBitPack (Algorithm 20). Panics on more than ω hints.
pub fn hint_bit_pack(h: &Hints) -> [u8; HINTS_LENGTH] {
    let mut y = [0u8; HINTS_LENGTH];
    let mut index = 0;
    for (i, poly) in h.iter().enumerate() {
        for (j, &set) in poly.iter().enumerate() {
            if set {
                assert!(index < OMEGA, "more than ω hints");
                y[index] = u8::try_from(j).expect("coefficient index < 256");
                index += 1;
            }
        }
        y[OMEGA + i] = u8::try_from(index).expect("hint count <= ω");
    }
    y
}

/// FIPS 204 HintBitUnpack (Algorithm 21): the reference strict decoder. `None` is ⊥.
pub fn hint_bit_unpack(y: &[u8; HINTS_LENGTH]) -> Option<Hints> {
    let mut h = [[false; 256]; K];
    let mut index = 0;
    for (i, poly) in h.iter_mut().enumerate() {
        let limit = usize::from(y[OMEGA + i]);
        if limit < index || limit > OMEGA {
            return None;
        }
        let first = index;
        while index < limit {
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            poly[usize::from(y[index])] = true;
            index += 1;
        }
    }
    if y[index..OMEGA].iter().any(|&b| b != 0) {
        return None;
    }
    Some(h)
}

/// What a decoder without HintBitUnpack's checks would decode: polynomial i gets the indices
/// between the previous count and its own (in any order, duplicates merged, reading past the ω
/// index slots into the count bytes if a count exceeds ω); padding is ignored.
pub fn lenient_hint_unpack(y: &[u8; HINTS_LENGTH]) -> Hints {
    let mut h = [[false; 256]; K];
    let mut start = 0;
    for (i, poly) in h.iter_mut().enumerate() {
        let end = usize::from(y[OMEGA + i]);
        for &j in y.get(start..end).unwrap_or(&[]) {
            poly[usize::from(j)] = true;
        }
        start = end;
    }
    h
}
