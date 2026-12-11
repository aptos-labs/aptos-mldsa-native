// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Inspects the compiled static library with `nm`: it must not reference any heap allocator
//! (verification must never allocate, so it cannot fail for environmental reasons) or RNG (all
//! randomness comes from Rust), and it must only export our namespaced API.

#![cfg(not(target_env = "msvc"))]

use std::{collections::BTreeSet, path::PathBuf, process::Command};

/// Symbol name without the leading underscore that Mach-O adds to C symbols.
fn c_name(symbol: &str) -> &str {
    if cfg!(target_vendor = "apple") {
        symbol.strip_prefix('_').unwrap_or(symbol)
    } else {
        symbol
    }
}

/// Runs `nm` on the library built by build.rs and returns (undefined, defined global) symbols.
fn symbols() -> (BTreeSet<String>, BTreeSet<String>) {
    let lib = PathBuf::from(env!("OUT_DIR")).join("libaptos_mldsa_native.a");
    assert!(lib.exists(), "{} not found", lib.display());

    let output = ["nm", "llvm-nm"]
        .iter()
        .find_map(|nm| Command::new(nm).arg(&lib).output().ok())
        .expect("`nm` (or `llvm-nm`) is required to inspect the ML-DSA static library");
    assert!(
        output.status.success(),
        "nm failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let (mut undefined, mut defined) = (BTreeSet::new(), BTreeSet::new());
    for line in String::from_utf8(output.stdout).expect("UTF-8").lines() {
        // "<addr> <type> <name>", or "<type> <name>" / "  U <name>" for undefined symbols.
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (kind, name) = match fields.as_slice() {
            [kind, name] => (*kind, *name),
            [_, kind, name] => (*kind, *name),
            _ => continue, // archive member headers, blank lines
        };
        let name = c_name(name).to_string();
        match kind {
            "U" => {
                undefined.insert(name);
            },
            // Uppercase = global. Lowercase (local) symbols are internal to the single object.
            k if k.chars().all(|c| c.is_ascii_uppercase()) => {
                defined.insert(name);
            },
            _ => {},
        }
    }
    (undefined, defined)
}

#[test]
fn no_heap_allocation_and_no_rng() {
    let (undefined, _) = symbols();
    println!("undefined symbols: {:?}", undefined);
    let forbidden = [
        "malloc",
        "calloc",
        "realloc",
        "reallocf",
        "free",
        "aligned_alloc",
        "posix_memalign",
        "memalign",
        "valloc",
        "pvalloc",
        "alloca",
        "randombytes",
        "getrandom",
        "getentropy",
        "arc4random_buf",
        "abort",
        "exit",
    ];
    for f in forbidden {
        assert!(
            !undefined.contains(f),
            "the ML-DSA static library references `{}`",
            f
        );
    }
    // Belt and braces against allocator variants (`__libc_malloc`, `je_malloc`, ...).
    for u in &undefined {
        let lower = u.to_ascii_lowercase();
        assert!(
            !(lower.contains("alloc") || lower.contains("free") || lower.contains("random")),
            "the ML-DSA static library references `{}`",
            u
        );
    }
}

#[test]
fn only_namespaced_api_is_exported() {
    let (_, defined) = symbols();
    println!("exported symbols: {:?}", defined);
    for name in [
        "APTOS_MLDSA44_keypair_internal",
        "APTOS_MLDSA44_signature_internal",
        "APTOS_MLDSA44_verify",
    ] {
        assert!(defined.contains(name), "`{}` is not exported", name);
    }
    for name in &defined {
        assert!(
            name.starts_with("APTOS_MLDSA44_"),
            "unexpected exported symbol `{}`",
            name
        );
    }
    // No randomized API was compiled in.
    for name in [
        "APTOS_MLDSA44_keypair",
        "APTOS_MLDSA44_signature",
        "APTOS_MLDSA44_signature_extmu",
    ] {
        assert!(!defined.contains(name), "`{}` must not be compiled", name);
    }
}
