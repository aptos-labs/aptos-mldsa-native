// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Compiles the vendored mldsa-native sources (`mldsa-native/`, see `PROVENANCE`) into the static
//! library `aptos_mldsa_native`.
//!
//! There is exactly one C translation unit, `src/aptos_mldsa44.c`, which selects our configuration
//! (`src/aptos_mldsa_native_config.h`) and then `#include`s upstream's single compilation unit
//! `mldsa_native.c`. All configuration lives in those two files: this script only adds include
//! paths and generic compiler flags, and compiles no assembly. In particular, nothing here
//! enables mldsa-native's native backends, so the same portable C runs on every machine.
//!
//! The library has no dependencies besides the C library's `memcpy`/`memset` (and the
//! compiler's stack-protector/stack-probe helpers); `tests/static_library.rs` checks that it
//! references no heap allocator and no RNG.

use std::{env, path::PathBuf};

fn main() {
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let src = manifest_dir.join("src");
    let vendored = manifest_dir.join("mldsa-native").join("mldsa");

    let mut build = cc::Build::new();
    build
        .file(src.join("aptos_mldsa44.c"))
        // For aptos_mldsa_native_config.h.
        .include(&src)
        // For mldsa_native.c, mldsa_native.h and src/*.
        .include(&vendored)
        .warnings(true)
        .extra_warnings(true);

    if !build.get_compiler().is_like_msvc() {
        // Upstream's code is C90-compatible and CI-tested as C99; avoid GNU dialect extensions.
        build.flag("-std=c99");
    }

    // Signing keeps about 49 KB, and verification about 25 KB, of temporaries in a single stack
    // frame. A frame that large could jump over a thread's guard page without touching it, so ask
    // for stack probes where the compiler does not emit them by default (clang and GCC on Linux).
    // Apple and Windows targets probe large frames by default.
    let target_vendor = env::var("CARGO_CFG_TARGET_VENDOR").unwrap_or_default();
    if env::var_os("CARGO_CFG_UNIX").is_some() && target_vendor != "apple" {
        build.flag_if_supported("-fstack-clash-protection");
    }

    build.compile("aptos_mldsa_native");

    println!(
        "cargo:rerun-if-changed={}",
        src.join("aptos_mldsa44.c").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        src.join("aptos_mldsa_native_config.h").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join("mldsa-native").display()
    );
}
