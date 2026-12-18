// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Compiles the vendored mldsa-native sources (`mldsa-native/`, see `PROVENANCE`) into the static
//! library `aptos_mldsa_native`.
//!
//! There is exactly one C translation unit, `src/aptos_mldsa44.c`, which selects our configuration
//! (`src/aptos_mldsa_native_config.h`, which includes `src/aptos_mldsa_native_config_guards.h`)
//! and then `#include`s upstream's single compilation unit `mldsa_native.c`. This script adds
//! include paths and generic compiler flags and forwards the test-only `aptos_mldsa_ct_testing`
//! cfg to C for Valgrind annotations. Only the portable C backend is compiled.
//!
//! The library has no dependencies besides the C library's `memcpy`/`memset` (and the
//! compiler's stack-protector/stack-probe helpers); `tests/static_library.rs` checks that it
//! references no heap allocator and no RNG.

use std::{
    env,
    path::{Path, PathBuf},
};

fn main() {
    println!("cargo::rustc-check-cfg=cfg(aptos_mldsa_ct_testing)");
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let src = manifest_dir.join("src");
    let vendored = manifest_dir.join("mldsa-native").join("mldsa");

    c_build(&src, &vendored).compile("aptos_mldsa_native");

    rerun_if_changed(&src.join("aptos_mldsa44.c"));
    rerun_if_changed(&src.join("aptos_mldsa_native_config.h"));
    rerun_if_changed(&src.join("aptos_mldsa_native_config_guards.h"));
    rerun_if_changed(&manifest_dir.join("mldsa-native"));
}

/// The compiler invocation for `src/aptos_mldsa44.c`.
fn c_build(src: &Path, vendored: &Path) -> cc::Build {
    let mut build = cc::Build::new();
    build
        .file(src.join("aptos_mldsa44.c"))
        // For aptos_mldsa_native_config.h and aptos_mldsa_native_config_guards.h.
        .include(src)
        // For mldsa_native.c, mldsa_native.h and src/*.
        .include(vendored)
        .warnings(true)
        .extra_warnings(true);

    if env::var_os("CARGO_CFG_APTOS_MLDSA_CT_TESTING").is_some() {
        build.define("APTOS_MLDSA_CT_TESTING", None);
    }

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
    build
}

fn rerun_if_changed(path: &Path) {
    println!("cargo:rerun-if-changed={}", path.display());
}
