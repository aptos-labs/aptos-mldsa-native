/*
 * Copyright (c) Aptos Foundation
 * Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE
 */

/*
 * mldsa-native configuration for aptos-mldsa-native.
 *
 * This file replaces the vendored mldsa-native/mldsa/mldsa_native_config.h
 * (which is kept, unmodified, as the reference documentation of every option):
 * src/aptos_mldsa44.c sets MLD_CONFIG_FILE to this file before including the
 * vendored single compilation unit. Every option not set here keeps its
 * upstream default. The options that would change which code runs or what
 * the API can return are explicitly rejected, here for the options set in
 * this file and in aptos_mldsa_native_config_guards.h for the others, so that
 * they cannot be injected through CFLAGS either. The test build allows
 * Valgrind annotations for constant-time checks.
 *
 * Resulting build:
 *  - ML-DSA-44 only, portable C only: no native (assembly/intrinsics)
 *    arithmetic or FIPS 202 backend, hence no CPU-feature detection and the
 *    same code path on every machine. (The native backend sources are not even
 *    vendored.)
 *  - No randomized API, hence no `randombytes` dependency: key generation
 *    takes the 32-byte seed and signing takes the 32-byte `rnd` from Rust.
 *  - Default stack allocation (no MLD_CONFIG_CUSTOM_ALLOC_FREE), hence no heap
 *    allocation and no MLD_ERR_OUT_OF_MEMORY. Peak stack use per call is
 *    roughly MLD_TOTAL_ALLOC_44_{KEYPAIR,SIGN,VERIFY} from mldsa_native.h
 *    (about 23 KB, 45 KB and 25 KB) plus a few KB of other locals.
 *  - Exported symbols are prefixed with APTOS_MLDSA44_ so they cannot clash
 *    with another copy of mldsa-native (e.g. inside AWS-LC) in the same binary;
 *    internal functions are `static`.
 */

#ifndef APTOS_MLDSA_NATIVE_CONFIG_H
#define APTOS_MLDSA_NATIVE_CONFIG_H

/* ML-DSA-44 (FIPS 204, NIST security category 2). */
#if defined(MLD_CONFIG_PARAMETER_SET)
#error "MLD_CONFIG_PARAMETER_SET must not be set outside aptos_mldsa_native_config.h"
#endif
#define MLD_CONFIG_PARAMETER_SET 44

/* Must match the `link_name`s in src/ffi.rs. */
#if defined(MLD_CONFIG_NAMESPACE_PREFIX)
#error "MLD_CONFIG_NAMESPACE_PREFIX must not be set outside aptos_mldsa_native_config.h"
#endif
#define MLD_CONFIG_NAMESPACE_PREFIX APTOS_MLDSA44

/* Only the deterministic APIs (keypair_internal, signature_internal) remain on
 * the signing side; the randomness comes from Rust. No randombytes() needed. */
#if !defined(MLD_CONFIG_NO_RANDOMIZED_API)
#define MLD_CONFIG_NO_RANDOMIZED_API
#endif

/* Single compilation unit: internal functions get internal linkage. */
#if defined(MLD_CONFIG_INTERNAL_API_QUALIFIER)
#error "MLD_CONFIG_INTERNAL_API_QUALIFIER must not be set outside aptos_mldsa_native_config.h"
#endif
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

#if defined(APTOS_MLDSA_CT_TESTING)
#define MLD_CONFIG_CT_TESTING_ENABLED
#endif

/* Every option not set above must stay at its upstream default. */
#include "aptos_mldsa_native_config_guards.h"

#endif /* !APTOS_MLDSA_NATIVE_CONFIG_H */
