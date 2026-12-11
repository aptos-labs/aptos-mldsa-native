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
 * the API can return are explicitly rejected below, so that they cannot be
 * injected through CFLAGS either.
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

/* Must match the `link_name`s in src/lib.rs. */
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

/*
 * Options that must stay at their upstream defaults.
 */

/* Portable C only: one code path on every CPU. */
#if defined(MLD_CONFIG_USE_NATIVE_BACKEND_ARITH) ||   \
    defined(MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202) || \
    defined(MLD_CONFIG_ARITH_BACKEND_FILE) ||         \
    defined(MLD_CONFIG_FIPS202_BACKEND_FILE) ||       \
    defined(MLD_CONFIG_CUSTOM_CAPABILITY_FUNC)
#error "aptos-mldsa-native builds the portable C backend only"
#endif

/* The vendored FIPS 202 (SHA-3/SHAKE) implementation. */
#if defined(MLD_CONFIG_FIPS202_CUSTOM_HEADER) || \
    defined(MLD_CONFIG_FIPS202X4_CUSTOM_HEADER) || \
    defined(MLD_CONFIG_SERIAL_FIPS202_ONLY)
#error "aptos-mldsa-native uses the vendored portable FIPS 202 code"
#endif

/* Stack allocation only: verification never allocates and can never fail
 * with MLD_ERR_OUT_OF_MEMORY. */
#if defined(MLD_CONFIG_CUSTOM_ALLOC_FREE) || defined(MLD_CUSTOM_ALLOC) || \
    defined(MLD_CUSTOM_FREE)
#error "aptos-mldsa-native requires mldsa-native's default stack allocation"
#endif

/* The public API and its return codes must be exactly what src/lib.rs
 * expects. */
#if defined(MLD_CONFIG_CONTEXT_PARAMETER) ||         \
    defined(MLD_CONFIG_CONTEXT_PARAMETER_TYPE) ||    \
    defined(MLD_CONFIG_EXTERNAL_API_QUALIFIER) ||    \
    defined(MLD_CONFIG_MULTILEVEL_BUILD) ||          \
    defined(MLD_CONFIG_MULTILEVEL_WITH_SHARED) ||    \
    defined(MLD_CONFIG_MULTILEVEL_NO_SHARED) ||      \
    defined(MLD_CONFIG_CORE_API_ONLY) ||             \
    defined(MLD_CONFIG_CONSTANTS_ONLY) ||            \
    defined(MLD_CONFIG_NO_KEYPAIR_API) ||            \
    defined(MLD_CONFIG_NO_SIGN_API) ||               \
    defined(MLD_CONFIG_NO_VERIFY_API) ||             \
    defined(MLD_CONFIG_KEYGEN_PCT) ||                \
    defined(MLD_CONFIG_KEYGEN_PCT_BREAKAGE_TEST) ||  \
    defined(MLD_CONFIG_SIGN_HOOK_RESUME) ||          \
    defined(MLD_CONFIG_SIGN_HOOK_ATTEMPT) ||         \
    defined(MLD_CONFIG_SIGN_HOOK_FINISH) ||          \
    defined(MLD_CONFIG_MAX_SIGNING_ATTEMPTS) ||      \
    defined(MLD_CONFIG_REDUCE_RAM) ||                \
    defined(MLD_CONFIG_CUSTOM_RANDOMBYTES) ||        \
    defined(MLD_CONFIG_CUSTOM_ZEROIZE) ||            \
    defined(MLD_CONFIG_CUSTOM_MEMCPY) ||             \
    defined(MLD_CONFIG_CUSTOM_MEMSET) ||             \
    defined(MLD_CONFIG_CT_TESTING_ENABLED) ||        \
    defined(MLD_CONFIG_NO_ASM) ||                    \
    defined(MLD_CONFIG_NO_ASM_VALUE_BARRIER) ||      \
    defined(MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS)
#error "unsupported mldsa-native option for aptos-mldsa-native"
#endif

/* Debug builds of mldsa-native add runtime assertions that print to stderr
 * and call exit(1); never on this code path. */
#if defined(MLDSA_DEBUG)
#error "MLDSA_DEBUG must not be set for aptos-mldsa-native"
#endif

#endif /* !APTOS_MLDSA_NATIVE_CONFIG_H */
