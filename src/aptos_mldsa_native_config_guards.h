/*
 * Copyright (c) Aptos Foundation
 * Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE
 */

/*
 * mldsa-native options that must stay at their upstream defaults for
 * aptos-mldsa-native. Included by aptos_mldsa_native_config.h after its own
 * settings; each check is an #error, so none of these options can be
 * injected through CFLAGS.
 */

#ifndef APTOS_MLDSA_NATIVE_CONFIG_GUARDS_H
#define APTOS_MLDSA_NATIVE_CONFIG_GUARDS_H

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

/* The public API and its return codes must be exactly what src/lib.rs and
 * src/ffi.rs expect. */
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
    defined(MLD_CONFIG_NO_ASM) ||                    \
    defined(MLD_CONFIG_NO_ASM_VALUE_BARRIER) ||      \
    defined(MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS)
#error "unsupported mldsa-native option for aptos-mldsa-native"
#endif

/* Only the constant-time test build may enable Valgrind annotations. */
#if defined(MLD_CONFIG_CT_TESTING_ENABLED) && !defined(APTOS_MLDSA_CT_TESTING)
#error "mldsa-native constant-time annotations require the test build"
#endif

/* Debug builds of mldsa-native add runtime assertions that print to stderr
 * and call exit(1); never on this code path. */
#if defined(MLDSA_DEBUG)
#error "MLDSA_DEBUG must not be set for aptos-mldsa-native"
#endif

#endif /* !APTOS_MLDSA_NATIVE_CONFIG_GUARDS_H */
