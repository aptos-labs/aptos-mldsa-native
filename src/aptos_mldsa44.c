/*
 * Copyright (c) Aptos Foundation
 * Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE
 */

/*
 * The only C translation unit of aptos-mldsa-native (compiled by build.rs).
 *
 * mldsa-native is designed to be built as a single compilation unit:
 * mldsa_native.c #includes every implementation file. This file selects our
 * configuration (aptos_mldsa_native_config.h), checks at compile time that the
 * vendored code agrees with what src/lib.rs and src/ffi.rs assume, and then
 * includes the vendored, unmodified mldsa_native.c.
 */

#if defined(MLD_CONFIG_FILE)
#error "MLD_CONFIG_FILE must not be set outside src/aptos_mldsa44.c"
#endif
#define MLD_CONFIG_FILE "aptos_mldsa_native_config.h"

/* Upstream's API consistency check (also used by upstream CI): makes the
 * internal headers include mldsa_native.h and check the sizes they use
 * against the public ones. */
#if !defined(MLD_CHECK_APIS)
#define MLD_CHECK_APIS
#endif

#include "mldsa_native.h"

/* Sizes and return codes hard-coded in src/lib.rs. */
#if MLD_CONFIG_PARAMETER_SET != 44
#error "aptos-mldsa-native is ML-DSA-44 only"
#endif
#if MLDSA44_PUBLICKEYBYTES != 1312 || MLDSA44_SECRETKEYBYTES != 2560 || \
    MLDSA44_BYTES != 2420 || MLDSA_SEEDBYTES != 32 || MLDSA_RNDBYTES != 32
#error "ML-DSA-44 sizes differ from src/lib.rs"
#endif
#if MLD_ERR_FAIL != -1 || MLD_ERR_OUT_OF_MEMORY != -2 || \
    MLD_ERR_RNG_FAIL != -3 || MLD_ERR_SIGN_ATTEMPTS_EXHAUSTED != -4 || \
    MLD_ERR_SIGNING_PAUSED != -5 || MLD_ERR_INVALID_SIGNATURE != -6 || \
    MLD_ERR_INVALID_KEY != -7 || MLD_ERR_PCT_FAIL != -8 ||             \
    MLD_ERR_INVALID_ARG != -9
#error "mldsa-native error codes differ from src/lib.rs"
#endif

#if defined(APTOS_MLDSA_CT_TESTING)
/* Use the macros before mldsa_native.c undefines them at the end of the unit. */
#include "src/common.h"

void APTOS_MLDSA44_ct_secret(const uint8_t *p, size_t n)
{
  MLD_CT_TESTING_SECRET(p, n);
}

void APTOS_MLDSA44_ct_declassify(const uint8_t *p, size_t n)
{
  MLD_CT_TESTING_DECLASSIFY(p, n);
}
#endif

#include "mldsa_native.c"

/* The functions src/ffi.rs links against, declared exactly as in its
 * `extern "C"` block: if the vendored definitions above have a different
 * name or signature, this does not compile ("conflicting types"). */
int APTOS_MLDSA44_keypair_internal(uint8_t *pk, uint8_t *sk,
                                   const uint8_t *seed);
int APTOS_MLDSA44_signature_internal(uint8_t *sig, const uint8_t *m,
                                     size_t mlen, const uint8_t *pre,
                                     size_t prelen, const uint8_t *rnd,
                                     const uint8_t *sk, int externalmu);
int APTOS_MLDSA44_verify(const uint8_t *sig, const uint8_t *m, size_t mlen,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
