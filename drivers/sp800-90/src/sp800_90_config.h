/**
 * \file sp800_90_config.h
 *
 * \brief Configuration defaults and consistency checks for the SP800-90
 *        driver family.
 *
 * This is an internal header of the SP800-90 driver. Do not include it from
 * outside `drivers/sp800-90`.
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef TF_PSA_CRYPTO_SP800_90_CONFIG_H
#define TF_PSA_CRYPTO_SP800_90_CONFIG_H

#include "tf-psa-crypto/build_info.h"

#if defined(TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED)

/* The RBG construction identifiers and the defaults for the driver's
 * tunables are part of the driver's configuration interface, so they live in
 * the public header. */
#include "tf-psa-crypto/sp800_90_driver.h"

/*
 * Consistency checks.
 */

#if TF_PSA_CRYPTO_SP800_90B_ENTROPY_PER_SAMPLE < 1 || \
    TF_PSA_CRYPTO_SP800_90B_ENTROPY_PER_SAMPLE > 8
#error "TF_PSA_CRYPTO_SP800_90B_ENTROPY_PER_SAMPLE must be between 1 and 8"
#endif

#if (TF_PSA_CRYPTO_SP800_90C_SECURITY_STRENGTH != 128) && \
    (TF_PSA_CRYPTO_SP800_90C_SECURITY_STRENGTH != 256)
#error "TF_PSA_CRYPTO_SP800_90C_SECURITY_STRENGTH must be 128 or 256"
#endif

#if !defined(PSA_WANT_ALG_SHA_256)
#error "The SP800-90 driver uses SHA-256 for conditioning and for Hash_DRBG; " \
    "please enable PSA_WANT_ALG_SHA_256."
#endif

#if defined(TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE) && \
    defined(MBEDTLS_PSA_BUILTIN_GET_ENTROPY) && \
    defined(MBEDTLS_PSA_DRIVER_GET_ENTROPY)
#error "MBEDTLS_PSA_BUILTIN_GET_ENTROPY and MBEDTLS_PSA_DRIVER_GET_ENTROPY " \
    "are mutually exclusive; the SP800-90B entropy source needs the latter."
#endif

#if defined(TF_PSA_CRYPTO_SP800_90C_RBG)
#if !defined(TF_PSA_CRYPTO_SP800_90A_DRBG)
#error "TF_PSA_CRYPTO_SP800_90C_RBG requires TF_PSA_CRYPTO_SP800_90A_DRBG"
#endif
#if !defined(TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE)
#error "TF_PSA_CRYPTO_SP800_90C_RBG requires TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE"
#endif
#if !defined(MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG) && \
    !defined(TF_PSA_CRYPTO_SP800_90_OMIT_CORE_HOOKS)
#error "TF_PSA_CRYPTO_SP800_90C_RBG provides mbedtls_psa_external_get_random(); " \
    "please enable MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG, or enable " \
    "TF_PSA_CRYPTO_SP800_90_OMIT_CORE_HOOKS to build the entry points alone."
#endif
#if (TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION != TF_PSA_CRYPTO_SP800_90C_RBG2_NP) && \
    (TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION != TF_PSA_CRYPTO_SP800_90C_RBG2_PR) && \
    (TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION != TF_PSA_CRYPTO_SP800_90C_RBG3_XOR)
#error "TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION has an unsupported value"
#endif
/* SP800-90C section 6.2: an RBG3 construction must be built on a DRBG
 * instantiated at the maximum security strength of its mechanism, because its
 * output is claimed to be full entropy. */
#if (TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION == TF_PSA_CRYPTO_SP800_90C_RBG3_XOR) && \
    (TF_PSA_CRYPTO_SP800_90C_SECURITY_STRENGTH != 256)
#error "RBG3(XOR) requires TF_PSA_CRYPTO_SP800_90C_SECURITY_STRENGTH to be 256"
#endif
#endif /* TF_PSA_CRYPTO_SP800_90C_RBG */

#endif /* TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED */

#endif /* TF_PSA_CRYPTO_SP800_90_CONFIG_H */
