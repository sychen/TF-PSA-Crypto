/*
 *  NIST SP800-90C RBG construction.
 *
 *  SP800-90A specifies DRBG mechanisms and SP800-90B specifies entropy
 *  sources; SP800-90C specifies how to put the two together into a random bit
 *  generator, and that is what this file does:
 *
 *  - RBG2(NP): a DRBG with access to a live entropy source, reseeded when its
 *    reseed interval expires (SP800-90C section 6.1).
 *  - RBG2(P):  the same, but reseeded before every generate request, so that
 *    the output has prediction resistance.
 *  - RBG3(XOR): the DRBG output is XORed with an equal amount of full-entropy
 *    conditioned noise, so that the result is full entropy as long as either
 *    component is sound (SP800-90C section 6.2).
 *
 *  The construction is selected at build time with
 *  #TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION.
 *
 *  In PSA driver interface terms this is a random generation driver whose
 *  `"initial_entropy_size"` is 0: the entropy source lives inside the RBG's
 *  own security boundary, so the core does not have to seed it. It still
 *  implements `"add_entropy"`, because the driver interface asks random
 *  generation drivers to absorb entropy from other sources on the platform.
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "tf_psa_crypto_common.h"

#if defined(TF_PSA_CRYPTO_SP800_90C_RBG)

#include "sp800_90_config.h"
#include "tf-psa-crypto/sp800_90_driver.h"

#include <psa/crypto.h>
#include <mbedtls/platform_util.h>

#if defined(MBEDTLS_THREADING_C)
#include "threading_internal.h"
#endif

#include <string.h>

#define SP800_90C_IS_RBG3                                       \
    (TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION ==                    \
     TF_PSA_CRYPTO_SP800_90C_RBG3_XOR)

/* Both RBG3 and RBG2(P) obtain fresh entropy before every generate request:
 * RBG3 because its output is claimed to be full entropy, RBG2(P) because that
 * is what prediction resistance means. */
#define SP800_90C_RESEED_EVERY_REQUEST                          \
    ((TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION ==                   \
      TF_PSA_CRYPTO_SP800_90C_RBG2_PR) || SP800_90C_IS_RBG3)

/* Chunk size used when XORing full-entropy noise into the DRBG output. */
#define SP800_90C_XOR_CHUNK     64

/* Gather full-entropy seed material from the SP800-90B entropy source.
 *
 * The KEEPALIVE flag tells the entropy driver that we will be back shortly,
 * so that the noise source does not have to warm up again between the reseed
 * and the next request. */
static psa_status_t sp800_90c_gather(uint8_t *output, size_t output_size)
{
    size_t estimate_bits = 0;
    psa_status_t status;

    status = sp800_90b_get_entropy(PSA_DRIVER_GET_ENTROPY_KEEPALIVE,
                                   &estimate_bits, output, output_size);
    if (status != PSA_SUCCESS) {
        return status;
    }

    /* SP800-90C requires the seed material handed to the DRBG to be full
     * entropy. Our entropy source conditions its output for exactly that, so
     * anything less means the source has degraded. */
    if (estimate_bits < 8 * output_size) {
        mbedtls_platform_zeroize(output, output_size);
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }

    return PSA_SUCCESS;
}

/* Reseed the DRBG from the entropy source. */
static psa_status_t sp800_90c_reseed(sp800_90c_random_context_t *context)
{
    uint8_t seed[SP800_90A_RESEED_ENTROPY_SIZE];
    psa_status_t status;

    status = sp800_90c_gather(seed, sizeof(seed));
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    status = sp800_90a_add_entropy(&context->drbg, seed, sizeof(seed));
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    context->generate_counter = 0;

exit:
    mbedtls_platform_zeroize(seed, sizeof(seed));
    return status;
}

psa_status_t sp800_90c_init_random(sp800_90c_random_context_t *context)
{
    uint8_t seed[SP800_90A_INITIAL_ENTROPY_SIZE];
    psa_status_t status;

    memset(context, 0, sizeof(*context));

    /* Health-test the DRBG mechanism (SP800-90A 11.3) before it is used. */
    status = sp800_90a_init_random(&context->drbg);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    /* The first call into the entropy source runs its start-up health tests
     * (SP800-90B 4.3). */
    status = sp800_90c_gather(seed, sizeof(seed));
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    status = sp800_90a_add_entropy(&context->drbg, seed, sizeof(seed));
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    context->instantiated = 1;

exit:
    mbedtls_platform_zeroize(seed, sizeof(seed));
    if (status != PSA_SUCCESS) {
        context->error_state = 1;
    }
    return status;
}

psa_status_t sp800_90c_add_entropy(sp800_90c_random_context_t *context,
                                   const uint8_t *entropy,
                                   size_t entropy_size)
{
    psa_status_t status;

    if (context->error_state) {
        return PSA_ERROR_BAD_STATE;
    }

    status = sp800_90a_add_entropy(&context->drbg, entropy, entropy_size);
    if (status == PSA_SUCCESS) {
        context->instantiated = 1;
        context->generate_counter = 0;
    } else if (status != PSA_ERROR_INVALID_ARGUMENT) {
        context->error_state = 1;
    }

    return status;
}

#if SP800_90C_IS_RBG3
/* RBG3(XOR), SP800-90C section 6.2: XOR the DRBG output with an equal amount
 * of full-entropy output from the conditioned entropy source. The result is
 * full entropy if either the DRBG or the entropy source is sound. */
static psa_status_t sp800_90c_xor_full_entropy(uint8_t *output,
                                               size_t output_size)
{
    uint8_t chunk[SP800_90C_XOR_CHUNK];
    size_t offset = 0;
    psa_status_t status = PSA_SUCCESS;

    while (offset < output_size) {
        size_t len = output_size - offset;
        size_t i;

        if (len > sizeof(chunk)) {
            len = sizeof(chunk);
        }

        status = sp800_90c_gather(chunk, len);
        if (status != PSA_SUCCESS) {
            goto exit;
        }

        for (i = 0; i < len; i++) {
            output[offset + i] ^= chunk[i];
        }

        offset += len;
    }

exit:
    mbedtls_platform_zeroize(chunk, sizeof(chunk));
    return status;
}
#endif /* SP800_90C_IS_RBG3 */

psa_status_t sp800_90c_get_random(sp800_90c_random_context_t *context,
                                  uint8_t *output, size_t output_size,
                                  size_t *output_length)
{
    psa_status_t status;
    size_t offset = 0;

    *output_length = 0;

    if (context->error_state) {
        return PSA_ERROR_HARDWARE_FAILURE;
    }
    if (!context->instantiated) {
        return PSA_ERROR_BAD_STATE;
    }
    if (output_size == 0) {
        return PSA_SUCCESS;
    }

#if SP800_90C_RESEED_EVERY_REQUEST
    status = sp800_90c_reseed(context);
    if (status != PSA_SUCCESS) {
        goto exit;
    }
#endif

    while (offset < output_size) {
        size_t produced = 0;

        status = sp800_90a_get_random(&context->drbg, output + offset,
                                      output_size - offset, &produced);
        if (status == PSA_ERROR_INSUFFICIENT_ENTROPY) {
            /* The DRBG's reseed interval expired. Because the entropy source
             * is inside the RBG's boundary, we can satisfy it ourselves
             * instead of returning a short read to the core. */
            status = sp800_90c_reseed(context);
            if (status != PSA_SUCCESS) {
                goto exit;
            }
            continue;
        }
        if (status != PSA_SUCCESS) {
            goto exit;
        }

        offset += produced;

        if (produced == 0) {
            /* Should not happen: guard against an infinite loop. */
            status = PSA_ERROR_HARDWARE_FAILURE;
            goto exit;
        }
        if (offset < output_size) {
            /* Short read: the DRBG ran out of entropy part-way. */
            status = sp800_90c_reseed(context);
            if (status != PSA_SUCCESS) {
                goto exit;
            }
        }
    }

    context->generate_counter++;

#if SP800_90C_IS_RBG3
    status = sp800_90c_xor_full_entropy(output, output_size);
    if (status != PSA_SUCCESS) {
        goto exit;
    }
#endif

    *output_length = output_size;
    return PSA_SUCCESS;

exit:
    /* An entropy source that cannot deliver is not necessarily broken, but a
     * DRBG failure is. Either way, no output is released. */
    if (status != PSA_ERROR_INSUFFICIENT_ENTROPY) {
        context->error_state = 1;
    }
    mbedtls_platform_zeroize(output, output_size);
    return status;
}

void sp800_90c_uninstantiate(sp800_90c_random_context_t *context)
{
    sp800_90a_uninstantiate(&context->drbg);
    mbedtls_platform_zeroize(context, sizeof(*context));
}

/*
 * Glue to the PSA core.
 *
 * TF-PSA-Crypto 1.x does not dispatch to random generation entry points yet.
 * The supported way to plug a complete RBG into the core is
 * #MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG, so that is what we hook into here: the
 * entry points above are the driver, and this is the (small) adaptation layer
 * that the core will eventually replace with a real dispatch.
 */

#if !defined(TF_PSA_CRYPTO_SP800_90_OMIT_CORE_HOOKS)

/* The core's context type (::mbedtls_psa_external_random_context_t) is two
 * words wide, far too small to hold an RBG state, and the core keeps exactly
 * one random generator. So the RBG state is a singleton and the core's context
 * is used for what it can hold: a marker saying whether this incarnation of
 * the PSA subsystem has already instantiated the RBG. The core zeroizes the
 * context in mbedtls_psa_crypto_free(), which is what makes the marker work. */
#define SP800_90C_CTX_MARKER_SIZE   4
static const uint8_t sp800_90c_ctx_marker[SP800_90C_CTX_MARKER_SIZE] = {
    0x39, 0x30, 0x43, 0x01
};

static sp800_90c_random_context_t sp800_90c_global_rbg;

void sp800_90c_reset_global_rbg(void)
{
    sp800_90c_uninstantiate(&sp800_90c_global_rbg);
}

psa_status_t mbedtls_psa_external_get_random(
    mbedtls_psa_external_random_context_t *context,
    uint8_t *output, size_t output_size, size_t *output_length)
{
    /* The context is an opaque blob to us; access it as bytes rather than
     * through its (private) members. */
    unsigned char *marker = (unsigned char *) context;
    psa_status_t status;

    *output_length = 0;

#if defined(MBEDTLS_THREADING_C)
    /* The core does not serialize calls to this function, so the driver must.
     * This is the only lock the SP800-90 driver takes: the entry points it
     * calls below never lock, so there is no lock ordering to respect. */
    if (mbedtls_mutex_lock(&mbedtls_threading_sp800_90_mutex) != 0) {
        return PSA_ERROR_BAD_STATE;
    }
#endif

    if (memcmp(marker, sp800_90c_ctx_marker, SP800_90C_CTX_MARKER_SIZE) != 0) {
        status = sp800_90c_init_random(&sp800_90c_global_rbg);
        if (status != PSA_SUCCESS) {
            goto exit;
        }
        memcpy(marker, sp800_90c_ctx_marker, SP800_90C_CTX_MARKER_SIZE);
    }

    status = sp800_90c_get_random(&sp800_90c_global_rbg,
                                  output, output_size, output_length);

exit:
#if defined(MBEDTLS_THREADING_C)
    mbedtls_mutex_unlock(&mbedtls_threading_sp800_90_mutex);
#endif
    return status;
}

#endif /* !TF_PSA_CRYPTO_SP800_90_OMIT_CORE_HOOKS */

#endif /* TF_PSA_CRYPTO_SP800_90C_RBG */
