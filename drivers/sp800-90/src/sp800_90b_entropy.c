/*
 *  NIST SP800-90B entropy source driver.
 *
 *  This implements the `"get_entropy"` entry point of the PSA driver
 *  interface on top of the simulated noise source in sp800_90_hw.c:
 *
 *  - raw samples are read from the digitiser (SP800-90B section 2.2);
 *  - every sample goes through the repetition count test (section 4.4.1) and
 *    the adaptive proportion test (section 4.4.2);
 *  - start-up tests (section 4.3) run 1024 consecutive samples through those
 *    same tests before any output is released;
 *  - the samples are then compressed with a vetted conditioning component
 *    (section 3.1.5.1.1), namely SHA-256, with enough input entropy for the
 *    output to be full entropy (section 3.1.5.1.2).
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "tf_psa_crypto_common.h"

#if defined(TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE)

#include "sp800_90_config.h"
#include "sp800_90_hw.h"
#include "tf-psa-crypto/sp800_90_driver.h"

#include <psa/crypto.h>
#include <mbedtls/platform_util.h>

#include <string.h>

/* Assessed min-entropy of one raw sample, in bits. On real hardware this
 * number comes from the SP800-90B entropy assessment of the noise source and
 * is a property of the silicon; here it is a property of the simulation, which
 * generates samples with exactly this min-entropy. */
#define SP800_90B_H                 TF_PSA_CRYPTO_SP800_90B_ENTROPY_PER_SAMPLE

/* Window size of the adaptive proportion test. SP800-90B section 4.4.2
 * prescribes W = 1024 for binary sources and W = 512 otherwise. Our samples
 * are 8 bits wide, so W = 512. */
#define SP800_90B_APT_WINDOW        512

/* SP800-90B section 4.3: the start-up tests must run at least 1024
 * consecutive samples through the continuous health tests. */
#define SP800_90B_STARTUP_SAMPLES   1024

/* Output size of the conditioning component, in bits and bytes. */
#define SP800_90B_COND_OUT_BITS     256
#define SP800_90B_COND_OUT_BYTES    (SP800_90B_COND_OUT_BITS / 8)

/* SP800-90B section 3.1.5.1.2: the output of a vetted conditioning component
 * may be treated as full entropy when the input entropy h_in is at least
 * n_out + 64 bits. */
#define SP800_90B_COND_IN_BITS      (SP800_90B_COND_OUT_BITS + 64)

/* Number of raw samples that has to be gathered per conditioning block. */
#define SP800_90B_SAMPLES_PER_BLOCK \
    ((SP800_90B_COND_IN_BITS + SP800_90B_H - 1) / SP800_90B_H)

/* Domain separation prefix for the conditioning component. */
#define SP800_90B_COND_LABEL        "SP800-90B-COND"
#define SP800_90B_COND_LABEL_LEN    (sizeof(SP800_90B_COND_LABEL) - 1)

/* Cutoff values for the continuous health tests, indexed by the assessed
 * min-entropy per sample H (in bits) minus one.
 *
 * Repetition count test, SP800-90B section 4.4.1:
 *     C = 1 + ceil(-log2(alpha) / H)     with alpha = 2^-20.
 *
 * Adaptive proportion test, SP800-90B section 4.4.2:
 *     C = CRITBINOM(W, 2^-H, 1 - alpha) + 1
 * with W = 512 and alpha = 2^-20, i.e. the smallest C such that the
 * probability of seeing C or more occurrences of the most likely value in a
 * window of 512 samples is at most 2^-20 when the source is healthy.
 */
static const uint16_t sp800_90b_rct_cutoffs[8] = {
    21, 11, 8, 6, 5, 5, 4, 4
};
static const uint16_t sp800_90b_apt_cutoffs[8] = {
    311, 177, 103, 62, 39, 25, 18, 13
};

#define SP800_90B_RCT_CUTOFF        (sp800_90b_rct_cutoffs[SP800_90B_H - 1])
#define SP800_90B_APT_CUTOFF        (sp800_90b_apt_cutoffs[SP800_90B_H - 1])

/* State of the entropy source.
 *
 * A real driver would hold one of these per peripheral instance. The PSA
 * `"get_entropy"` entry point has no context parameter, so as with any other
 * entropy driver the state has to be reachable from the entry point; here it
 * is a singleton, matching the single simulated peripheral. */
typedef struct {
    sp800_90_hw_t hw;

    /* Repetition count test state (SP800-90B 4.4.1). */
    uint8_t rct_a;              /* The most recently seen sample. */
    unsigned rct_b;             /* How many times in a row it has been seen. */

    /* Adaptive proportion test state (SP800-90B 4.4.2). */
    uint8_t apt_a;              /* The sample the current window is counting. */
    unsigned apt_b;             /* Occurrences of apt_a in the current window. */
    unsigned apt_i;             /* Position within the current window. */

    uint64_t cond_counter;      /* Block counter fed to the conditioner. */

    uint64_t samples_read;
    uint32_t rct_failures;
    uint32_t apt_failures;
    uint32_t hw_alarms;

    int started;                /* Non-zero once the start-up tests passed. */
    int primed;                 /* Non-zero once the health tests have a first sample. */
    int failed;                 /* Latched error state. */
} sp800_90b_es_t;

static sp800_90b_es_t sp800_90b_es;

/* Reset the continuous health tests so that the next sample starts a fresh
 * repetition run and a fresh adaptive proportion window. */
static void sp800_90b_health_reset(sp800_90b_es_t *es)
{
    es->rct_a = 0;
    es->rct_b = 0;
    es->apt_a = 0;
    es->apt_b = 0;
    es->apt_i = 0;
    es->primed = 0;
}

/* Run one sample through both continuous health tests.
 *
 * \return 0 if the sample is acceptable, -1 if a test tripped. */
static int sp800_90b_health_update(sp800_90b_es_t *es, uint8_t sample)
{
    int ret = 0;

    es->samples_read++;

    if (!es->primed) {
        es->rct_a = sample;
        es->rct_b = 1;
        es->apt_a = sample;
        es->apt_b = 1;
        es->apt_i = 1;
        es->primed = 1;
        return 0;
    }

    /* Repetition count test. */
    if (sample == es->rct_a) {
        es->rct_b++;
        if (es->rct_b >= SP800_90B_RCT_CUTOFF) {
            es->rct_failures++;
            ret = -1;
        }
    } else {
        es->rct_a = sample;
        es->rct_b = 1;
    }

    /* Adaptive proportion test. */
    if (es->apt_i >= SP800_90B_APT_WINDOW) {
        /* Start a new window with this sample as the one being counted. */
        es->apt_a = sample;
        es->apt_b = 1;
        es->apt_i = 1;
    } else {
        if (sample == es->apt_a) {
            es->apt_b++;
            if (es->apt_b >= SP800_90B_APT_CUTOFF) {
                es->apt_failures++;
                ret = -1;
            }
        }
        es->apt_i++;
    }

    return ret;
}

/* Read raw samples from the peripheral and health-test each of them. */
static psa_status_t sp800_90b_read_raw(sp800_90b_es_t *es,
                                       uint8_t *samples, size_t count,
                                       int nonblock)
{
    size_t i;
    int ret = sp800_90_hw_read_samples(&es->hw, samples, count, nonblock);

    switch (ret) {
        case 0:
            break;
        case SP800_90_HW_ERR_NOT_READY:
            /* The core is allowed to come back later; this is not a failure
             * of the entropy source, so no error state is latched. */
            return PSA_ERROR_INSUFFICIENT_ENTROPY;
        case SP800_90_HW_ERR_ALARM:
            es->hw_alarms++;
            es->failed = 1;
            return PSA_ERROR_HARDWARE_FAILURE;
        default:
            es->failed = 1;
            return PSA_ERROR_HARDWARE_FAILURE;
    }

    for (i = 0; i < count; i++) {
        if (sp800_90b_health_update(es, samples[i]) != 0) {
            /* SP800-90B section 4.3: on a health test failure the noise
             * source must stop producing output until it is restarted. */
            es->failed = 1;
            mbedtls_platform_zeroize(samples, count);
            return PSA_ERROR_HARDWARE_FAILURE;
        }
    }

    return PSA_SUCCESS;
}

/* SP800-90B section 4.3 start-up tests. */
static psa_status_t sp800_90b_startup_test(sp800_90b_es_t *es)
{
    uint8_t block[64];
    size_t done = 0;
    psa_status_t status;

    if (sp800_90_hw_selftest(&es->hw) != 0) {
        es->hw_alarms++;
        es->failed = 1;
        return PSA_ERROR_HARDWARE_FAILURE;
    }

    sp800_90b_health_reset(es);

    while (done < SP800_90B_STARTUP_SAMPLES) {
        status = sp800_90b_read_raw(es, block, sizeof(block), 0);
        if (status != PSA_SUCCESS) {
            mbedtls_platform_zeroize(block, sizeof(block));
            /* A source that cannot even complete its start-up test is broken,
             * including when it merely fails to settle. */
            es->failed = 1;
            return PSA_ERROR_HARDWARE_FAILURE;
        }
        done += sizeof(block);
    }

    mbedtls_platform_zeroize(block, sizeof(block));

    /* Discard the start-up samples and start the operational health tests
     * from a clean slate. */
    sp800_90b_health_reset(es);
    es->started = 1;

    return PSA_SUCCESS;
}

/* Produce one full-entropy block by conditioning freshly gathered noise. */
static psa_status_t sp800_90b_condition_block(sp800_90b_es_t *es,
                                              uint8_t output[SP800_90B_COND_OUT_BYTES],
                                              int nonblock)
{
    uint8_t input[SP800_90B_COND_LABEL_LEN + 8 + SP800_90B_SAMPLES_PER_BLOCK];
    size_t hash_length;
    psa_status_t status;
    unsigned i;

    memcpy(input, SP800_90B_COND_LABEL, SP800_90B_COND_LABEL_LEN);
    for (i = 0; i < 8; i++) {
        input[SP800_90B_COND_LABEL_LEN + i] =
            (uint8_t) (es->cond_counter >> (56 - 8 * i));
    }

    status = sp800_90b_read_raw(es, input + SP800_90B_COND_LABEL_LEN + 8,
                                SP800_90B_SAMPLES_PER_BLOCK, nonblock);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    status = psa_hash_compute(PSA_ALG_SHA_256, input, sizeof(input),
                              output, SP800_90B_COND_OUT_BYTES, &hash_length);
    if (status != PSA_SUCCESS) {
        goto exit;
    }
    if (hash_length != SP800_90B_COND_OUT_BYTES) {
        status = PSA_ERROR_HARDWARE_FAILURE;
        goto exit;
    }

    es->cond_counter++;

exit:
    mbedtls_platform_zeroize(input, sizeof(input));
    return status;
}

psa_status_t sp800_90b_entropy_source_reset(uint64_t seed)
{
    sp800_90b_es_t *es = &sp800_90b_es;

    mbedtls_platform_zeroize(es, sizeof(*es));
    sp800_90_hw_reset(&es->hw, seed);
    sp800_90_hw_enable(&es->hw, 0);

    return sp800_90b_startup_test(es);
}

psa_status_t sp800_90b_get_entropy(psa_driver_get_entropy_flags_t flags,
                                   size_t *estimate_bits,
                                   uint8_t *output, size_t output_size)
{
    sp800_90b_es_t *es = &sp800_90b_es;
    uint8_t block[SP800_90B_COND_OUT_BYTES];
    psa_status_t status;
    size_t offset = 0;
    int nonblock = (flags & PSA_DRIVER_GET_ENTROPY_NONBLOCK) != 0;
    int keepalive = (flags & PSA_DRIVER_GET_ENTROPY_KEEPALIVE) != 0;

    *estimate_bits = 0;

    if ((flags & ~(psa_driver_get_entropy_flags_t) SP800_90_GET_ENTROPY_FLAGS_ALL) != 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    if (output_size == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (es->failed) {
        return PSA_ERROR_HARDWARE_FAILURE;
    }

    if (!es->started) {
        status = sp800_90b_entropy_source_reset(0);
        if (status != PSA_SUCCESS) {
            return status;
        }
    }

    sp800_90_hw_enable(&es->hw, keepalive);

    while (offset < output_size) {
        size_t chunk = output_size - offset;
        if (chunk > SP800_90B_COND_OUT_BYTES) {
            chunk = SP800_90B_COND_OUT_BYTES;
        }

        status = sp800_90b_condition_block(es, block, nonblock);
        if (status != PSA_SUCCESS) {
            goto exit;
        }

        memcpy(output + offset, block, chunk);
        offset += chunk;
    }

    /* Every output byte comes from a conditioning component that was given
     * more than n_out + 64 bits of entropy, so the output is full entropy. */
    *estimate_bits = 8 * output_size;
    status = PSA_SUCCESS;

exit:
    mbedtls_platform_zeroize(block, sizeof(block));
    if (!keepalive) {
        sp800_90_hw_disable(&es->hw);
    }
    if (status != PSA_SUCCESS) {
        mbedtls_platform_zeroize(output, output_size);
    }
    return status;
}

void sp800_90b_get_health(sp800_90b_health_t *health)
{
    const sp800_90b_es_t *es = &sp800_90b_es;

    health->samples_read = es->samples_read;
    health->rct_failures = es->rct_failures;
    health->apt_failures = es->apt_failures;
    health->hw_alarms = es->hw_alarms;
    health->failed = es->failed;
    health->rct_cutoff = SP800_90B_RCT_CUTOFF;
    health->apt_cutoff = SP800_90B_APT_CUTOFF;
}

/* The public fault identifiers are passed straight through to the simulated
 * peripheral, so the two sets of values must agree. */
MBEDTLS_STATIC_ASSERT(SP800_90B_FAULT_NONE == SP800_90_HW_FAULT_NONE,
                      "SP800_90B_FAULT_NONE does not match the hardware model");
MBEDTLS_STATIC_ASSERT(SP800_90B_FAULT_STUCK == SP800_90_HW_FAULT_STUCK,
                      "SP800_90B_FAULT_STUCK does not match the hardware model");
MBEDTLS_STATIC_ASSERT(SP800_90B_FAULT_BIASED == SP800_90_HW_FAULT_BIASED,
                      "SP800_90B_FAULT_BIASED does not match the hardware model");
MBEDTLS_STATIC_ASSERT(SP800_90B_FAULT_ALARM == SP800_90_HW_FAULT_ALARM,
                      "SP800_90B_FAULT_ALARM does not match the hardware model");

void sp800_90b_inject_fault(uint32_t fault, uint32_t samples)
{
    /* Note that clearing the injected fault does not clear the driver's
     * latched error state: SP800-90B section 4.3 requires the source to stay
     * silent until it is restarted, which is what
     * sp800_90b_entropy_source_reset() does. */
    sp800_90_hw_inject_fault(&sp800_90b_es.hw, fault, samples);
}

/*
 * Glue to the PSA core.
 *
 * TF-PSA-Crypto 1.x does not dispatch to `"get_entropy"` entry points yet.
 * The supported way to declare a custom entropy source is
 * #MBEDTLS_PSA_DRIVER_GET_ENTROPY, whose callback has the same shape as the
 * entry point, so the adaptation layer is a single call. When the core gains
 * real entropy driver dispatch, this is the only part that goes away.
 *
 * No locking is needed here: the core calls this from the entropy module,
 * which already serializes access to its sources.
 */
#if defined(MBEDTLS_PSA_DRIVER_GET_ENTROPY) && \
    !defined(TF_PSA_CRYPTO_SP800_90_OMIT_CORE_HOOKS)

#include <mbedtls/platform.h>

int mbedtls_platform_get_entropy(psa_driver_get_entropy_flags_t flags,
                                 size_t *estimate_bits,
                                 unsigned char *output, size_t output_size)
{
    /* psa_status_t values are the int error codes of the library, and
     * PSA_SUCCESS is 0, so the status can be returned as it is. */
    return (int) sp800_90b_get_entropy(flags, estimate_bits,
                                       output, output_size);
}

#endif /* MBEDTLS_PSA_DRIVER_GET_ENTROPY &&
          !TF_PSA_CRYPTO_SP800_90_OMIT_CORE_HOOKS */

#endif /* TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE */
