/*
 *  Simulation of an SP800-90 capable random number generator peripheral.
 *
 *  See sp800_90_hw.h for the register interface that is being modelled, and
 *  for the warning about the (absence of) entropy in this simulation.
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "tf_psa_crypto_common.h"

#if defined(TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED)

#include "sp800_90_config.h"
#include "sp800_90_hw.h"

#include <string.h>

/* Threshold, out of 2^16, for a raw bit to be set.
 *
 * The digitiser is modelled as eight independent, identically distributed
 * biased bits per sample. With P(bit = 1) = p, the min-entropy of one bit is
 * -log2(max(p, 1-p)) and the min-entropy of one 8-bit sample is eight times
 * that, because the bits are independent.
 *
 * The table gives, for each value of
 * #TF_PSA_CRYPTO_SP800_90B_ENTROPY_PER_SAMPLE, the threshold that makes the
 * sample min-entropy come out at exactly that value:
 *
 *     max(p, 1-p) = 2^(-H/8), i.e. p = 1 - 2^(-H/8),
 *     threshold   = round(p * 2^16).
 *
 * So the simulated silicon delivers exactly the min-entropy that the driver
 * has been told to assume. That matters: an entropy assessment that claims
 * more than the noise source delivers is precisely what the SP800-90B health
 * tests are there to catch, and with a mismatched table the driver would look
 * broken when it was in fact doing its job.
 */
static const uint16_t sp800_90_hw_bit_thresholds[8] = {
    5439, 10427, 15001, 19195, 23041, 26568, 29802, 32768
};

#define SP800_90_HW_BIT_THRESHOLD                       \
    (sp800_90_hw_bit_thresholds[TF_PSA_CRYPTO_SP800_90B_ENTROPY_PER_SAMPLE - 1])

/* Non-cryptographic sample generator (SplitMix64).
 *
 * This stands in for the physical noise source. It is emphatically not a
 * random number generator for any purpose other than making the simulation
 * produce sample streams that look like a biased digitiser. */
static uint64_t sp800_90_hw_sim_next(sp800_90_hw_t *hw)
{
    uint64_t z = (hw->sim_state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/* Produce one raw sample, honouring any injected fault. */
static uint8_t sp800_90_hw_sim_sample(sp800_90_hw_t *hw)
{
    uint64_t bits = sp800_90_hw_sim_next(hw);
    uint8_t sample = 0;
    unsigned i;

    hw->sim_tick++;

    if (hw->sim_fault != SP800_90_HW_FAULT_NONE && hw->sim_fault_samples > 0) {
        --hw->sim_fault_samples;
        if (hw->sim_fault_samples == 0) {
            hw->sim_fault = SP800_90_HW_FAULT_NONE;
        }
    }

    switch (hw->sim_fault) {
        case SP800_90_HW_FAULT_STUCK:
            /* The digitiser latched up: every sample is identical. */
            return 0x5a;

        case SP800_90_HW_FAULT_BIASED:
            /* The noise source degraded to a strict alternation between two
             * values. No value ever repeats, so the repetition count test
             * stays quiet; but whichever of the two values an adaptive
             * proportion window starts on then occurs in half of that
             * window's samples, far above the cutoff. This is what the APT is
             * for: a source that has lost almost all of its entropy without
             * getting stuck. */
            return (uint8_t) ((hw->sim_tick & 1u) ? 0x5a : 0xa5);

        default:
            break;
    }

    /* Eight independent bits, each set with probability
     * SP800_90_HW_BIT_THRESHOLD / 2^16. */
    for (i = 0; i < SP800_90_HW_SAMPLE_BITS; i++) {
        uint32_t draw = (uint32_t) ((bits >> (i * 8)) & 0xffu);
        /* Widen the 8 bits we took to 16 by folding in a second draw, so that
         * the comparison against the threshold has the intended resolution. */
        draw = (draw << 8) | (uint32_t) ((sp800_90_hw_sim_next(hw) >> 24) & 0xffu);
        if (draw < (uint32_t) SP800_90_HW_BIT_THRESHOLD) {
            sample |= (uint8_t) (1u << i);
        }
    }

    return sample;
}

void sp800_90_hw_reset(sp800_90_hw_t *hw, uint64_t seed)
{
    memset(hw, 0, sizeof(*hw));
    /* Avoid the all-zero state, which SplitMix64 tolerates but which would
     * make two differently seeded instances agree on their first output. */
    hw->sim_state = seed ^ 0xA5A5A5A5DEADBEEFULL;
    hw->sim_warmup = SP800_90_HW_WARMUP_SAMPLES;
}

void sp800_90_hw_enable(sp800_90_hw_t *hw, int keepalive)
{
    hw->ctrl |= SP800_90_HW_CTRL_ENABLE;
    if (keepalive) {
        hw->ctrl |= SP800_90_HW_CTRL_KEEPALIVE;
    } else {
        hw->ctrl &= ~SP800_90_HW_CTRL_KEEPALIVE;
    }
}

void sp800_90_hw_disable(sp800_90_hw_t *hw)
{
    if (hw->ctrl & SP800_90_HW_CTRL_KEEPALIVE) {
        /* The analogue part stays biased, so the next burst does not have to
         * warm up again. Only the digital part is clock-gated. */
        hw->ctrl &= ~SP800_90_HW_CTRL_ENABLE;
        return;
    }

    hw->ctrl &= ~SP800_90_HW_CTRL_ENABLE;
    hw->status &= ~SP800_90_HW_STATUS_READY;
    hw->sim_warmup = SP800_90_HW_WARMUP_SAMPLES;
}

int sp800_90_hw_read_samples(sp800_90_hw_t *hw,
                             uint8_t *output, size_t output_size,
                             int nonblock)
{
    size_t i;

    if (!(hw->ctrl & SP800_90_HW_CTRL_ENABLE)) {
        return SP800_90_HW_ERR_DISABLED;
    }

    if (hw->sim_fault == SP800_90_HW_FAULT_ALARM) {
        hw->status |= SP800_90_HW_STATUS_ALARM;
        hw->alarm |= SP800_90_HW_ALARM_UNDERVOLT;
    }

    if (hw->status & SP800_90_HW_STATUS_ALARM) {
        return SP800_90_HW_ERR_ALARM;
    }

    /* Warm-up. A driver that passes the NONBLOCK flag gets told to come back
     * later; otherwise we spin, which on real hardware means polling STATUS. */
    while (hw->sim_warmup > 0) {
        if (nonblock) {
            return SP800_90_HW_ERR_NOT_READY;
        }
        (void) sp800_90_hw_sim_sample(hw);
        --hw->sim_warmup;
    }
    hw->status |= SP800_90_HW_STATUS_READY;

    for (i = 0; i < output_size; i++) {
        output[i] = sp800_90_hw_sim_sample(hw);
        hw->data = output[i];
        hw->status |= SP800_90_HW_STATUS_VALID;
    }

    return 0;
}

int sp800_90_hw_selftest(sp800_90_hw_t *hw)
{
    uint8_t scratch[16];
    size_t i;
    int all_equal = 1;

    hw->ctrl |= SP800_90_HW_CTRL_STARTUP_TEST;

    if (hw->sim_fault == SP800_90_HW_FAULT_ALARM) {
        hw->status |= SP800_90_HW_STATUS_ALARM;
        hw->alarm |= SP800_90_HW_ALARM_UNDERVOLT;
        hw->ctrl &= ~SP800_90_HW_CTRL_STARTUP_TEST;
        return SP800_90_HW_ERR_ALARM;
    }

    /* Minimal vendor self test: check that the digitiser toggles at all.
     * The statistical testing that SP800-90B mandates is done by the driver,
     * on the samples this peripheral produces. */
    for (i = 0; i < sizeof(scratch); i++) {
        scratch[i] = sp800_90_hw_sim_sample(hw);
        if (scratch[i] != scratch[0]) {
            all_equal = 0;
        }
    }

    hw->ctrl &= ~SP800_90_HW_CTRL_STARTUP_TEST;

    if (all_equal) {
        hw->status |= SP800_90_HW_STATUS_ALARM;
        hw->alarm |= SP800_90_HW_ALARM_STUCK;
        return SP800_90_HW_ERR_ALARM;
    }

    return 0;
}

void sp800_90_hw_inject_fault(sp800_90_hw_t *hw, uint32_t fault, uint32_t samples)
{
    hw->sim_fault = fault;
    hw->sim_fault_samples = samples;

    if (fault == SP800_90_HW_FAULT_NONE) {
        hw->status &= ~SP800_90_HW_STATUS_ALARM;
        hw->alarm = 0;
    }
}

#endif /* TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED */
