/**
 * \file sp800_90_hw.h
 *
 * \brief Simulation of an SP800-90 capable random number generator peripheral.
 *
 * This header models the register interface of a fictitious TRNG peripheral
 * ("ACME RNG100") that a real SP800-90 driver would talk to. Only this file
 * and sp800_90_hw.c would have to be rewritten in order to retarget the
 * SP800-90A/B/C drivers in this directory to actual silicon.
 *
 * \warning THE NOISE SOURCE MODELLED HERE IS A DETERMINISTIC SIMULATION.
 *          It contains no physical entropy whatsoever. It exists so that the
 *          SP800-90A/B/C driver logic can be built, exercised and tested on a
 *          host. Never ship it in a product.
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef TF_PSA_CRYPTO_SP800_90_HW_H
#define TF_PSA_CRYPTO_SP800_90_HW_H

#include "tf-psa-crypto/build_info.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Bits of the CTRL register. */
#define SP800_90_HW_CTRL_ENABLE         0x00000001u /**< Power the noise source. */
#define SP800_90_HW_CTRL_STARTUP_TEST   0x00000002u /**< Request the on-demand startup test. */
#define SP800_90_HW_CTRL_KEEPALIVE      0x00000004u /**< Keep the analogue part biased. */

/* Bits of the STATUS register. */
#define SP800_90_HW_STATUS_READY        0x00000001u /**< The noise source has settled. */
#define SP800_90_HW_STATUS_VALID        0x00000002u /**< DATA holds a fresh sample. */
#define SP800_90_HW_STATUS_ALARM        0x00000004u /**< A hardware alarm is latched. */

/* Bits of the ALARM register. */
#define SP800_90_HW_ALARM_STUCK         0x00000001u /**< The digitiser stopped toggling. */
#define SP800_90_HW_ALARM_UNDERVOLT     0x00000002u /**< The supply left its operating range. */

/** Number of samples the simulated peripheral needs before it reports
 *  #SP800_90_HW_STATUS_READY after being enabled.
 *
 * This models the ramp-up time of the analogue part of a real TRNG, which is
 * what the `PSA_DRIVER_GET_ENTROPY_NONBLOCK` and
 * `PSA_DRIVER_GET_ENTROPY_KEEPALIVE` flags of the `"get_entropy"` entry point
 * exist to hide.
 */
#define SP800_90_HW_WARMUP_SAMPLES      64

/** Width in bits of one raw sample produced by the noise source. */
#define SP800_90_HW_SAMPLE_BITS         8

/** Register block of the simulated peripheral.
 *
 * On real hardware this would be a `volatile` overlay over a fixed physical
 * address. Here it is an ordinary object so that the simulation can be run on
 * a host.
 */
typedef struct {
    uint32_t ctrl;              /**< Control register, see SP800_90_HW_CTRL_xxx. */
    uint32_t status;            /**< Status register, see SP800_90_HW_STATUS_xxx. */
    uint32_t alarm;             /**< Alarm cause register, see SP800_90_HW_ALARM_xxx. */
    uint32_t data;              /**< Read port of the raw sample FIFO. */

    /* Everything below this point is simulation state that has no counterpart
     * in a memory-mapped peripheral. */
    uint64_t sim_state;         /**< State of the sample generator. */
    uint32_t sim_warmup;        /**< Samples remaining before READY. */
    uint32_t sim_fault;         /**< Fault currently injected, see SP800_90_HW_FAULT_xxx. */
    uint32_t sim_fault_samples; /**< Samples remaining before the fault clears. */
    uint32_t sim_tick;          /**< Samples produced since reset. */
} sp800_90_hw_t;

/* Faults that the test code can inject in the simulated noise source. */
#define SP800_90_HW_FAULT_NONE          0u
#define SP800_90_HW_FAULT_STUCK         1u /**< Emit a constant sample (trips the RCT). */
/** Alternate between two values (trips the APT, not the RCT). */
#define SP800_90_HW_FAULT_BIASED        2u
#define SP800_90_HW_FAULT_ALARM         3u /**< Raise the peripheral's own alarm. */

/** Reset the peripheral and put it in the disabled state.
 *
 * \param[out] hw       The register block to reset.
 * \param seed          Value used to diversify the simulated noise source.
 *                      On real hardware there is no such parameter; here it
 *                      lets tests choose between reproducible and varying
 *                      sample streams.
 */
void sp800_90_hw_reset(sp800_90_hw_t *hw, uint64_t seed);

/** Enable the noise source.
 *
 * The peripheral only reports #SP800_90_HW_STATUS_READY after
 * #SP800_90_HW_WARMUP_SAMPLES samples have been clocked out, unless
 * #SP800_90_HW_CTRL_KEEPALIVE was left set since the previous use.
 *
 * \param[in,out] hw    The register block.
 * \param keepalive     Non-zero to keep the analogue part biased after the
 *                      next read burst, so that the following burst does not
 *                      have to warm up again.
 */
void sp800_90_hw_enable(sp800_90_hw_t *hw, int keepalive);

/** Disable the noise source.
 *
 * \param[in,out] hw    The register block.
 */
void sp800_90_hw_disable(sp800_90_hw_t *hw);

/** Read raw samples out of the noise source.
 *
 * Each byte written to \p output is one raw sample straight from the
 * digitiser. It is *not* conditioned: the caller (the SP800-90B driver) is
 * responsible for health testing and conditioning it.
 *
 * \param[in,out] hw    The register block.
 * \param[out] output   Buffer for the raw samples.
 * \param output_size   Number of samples to read.
 * \param nonblock      If non-zero, return #SP800_90_HW_ERR_NOT_READY instead
 *                      of spinning when the noise source has not settled yet.
 *
 * \retval 0                            \p output_size samples were read.
 * \retval #SP800_90_HW_ERR_NOT_READY   The noise source is still warming up.
 * \retval #SP800_90_HW_ERR_ALARM       The peripheral raised an alarm.
 * \retval #SP800_90_HW_ERR_DISABLED    The noise source is not enabled.
 */
int sp800_90_hw_read_samples(sp800_90_hw_t *hw,
                             uint8_t *output, size_t output_size,
                             int nonblock);

#define SP800_90_HW_ERR_NOT_READY       (-1)
#define SP800_90_HW_ERR_ALARM           (-2)
#define SP800_90_HW_ERR_DISABLED        (-3)

/** Run the peripheral's own power-on self test.
 *
 * A real peripheral would exercise its digitiser and report the outcome; the
 * simulation reports failure while a fault is injected.
 *
 * \param[in,out] hw    The register block.
 *
 * \retval 0                        The peripheral passed its self test.
 * \retval #SP800_90_HW_ERR_ALARM   The peripheral failed its self test.
 */
int sp800_90_hw_selftest(sp800_90_hw_t *hw);

/** Inject a fault in the simulated noise source.
 *
 * This has no counterpart on real hardware. It lets the test suite drive the
 * SP800-90B health tests into their failure paths, which is otherwise
 * essentially impossible to do on demand.
 *
 * \param[in,out] hw    The register block.
 * \param fault         One of the \c SP800_90_HW_FAULT_xxx values.
 * \param samples       Number of samples the fault lasts for. Use \c 0 for
 *                      "until the next call to this function".
 */
void sp800_90_hw_inject_fault(sp800_90_hw_t *hw, uint32_t fault, uint32_t samples);

#ifdef __cplusplus
}
#endif

#endif /* TF_PSA_CRYPTO_SP800_90_HW_H */
