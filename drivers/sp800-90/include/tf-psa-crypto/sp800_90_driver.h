/**
 * \file tf-psa-crypto/sp800_90_driver.h
 *
 * \brief PSA driver entry points for an SP800-90A/B/C random number generator.
 *
 * This driver targets a device that implements the three parts of the NIST
 * SP800-90 series:
 *
 * - **SP800-90B**: a physical noise source with its health tests. In PSA
 *   driver interface terms this is an *entropy driver*, and it is exposed
 *   through the `"get_entropy"` entry point, sp800_90b_get_entropy().
 * - **SP800-90A**: a DRBG mechanism (here Hash_DRBG with SHA-256). In PSA
 *   driver interface terms this is a *random generation driver*, exposed
 *   through the `"init_random"`, `"add_entropy"` and `"get_random"` entry
 *   points, sp800_90a_init_random(), sp800_90a_add_entropy() and
 *   sp800_90a_get_random().
 * - **SP800-90C**: the RBG construction that binds the two together, with the
 *   reseeding and health-test policy that SP800-90C requires. It is also a
 *   *random generation driver*, sp800_90c_init_random(),
 *   sp800_90c_add_entropy() and sp800_90c_get_random(), but unlike the bare
 *   SP800-90A driver its `"initial_entropy_size"` is 0, because it seeds
 *   itself from the entropy source inside its own security boundary.
 *
 * The entry point prototypes follow
 * `docs/proposed/psa-driver-interface.md`. The core of TF-PSA-Crypto 1.x does
 * not dispatch to random generation entry points yet, so the driver also
 * provides the two hooks that the core does support today:
 *
 * - mbedtls_platform_get_entropy(), when #MBEDTLS_PSA_DRIVER_GET_ENTROPY and
 *   #TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE are enabled;
 * - mbedtls_psa_external_get_random(), when #MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG
 *   and #TF_PSA_CRYPTO_SP800_90C_RBG are enabled.
 *
 * \warning The hardware behind this driver is simulated in software (see
 *          `drivers/sp800-90/src/sp800_90_hw.c`) and produces no entropy at
 *          all. The driver logic is real; the noise source is not.
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef TF_PSA_CRYPTO_SP800_90_DRIVER_H
#define TF_PSA_CRYPTO_SP800_90_DRIVER_H

#include "tf-psa-crypto/build_info.h"

#include <psa/crypto.h>
#include <psa/crypto_driver_random.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED)

/** \defgroup sp800_90_flags Entropy collection flags
 *
 * `docs/proposed/psa-driver-interface.md` defines these two flags for the
 * `"get_entropy"` entry point, but TF-PSA-Crypto 1.x does not define them yet
 * (`psa/crypto_driver_random.h` only defines
 * #PSA_DRIVER_GET_ENTROPY_FLAGS_NONE). We define them here so that the driver
 * can already implement the documented behaviour, and pick them up from the
 * core instead as soon as the core defines them.
 * @{
 */
#if !defined(PSA_DRIVER_GET_ENTROPY_NONBLOCK)
/** Do not block if no entropy is readily available. */
#define PSA_DRIVER_GET_ENTROPY_NONBLOCK  ((psa_driver_get_entropy_flags_t) 0x00000001)
#endif
#if !defined(PSA_DRIVER_GET_ENTROPY_KEEPALIVE)
/** Another call is expected shortly: keep the peripheral powered. */
#define PSA_DRIVER_GET_ENTROPY_KEEPALIVE ((psa_driver_get_entropy_flags_t) 0x00000002)
#endif
/**@}*/

/** Every flag this driver knows about. Any other bit is rejected with
 *  #PSA_ERROR_NOT_SUPPORTED, as the driver interface requires. */
#define SP800_90_GET_ENTROPY_FLAGS_ALL                  \
    (PSA_DRIVER_GET_ENTROPY_NONBLOCK |                  \
     PSA_DRIVER_GET_ENTROPY_KEEPALIVE)

/** \defgroup sp800_90c_constructions RBG constructions
 *
 * The values that #TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION can take. They name
 * the RBG constructions of SP800-90C section 6.
 * @{
 */
/** RBG2(NP): a DRBG with access to a live entropy source, reseeded when its
 *  reseed interval expires. No prediction resistance. */
#define TF_PSA_CRYPTO_SP800_90C_RBG2_NP     1
/** RBG2(P): as RBG2(NP), but reseeded from the entropy source before every
 *  generate request, so that a state compromise does not extend forwards. */
#define TF_PSA_CRYPTO_SP800_90C_RBG2_PR     2
/** RBG3(XOR): the output of the DRBG is XORed with an equal amount of
 *  full-entropy conditioned noise, so the output is full entropy even if the
 *  DRBG is broken. */
#define TF_PSA_CRYPTO_SP800_90C_RBG3_XOR    3
/**@}*/

/* Defaults for the driver's tunables. See psa/crypto_config.h for what they
 * mean and what values they accept; the consistency checks are in
 * drivers/sp800-90/src/sp800_90_config.h. */
#if !defined(TF_PSA_CRYPTO_SP800_90B_ENTROPY_PER_SAMPLE)
#define TF_PSA_CRYPTO_SP800_90B_ENTROPY_PER_SAMPLE  4
#endif

#if !defined(TF_PSA_CRYPTO_SP800_90C_SECURITY_STRENGTH)
#define TF_PSA_CRYPTO_SP800_90C_SECURITY_STRENGTH   256
#endif

#if !defined(TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION)
#define TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION        TF_PSA_CRYPTO_SP800_90C_RBG2_PR
#endif

/* SP800-90A section 10.1.1 allows up to 2^48 requests between reseeds for
 * Hash_DRBG. We default to the same interval as the built-in DRBG so that the
 * two are comparable. */
#if !defined(TF_PSA_CRYPTO_SP800_90A_RESEED_INTERVAL)
#define TF_PSA_CRYPTO_SP800_90A_RESEED_INTERVAL     10000
#endif

#endif /* TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED */

#if defined(TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE)

/** The `"get_entropy"` entry point of the SP800-90B entropy source.
 *
 * The data written to \p output is the output of a vetted conditioning
 * component (SP800-90B section 3.1.5.1.1), fed with raw noise-source samples
 * that have passed the continuous health tests of section 4.4. The driver
 * always gathers enough raw noise for the conditioner to produce full-entropy
 * output, so \c *estimate_bits is `8 * output_size` on success.
 *
 * \param flags                 A bit-mask of `PSA_DRIVER_GET_ENTROPY_xxx`
 *                              flags.
 * \param[out] estimate_bits    On success, a conservative estimate of the
 *                              amount of entropy in \p output, in bits.
 * \param[out] output           On success, the conditioned entropy.
 * \param output_size           Size of \p output in bytes.
 *
 * \retval #PSA_SUCCESS
 *         \p output contains at least \c *estimate_bits bits of entropy.
 * \retval #PSA_ERROR_NOT_SUPPORTED
 *         \p flags contains a flag this driver does not implement.
 * \retval #PSA_ERROR_INSUFFICIENT_ENTROPY
 *         #PSA_DRIVER_GET_ENTROPY_NONBLOCK was set and the noise source has
 *         not settled yet. The core may call this entry point again later.
 * \retval #PSA_ERROR_HARDWARE_FAILURE
 *         A health test failed, or the peripheral raised an alarm. The entropy
 *         source has latched an error state and will keep returning this
 *         until sp800_90b_entropy_source_reset() is called.
 */
psa_status_t sp800_90b_get_entropy(psa_driver_get_entropy_flags_t flags,
                                   size_t *estimate_bits,
                                   uint8_t *output, size_t output_size);

/** Restart the SP800-90B entropy source.
 *
 * This clears the latched error state, power-cycles the simulated peripheral
 * and re-runs the start-up health tests of SP800-90B section 4.3.
 *
 * \param seed  Value used to diversify the simulated noise source. It has no
 *              counterpart on real hardware; it exists so that tests can
 *              choose a reproducible sample stream.
 *
 * \retval #PSA_SUCCESS             The entropy source is operational.
 * \retval #PSA_ERROR_HARDWARE_FAILURE  The start-up health tests failed.
 */
psa_status_t sp800_90b_entropy_source_reset(uint64_t seed);

/** Health information about the SP800-90B entropy source. */
typedef struct {
    /** Number of raw samples read from the noise source since the last reset. */
    uint64_t samples_read;
    /** Number of repetition count test (SP800-90B 4.4.1) failures. */
    uint32_t rct_failures;
    /** Number of adaptive proportion test (SP800-90B 4.4.2) failures. */
    uint32_t apt_failures;
    /** Number of times the peripheral raised its own alarm. */
    uint32_t hw_alarms;
    /** Non-zero once the source has latched an error state. */
    int failed;
    /** Cutoff value in use for the repetition count test. */
    unsigned rct_cutoff;
    /** Cutoff value in use for the adaptive proportion test. */
    unsigned apt_cutoff;
} sp800_90b_health_t;

/** Read the health state of the SP800-90B entropy source.
 *
 * \param[out] health   Structure to fill in.
 */
void sp800_90b_get_health(sp800_90b_health_t *health);

/** \defgroup sp800_90b_faults Simulated noise source faults
 *
 * Faults that sp800_90b_inject_fault() can force on the simulated noise
 * source. They have no counterpart on real hardware; they exist so that the
 * SP800-90B health tests can be driven into their failure paths on demand,
 * which is otherwise impractical.
 * @{
 */
#define SP800_90B_FAULT_NONE    0u  /**< Clear the injected fault and the peripheral alarm. */
#define SP800_90B_FAULT_STUCK   1u  /**< Emit a constant sample; trips the repetition count test. */
/** Emit two values only; trips the adaptive proportion test. */
#define SP800_90B_FAULT_BIASED  2u
#define SP800_90B_FAULT_ALARM   3u  /**< Make the peripheral raise its own alarm. */
/**@}*/

/** Inject a fault in the simulated noise source.
 *
 * \param fault     One of the \c SP800_90B_FAULT_xxx values.
 * \param samples   Number of raw samples the fault lasts for, or \c 0 for
 *                  "until the next call to this function".
 *
 * \note Clearing a fault does not clear the driver's latched error state:
 *       SP800-90B section 4.3 requires the source to stay silent until it is
 *       restarted with sp800_90b_entropy_source_reset().
 *
 * \note This function only exists because the noise source is simulated.
 *       A driver for real hardware would not have it.
 */
void sp800_90b_inject_fault(uint32_t fault, uint32_t samples);

#endif /* TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE */

#if defined(TF_PSA_CRYPTO_SP800_90A_DRBG)

/** Length in bytes of the Hash_DRBG working state, i.e. `seedlen / 8`.
 *
 * SP800-90A table 2 gives seedlen = 440 bits for SHA-1, SHA-224 and SHA-256.
 */
#define SP800_90A_SEEDLEN_BYTES     55

/** Output length in bytes of the hash used by the DRBG. */
#define SP800_90A_OUTLEN_BYTES      32

/** The working state of the SP800-90A Hash_DRBG (SP800-90A section 10.1.1.1).
 *
 * This is the driver's `"random_context_t"` type.
 */
typedef struct {
    uint8_t v[SP800_90A_SEEDLEN_BYTES];     /**< The value V. */
    uint8_t c[SP800_90A_SEEDLEN_BYTES];     /**< The constant C. */
    uint64_t reseed_counter;                /**< Requests since the last (re)seed. */
    uint64_t reseed_interval;               /**< Maximum value of \c reseed_counter. */
    unsigned security_strength;             /**< Instantiated security strength, in bits. */
    int instantiated;                       /**< Non-zero once instantiated. */
    int error_state;                        /**< Non-zero once a health test failed. */
} sp800_90a_random_context_t;

/** The `"init_random"` entry point of the SP800-90A DRBG.
 *
 * The core calls this once after allocating a context. The context is not
 * usable until it has been given #SP800_90A_INITIAL_ENTROPY_SIZE bytes of
 * entropy through sp800_90a_add_entropy().
 *
 * This entry point also runs the instantiate/generate/reseed known-answer
 * health tests required by SP800-90A section 11.3.
 *
 * \param[out] context      The context to initialize. It is all-bits-zero on
 *                          entry.
 *
 * \retval #PSA_SUCCESS                 Success.
 * \retval #PSA_ERROR_HARDWARE_FAILURE  A health test failed.
 */
psa_status_t sp800_90a_init_random(sp800_90a_random_context_t *context);

/** The `"add_entropy"` entry point of the SP800-90A DRBG.
 *
 * The first call instantiates the DRBG (SP800-90A section 9.1); subsequent
 * calls reseed it (section 9.2). The whole of \p entropy is mixed in.
 *
 * \param[in,out] context   An initialized context.
 * \param[in] entropy       Full-entropy seed material.
 * \param entropy_size      Size of \p entropy in bytes. Must be at least 1.
 *
 * \retval #PSA_SUCCESS                 Success.
 * \retval #PSA_ERROR_INVALID_ARGUMENT  \p entropy_size is 0.
 * \retval #PSA_ERROR_BAD_STATE         The DRBG is in an error state.
 * \retval #PSA_ERROR_HARDWARE_FAILURE  The hash used by the DRBG failed.
 */
psa_status_t sp800_90a_add_entropy(sp800_90a_random_context_t *context,
                                   const uint8_t *entropy,
                                   size_t entropy_size);

/** The `"get_random"` entry point of the SP800-90A DRBG.
 *
 * \param[in,out] context       An instantiated context.
 * \param[out] output           Buffer for the random data.
 * \param output_size           Size of \p output in bytes.
 * \param[out] output_length    Number of bytes written to \p output.
 *
 * \retval #PSA_SUCCESS
 *         \c *output_length bytes of random data were produced.
 * \retval #PSA_ERROR_INSUFFICIENT_ENTROPY
 *         The reseed interval has expired. The caller must supply at least
 *         #SP800_90A_RESEED_ENTROPY_SIZE bytes through
 *         sp800_90a_add_entropy() before calling this entry point again.
 * \retval #PSA_ERROR_BAD_STATE
 *         The DRBG has not been instantiated, or is in an error state.
 * \retval #PSA_ERROR_HARDWARE_FAILURE
 *         The hash used by the DRBG failed.
 */
psa_status_t sp800_90a_get_random(sp800_90a_random_context_t *context,
                                  uint8_t *output, size_t output_size,
                                  size_t *output_length);

/** The `"initial_entropy_size"` property of the SP800-90A DRBG.
 *
 * SP800-90A section 8.6.3 requires at least `security_strength` bits of
 * entropy, plus a nonce of at least `security_strength / 2` bits
 * (section 8.6.7), which we obtain from the same full-entropy source.
 */
#define SP800_90A_INITIAL_ENTROPY_SIZE      48

/** The `"reseed_entropy_size"` property of the SP800-90A DRBG. */
#define SP800_90A_RESEED_ENTROPY_SIZE       32

/** Uninstantiate the DRBG (SP800-90A section 9.4).
 *
 * \param[in,out] context   The context to uninstantiate. It is zeroized.
 */
void sp800_90a_uninstantiate(sp800_90a_random_context_t *context);

/** Run the SP800-90A on-demand health tests (section 11.3).
 *
 * \retval #PSA_SUCCESS                 All known-answer tests passed.
 * \retval #PSA_ERROR_HARDWARE_FAILURE  A known-answer test failed.
 */
psa_status_t sp800_90a_self_test(void);

#endif /* TF_PSA_CRYPTO_SP800_90A_DRBG */

#if defined(TF_PSA_CRYPTO_SP800_90C_RBG)

/** The working state of the SP800-90C RBG.
 *
 * This is the driver's `"random_context_t"` type when the whole RBG, rather
 * than the bare DRBG mechanism, is used as the random generation driver.
 */
typedef struct {
    sp800_90a_random_context_t drbg;    /**< The SP800-90A mechanism. */
    uint64_t generate_counter;          /**< Generate requests since the last reseed. */
    int instantiated;                   /**< Non-zero once instantiated. */
    int error_state;                    /**< Non-zero once the RBG failed. */
} sp800_90c_random_context_t;

/** The `"init_random"` entry point of the SP800-90C RBG.
 *
 * This runs the health tests of the entropy source and of the DRBG, then
 * instantiates the DRBG from the entropy source.
 *
 * \param[out] context      The context to initialize. It is all-bits-zero on
 *                          entry.
 *
 * \retval #PSA_SUCCESS                 The RBG is instantiated and usable.
 * \retval #PSA_ERROR_INSUFFICIENT_ENTROPY   The entropy source could not
 *                                      supply a full seed.
 * \retval #PSA_ERROR_HARDWARE_FAILURE  A health test failed.
 */
psa_status_t sp800_90c_init_random(sp800_90c_random_context_t *context);

/** The `"add_entropy"` entry point of the SP800-90C RBG.
 *
 * The RBG seeds itself from the entropy source inside its own security
 * boundary, so its `"initial_entropy_size"` is 0 and the core is never
 * required to call this. The entry point exists anyway, because the driver
 * interface asks random generation drivers to be able to absorb entropy from
 * other sources on the platform.
 *
 * \param[in,out] context   An initialized context.
 * \param[in] entropy       Seed material.
 * \param entropy_size      Size of \p entropy in bytes.
 *
 * \return See sp800_90a_add_entropy().
 */
psa_status_t sp800_90c_add_entropy(sp800_90c_random_context_t *context,
                                   const uint8_t *entropy,
                                   size_t entropy_size);

/** The `"get_random"` entry point of the SP800-90C RBG.
 *
 * Reseeding and, for RBG3(XOR), the additional full-entropy XOR, are applied
 * according to #TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION.
 *
 * \param[in,out] context       An instantiated context.
 * \param[out] output           Buffer for the random data.
 * \param output_size           Size of \p output in bytes.
 * \param[out] output_length    Number of bytes written to \p output.
 *
 * \retval #PSA_SUCCESS                 Success.
 * \retval #PSA_ERROR_BAD_STATE         The RBG is not instantiated.
 * \retval #PSA_ERROR_INSUFFICIENT_ENTROPY   The entropy source could not
 *                                      supply the entropy needed to reseed.
 * \retval #PSA_ERROR_HARDWARE_FAILURE  A health test failed.
 */
psa_status_t sp800_90c_get_random(sp800_90c_random_context_t *context,
                                  uint8_t *output, size_t output_size,
                                  size_t *output_length);

/** The `"initial_entropy_size"` property of the SP800-90C RBG: the RBG has an
 *  entropy source of its own, so the core does not have to seed it. */
#define SP800_90C_INITIAL_ENTROPY_SIZE      0

/** Uninstantiate the RBG.
 *
 * \param[in,out] context   The context to uninstantiate. It is zeroized.
 */
void sp800_90c_uninstantiate(sp800_90c_random_context_t *context);

#if !defined(TF_PSA_CRYPTO_SP800_90_OMIT_CORE_HOOKS)
/** Reset the RBG that backs mbedtls_psa_external_get_random().
 *
 * The PSA core keeps a single random generator, whose context type
 * (::mbedtls_psa_external_random_context_t) is too small to hold an RBG
 * state, so the driver keeps that state in a singleton. This function
 * discards it, so that the next call to mbedtls_psa_external_get_random()
 * instantiates a fresh RBG.
 *
 * \note This is meant for test code. Applications should call
 *       mbedtls_psa_crypto_free() and psa_crypto_init() instead.
 */
void sp800_90c_reset_global_rbg(void);
#endif /* !TF_PSA_CRYPTO_SP800_90_OMIT_CORE_HOOKS */

#endif /* TF_PSA_CRYPTO_SP800_90C_RBG */

#ifdef __cplusplus
}
#endif

#endif /* TF_PSA_CRYPTO_SP800_90_DRIVER_H */
