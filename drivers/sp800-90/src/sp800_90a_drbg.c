/*
 *  NIST SP800-90A DRBG driver: Hash_DRBG with SHA-256.
 *
 *  This implements the random generation entry points of the PSA driver
 *  interface (`"init_random"`, `"add_entropy"`, `"get_random"`) with the
 *  Hash_DRBG mechanism of SP800-90A section 10.1.1:
 *
 *  - Hash_df                     section 10.3.1
 *  - Hash_DRBG_Instantiate       section 10.1.1.2
 *  - Hash_DRBG_Reseed            section 10.1.1.3
 *  - Hash_DRBG_Generate          section 10.1.1.4
 *  - health testing              section 11.3
 *
 *  On a device whose SP800-90A DRBG lives in hardware, the bodies of these
 *  functions would be register accesses; the surrounding state machine, the
 *  reseed accounting and the health tests would look the same.
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "tf_psa_crypto_common.h"

#if defined(TF_PSA_CRYPTO_SP800_90A_DRBG)

#include "sp800_90_config.h"
#include "tf-psa-crypto/sp800_90_driver.h"

#include <psa/crypto.h>
#include <mbedtls/platform_util.h>

#include <string.h>

/* SP800-90A table 2: for SHA-256, seedlen = 440 bits and the maximum number
 * of bits per request is 2^19. */
#define SP800_90A_MAX_REQUEST_BYTES     (1u << 16)

/* Personalization string (SP800-90A section 8.7.1). A fixed string is enough
 * here: its purpose is to separate this instantiation from other users of the
 * same mechanism, not to add entropy. */
#define SP800_90A_PERSO                 "TF-PSA-Crypto SP800-90A"
#define SP800_90A_PERSO_LEN             (sizeof(SP800_90A_PERSO) - 1)

/* Prefixes used by the Hash_DRBG derivation steps. */
#define SP800_90A_PREFIX_C              0x00
#define SP800_90A_PREFIX_RESEED         0x01
#define SP800_90A_PREFIX_V_UPDATE       0x03

/*
 * Big-endian arithmetic on the seedlen-byte working state.
 */

/* v += b, modulo 2^(8 * SP800_90A_SEEDLEN_BYTES). */
static void sp800_90a_add(uint8_t v[SP800_90A_SEEDLEN_BYTES],
                          const uint8_t *b, size_t b_len)
{
    unsigned carry = 0;
    size_t i;

    for (i = 0; i < SP800_90A_SEEDLEN_BYTES; i++) {
        size_t vi = SP800_90A_SEEDLEN_BYTES - 1 - i;
        unsigned sum = (unsigned) v[vi] + carry;
        if (i < b_len) {
            sum += b[b_len - 1 - i];
        }
        v[vi] = (uint8_t) sum;
        carry = sum >> 8;
    }
}

/* v += n, modulo 2^(8 * SP800_90A_SEEDLEN_BYTES). */
static void sp800_90a_add_u64(uint8_t v[SP800_90A_SEEDLEN_BYTES], uint64_t n)
{
    uint8_t be[8];
    unsigned i;

    for (i = 0; i < 8; i++) {
        be[i] = (uint8_t) (n >> (56 - 8 * i));
    }
    sp800_90a_add(v, be, sizeof(be));
}

/*
 * Hash_df (SP800-90A section 10.3.1), over an input made of up to three parts.
 */
typedef struct {
    const uint8_t *data;
    size_t len;
} sp800_90a_part_t;

static psa_status_t sp800_90a_hash_df(const sp800_90a_part_t *parts,
                                      size_t part_count,
                                      uint8_t *output, size_t output_size)
{
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    uint8_t block[SP800_90A_OUTLEN_BYTES];
    uint8_t counter = 1;
    uint8_t bits_be[4];
    size_t offset = 0;
    size_t hash_length;
    size_t i;
    psa_status_t status = PSA_ERROR_CORRUPTION_DETECTED;
    uint32_t no_of_bits = (uint32_t) (output_size * 8);

    bits_be[0] = (uint8_t) (no_of_bits >> 24);
    bits_be[1] = (uint8_t) (no_of_bits >> 16);
    bits_be[2] = (uint8_t) (no_of_bits >> 8);
    bits_be[3] = (uint8_t) no_of_bits;

    while (offset < output_size) {
        size_t chunk = output_size - offset;
        if (chunk > SP800_90A_OUTLEN_BYTES) {
            chunk = SP800_90A_OUTLEN_BYTES;
        }

        status = psa_hash_setup(&op, PSA_ALG_SHA_256);
        if (status != PSA_SUCCESS) {
            goto exit;
        }
        status = psa_hash_update(&op, &counter, 1);
        if (status != PSA_SUCCESS) {
            goto exit;
        }
        status = psa_hash_update(&op, bits_be, sizeof(bits_be));
        if (status != PSA_SUCCESS) {
            goto exit;
        }
        for (i = 0; i < part_count; i++) {
            if (parts[i].len == 0) {
                continue;
            }
            status = psa_hash_update(&op, parts[i].data, parts[i].len);
            if (status != PSA_SUCCESS) {
                goto exit;
            }
        }
        status = psa_hash_finish(&op, block, sizeof(block), &hash_length);
        if (status != PSA_SUCCESS) {
            goto exit;
        }

        memcpy(output + offset, block, chunk);
        offset += chunk;
        counter++;
    }

    status = PSA_SUCCESS;

exit:
    psa_hash_abort(&op);
    mbedtls_platform_zeroize(block, sizeof(block));
    if (status != PSA_SUCCESS) {
        mbedtls_platform_zeroize(output, output_size);
    }
    return status;
}

/* Derive C from V: C = Hash_df(0x00 || V, seedlen). */
static psa_status_t sp800_90a_derive_c(sp800_90a_random_context_t *ctx)
{
    const uint8_t prefix = SP800_90A_PREFIX_C;
    sp800_90a_part_t parts[2];

    parts[0].data = &prefix;
    parts[0].len = 1;
    parts[1].data = ctx->v;
    parts[1].len = sizeof(ctx->v);

    return sp800_90a_hash_df(parts, 2, ctx->c, sizeof(ctx->c));
}

/* Hash_DRBG_Instantiate_algorithm, SP800-90A section 10.1.1.2. */
static psa_status_t sp800_90a_instantiate(sp800_90a_random_context_t *ctx,
                                          const uint8_t *entropy,
                                          size_t entropy_size)
{
    sp800_90a_part_t parts[2];
    psa_status_t status;

    /* seed_material = entropy_input || nonce || personalization_string.
     * The core hands us one full-entropy buffer; its first
     * `security_strength` bits are the entropy input and the rest is the
     * nonce required by section 8.6.7, both drawn from the same source. */
    parts[0].data = entropy;
    parts[0].len = entropy_size;
    parts[1].data = (const uint8_t *) SP800_90A_PERSO;
    parts[1].len = SP800_90A_PERSO_LEN;

    status = sp800_90a_hash_df(parts, 2, ctx->v, sizeof(ctx->v));
    if (status != PSA_SUCCESS) {
        return status;
    }

    status = sp800_90a_derive_c(ctx);
    if (status != PSA_SUCCESS) {
        return status;
    }

    ctx->reseed_counter = 1;
    ctx->instantiated = 1;

    return PSA_SUCCESS;
}

/* Hash_DRBG_Reseed_algorithm, SP800-90A section 10.1.1.3. */
static psa_status_t sp800_90a_reseed(sp800_90a_random_context_t *ctx,
                                     const uint8_t *entropy,
                                     size_t entropy_size)
{
    const uint8_t prefix = SP800_90A_PREFIX_RESEED;
    uint8_t old_v[SP800_90A_SEEDLEN_BYTES];
    sp800_90a_part_t parts[3];
    psa_status_t status;

    memcpy(old_v, ctx->v, sizeof(old_v));

    /* seed_material = 0x01 || V || entropy_input || additional_input.
     * This driver has no additional input to offer. */
    parts[0].data = &prefix;
    parts[0].len = 1;
    parts[1].data = old_v;
    parts[1].len = sizeof(old_v);
    parts[2].data = entropy;
    parts[2].len = entropy_size;

    status = sp800_90a_hash_df(parts, 3, ctx->v, sizeof(ctx->v));
    mbedtls_platform_zeroize(old_v, sizeof(old_v));
    if (status != PSA_SUCCESS) {
        return status;
    }

    status = sp800_90a_derive_c(ctx);
    if (status != PSA_SUCCESS) {
        return status;
    }

    ctx->reseed_counter = 1;

    return PSA_SUCCESS;
}

/* Hashgen, SP800-90A section 10.1.1.4. */
static psa_status_t sp800_90a_hashgen(const uint8_t v[SP800_90A_SEEDLEN_BYTES],
                                      uint8_t *output, size_t output_size)
{
    uint8_t data[SP800_90A_SEEDLEN_BYTES];
    uint8_t block[SP800_90A_OUTLEN_BYTES];
    const uint8_t one = 1;
    size_t offset = 0;
    size_t hash_length;
    psa_status_t status = PSA_ERROR_CORRUPTION_DETECTED;

    memcpy(data, v, sizeof(data));

    while (offset < output_size) {
        size_t chunk = output_size - offset;
        if (chunk > SP800_90A_OUTLEN_BYTES) {
            chunk = SP800_90A_OUTLEN_BYTES;
        }

        status = psa_hash_compute(PSA_ALG_SHA_256, data, sizeof(data),
                                  block, sizeof(block), &hash_length);
        if (status != PSA_SUCCESS) {
            goto exit;
        }

        memcpy(output + offset, block, chunk);
        offset += chunk;

        sp800_90a_add(data, &one, 1);
    }

    status = PSA_SUCCESS;

exit:
    mbedtls_platform_zeroize(data, sizeof(data));
    mbedtls_platform_zeroize(block, sizeof(block));
    if (status != PSA_SUCCESS) {
        mbedtls_platform_zeroize(output, output_size);
    }
    return status;
}

/* Hash_DRBG_Generate_algorithm, SP800-90A section 10.1.1.4, for one request
 * of at most SP800_90A_MAX_REQUEST_BYTES bytes. */
static psa_status_t sp800_90a_generate(sp800_90a_random_context_t *ctx,
                                       uint8_t *output, size_t output_size)
{
    const uint8_t prefix = SP800_90A_PREFIX_V_UPDATE;
    uint8_t h[SP800_90A_OUTLEN_BYTES];
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    size_t hash_length;
    psa_status_t status;

    if (ctx->reseed_counter > ctx->reseed_interval) {
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }

    status = sp800_90a_hashgen(ctx->v, output, output_size);
    if (status != PSA_SUCCESS) {
        return status;
    }

    /* H = Hash(0x03 || V) */
    status = psa_hash_setup(&op, PSA_ALG_SHA_256);
    if (status != PSA_SUCCESS) {
        goto exit;
    }
    status = psa_hash_update(&op, &prefix, 1);
    if (status != PSA_SUCCESS) {
        goto exit;
    }
    status = psa_hash_update(&op, ctx->v, sizeof(ctx->v));
    if (status != PSA_SUCCESS) {
        goto exit;
    }
    status = psa_hash_finish(&op, h, sizeof(h), &hash_length);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    /* V = (V + H + C + reseed_counter) mod 2^seedlen */
    sp800_90a_add(ctx->v, h, sizeof(h));
    sp800_90a_add(ctx->v, ctx->c, sizeof(ctx->c));
    sp800_90a_add_u64(ctx->v, ctx->reseed_counter);

    ctx->reseed_counter++;

exit:
    psa_hash_abort(&op);
    mbedtls_platform_zeroize(h, sizeof(h));
    if (status != PSA_SUCCESS) {
        mbedtls_platform_zeroize(output, output_size);
    }
    return status;
}

/*
 * Known-answer tests, SP800-90A section 11.3.
 *
 * The expected values below were produced by an independent implementation of
 * SP800-90A section 10.1.1 (see the reference script quoted in
 * `drivers/sp800-90/README.md`). A product would use the CAVP vectors for the
 * mechanism it has been certified with; the point of the test is the same
 * either way: prove that instantiate, generate and reseed still compute what
 * they computed at validation time, before any output is released.
 */
static const uint8_t sp800_90a_kat_entropy_instantiate[48] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23,
    0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
};
static const uint8_t sp800_90a_kat_v_after_instantiate[55] = {
    0xe0, 0xe0, 0x25, 0x01, 0x18, 0xd9, 0x37, 0x18, 0xea, 0x99, 0xe4, 0x32,
    0x78, 0x9a, 0x88, 0xdf, 0x1e, 0xde, 0x54, 0x96, 0x7d, 0xa5, 0x19, 0x3f,
    0x39, 0x61, 0xa4, 0x64, 0x91, 0x12, 0xdf, 0x17, 0x6c, 0x82, 0x8d, 0x80,
    0xee, 0x35, 0xd9, 0xa2, 0x72, 0x5e, 0x86, 0x87, 0x71, 0xc3, 0xbd, 0xbd,
    0x46, 0x9b, 0xc8, 0xb1, 0x6a, 0x42, 0x6e
};
static const uint8_t sp800_90a_kat_c_after_instantiate[55] = {
    0xf7, 0x08, 0xa2, 0x3b, 0xdd, 0x97, 0x36, 0xef, 0xbc, 0x14, 0x8b, 0xcf,
    0x7b, 0xe5, 0x57, 0xc6, 0x06, 0xe7, 0x4a, 0x10, 0x9d, 0x30, 0xc8, 0x01,
    0x0b, 0x3c, 0x26, 0xf6, 0xda, 0xf2, 0x87, 0x8c, 0x55, 0xb2, 0x8c, 0x48,
    0x57, 0x87, 0xe0, 0xad, 0xc8, 0xcf, 0x2b, 0xc8, 0xa4, 0xc9, 0x61, 0xc5,
    0xf7, 0x64, 0x8e, 0xfd, 0x87, 0x3e, 0x51
};
static const uint8_t sp800_90a_kat_generate1[64] = {
    0x35, 0x8b, 0x91, 0xbd, 0x66, 0xe7, 0x47, 0x2a, 0xcb, 0x20, 0x5d, 0xa3,
    0x7b, 0x0a, 0x3d, 0x6a, 0xf6, 0x36, 0x3d, 0x64, 0x7e, 0x22, 0xff, 0x8a,
    0x15, 0x04, 0x38, 0x6c, 0x2c, 0xd2, 0x99, 0xa9, 0xb3, 0x73, 0xee, 0x3d,
    0xc1, 0xb6, 0x0e, 0xae, 0x58, 0x56, 0x24, 0xe8, 0xc7, 0x9a, 0xdc, 0x13,
    0xc6, 0xf3, 0x6b, 0x7c, 0xba, 0x0c, 0xca, 0x42, 0xd2, 0x7b, 0xde, 0x59,
    0xac, 0x6e, 0x33, 0x02
};
static const uint8_t sp800_90a_kat_generate2[64] = {
    0x86, 0xe0, 0xa6, 0xec, 0x75, 0x68, 0x5d, 0x49, 0x73, 0xb6, 0xa1, 0xd4,
    0xc9, 0xdd, 0x2c, 0x44, 0xda, 0x58, 0x98, 0x8d, 0x1c, 0xd7, 0x7e, 0x02,
    0xdc, 0xaa, 0x18, 0x53, 0xc8, 0xcd, 0x5c, 0xb2, 0x7e, 0x04, 0x75, 0xae,
    0xc3, 0xe4, 0x12, 0x84, 0xc1, 0xdd, 0x4d, 0x71, 0x9f, 0x11, 0xdc, 0x1d,
    0xad, 0xcd, 0xc3, 0xde, 0x04, 0xc6, 0x4e, 0x83, 0xcc, 0x03, 0x60, 0x7f,
    0xaf, 0xee, 0xd9, 0x95
};
static const uint8_t sp800_90a_kat_entropy_reseed[32] = {
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b,
    0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
    0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
};
static const uint8_t sp800_90a_kat_v_after_reseed[55] = {
    0x7e, 0x0a, 0xab, 0xca, 0x00, 0x12, 0x2f, 0xb0, 0x96, 0xbf, 0x08, 0x3d,
    0x0c, 0x70, 0x99, 0x6d, 0x08, 0xc3, 0xf1, 0x89, 0x9d, 0xe8, 0xf5, 0x05,
    0x35, 0xe2, 0xe3, 0xb1, 0x88, 0x69, 0x1c, 0xfe, 0x65, 0xe9, 0x5c, 0x69,
    0xf0, 0x0c, 0x01, 0x11, 0x2f, 0x4f, 0xcc, 0xb7, 0x7c, 0x5a, 0x9d, 0xc2,
    0xe9, 0x07, 0x7c, 0x26, 0x16, 0xa6, 0xdf
};
static const uint8_t sp800_90a_kat_generate3[64] = {
    0xea, 0xca, 0x80, 0x46, 0x40, 0xc0, 0x32, 0x87, 0x80, 0xd8, 0x56, 0x37,
    0xf3, 0x47, 0x9e, 0x35, 0xd5, 0x58, 0x56, 0x88, 0xa4, 0xad, 0x3b, 0x49,
    0xd3, 0x3f, 0x03, 0x5e, 0x4c, 0xa5, 0x82, 0x32, 0x34, 0x70, 0xaf, 0x58,
    0x68, 0x6f, 0x74, 0xe3, 0x1e, 0x5b, 0x35, 0x0b, 0xb1, 0x4c, 0x99, 0x0c,
    0x41, 0xae, 0x7b, 0x16, 0xa6, 0x54, 0x6c, 0xa5, 0xe3, 0xba, 0xd7, 0xa0,
    0x7a, 0xbd, 0xb0, 0xc3
};

psa_status_t sp800_90a_self_test(void)
{
    sp800_90a_random_context_t ctx;
    uint8_t out[64];
    psa_status_t status;
    int ok = 0;

    memset(&ctx, 0, sizeof(ctx));
    ctx.reseed_interval = TF_PSA_CRYPTO_SP800_90A_RESEED_INTERVAL;
    ctx.security_strength = TF_PSA_CRYPTO_SP800_90C_SECURITY_STRENGTH;

    status = sp800_90a_instantiate(&ctx, sp800_90a_kat_entropy_instantiate,
                                   sizeof(sp800_90a_kat_entropy_instantiate));
    if (status != PSA_SUCCESS) {
        goto exit;
    }
    if (memcmp(ctx.v, sp800_90a_kat_v_after_instantiate, sizeof(ctx.v)) != 0 ||
        memcmp(ctx.c, sp800_90a_kat_c_after_instantiate, sizeof(ctx.c)) != 0) {
        goto exit;
    }

    status = sp800_90a_generate(&ctx, out, sizeof(out));
    if (status != PSA_SUCCESS ||
        memcmp(out, sp800_90a_kat_generate1, sizeof(out)) != 0) {
        goto exit;
    }

    status = sp800_90a_generate(&ctx, out, sizeof(out));
    if (status != PSA_SUCCESS ||
        memcmp(out, sp800_90a_kat_generate2, sizeof(out)) != 0) {
        goto exit;
    }

    status = sp800_90a_reseed(&ctx, sp800_90a_kat_entropy_reseed,
                              sizeof(sp800_90a_kat_entropy_reseed));
    if (status != PSA_SUCCESS ||
        memcmp(ctx.v, sp800_90a_kat_v_after_reseed, sizeof(ctx.v)) != 0) {
        goto exit;
    }

    status = sp800_90a_generate(&ctx, out, sizeof(out));
    if (status != PSA_SUCCESS ||
        memcmp(out, sp800_90a_kat_generate3, sizeof(out)) != 0) {
        goto exit;
    }

    ok = 1;

exit:
    mbedtls_platform_zeroize(&ctx, sizeof(ctx));
    mbedtls_platform_zeroize(out, sizeof(out));
    return ok ? PSA_SUCCESS : PSA_ERROR_HARDWARE_FAILURE;
}

/*
 * Driver entry points.
 */

psa_status_t sp800_90a_init_random(sp800_90a_random_context_t *context)
{
    psa_status_t status;

    memset(context, 0, sizeof(*context));
    context->reseed_interval = TF_PSA_CRYPTO_SP800_90A_RESEED_INTERVAL;
    context->security_strength = TF_PSA_CRYPTO_SP800_90C_SECURITY_STRENGTH;

    /* SP800-90A section 11.3: the health tests must run before the DRBG is
     * used for the first time. */
    status = sp800_90a_self_test();
    if (status != PSA_SUCCESS) {
        context->error_state = 1;
        return status;
    }

    return PSA_SUCCESS;
}

psa_status_t sp800_90a_add_entropy(sp800_90a_random_context_t *context,
                                   const uint8_t *entropy,
                                   size_t entropy_size)
{
    psa_status_t status;

    if (context->error_state) {
        return PSA_ERROR_BAD_STATE;
    }
    if (entropy_size == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (context->instantiated) {
        status = sp800_90a_reseed(context, entropy, entropy_size);
    } else {
        status = sp800_90a_instantiate(context, entropy, entropy_size);
    }

    if (status != PSA_SUCCESS) {
        context->error_state = 1;
    }

    return status;
}

psa_status_t sp800_90a_get_random(sp800_90a_random_context_t *context,
                                  uint8_t *output, size_t output_size,
                                  size_t *output_length)
{
    psa_status_t status = PSA_SUCCESS;
    size_t offset = 0;

    *output_length = 0;

    if (context->error_state) {
        return PSA_ERROR_BAD_STATE;
    }
    if (!context->instantiated) {
        return PSA_ERROR_BAD_STATE;
    }

    /* SP800-90A bounds one Generate request; loop for larger requests, as the
     * standard's "Generate_function" wrapper does. If the reseed interval
     * expires part-way through, we return what we have: the driver interface
     * lets the core notice the short read and call "add_entropy". */
    while (offset < output_size) {
        size_t chunk = output_size - offset;
        if (chunk > SP800_90A_MAX_REQUEST_BYTES) {
            chunk = SP800_90A_MAX_REQUEST_BYTES;
        }

        status = sp800_90a_generate(context, output + offset, chunk);
        if (status == PSA_ERROR_INSUFFICIENT_ENTROPY) {
            if (offset == 0) {
                return status;
            }
            break;
        }
        if (status != PSA_SUCCESS) {
            context->error_state = 1;
            mbedtls_platform_zeroize(output, output_size);
            return status;
        }

        offset += chunk;
    }

    *output_length = offset;

    return PSA_SUCCESS;
}

void sp800_90a_uninstantiate(sp800_90a_random_context_t *context)
{
    mbedtls_platform_zeroize(context, sizeof(*context));
}

#endif /* TF_PSA_CRYPTO_SP800_90A_DRBG */
