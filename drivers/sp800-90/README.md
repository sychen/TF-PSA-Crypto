# SP800-90A/B/C driver

This directory contains an example PSA driver for a random number generator
device that implements the three parts of the NIST SP800-90 series:

| Standard | What it specifies | What it is in PSA driver terms | File |
|---|---|---|---|
| SP800-90B | Entropy sources: noise source, health tests, conditioning | An **entropy driver**, with a `"get_entropy"` entry point | `src/sp800_90b_entropy.c` |
| SP800-90A | DRBG mechanisms (here Hash_DRBG with SHA-256) | A **random generation driver**, with `"init_random"`, `"add_entropy"` and `"get_random"` entry points | `src/sp800_90a_drbg.c` |
| SP800-90C | RBG constructions: how to build an RBG out of the two above | Also a random generation driver, but one whose `"initial_entropy_size"` is 0 because it seeds itself | `src/sp800_90c_rbg.c` |

The entry point prototypes follow
[the PSA driver interface](../../docs/proposed/psa-driver-interface.md);
`sp800_90_driver.json` describes the driver in the format that specification
uses.

> **The hardware is simulated.** `src/sp800_90_hw.c` models the register
> interface of a fictitious TRNG peripheral, and its "noise source" is a
> deterministic software generator. It contains no physical entropy. The
> driver logic around it is real, but the entropy is not: retarget
> `src/sp800_90_hw.c` at actual silicon before using any of this in a product.

## How the pieces fit together

```
            +---------------------------------------------------------+
            |                    SP800-90C RBG                        |
            |                                                         |
            |   sp800_90c_get_random()                                |
            |        |                                                |
            |        |  reseed policy, RBG3(XOR) mixing               |
            |        v                                                |
            |   +------------------------+   full-entropy seed        |
            |   |  SP800-90A Hash_DRBG   | <------------------+       |
            |   |  instantiate/reseed/   |                    |       |
            |   |  generate + KATs       |                    |       |
            |   +------------------------+                    |       |
            |                                                 |       |
            |   +---------------------------------------------+---+   |
            |   |            SP800-90B entropy source             |   |
            |   |  raw samples -> RCT + APT -> SHA-256 condition  |   |
            |   +-------------------------+-----------------------+   |
            +-----------------------------|---------------------------+
                                          |
                              +-----------v-----------+
                              |  simulated peripheral |
                              |   (sp800_90_hw.c)     |
                              +-----------------------+
```

## Build configurations

The driver has one master switch and three feature switches, all documented in
`include/psa/crypto_config.h`. Two configurations are meant for production use.

### 1. Entropy source only

The SP800-90B source feeds the library's own DRBG. Use this when the device is
a TRNG that is slow or does not produce uniform output.

```c
#undef  MBEDTLS_PSA_BUILTIN_GET_ENTROPY
#define MBEDTLS_PSA_DRIVER_GET_ENTROPY
#define TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED
#define TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE
```

The driver defines `mbedtls_platform_get_entropy()`, which the core's entropy
module polls when it seeds or reseeds CTR_DRBG or HMAC_DRBG.

### 2. Complete RBG

The SP800-90C RBG replaces the library's entropy and DRBG modules altogether.
Use this when the device is a full RBG that is fast enough to serve every
`psa_generate_random()` call.

```c
#undef  MBEDTLS_PSA_BUILTIN_GET_ENTROPY
#define MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG
#define TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED
#define TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE
#define TF_PSA_CRYPTO_SP800_90A_DRBG
#define TF_PSA_CRYPTO_SP800_90C_RBG
```

The driver defines `mbedtls_psa_external_get_random()`, which the core calls
directly for all random generation.

### 3. Entry points only (used by the test suite)

`TF_PSA_CRYPTO_SP800_90_OMIT_CORE_HOOKS` builds every entry point but neither
of the two hook functions. This is what `tests/suites/test_suite_sp800_90_driver`
is built with, because the Mbed TLS test framework supplies its own
`mbedtls_platform_get_entropy()` and `mbedtls_psa_external_get_random()` and
two definitions of either would not link.

## Why two hooks rather than driver dispatch

`docs/proposed/psa-driver-interface.md` specifies `"get_entropy"` and the
random generation entry points, but the core of TF-PSA-Crypto 1.x does not
dispatch to them yet: `psa_crypto_driver_wrappers.h` is generated only for the
key-management entry points. The two configuration options above are the
core's current, supported way to reach the same two places in the RNG. So this
driver is written as the specification describes, and each of its two
consumer-facing files ends with a short adaptation layer:

* `sp800_90b_entropy.c` maps `mbedtls_platform_get_entropy()` onto
  `sp800_90b_get_entropy()` — the prototypes already match, so it is one call;
* `sp800_90c_rbg.c` maps `mbedtls_psa_external_get_random()` onto
  `sp800_90c_get_random()`, plus the singleton described below.

When the core gains real dispatch for these entry points, those two blocks are
the only code that has to go.

One wrinkle: `mbedtls_psa_external_get_random()` receives a
`mbedtls_psa_external_random_context_t`, which is two words wide — far too
small for an RBG state. The core keeps exactly one random generator, so the
driver keeps the RBG state in a singleton and uses the core's context for the
one thing it can hold: a marker saying whether this incarnation of the PSA
subsystem has instantiated the RBG yet. `mbedtls_psa_crypto_free()` zeroizes
the context, which is what makes the marker work.

## What each part implements

### SP800-90B (`src/sp800_90b_entropy.c`)

* **Start-up tests** (section 4.3): 1024 consecutive samples are run through
  the continuous tests before any output is released, after the peripheral's
  own self test.
* **Repetition count test** (section 4.4.1), with
  `C = 1 + ceil(20 / H)` for α = 2⁻²⁰.
* **Adaptive proportion test** (section 4.4.2), with a window of 512 samples
  (the source is not binary) and `C = CRITBINOM(512, 2^-H, 1 - 2^-20) + 1`.
  Both cutoff tables are in the source, indexed by the assessed min-entropy
  per sample `H` = `TF_PSA_CRYPTO_SP800_90B_ENTROPY_PER_SAMPLE`.
* **Vetted conditioning** (section 3.1.5.1.1): SHA-256, fed with
  `ceil(320 / H)` raw samples per 32-byte block, i.e. at least
  `n_out + 64 = 320` bits of input entropy, which is the condition under which
  section 3.1.5.1.2 allows the output to be treated as full entropy.
* **Error state**: a health test failure latches the source until
  `sp800_90b_entropy_source_reset()` restarts it, as section 4.3 requires.

The simulated noise source produces exactly `H` bits of min-entropy per
sample, whatever `H` is configured to be, so that the health tests are
exercised against a source that matches its own assessment. Setting the
assessment higher than the source delivers is exactly what the APT is designed
to catch, and that is what would happen here too.

### SP800-90A (`src/sp800_90a_drbg.c`)

Hash_DRBG with SHA-256 (section 10.1.1): `Hash_df` (10.3.1), instantiate
(10.1.1.2), reseed (10.1.1.3) and generate (10.1.1.4), on a 440-bit working
state. `sp800_90a_init_random()` runs the instantiate/generate/reseed
known-answer tests that section 11.3 requires before the DRBG is used.

The expected values for those tests were produced by a separate
implementation of section 10.1.1 written from the text of the standard, so the
two implementations cross-check each other. A product would use the CAVP
vectors for the mechanism it was certified with; the purpose of the test is
the same either way.

### SP800-90C (`src/sp800_90c_rbg.c`)

`TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION` selects one of the constructions of
section 6:

* `TF_PSA_CRYPTO_SP800_90C_RBG2_NP` — DRBG with a live entropy source,
  reseeded when its reseed interval expires.
* `TF_PSA_CRYPTO_SP800_90C_RBG2_PR` (default) — reseeded before every request,
  giving prediction resistance.
* `TF_PSA_CRYPTO_SP800_90C_RBG3_XOR` — the DRBG output is XORed with an equal
  amount of full-entropy conditioned noise, so the output is full entropy as
  long as either component is sound. Requires a 256-bit security strength.

Because the entropy source is inside the RBG's own security boundary, the RBG
satisfies its own reseed requests rather than returning a short read to the
core, and its `"initial_entropy_size"` is 0.

## Testing

```
cmake -DTF_PSA_CRYPTO_USER_CONFIG_FILE=/path/to/config.h /path/to/TF-PSA-Crypto
make test_suite_sp800_90_driver
./tests/test_suite_sp800_90_driver
```

with a config header containing the "entry points only" configuration above.
`tests/scripts/components-sp800-90.sh` builds and runs that configuration, and
also builds the two production configurations.
