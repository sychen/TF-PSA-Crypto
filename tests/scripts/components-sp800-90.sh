# components-sp800-90.sh
#
# Copyright The Mbed TLS Contributors
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

# This file contains test components that are executed by all.sh

################################################################
#### SP800-90A/B/C driver testing
################################################################

component_tf_psa_crypto_test_sp800_90_driver () {
    # The Mbed TLS test framework provides its own mbedtls_platform_get_entropy()
    # and mbedtls_psa_external_get_random(), so a test build lets the driver
    # supply its entry points but not the hooks into the core. The test suite
    # calls the entry points directly.
    msg "build: SP800-90 driver entry points + test suite"
    scripts/config.py set TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED
    scripts/config.py set TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE
    scripts/config.py set TF_PSA_CRYPTO_SP800_90A_DRBG
    scripts/config.py set TF_PSA_CRYPTO_SP800_90C_RBG
    scripts/config.py set TF_PSA_CRYPTO_SP800_90_OMIT_CORE_HOOKS

    cd $OUT_OF_SOURCE_DIR
    cmake -DCMAKE_C_COMPILER=gcc -DCMAKE_BUILD_TYPE:String=Check "$TF_PSA_CRYPTO_ROOT_DIR"
    make

    msg "test: SP800-90 driver entry points"
    make test
}

component_tf_psa_crypto_test_sp800_90_driver_rbg2_np () {
    msg "build: SP800-90 driver, RBG2(NP) construction, 8-bit noise assessment"
    scripts/config.py set TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED
    scripts/config.py set TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE
    scripts/config.py set TF_PSA_CRYPTO_SP800_90A_DRBG
    scripts/config.py set TF_PSA_CRYPTO_SP800_90C_RBG
    scripts/config.py set TF_PSA_CRYPTO_SP800_90_OMIT_CORE_HOOKS
    scripts/config.py set TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION TF_PSA_CRYPTO_SP800_90C_RBG2_NP
    scripts/config.py set TF_PSA_CRYPTO_SP800_90B_ENTROPY_PER_SAMPLE 8

    cd $OUT_OF_SOURCE_DIR
    cmake -DCMAKE_C_COMPILER=gcc -DCMAKE_BUILD_TYPE:String=Check "$TF_PSA_CRYPTO_ROOT_DIR"
    make

    msg "test: SP800-90 driver, RBG2(NP) construction"
    make test
}

component_tf_psa_crypto_build_sp800_90b_entropy_source () {
    # Production configuration 1: the SP800-90B entropy source feeds the
    # library's own DRBG through mbedtls_platform_get_entropy().
    msg "build: SP800-90B entropy source as the platform entropy source"
    scripts/config.py unset MBEDTLS_PSA_BUILTIN_GET_ENTROPY
    scripts/config.py set MBEDTLS_PSA_DRIVER_GET_ENTROPY
    scripts/config.py unset MBEDTLS_ENTROPY_NV_SEED
    scripts/config.py set TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED
    scripts/config.py set TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE

    cd $OUT_OF_SOURCE_DIR
    cmake -DCMAKE_C_COMPILER=gcc -DCMAKE_BUILD_TYPE:String=Check \
        -DENABLE_TESTING=Off "$TF_PSA_CRYPTO_ROOT_DIR"
    make

    # The driver, not the platform, must be the entropy source.
    grep sp800_90b_get_entropy drivers/sp800-90/CMakeFiles/sp800-90.dir/src/sp800_90b_entropy.c.o
    not grep getrandom platform/CMakeFiles/platform.dir/platform_util.c.o
}

component_tf_psa_crypto_build_sp800_90c_rbg () {
    # Production configuration 2: the SP800-90C RBG replaces the library's
    # entropy and DRBG modules through mbedtls_psa_external_get_random().
    msg "build: SP800-90C RBG as the PSA random generator"
    scripts/config.py unset MBEDTLS_PSA_BUILTIN_GET_ENTROPY
    scripts/config.py set MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG
    scripts/config.py set TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED
    scripts/config.py set TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE
    scripts/config.py set TF_PSA_CRYPTO_SP800_90A_DRBG
    scripts/config.py set TF_PSA_CRYPTO_SP800_90C_RBG

    cd $OUT_OF_SOURCE_DIR
    cmake -DCMAKE_C_COMPILER=gcc -DCMAKE_BUILD_TYPE:String=Check \
        -DENABLE_TESTING=Off "$TF_PSA_CRYPTO_ROOT_DIR"
    make

    grep mbedtls_psa_external_get_random drivers/sp800-90/CMakeFiles/sp800-90.dir/src/sp800_90c_rbg.c.o
}

component_tf_psa_crypto_build_sp800_90c_rbg3_xor () {
    msg "build: SP800-90C RBG3(XOR) construction"
    scripts/config.py unset MBEDTLS_PSA_BUILTIN_GET_ENTROPY
    scripts/config.py set MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG
    scripts/config.py set TF_PSA_CRYPTO_SP800_90_DRIVER_ENABLED
    scripts/config.py set TF_PSA_CRYPTO_SP800_90B_ENTROPY_SOURCE
    scripts/config.py set TF_PSA_CRYPTO_SP800_90A_DRBG
    scripts/config.py set TF_PSA_CRYPTO_SP800_90C_RBG
    scripts/config.py set TF_PSA_CRYPTO_SP800_90C_CONSTRUCTION TF_PSA_CRYPTO_SP800_90C_RBG3_XOR

    cd $OUT_OF_SOURCE_DIR
    cmake -DCMAKE_C_COMPILER=gcc -DCMAKE_BUILD_TYPE:String=Check \
        -DENABLE_TESTING=Off "$TF_PSA_CRYPTO_ROOT_DIR"
    make
}
