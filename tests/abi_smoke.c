/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * A C caller of libuov_is_pkc, compiled against include/uov_is_pkc.h.
 *
 * This exists so the published header is exercised rather than merely declared: it checks that the
 * compile-time macros agree with the runtime accessors, that a key pair generated through the C ABI
 * signs and verifies, and that a malformed call is refused instead of reading out of bounds.
 *
 * Build (Linux):
 *   cc -I include -o abi_smoke tests/abi_smoke.c -L target/release -luov_is_pkc \
 *      -Wl,-rpath,'$ORIGIN/../target/release'
 * Build (Windows, MSVC; link the cdylib import library, not the staticlib):
 *   cl /W4 /WX /I include tests\abi_smoke.c /Fe:abi_smoke.exe /link /LIBPATH:target\release uov_is_pkc.dll.lib
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "uov_is_pkc.h"

static int failures = 0;

static void check(int condition, const char *what) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", what);
        failures++;
    }
}

int main(void) {
    /* The macros and the accessors must agree, or a caller that hard-codes the macros is wrong. */
    check(uov_is_pkc_public_key_bytes() == UOV_IS_PKC_PUBLIC_KEY_BYTES, "public key size");
    check(uov_is_pkc_secret_key_bytes() == UOV_IS_PKC_SECRET_KEY_BYTES, "secret key size");
    check(uov_is_pkc_signature_bytes() == UOV_IS_PKC_SIGNATURE_BYTES, "signature size");
    check(uov_is_pkc_seed_bytes() == UOV_IS_PKC_SEED_BYTES, "seed size");
    check(uov_is_pkc_salt_bytes() == UOV_IS_PKC_SALT_BYTES, "salt size");

    unsigned char *pk = malloc(UOV_IS_PKC_PUBLIC_KEY_BYTES);
    unsigned char *sk = malloc(UOV_IS_PKC_SECRET_KEY_BYTES);
    unsigned char *sig = malloc(UOV_IS_PKC_SIGNATURE_BYTES);
    if (!pk || !sk || !sig) {
        fprintf(stderr, "FAIL: out of memory\n");
        return 1;
    }

    unsigned char seed[UOV_IS_PKC_SEED_BYTES];
    unsigned char salt[UOV_IS_PKC_SALT_BYTES];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (unsigned char)i;
    for (size_t i = 0; i < sizeof(salt); i++) salt[i] = (unsigned char)(0xf0 - i);

    check(uov_is_pkc_keypair(pk, UOV_IS_PKC_PUBLIC_KEY_BYTES, sk, UOV_IS_PKC_SECRET_KEY_BYTES,
                             seed, UOV_IS_PKC_SEED_BYTES) == UOV_IS_PKC_OK,
          "key pair generation");

    const unsigned char message[] = "uov-is-pkc c abi smoke test";
    const size_t message_len = sizeof(message) - 1;

    check(uov_is_pkc_sign(sig, UOV_IS_PKC_SIGNATURE_BYTES, message, message_len, sk,
                          UOV_IS_PKC_SECRET_KEY_BYTES, salt, UOV_IS_PKC_SALT_BYTES) == UOV_IS_PKC_OK,
          "signing");

    check(uov_is_pkc_verify(message, message_len, pk, UOV_IS_PKC_PUBLIC_KEY_BYTES, sig,
                            UOV_IS_PKC_SIGNATURE_BYTES) == UOV_IS_PKC_OK,
          "verification of a fresh signature");

    /* A different message must be rejected as an invalid signature, not as a fault. */
    check(uov_is_pkc_verify(message, message_len - 1, pk, UOV_IS_PKC_PUBLIC_KEY_BYTES, sig,
                            UOV_IS_PKC_SIGNATURE_BYTES) == UOV_IS_PKC_INVALID_SIGNATURE,
          "verification rejects a truncated message");

    /* A flipped signature bit must be rejected. */
    sig[0] ^= 0x01;
    check(uov_is_pkc_verify(message, message_len, pk, UOV_IS_PKC_PUBLIC_KEY_BYTES, sig,
                            UOV_IS_PKC_SIGNATURE_BYTES) == UOV_IS_PKC_INVALID_SIGNATURE,
          "verification rejects a tampered signature");
    sig[0] ^= 0x01;

    /* A short output buffer must be refused before anything is written. */
    check(uov_is_pkc_keypair(pk, UOV_IS_PKC_PUBLIC_KEY_BYTES - 1, sk, UOV_IS_PKC_SECRET_KEY_BYTES,
                             seed, UOV_IS_PKC_SEED_BYTES) == UOV_IS_PKC_INVALID_ARGUMENT,
          "a short public key buffer is refused");

    /* A null pointer must be refused. */
    check(uov_is_pkc_verify(message, message_len, NULL, UOV_IS_PKC_PUBLIC_KEY_BYTES, sig,
                            UOV_IS_PKC_SIGNATURE_BYTES) == UOV_IS_PKC_INVALID_ARGUMENT,
          "a null public key is refused");

    /* An empty message is legal. */
    check(uov_is_pkc_sign(sig, UOV_IS_PKC_SIGNATURE_BYTES, NULL, 0, sk, UOV_IS_PKC_SECRET_KEY_BYTES,
                          salt, UOV_IS_PKC_SALT_BYTES) == UOV_IS_PKC_OK,
          "signing an empty message");
    check(uov_is_pkc_verify(NULL, 0, pk, UOV_IS_PKC_PUBLIC_KEY_BYTES, sig,
                            UOV_IS_PKC_SIGNATURE_BYTES) == UOV_IS_PKC_OK,
          "verifying an empty message");

    /* The library cannot clear the caller's buffer, so the caller does. */
    memset(sk, 0, UOV_IS_PKC_SECRET_KEY_BYTES);
    free(pk);
    free(sk);
    free(sig);

    if (failures == 0) {
        printf("uov-is-pkc C ABI smoke test: all checks passed\n");
        return 0;
    }
    fprintf(stderr, "uov-is-pkc C ABI smoke test: %d check(s) failed\n", failures);
    return 1;
}
