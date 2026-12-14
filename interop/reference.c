/* Test-only adapter to the NIST round 3 Is_pkc sources. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "utils_randombytes.h"

_Static_assert(CRYPTO_PUBLICKEYBYTES == 66576 && CRYPTO_SECRETKEYBYTES == 348704,
               "expected compressed public and expanded secret keys");
_Static_assert(CRYPTO_BYTES == 96 && LEN_SKSEED == 32 && _SALT_BYTE == 16,
               "expected UOV-Is-pkc");

/* Each operation draws exactly once. Refuse a change to that contract. */
static _Thread_local const unsigned char *sample;
static _Thread_local size_t expected;

void randombytes(unsigned char *out, unsigned long long length) {
    if (!sample || length != expected)
        abort();
    memcpy(out, sample, expected);
    sample = NULL;
}

int reference_keypair(unsigned char *pk, unsigned char *sk, const unsigned char *seed) {
    sample = seed;
    expected = LEN_SKSEED;
    int status = crypto_sign_keypair(pk, sk);
    return sample ? -1 : status;
}

int reference_sign(unsigned char *sig, const unsigned char *msg, size_t length,
                   const unsigned char *sk, const unsigned char *salt) {
    sample = salt;
    expected = _SALT_BYTE;
    unsigned long long written = 0;
    int status = crypto_sign_signature(sig, &written, msg, length, sk);
    return sample || written != CRYPTO_BYTES ? -1 : status;
}

int reference_verify(const unsigned char *msg, size_t length, const unsigned char *pk,
                     const unsigned char *sig, size_t siglen) {
    return crypto_sign_verify(sig, siglen, msg, length, pk);
}
