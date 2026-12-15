/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * uov_is_pkc.h - the C ABI of the UOV-Is-pkc (OV(16,160,64)-pkc) signature scheme.
 *
 * This header is the normative description of the interface exported by libuov_is_pkc. Every
 * function is thread-safe and re-entrant; the library holds no global state.
 *
 * Wire sizes
 * ----------
 *   compressed public key   66576 bytes
 *   secret key             348704 bytes
 *   signature                  96 bytes
 *   key-pair seed              32 bytes
 *   signature salt             16 bytes
 *
 * The public key is *compressed*: it carries a 16-byte seed from which the vinegar parts of the
 * public map are regenerated, which is what keeps it 66576 bytes rather than 412160. Verifying
 * therefore begins by expanding the key, which the library does internally.
 *
 * Return codes
 * ------------
 *   0   UOV_IS_PKC_OK                  success; for verification, the signature is valid
 *  -1   UOV_IS_PKC_INVALID_SIGNATURE   the signature is not valid for the message and key
 *  -2   UOV_IS_PKC_INVALID_ARGUMENT    a pointer was null or a buffer was not the exact wire length
 *  -3   UOV_IS_PKC_SIGNING_FAILED      every vinegar sample gave a singular oil system
 *  -4   UOV_IS_PKC_INTERNAL_ERROR      an internal fault was caught; the call did not complete
 *
 * A negative return is never a "soft" result: a caller that treats anything other than
 * UOV_IS_PKC_OK as a failure is always correct.
 *
 * Buffer discipline
 * -----------------
 * Supply exact sizes for all fixed-width values. A null message is allowed
 * only for length zero. Outputs must not overlap each other or any input.
 * Invalid lengths, address wrap and overlapping outputs return -2. Failed
 * calls leave outputs unchanged. Each caller must provide real storage for
 * the declared lengths, keep inputs initialized and stable, and grant
 * exclusive write access to outputs. Length checks cannot verify allocation
 * sizes or prevent a caller from supplying an invalid pointer.
 *
 * Use authenticated secret keys from keypair generation. The signer does
 * not rederive the complete key. Callers must wipe seeds and secret buffers.
 */

#ifndef UOV_IS_PKC_H
#define UOV_IS_PKC_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes. */
#define UOV_IS_PKC_OK 0
#define UOV_IS_PKC_INVALID_SIGNATURE (-1)
#define UOV_IS_PKC_INVALID_ARGUMENT (-2)
#define UOV_IS_PKC_SIGNING_FAILED (-3)
#define UOV_IS_PKC_INTERNAL_ERROR (-4)

/* Wire sizes, as compile-time constants for callers that cannot call the accessors below. */
#define UOV_IS_PKC_PUBLIC_KEY_BYTES 66576
#define UOV_IS_PKC_SECRET_KEY_BYTES 348704
#define UOV_IS_PKC_SIGNATURE_BYTES 96
#define UOV_IS_PKC_SEED_BYTES 32
#define UOV_IS_PKC_SALT_BYTES 16

/*
 * The wire sizes, queried from the library so a caller never has to hard-code them.
 * These are the authoritative values; the macros above mirror them and are asserted equal in the
 * library's own test suite.
 */
size_t uov_is_pkc_public_key_bytes(void);
size_t uov_is_pkc_secret_key_bytes(void);
size_t uov_is_pkc_signature_bytes(void);
size_t uov_is_pkc_seed_bytes(void);
size_t uov_is_pkc_salt_bytes(void);

/*
 * Generates a key pair from a 32-byte seed.
 *
 * Key generation is a pure function of the seed: the same seed always produces the same key pair,
 * and the seed is the only input. In production the seed must come from a cryptographically secure
 * random source; deriving it from a password or a short phrase destroys the scheme's security.
 *
 * public_key      output, exactly uov_is_pkc_public_key_bytes() bytes
 * public_key_len  must equal uov_is_pkc_public_key_bytes()
 * secret_key      output, exactly uov_is_pkc_secret_key_bytes() bytes
 * secret_key_len  must equal uov_is_pkc_secret_key_bytes()
 * seed            input, exactly uov_is_pkc_seed_bytes() bytes
 * seed_len        must equal uov_is_pkc_seed_bytes()
 *
 * Returns UOV_IS_PKC_OK, UOV_IS_PKC_INVALID_ARGUMENT or UOV_IS_PKC_INTERNAL_ERROR.
 */
int uov_is_pkc_keypair(unsigned char *public_key, size_t public_key_len,
                       unsigned char *secret_key, size_t secret_key_len,
                       const unsigned char *seed, size_t seed_len);

/*
 * Signs a message.
 *
 * Signing is a pure function of the secret key, the message and the 16-byte salt: the library reads
 * no random source of its own, so a caller that supplies the same three inputs always gets the same
 * signature. The salt is not secret (it is carried in the signature) and must be freshly drawn from
 * a cryptographically secure random source for every signature, as required by the scheme's usage
 * contract. Freshness is not enforced by the library; repeating the same key, message and salt
 * reproduces the same signature deterministically.
 *
 * signature       output, exactly uov_is_pkc_signature_bytes() bytes
 * signature_len   must equal uov_is_pkc_signature_bytes()
 * message         input, message_len bytes; may be NULL when message_len is 0
 * message_len     the length of the message in bytes
 * secret_key      input, exactly uov_is_pkc_secret_key_bytes() bytes
 * secret_key_len  must equal uov_is_pkc_secret_key_bytes()
 * salt            input, exactly uov_is_pkc_salt_bytes() bytes
 * salt_len        must equal uov_is_pkc_salt_bytes()
 *
 * Returns UOV_IS_PKC_OK, UOV_IS_PKC_INVALID_ARGUMENT, UOV_IS_PKC_SIGNING_FAILED or
 * UOV_IS_PKC_INTERNAL_ERROR.
 */
int uov_is_pkc_sign(unsigned char *signature, size_t signature_len,
                    const unsigned char *message, size_t message_len,
                    const unsigned char *secret_key, size_t secret_key_len,
                    const unsigned char *salt, size_t salt_len);

/*
 * Verifies a signature.
 *
 * This is the only entry point a verifier needs: the compressed public key is expanded internally.
 * The comparison is constant-time, so a caller cannot learn anything about the expected value from
 * how long the call takes.
 *
 * message         input, message_len bytes; may be NULL when message_len is 0
 * message_len     the length of the message in bytes
 * public_key      input, exactly uov_is_pkc_public_key_bytes() bytes
 * public_key_len  must equal uov_is_pkc_public_key_bytes()
 * signature       input, exactly uov_is_pkc_signature_bytes() bytes
 * signature_len   must equal uov_is_pkc_signature_bytes()
 *
 * Returns UOV_IS_PKC_OK when the signature is valid, UOV_IS_PKC_INVALID_SIGNATURE when it is not,
 * UOV_IS_PKC_INVALID_ARGUMENT when an argument is malformed, or UOV_IS_PKC_INTERNAL_ERROR.
 */
int uov_is_pkc_verify(const unsigned char *message, size_t message_len,
                      const unsigned char *public_key, size_t public_key_len,
                      const unsigned char *signature, size_t signature_len);

#ifdef __cplusplus
}
#endif

#endif /* UOV_IS_PKC_H */
