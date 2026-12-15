/* envelope.h: OpenSSL-backed envelope-encryption primitives (HKDF-SHA256,
 * scrypt, RFC 3394 AES-256-KW, AES-256-GCM). Fail-closed, cleanse-on-failure,
 * zero global/file/log state. */
#ifndef OUROBOROS_CONNECTION_ENVELOPE_H
#define OUROBOROS_CONNECTION_ENVELOPE_H 1

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_ENVELOPE_KEY_LEN         32
#define OURO_ENVELOPE_GCM_NONCE_LEN   12
#define OURO_ENVELOPE_GCM_TAG_LEN     16
#define OURO_ENVELOPE_WRAPPED_KEY_LEN 40

   /* Cryptographically strong random bytes via OpenSSL RAND_bytes. 0 or -1. */
   int ouro_envelope_random(uint8_t *out, size_t n);

   /* Derive a 32-byte key via HKDF-SHA256. 0 on success, -1 on failure (out cleansed). */
   int ouro_envelope_hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt,
                                 size_t salt_len, const uint8_t *info, size_t info_len,
                                 uint8_t out[OURO_ENVELOPE_KEY_LEN]);

   /* Derive a 32-byte key from password + salt via scrypt. 0 or -1 (out cleansed). */
   int ouro_envelope_scrypt(const uint8_t *password, size_t password_len, const uint8_t *salt,
                            size_t salt_len, uint64_t n, uint64_t r, uint64_t p, uint64_t maxmem,
                            uint8_t out[OURO_ENVELOPE_KEY_LEN]);

   /* RFC 3394 AES-256-KW key wrap/unwrap. 0 or -1 (output cleansed). */
   int ouro_envelope_dek_wrap(const uint8_t kek[OURO_ENVELOPE_KEY_LEN],
                              const uint8_t dek[OURO_ENVELOPE_KEY_LEN],
                              uint8_t wrapped[OURO_ENVELOPE_WRAPPED_KEY_LEN]);
   int ouro_envelope_dek_unwrap(const uint8_t kek[OURO_ENVELOPE_KEY_LEN],
                                const uint8_t wrapped[OURO_ENVELOPE_WRAPPED_KEY_LEN],
                                uint8_t dek[OURO_ENVELOPE_KEY_LEN]);

   /* AES-256-GCM encrypt (generates fresh 96-bit nonce) / decrypt+verify. 0 or -1. */
   int ouro_envelope_aead_encrypt(const uint8_t dek[OURO_ENVELOPE_KEY_LEN], const uint8_t *aad,
                                  size_t aad_len, const uint8_t *plaintext, size_t pt_len,
                                  uint8_t nonce[OURO_ENVELOPE_GCM_NONCE_LEN], uint8_t *ciphertext,
                                  uint8_t tag[OURO_ENVELOPE_GCM_TAG_LEN]);
   int ouro_envelope_aead_decrypt(const uint8_t dek[OURO_ENVELOPE_KEY_LEN], const uint8_t *aad,
                                  size_t aad_len, const uint8_t nonce[OURO_ENVELOPE_GCM_NONCE_LEN],
                                  const uint8_t *ciphertext, size_t ct_len,
                                  const uint8_t tag[OURO_ENVELOPE_GCM_TAG_LEN], uint8_t *plaintext);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_ENVELOPE_H */
