/* sha256.h: standalone portable FIPS 180-4 SHA-256 and HMAC-SHA256.
 *
 * Zero external library dependencies; safe to call at any point in a process
 * lifecycle including after OPENSSL_cleanup(). */
#ifndef OUROBOROS_CODEC_SHA256_H
#define OUROBOROS_CODEC_SHA256_H 1

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

   typedef struct
   {
      uint32_t state[8];
      uint64_t bitlen;
      unsigned char buf[64];
      size_t buflen;
   } ouro_sha256_ctx_t;

   void ouro_sha256_init(ouro_sha256_ctx_t *ctx);
   void ouro_sha256_update(ouro_sha256_ctx_t *ctx, const void *data, size_t len);
   void ouro_sha256_final(ouro_sha256_ctx_t *ctx, unsigned char out[32]);

   /* 32 raw bytes -> 64 lowercase hex chars + NUL. */
   void ouro_sha256_hex32(const unsigned char in[32], char out_hex[65]);

   /* One-shot raw 32-byte digest. NULL data with len==0 hashes the empty input.
    * Returns 0 on success, -1 if out is NULL (or data is NULL with len > 0). */
   int ouro_sha256_raw(const void *data, size_t len, unsigned char out[32]);

   /* One-shot 64-char lowercase hex digest + NUL. */
   int ouro_sha256_hex(const void *data, size_t len, char out_hex[65]);

   /* Standard RFC 2104 / RFC 4231 HMAC-SHA256. Returns 0 on success, -1 on error. */
   int ouro_hmac_sha256(const unsigned char *key, size_t keylen, const unsigned char *msg,
                        size_t mlen, unsigned char mac[32]);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_SHA256_H */
