/* jwt_rsa.h: zero-cJSON RSA JWK construction, RS256 JWT verification,
 * compact JWS splitting, and canonical raw JSON uint extraction (OpenSSL 3+). */
#ifndef OUROBOROS_CONNECTION_JWT_RSA_H
#define OUROBOROS_CONNECTION_JWT_RSA_H 1

#include <openssl/evp.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

   /* Construct an OpenSSL RSA EVP_PKEY from big-endian modulus `n` (256..1024 B,
    * >= 2048 bits, odd, no leading zero) and exponent `e` (1..8 B, odd >= 3,
    * <= 31 bits, no leading zero). Caller frees with EVP_PKEY_free. */
   EVP_PKEY *ouro_jwk_rsa_public_key_from_bin(const unsigned char *n_bytes, size_t n_len,
                                              const unsigned char *e_bytes, size_t e_len);

   /* Verify an RS256 (RSASSA-PKCS1-v1_5 + SHA-256) signature over signing_input.
    * Returns 1 if valid, 0 otherwise. */
   int ouro_jwt_verify_rs256(EVP_PKEY *key, const char *signing_input, size_t signing_input_len,
                             const unsigned char *sig, size_t sig_len);

   /* Split a compact JWS "header.payload.signature" strictly (exact 2 dots,
    * all 3 segments non-empty, no whitespace/control bytes). Returns 1 if valid, 0 else. */
   int ouro_jwt_split_compact(const char *token, size_t token_len, const char **hdr,
                              size_t *hdr_len, const char **pay, size_t *pay_len, const char **sig,
                              size_t *sig_len);

   /* Locate a named top-level JSON member in raw object bytes and require its
    * exact spelling to be a canonical unsigned decimal integer <= 2^53 - 1.
    * String-escape aware; requires exactly one matching member. Returns 1 or 0. */
   int ouro_json_raw_uint(const unsigned char *raw, size_t n, const char *name, int64_t *out);

   /* Return 1 if raw JSON bytes contain an escaped NUL (\u0000) inside a string. */
   int ouro_json_has_nul_escape(const unsigned char *raw, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_JWT_RSA_H */
