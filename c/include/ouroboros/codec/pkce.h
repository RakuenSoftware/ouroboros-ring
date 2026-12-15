/* pkce.h: portable RFC 7636 PKCE primitives (zero external dependencies). */
#ifndef OUROBOROS_CODEC_PKCE_H
#define OUROBOROS_CODEC_PKCE_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_PKCE_VERIFIER_MIN  43
#define OURO_PKCE_VERIFIER_MAX  128
#define OURO_PKCE_CHALLENGE_LEN 43

   typedef int (*ouro_pkce_rng_fn)(void *buf, size_t len);

   typedef struct
   {
      const char *authorize_url;
      const char *client_id;
      const char *redirect_uri;
      const char *scope;
      const char *state;
      const char *code_challenge;
      const char *nonce;
   } ouro_pkce_auth_request_t;

   /* RFC 4648 §5 base64url encoding without padding. Returns 0 or -1. */
   int ouro_pkce_base64url_encode(const unsigned char *in, size_t inlen, char *out, size_t outlen);

   /* Generate a PKCE code_verifier of |len| characters (43..128) using |rng|.
    * Returns 0 on success, -1 on error. */
   int ouro_pkce_generate_verifier(char *out, size_t len, ouro_pkce_rng_fn rng);

   /* Compute S256 code_challenge = base64url(SHA256(verifier)).
    * |out| must have room for OURO_PKCE_CHALLENGE_LEN + 1 bytes. Returns 0 or -1. */
   int ouro_pkce_s256_challenge(const char *verifier, char *out, size_t outlen);

   /* Build RFC 7636 + OIDC authorization URL with RFC 3986 percent-encoding.
    * Returns bytes written (excluding NUL) or -1 on error. */
   int ouro_pkce_build_auth_url(const ouro_pkce_auth_request_t *req, char *out, size_t outlen);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_PKCE_H */
