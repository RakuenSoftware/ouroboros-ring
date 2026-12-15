/* pkce.c: portable RFC 7636 PKCE primitives using ouroboros-codec base64 + sha256. */
#include <ouroboros/codec/pkce.h>
#include <ouroboros/codec/base64.h>
#include <ouroboros/codec/sha256.h>

#include <ctype.h>
#include <string.h>

static const char PKCE_UNRESERVED[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

int ouro_pkce_base64url_encode(const unsigned char *in, size_t inlen, char *out, size_t outlen)
{
   size_t written = 0;
   size_t need = ouro_codec_base64_capacity(inlen, OURO_BASE64_URL);
   if (!out || !outlen || (!in && inlen) || !need || outlen < need)
      return -1;
   return ouro_codec_base64_encode(in, inlen, out, outlen, OURO_BASE64_URL, &written) ? 0 : -1;
}

int ouro_pkce_generate_verifier(char *out, size_t len, ouro_pkce_rng_fn rng)
{
   if (!out || !rng)
      return -1;
   if (len < OURO_PKCE_VERIFIER_MIN || len > OURO_PKCE_VERIFIER_MAX)
      return -1;

   const size_t alphabet_len = sizeof(PKCE_UNRESERVED) - 1; /* 66 */
   size_t produced = 0;
   while (produced < len)
   {
      unsigned char buf[256];
      size_t want = len - produced;
      if (want > sizeof(buf) / 2)
         want = sizeof(buf) / 2;
      size_t draw = want * 2;
      if (rng(buf, draw) != 0)
         return -1;
      for (size_t k = 0; k < draw && produced < len; k++)
      {
         if (buf[k] < 198)
            out[produced++] = PKCE_UNRESERVED[buf[k] % alphabet_len];
      }
   }
   out[len] = '\0';
   return 0;
}

int ouro_pkce_s256_challenge(const char *verifier, char *out, size_t outlen)
{
   if (!verifier || !out)
      return -1;
   size_t vlen = strlen(verifier);
   if (vlen < OURO_PKCE_VERIFIER_MIN || vlen > OURO_PKCE_VERIFIER_MAX)
      return -1;
   if (outlen < OURO_PKCE_CHALLENGE_LEN + 1)
      return -1;

   unsigned char digest[32];
   if (ouro_sha256_raw(verifier, vlen, digest) != 0)
      return -1;
   return ouro_pkce_base64url_encode(digest, sizeof(digest), out, outlen);
}

static int append_encoded(char *out, size_t outlen, size_t *pos, const char *s)
{
   for (; *s; s++)
   {
      unsigned char c = (unsigned char)*s;
      int unreserved = (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~');
      size_t need = unreserved ? 1 : 3;
      if (*pos + need + 1 > outlen)
         return -1;
      if (unreserved)
      {
         out[(*pos)++] = (char)c;
      }
      else
      {
         out[(*pos)++] = '%';
         out[(*pos)++] = "0123456789ABCDEF"[(c >> 4) & 0xF];
         out[(*pos)++] = "0123456789ABCDEF"[c & 0xF];
      }
   }
   return 0;
}

static int append_literal(char *out, size_t outlen, size_t *pos, const char *s)
{
   size_t n = strlen(s);
   if (*pos + n + 1 > outlen)
      return -1;
   memcpy(out + *pos, s, n);
   *pos += n;
   return 0;
}

int ouro_pkce_build_auth_url(const ouro_pkce_auth_request_t *req, char *out, size_t outlen)
{
   if (!req || !out || outlen == 0)
      return -1;
   if (!req->authorize_url || !*req->authorize_url)
      return -1;
   if (!req->client_id || !*req->client_id)
      return -1;
   if (!req->redirect_uri || !*req->redirect_uri)
      return -1;
   if (!req->code_challenge || !*req->code_challenge)
      return -1;

   size_t pos = 0;
   if (append_literal(out, outlen, &pos, req->authorize_url) != 0)
      return -1;

   const char *sep = strchr(req->authorize_url, '?') ? "&" : "?";
   if (append_literal(out, outlen, &pos, sep) != 0)
      return -1;
   if (append_literal(out, outlen, &pos, "response_type=code&client_id=") != 0)
      return -1;
   if (append_encoded(out, outlen, &pos, req->client_id) != 0)
      return -1;
   if (append_literal(out, outlen, &pos, "&redirect_uri=") != 0)
      return -1;
   if (append_encoded(out, outlen, &pos, req->redirect_uri) != 0)
      return -1;
   if (append_literal(out, outlen, &pos, "&code_challenge=") != 0)
      return -1;
   if (append_encoded(out, outlen, &pos, req->code_challenge) != 0)
      return -1;
   if (append_literal(out, outlen, &pos, "&code_challenge_method=S256") != 0)
      return -1;

   if (req->scope && *req->scope)
   {
      if (append_literal(out, outlen, &pos, "&scope=") != 0)
         return -1;
      if (append_encoded(out, outlen, &pos, req->scope) != 0)
         return -1;
   }
   if (req->state && *req->state)
   {
      if (append_literal(out, outlen, &pos, "&state=") != 0)
         return -1;
      if (append_encoded(out, outlen, &pos, req->state) != 0)
         return -1;
   }
   if (req->nonce && *req->nonce)
   {
      if (append_literal(out, outlen, &pos, "&nonce=") != 0)
         return -1;
      if (append_encoded(out, outlen, &pos, req->nonce) != 0)
         return -1;
   }

   out[pos] = '\0';
   return (int)pos;
}
