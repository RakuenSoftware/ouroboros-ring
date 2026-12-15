#include "ouroboros/connection/jwt_rsa.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/param_build.h>
#include <string.h>

#define OURO_JSON_SAFE_INT_MAX INT64_C(9007199254740991)

EVP_PKEY *ouro_jwk_rsa_public_key_from_bin(const unsigned char *n_bytes, size_t n_len,
                                           const unsigned char *e_bytes, size_t e_len)
{
   if (!n_bytes || !e_bytes || n_len < 256 || n_len > 1024 || e_len == 0 || e_len > 8 ||
       n_bytes[0] == 0 || (e_len > 1 && e_bytes[0] == 0))
      return NULL;

   BIGNUM *n = BN_bin2bn(n_bytes, (int)n_len, NULL);
   BIGNUM *e = BN_bin2bn(e_bytes, (int)e_len, NULL);
   EVP_PKEY *result = NULL;
   OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
   EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
   if (!n || !e || BN_num_bits(n) < 2048 || BN_num_bits(n) > 8192 || !BN_is_odd(n) ||
       BN_num_bits(e) > 31 || BN_get_word(e) < 3 || !BN_is_odd(e))
      goto done;

   if (bld && ctx && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) &&
       OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e))
   {
      OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
      if (params && EVP_PKEY_fromdata_init(ctx) > 0)
         EVP_PKEY_fromdata(ctx, &result, EVP_PKEY_PUBLIC_KEY, params);
      OSSL_PARAM_free(params);
   }

done:
   EVP_PKEY_CTX_free(ctx);
   OSSL_PARAM_BLD_free(bld);
   BN_free(n);
   BN_free(e);
   return result;
}

int ouro_jwt_verify_rs256(EVP_PKEY *key, const char *signing_input, size_t signing_input_len,
                          const unsigned char *sig, size_t sig_len)
{
   if (!key || !signing_input || signing_input_len == 0 || !sig || sig_len == 0)
      return 0;
   EVP_MD_CTX *md = EVP_MD_CTX_new();
   int ok = md && EVP_DigestVerifyInit(md, NULL, EVP_sha256(), NULL, key) == 1 &&
            EVP_DigestVerify(md, sig, sig_len, (const unsigned char *)signing_input,
                             signing_input_len) == 1;
   EVP_MD_CTX_free(md);
   return ok ? 1 : 0;
}

int ouro_jwt_split_compact(const char *token, size_t token_len, const char **hdr, size_t *hdr_len,
                           const char **pay, size_t *pay_len, const char **sig, size_t *sig_len)
{
   if (!token || token_len == 0 || !hdr || !hdr_len || !pay || !pay_len || !sig || !sig_len)
      return 0;
   const char *dot1 = NULL, *dot2 = NULL;
   for (size_t i = 0; i < token_len; i++)
   {
      unsigned char c = (unsigned char)token[i];
      if (c <= 0x20 || c >= 0x7f)
         return 0;
      if (c == '.')
      {
         if (!dot1)
            dot1 = token + i;
         else if (!dot2)
            dot2 = token + i;
         else
            return 0; /* > 2 dots */
      }
   }
   if (!dot1 || !dot2)
      return 0;
   size_t hl = (size_t)(dot1 - token);
   size_t pl = (size_t)(dot2 - (dot1 + 1));
   size_t sl = (size_t)((token + token_len) - (dot2 + 1));
   if (hl == 0 || pl == 0 || sl == 0)
      return 0;
   *hdr = token;
   *hdr_len = hl;
   *pay = dot1 + 1;
   *pay_len = pl;
   *sig = dot2 + 1;
   *sig_len = sl;
   return 1;
}

static size_t skip_space(const unsigned char *raw, size_t n, size_t i)
{
   while (i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n'))
      ++i;
   return i;
}

int ouro_json_raw_uint(const unsigned char *raw, size_t n, const char *name, int64_t *out)
{
   if (!raw || !n || !name || !out)
      return 0;
   size_t want = strlen(name);
   int depth = 0;
   unsigned matches = 0;
   int64_t result = 0;
   for (size_t i = 0; i < n; ++i)
   {
      if (raw[i] != '"')
      {
         if (raw[i] == '{' || raw[i] == '[')
            ++depth;
         else if (raw[i] == '}' || raw[i] == ']')
            --depth;
         continue;
      }
      size_t begin = ++i;
      int escaped = 0;
      while (i < n && (escaped || raw[i] != '"'))
      {
         if (escaped)
            escaped = 0;
         else if (raw[i] == '\\')
            escaped = 1;
         ++i;
      }
      if (i >= n)
         return 0;
      size_t after = skip_space(raw, n, i + 1);
      if (depth != 1 || after >= n || raw[after] != ':' || i - begin != want ||
          memcmp(raw + begin, name, want) != 0)
         continue;
      size_t p = skip_space(raw, n, after + 1);
      if (p >= n || raw[p] < '0' || raw[p] > '9' ||
          (raw[p] == '0' && p + 1 < n && raw[p + 1] >= '0' && raw[p + 1] <= '9'))
         return 0;
      int64_t v = 0;
      do
      {
         int digit = raw[p++] - '0';
         if (v > (OURO_JSON_SAFE_INT_MAX - digit) / 10)
            return 0;
         v = v * 10 + digit;
      } while (p < n && raw[p] >= '0' && raw[p] <= '9');
      p = skip_space(raw, n, p);
      if (p >= n || (raw[p] != ',' && raw[p] != '}'))
         return 0;
      ++matches;
      result = v;
   }
   if (matches != 1)
      return 0;
   *out = result;
   return 1;
}

int ouro_json_has_nul_escape(const unsigned char *raw, size_t n)
{
   if (!raw)
      return 0;
   int quoted = 0;
   for (size_t i = 0; i < n; ++i)
   {
      if (!quoted)
      {
         quoted = raw[i] == '"';
         continue;
      }
      if (raw[i] == '"')
      {
         quoted = 0;
         continue;
      }
      if (raw[i] != '\\' || i + 1 >= n)
         continue;
      if (raw[i + 1] == 'u' && i + 5 < n && raw[i + 2] == '0' && raw[i + 3] == '0' &&
          raw[i + 4] == '0' && raw[i + 5] == '0')
         return 1;
      ++i;
   }
   return 0;
}
