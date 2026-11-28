/* worm_chain.c: pure WORM hash-chain and checkpoint MAC primitives. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ouroboros/audit/worm_chain.h>

#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void ouro_worm_hex32(const unsigned char in[32], char out[65])
{
   static const char *h = "0123456789abcdef";
   for (int i = 0; i < 32; i++)
   {
      out[2 * i] = h[in[i] >> 4];
      out[2 * i + 1] = h[in[i] & 0x0f];
   }
   out[64] = '\0';
}

static int sha256_one_shot(const unsigned char *data, size_t len, unsigned char out[32])
{
   unsigned int out_len = 0;
   if (EVP_Digest(data, len, out, &out_len, EVP_sha256(), NULL) != 1 || out_len != 32)
   {
      memset(out, 0, 32);
      return -1;
   }
   return 0;
}

static void sha256_update_lp(EVP_MD_CTX *ctx, const char *value)
{
   const char *v = value ? value : "";
   size_t len = strlen(v);
   char prefix[32];
   int plen = snprintf(prefix, sizeof prefix, "%zu:", len);
   if (plen > 0)
      EVP_DigestUpdate(ctx, prefix, (size_t)plen);
   if (len > 0)
      EVP_DigestUpdate(ctx, v, len);
}

void ouro_worm_row_hash_v1(const char *domain, long long seq, const char *actor_role,
                           const char *actor_principal, const char *action, const char *subject,
                           const char *verdict, const char *key_id, const char *detail,
                           const char *prev_hash, char out_hex[65])
{
   const char *dom = (domain && domain[0]) ? domain : OURO_WORM_DEFAULT_DOMAIN_V1;
   char seqbuf[32];
   snprintf(seqbuf, sizeof seqbuf, "%lld", seq);
   const char *fields[] = {seqbuf,  actor_role, actor_principal, action,
                           subject, verdict,    key_id,          detail};

   unsigned char dig[32];
   memset(dig, 0, sizeof dig);
   EVP_MD_CTX *ctx = EVP_MD_CTX_new();
   if (ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1)
   {
      const char *prev = prev_hash ? prev_hash : "";
      EVP_DigestUpdate(ctx, dom, strlen(dom));
      EVP_DigestUpdate(ctx, "\n", 1);
      EVP_DigestUpdate(ctx, prev, strlen(prev));
      EVP_DigestUpdate(ctx, "\n", 1);
      for (int i = 0; i < 8; i++)
         sha256_update_lp(ctx, fields[i]);
      unsigned int out_len = 0;
      EVP_DigestFinal_ex(ctx, dig, &out_len);
   }
   EVP_MD_CTX_free(ctx);
   ouro_worm_hex32(dig, out_hex);
}

void ouro_worm_row_hash_v2(const char *domain, long long seq, const char *ts,
                           const char *actor_role, const char *actor_principal,
                           const char *actor_issuer, const char *actor_subject,
                           const char *transport_cn, long long team_id,
                           const char *selected_default_from, const char *action,
                           const char *subject, const char *verdict, const char *key_id,
                           const char *detail, const char *prev_hash, char out_hex[65])
{
   const char *dom = (domain && domain[0]) ? domain : OURO_WORM_DEFAULT_DOMAIN_V2;
   char seqbuf[32], teambuf[32];
   snprintf(seqbuf, sizeof seqbuf, "%lld", seq);
   snprintf(teambuf, sizeof teambuf, "%lld", team_id);
   const char *fields[] = {
       "v2-full",    seqbuf,        ts,           actor_role, actor_principal,
       actor_issuer, actor_subject, transport_cn, teambuf,    selected_default_from,
       action,       subject,       verdict,      key_id,     detail};

   unsigned char dig[32];
   memset(dig, 0, sizeof dig);
   EVP_MD_CTX *ctx = EVP_MD_CTX_new();
   if (ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1)
   {
      const char *prev = prev_hash ? prev_hash : "";
      EVP_DigestUpdate(ctx, dom, strlen(dom));
      EVP_DigestUpdate(ctx, "\n", 1);
      EVP_DigestUpdate(ctx, prev, strlen(prev));
      EVP_DigestUpdate(ctx, "\n", 1);
      for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
         sha256_update_lp(ctx, fields[i]);
      unsigned int out_len = 0;
      EVP_DigestFinal_ex(ctx, dig, &out_len);
   }
   EVP_MD_CTX_free(ctx);
   ouro_worm_hex32(dig, out_hex);
}

int ouro_worm_hmac_sha256(const unsigned char *key, size_t keylen, const unsigned char *msg,
                          size_t mlen, unsigned char mac[32])
{
   if (!mac || (!key && keylen > 0) || (!msg && mlen > 0))
      return -1;
   unsigned char k[64];
   memset(k, 0, sizeof k);
   if (keylen > 64)
   {
      if (sha256_one_shot(key, keylen, k) != 0)
         return -1;
   }
   else if (keylen > 0)
   {
      memcpy(k, key, keylen);
   }
   unsigned char ipad[64], opad[64];
   for (int i = 0; i < 64; i++)
   {
      ipad[i] = k[i] ^ 0x36;
      opad[i] = k[i] ^ 0x5c;
   }
   unsigned char inner[32];
   EVP_MD_CTX *ctx = EVP_MD_CTX_new();
   if (!ctx)
      return -1;
   unsigned int out_len = 0;
   int ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
            EVP_DigestUpdate(ctx, ipad, 64) == 1 &&
            (mlen == 0 || EVP_DigestUpdate(ctx, msg, mlen) == 1) &&
            EVP_DigestFinal_ex(ctx, inner, &out_len) == 1 && out_len == 32 &&
            EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
            EVP_DigestUpdate(ctx, opad, 64) == 1 &&
            EVP_DigestUpdate(ctx, inner, 32) == 1 &&
            EVP_DigestFinal_ex(ctx, mac, &out_len) == 1 && out_len == 32;
   EVP_MD_CTX_free(ctx);
   if (!ok)
   {
      memset(mac, 0, 32);
      return -1;
   }
   return 0;
}

void ouro_worm_ckpt_mac(const char *domain, const unsigned char key[32], const char *head_hash,
                        long long head_seq, const char *key_id, char out_hex[65])
{
   const char *dom = (domain && domain[0]) ? domain : OURO_WORM_DEFAULT_DOMAIN_V1;
   char sb[32];
   snprintf(sb, sizeof sb, "%lld", head_seq);
   const char *hh = head_hash ? head_hash : "";
   const char *kid = key_id ? key_id : "";

   char msg[512];
   int mlen = snprintf(msg, sizeof msg, "%s|ckpt|%zu:%s%zu:%s%zu:%s", dom, strlen(hh), hh,
                       strlen(sb), sb, strlen(kid), kid);
   unsigned char mac[32];
   memset(mac, 0, sizeof mac);
   if (mlen > 0 && (size_t)mlen < sizeof msg)
      (void)ouro_worm_hmac_sha256(key, 32, (const unsigned char *)msg, (size_t)mlen, mac);
   ouro_worm_hex32(mac, out_hex);
}

int ouro_worm_chain_key_load_at(const char *key_path, unsigned char key[32], char key_id[17])
{
   if (!key_path || !key_path[0] || !key || !key_id)
      return -1;
   int fd = open(key_path, O_RDONLY | O_CLOEXEC);
   if (fd >= 0)
   {
      ssize_t n = read(fd, key, 32);
      close(fd);
      if (n != 32)
         return -1;
   }
   else
   {
      if (RAND_bytes(key, 32) != 1)
         return -1;
      int wf = open(key_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
      if (wf < 0)
      {
         int r2 = open(key_path, O_RDONLY | O_CLOEXEC);
         if (r2 < 0)
            return -1;
         ssize_t m = read(r2, key, 32);
         close(r2);
         if (m != 32)
            return -1;
      }
      else
      {
         if (write(wf, key, 32) != 32)
         {
            close(wf);
            return -1;
         }
         close(wf);
      }
   }
   unsigned char kh[32];
   if (sha256_one_shot(key, 32, kh) != 0)
      return -1;
   char full[65];
   ouro_worm_hex32(kh, full);
   memcpy(key_id, full, 16);
   key_id[16] = '\0';
   return 0;
}
