/* worm_chain.c: pure WORM hash-chain and checkpoint MAC primitives.
 *
 * Uses a self-contained FIPS 180-4 SHA-256 implementation and Linux getrandom()
 * so WORM row hashing and checkpoint MACs remain functional even after
 * OPENSSL_cleanup() during process teardown, with zero OpenSSL dependency. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ouroboros/audit/worm_chain.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

/* --- Self-contained FIPS 180-4 SHA-256 ------------------------------------ */

typedef struct
{
   uint32_t state[8];
   uint64_t bitlen;
   unsigned char buf[64];
   size_t buflen;
} worm_sha256_ctx_t;

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u,
    0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu,
    0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu,
    0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u,
    0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u,
    0xc67178f2u};

static inline uint32_t rotr32(uint32_t x, unsigned n)
{
   return (x >> n) | (x << (32u - n));
}

static void sha256_transform(worm_sha256_ctx_t *ctx, const unsigned char block[64])
{
   uint32_t w[64];
   for (int i = 0; i < 16; i++)
      w[i] = ((uint32_t)block[4 * i] << 24) | ((uint32_t)block[4 * i + 1] << 16) |
             ((uint32_t)block[4 * i + 2] << 8) | (uint32_t)block[4 * i + 3];
   for (int i = 16; i < 64; i++)
   {
      uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
   }
   uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
   uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
   for (int i = 0; i < 64; i++)
   {
      uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
      uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
   }
   ctx->state[0] += a;
   ctx->state[1] += b;
   ctx->state[2] += c;
   ctx->state[3] += d;
   ctx->state[4] += e;
   ctx->state[5] += f;
   ctx->state[6] += g;
   ctx->state[7] += h;
}

static void sha256_init(worm_sha256_ctx_t *ctx)
{
   ctx->state[0] = 0x6a09e667u;
   ctx->state[1] = 0xbb67ae85u;
   ctx->state[2] = 0x3c6ef372u;
   ctx->state[3] = 0xa54ff53au;
   ctx->state[4] = 0x510e527fu;
   ctx->state[5] = 0x9b05688cu;
   ctx->state[6] = 0x1f83d9abu;
   ctx->state[7] = 0x5be0cd19u;
   ctx->bitlen = 0;
   ctx->buflen = 0;
}

static void sha256_update(worm_sha256_ctx_t *ctx, const void *data, size_t len)
{
   const unsigned char *p = data;
   while (len > 0)
   {
      size_t take = 64 - ctx->buflen;
      if (take > len)
         take = len;
      memcpy(ctx->buf + ctx->buflen, p, take);
      ctx->buflen += take;
      p += take;
      len -= take;
      if (ctx->buflen == 64)
      {
         sha256_transform(ctx, ctx->buf);
         ctx->bitlen += 512;
         ctx->buflen = 0;
      }
   }
}

static void sha256_final(worm_sha256_ctx_t *ctx, unsigned char out[32])
{
   uint64_t total_bits = ctx->bitlen + (uint64_t)ctx->buflen * 8u;
   ctx->buf[ctx->buflen++] = 0x80u;
   if (ctx->buflen > 56)
   {
      memset(ctx->buf + ctx->buflen, 0, 64 - ctx->buflen);
      sha256_transform(ctx, ctx->buf);
      ctx->buflen = 0;
   }
   memset(ctx->buf + ctx->buflen, 0, 56 - ctx->buflen);
   for (int i = 0; i < 8; i++)
      ctx->buf[56 + i] = (unsigned char)(total_bits >> (56 - 8 * i));
   sha256_transform(ctx, ctx->buf);
   for (int i = 0; i < 8; i++)
   {
      out[4 * i] = (unsigned char)(ctx->state[i] >> 24);
      out[4 * i + 1] = (unsigned char)(ctx->state[i] >> 16);
      out[4 * i + 2] = (unsigned char)(ctx->state[i] >> 8);
      out[4 * i + 3] = (unsigned char)(ctx->state[i]);
   }
}

static void sha256_one_shot(const unsigned char *data, size_t len, unsigned char out[32])
{
   worm_sha256_ctx_t ctx;
   sha256_init(&ctx);
   if (len > 0)
      sha256_update(&ctx, data, len);
   sha256_final(&ctx, out);
}

static void sha256_update_lp(worm_sha256_ctx_t *ctx, const char *value)
{
   const char *v = value ? value : "";
   size_t len = strlen(v);
   char prefix[32];
   int plen = snprintf(prefix, sizeof prefix, "%zu:", len);
   if (plen > 0)
      sha256_update(ctx, prefix, (size_t)plen);
   if (len > 0)
      sha256_update(ctx, v, len);
}

static int random_bytes_exact(unsigned char *out, size_t len)
{
   size_t off = 0;
   while (off < len)
   {
      ssize_t n = getrandom(out + off, len - off, 0);
      if (n < 0)
      {
         if (errno == EINTR)
            continue;
         return -1;
      }
      if (n == 0)
         return -1;
      off += (size_t)n;
   }
   return 0;
}

/* --- Public WORM chain API ------------------------------------------------ */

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

   worm_sha256_ctx_t ctx;
   sha256_init(&ctx);
   const char *prev = prev_hash ? prev_hash : "";
   sha256_update(&ctx, dom, strlen(dom));
   sha256_update(&ctx, "\n", 1);
   sha256_update(&ctx, prev, strlen(prev));
   sha256_update(&ctx, "\n", 1);
   for (int i = 0; i < 8; i++)
      sha256_update_lp(&ctx, fields[i]);
   unsigned char dig[32];
   sha256_final(&ctx, dig);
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

   worm_sha256_ctx_t ctx;
   sha256_init(&ctx);
   const char *prev = prev_hash ? prev_hash : "";
   sha256_update(&ctx, dom, strlen(dom));
   sha256_update(&ctx, "\n", 1);
   sha256_update(&ctx, prev, strlen(prev));
   sha256_update(&ctx, "\n", 1);
   for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
      sha256_update_lp(&ctx, fields[i]);
   unsigned char dig[32];
   sha256_final(&ctx, dig);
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
      sha256_one_shot(key, keylen, k);
   else if (keylen > 0)
      memcpy(k, key, keylen);
   unsigned char ipad[64], opad[64];
   for (int i = 0; i < 64; i++)
   {
      ipad[i] = k[i] ^ 0x36u;
      opad[i] = k[i] ^ 0x5cu;
   }
   worm_sha256_ctx_t ctx;
   unsigned char inner[32];
   sha256_init(&ctx);
   sha256_update(&ctx, ipad, 64);
   if (mlen > 0)
      sha256_update(&ctx, msg, mlen);
   sha256_final(&ctx, inner);

   sha256_init(&ctx);
   sha256_update(&ctx, opad, 64);
   sha256_update(&ctx, inner, 32);
   sha256_final(&ctx, mac);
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
      if (random_bytes_exact(key, 32) != 0)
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
   sha256_one_shot(key, 32, kh);
   char full[65];
   ouro_worm_hex32(kh, full);
   memcpy(key_id, full, 16);
   key_id[16] = '\0';
   return 0;
}
