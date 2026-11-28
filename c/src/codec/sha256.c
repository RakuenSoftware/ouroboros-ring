/* sha256.c: standalone portable FIPS 180-4 SHA-256 and HMAC-SHA256. */
#include <ouroboros/codec/sha256.h>

#include <string.h>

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

static void sha256_transform(ouro_sha256_ctx_t *ctx, const unsigned char block[64])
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

void ouro_sha256_init(ouro_sha256_ctx_t *ctx)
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

void ouro_sha256_update(ouro_sha256_ctx_t *ctx, const void *data, size_t len)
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

void ouro_sha256_final(ouro_sha256_ctx_t *ctx, unsigned char out[32])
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

void ouro_sha256_hex32(const unsigned char in[32], char out_hex[65])
{
   static const char *h = "0123456789abcdef";
   for (int i = 0; i < 32; i++)
   {
      out_hex[2 * i] = h[in[i] >> 4];
      out_hex[2 * i + 1] = h[in[i] & 0x0fu];
   }
   out_hex[64] = '\0';
}

int ouro_sha256_raw(const void *data, size_t len, unsigned char out[32])
{
   if (!out)
      return -1;
   if (!data)
      len = 0;
   ouro_sha256_ctx_t ctx;
   ouro_sha256_init(&ctx);
   if (len > 0)
      ouro_sha256_update(&ctx, data, len);
   ouro_sha256_final(&ctx, out);
   return 0;
}

int ouro_sha256_hex(const void *data, size_t len, char out_hex[65])
{
   if (!out_hex)
      return -1;
   unsigned char raw[32];
   if (ouro_sha256_raw(data, len, raw) != 0)
      return -1;
   ouro_sha256_hex32(raw, out_hex);
   return 0;
}

int ouro_hmac_sha256(const unsigned char *key, size_t keylen, const unsigned char *msg, size_t mlen,
                     unsigned char mac[32])
{
   if (!mac || (!key && keylen > 0) || (!msg && mlen > 0))
      return -1;
   unsigned char k[64];
   memset(k, 0, sizeof k);
   if (keylen > 64)
      (void)ouro_sha256_raw(key, keylen, k);
   else if (keylen > 0)
      memcpy(k, key, keylen);
   unsigned char ipad[64], opad[64];
   for (int i = 0; i < 64; i++)
   {
      ipad[i] = k[i] ^ 0x36u;
      opad[i] = k[i] ^ 0x5cu;
   }
   ouro_sha256_ctx_t ctx;
   unsigned char inner[32];
   ouro_sha256_init(&ctx);
   ouro_sha256_update(&ctx, ipad, 64);
   if (mlen > 0)
      ouro_sha256_update(&ctx, msg, mlen);
   ouro_sha256_final(&ctx, inner);

   ouro_sha256_init(&ctx);
   ouro_sha256_update(&ctx, opad, 64);
   ouro_sha256_update(&ctx, inner, 32);
   ouro_sha256_final(&ctx, mac);
   return 0;
}
