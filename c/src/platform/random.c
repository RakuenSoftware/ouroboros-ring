/* random.c: portable cryptographic random bytes and hex encoding. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ouroboros/platform/random.h>

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>

int ouro_random_bytes(void *buf, size_t len)
{
   if (!buf && len != 0)
      return -1;
   if (len == 0)
      return 0;
   /* NT_SUCCESS(x) == ((x) >= 0), avoids depending on ntstatus.h */
   NTSTATUS status =
       BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
   return (status >= 0) ? 0 : -1;
}
#else
#include <errno.h>
#if defined(__linux__)
#include <sys/random.h>
#endif

int ouro_random_bytes(void *buf, size_t len)
{
   if (!buf && len != 0)
      return -1;
   if (len == 0)
      return 0;

#if defined(__linux__)
   size_t offset = 0;
   while (offset < len)
   {
      ssize_t n = getrandom((unsigned char *)buf + offset, len - offset, 0);
      if (n > 0)
      {
         offset += (size_t)n;
         continue;
      }
      if (n < 0 && errno == EINTR)
         continue;
      if (n < 0 && errno == ENOSYS)
         break;
      return -1;
   }
   if (offset == len)
      return 0;
#endif

   FILE *f = fopen("/dev/urandom", "rb");
   if (!f)
      return -1;
   size_t n = fread(buf, 1, len, f);
   fclose(f);
   return (n == len) ? 0 : -1;
}
#endif

int ouro_random_hex(char *out, size_t hex_len)
{
   if (!out || hex_len == 0 || (hex_len % 2) != 0)
      return -1;

   size_t raw_len = hex_len / 2;
   unsigned char raw[256];
   if (raw_len > sizeof(raw))
      return -1;

   if (ouro_random_bytes(raw, raw_len) != 0)
   {
      out[0] = '\0';
      return -1;
   }

   for (size_t i = 0; i < raw_len; i++)
      snprintf(out + i * 2, 3, "%02x", raw[i]);
   out[hex_len] = '\0';
   return 0;
}
