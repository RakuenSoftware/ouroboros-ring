#include "ouroboros/codec/fnv.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OURO_FNV1A64_OFFSET 14695981039346656037ULL
#define OURO_FNV1A64_PRIME  1099511628211ULL

uint64_t ouro_fnv1a64(const void *data, size_t len)
{
   uint64_t h = OURO_FNV1A64_OFFSET;
   if (!data)
      return h;
   const unsigned char *p = (const unsigned char *)data;
   for (size_t i = 0; i < len; i++)
   {
      h ^= p[i];
      h *= OURO_FNV1A64_PRIME;
   }
   return h;
}

uint64_t ouro_file_fnv1a64(const char *path)
{
   if (!path || !path[0])
      return 0;
   FILE *f = fopen(path, "rb");
   if (!f)
      return 0;

   uint64_t h = OURO_FNV1A64_OFFSET;
   unsigned char buf[4096];
   size_t n;
   while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
   {
      for (size_t i = 0; i < n; i++)
      {
         h ^= buf[i];
         h *= OURO_FNV1A64_PRIME;
      }
   }
   fclose(f);
   return h;
}

int ouro_file_contains_substring(const char *path, const char *needle, size_t max_bytes)
{
   if (!path || !*path || !needle || !*needle)
      return 0;
   size_t limit = max_bytes ? max_bytes : (64u * 1024u * 1024u);
   FILE *f = fopen(path, "rb");
   if (!f)
      return 0;
   if (fseek(f, 0, SEEK_END) != 0)
   {
      fclose(f);
      return 0;
   }
   long n = ftell(f);
   if (n < 0 || (size_t)n > limit)
   {
      fclose(f);
      return 0;
   }
   rewind(f);
   char *buf = malloc((size_t)n + 1);
   if (!buf)
   {
      fclose(f);
      return 0;
   }
   size_t got = fread(buf, 1, (size_t)n, f);
   buf[got] = '\0';
   fclose(f);
   int found = strstr(buf, needle) != NULL;
   free(buf);
   return found;
}
