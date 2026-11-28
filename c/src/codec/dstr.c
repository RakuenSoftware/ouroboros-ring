/* dstr.c: lightweight portable dynamic string buffer. */
#include <ouroboros/codec/dstr.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OURO_DSTR_INIT_CAP 64

void ouro_dstr_init(ouro_dstr_t *s)
{
   s->data = NULL;
   s->len = 0;
   s->cap = 0;
}

void ouro_dstr_free(ouro_dstr_t *s)
{
   free(s->data);
   s->data = NULL;
   s->len = 0;
   s->cap = 0;
}

void ouro_dstr_reserve(ouro_dstr_t *s, size_t additional)
{
   size_t needed = s->len + additional + 1;
   if (needed <= s->cap)
      return;
   size_t newcap = s->cap ? s->cap : OURO_DSTR_INIT_CAP;
   while (newcap < needed)
      newcap *= 2;
   char *p = realloc(s->data, newcap);
   if (!p)
      return;
   s->data = p;
   s->cap = newcap;
}

void ouro_dstr_append(ouro_dstr_t *s, const char *data, size_t len)
{
   if (!len)
      return;
   ouro_dstr_reserve(s, len);
   if (s->len + len + 1 > s->cap)
      return;
   memcpy(s->data + s->len, data, len);
   s->len += len;
   s->data[s->len] = '\0';
}

void ouro_dstr_append_str(ouro_dstr_t *s, const char *str)
{
   if (str)
      ouro_dstr_append(s, str, strlen(str));
}

void ouro_dstr_append_char(ouro_dstr_t *s, char c)
{
   ouro_dstr_append(s, &c, 1);
}

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wformat-nonliteral"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
#endif
void ouro_dstr_vappendf(ouro_dstr_t *s, const char *fmt, va_list ap)
{
   va_list ap2;
   va_copy(ap2, ap);

   size_t avail = s->cap > s->len ? s->cap - s->len : 0;
   int n = vsnprintf(s->data ? s->data + s->len : NULL, avail, fmt, ap);
   if (n < 0)
   {
      va_end(ap2);
      return;
   }
   if ((size_t)n < avail)
   {
      s->len += (size_t)n;
      va_end(ap2);
      return;
   }
   ouro_dstr_reserve(s, (size_t)n);
   avail = s->cap > s->len ? s->cap - s->len : 0;
   if ((size_t)n >= avail)
   {
      if (s->data)
         s->data[s->len] = '\0';
      va_end(ap2);
      return;
   }
   vsnprintf(s->data + s->len, avail, fmt, ap2);
   s->len += (size_t)n;
   va_end(ap2);
}
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

void ouro_dstr_appendf(ouro_dstr_t *s, const char *fmt, ...)
{
   va_list ap;
   va_start(ap, fmt);
   ouro_dstr_vappendf(s, fmt, ap);
   va_end(ap);
}

void ouro_dstr_reset(ouro_dstr_t *s)
{
   s->len = 0;
   if (s->data)
      s->data[0] = '\0';
}

char *ouro_dstr_steal(ouro_dstr_t *s)
{
   char *p = s->data;
   s->data = NULL;
   s->len = 0;
   s->cap = 0;
   return p;
}

int ouro_dstr_read_stream(ouro_dstr_t *s, FILE *fp)
{
   if (!fp)
      return -1;
   char chunk[4096];
   size_t n;
   while ((n = fread(chunk, 1, sizeof(chunk), fp)) > 0)
   {
      size_t before = s->len;
      ouro_dstr_append(s, chunk, n);
      if (s->len != before + n)
         return -1;
   }
   if (ferror(fp))
      return -1;
   return 0;
}

int ouro_dstr_read_file(ouro_dstr_t *s, const char *path)
{
   if (!s || !path)
      return -1;
   FILE *fp = fopen(path, "rb");
   if (!fp)
      return -1;
   ouro_dstr_reset(s);
   int rc = ouro_dstr_read_stream(s, fp);
   fclose(fp);
   return rc;
}

int ouro_dstr_equals_cstr(const ouro_dstr_t *s, const char *cstr)
{
   if (!cstr)
      return s->len == 0;
   size_t clen = strlen(cstr);
   if (s->len != clen)
      return 0;
   if (s->len == 0)
      return 1;
   return memcmp(s->data, cstr, s->len) == 0;
}
