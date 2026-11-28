/* sse.c: incremental Server-Sent Events (SSE) line parser with dynamic buffer. */
#include <ouroboros/codec/sse.h>

#include <stdlib.h>
#include <string.h>

#define OURO_SSE_INIT_CAP 4096

void ouro_sse_parser_init(ouro_sse_parser_t *p)
{
   p->buf = NULL;
   p->buf_len = 0;
   p->buf_cap = 0;
}

void ouro_sse_parser_free(ouro_sse_parser_t *p)
{
   free(p->buf);
   p->buf = NULL;
   p->buf_len = 0;
   p->buf_cap = 0;
}

void ouro_sse_parser_reset(ouro_sse_parser_t *p)
{
   p->buf_len = 0;
}

static int sse_grow(ouro_sse_parser_t *p, size_t needed)
{
   if (needed <= p->buf_cap)
      return 0;
   size_t newcap = p->buf_cap ? p->buf_cap : OURO_SSE_INIT_CAP;
   while (newcap < needed)
      newcap *= 2;
   char *tmp = realloc(p->buf, newcap);
   if (!tmp)
      return -1;
   p->buf = tmp;
   p->buf_cap = newcap;
   return 0;
}

int ouro_sse_parser_feed(ouro_sse_parser_t *p, const char *chunk, size_t chunk_len,
                         ouro_sse_line_cb cb, void *userdata)
{
   if (sse_grow(p, p->buf_len + chunk_len + 1) < 0)
      return -1;

   if (chunk_len > 0)
      memcpy(p->buf + p->buf_len, chunk, chunk_len);
   p->buf_len += chunk_len;
   p->buf[p->buf_len] = '\0';

   char *cur = p->buf;
   char *fence = p->buf + p->buf_len;

   for (;;)
   {
      char *nl = memchr(cur, '\n', (size_t)(fence - cur));
      if (!nl)
         break;

      size_t line_len = (size_t)(nl - cur);
      if (line_len > 0 && cur[line_len - 1] == '\r')
         line_len--;

      char saved = cur[line_len];
      cur[line_len] = '\0';
      int rc = cb(cur, line_len, userdata);
      cur[line_len] = saved;

      if (rc != 0)
      {
         p->buf_len = 0;
         return rc;
      }

      cur = nl + 1;
   }

   size_t remaining = (size_t)(fence - cur);
   if (remaining > 0 && cur != p->buf)
      memmove(p->buf, cur, remaining);
   p->buf_len = remaining;

   return 0;
}
