/* sse.h: incremental Server-Sent Events (SSE) line parser with dynamic buffer. */
#ifndef OUROBOROS_CODEC_SSE_H
#define OUROBOROS_CODEC_SSE_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

   typedef int (*ouro_sse_line_cb)(const char *line, size_t len, void *userdata);

   typedef struct
   {
      char *buf;
      size_t buf_len;
      size_t buf_cap;
   } ouro_sse_parser_t;

   void ouro_sse_parser_init(ouro_sse_parser_t *p);
   void ouro_sse_parser_free(ouro_sse_parser_t *p);
   int ouro_sse_parser_feed(ouro_sse_parser_t *p, const char *chunk, size_t chunk_len,
                            ouro_sse_line_cb cb, void *userdata);
   void ouro_sse_parser_reset(ouro_sse_parser_t *p);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_SSE_H */
