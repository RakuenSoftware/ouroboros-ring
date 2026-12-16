#ifndef OUROBOROS_CONNECTION_HTTP_CLIENT_INTERNAL_H
#define OUROBOROS_CONNECTION_HTTP_CLIENT_INTERNAL_H

#include "ouroboros/connection/http_client.h"
#include "ouroboros/connection/control.h"

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef enum
{
   PARSER_HEADERS = 0,
   PARSER_CONTENT_LENGTH,
   PARSER_CHUNK_SIZE,
   PARSER_CHUNK_DATA,
   PARSER_CHUNK_DATA_CR,
   PARSER_CHUNK_DATA_LF,
   PARSER_TRAILER_CR,
   PARSER_TRAILER_LF,
   PARSER_DONE,
   PARSER_FAILED,
   PARSER_ABORTED
} parser_state_t;

struct ouro_http_response_parser
{
   parser_state_t state;
   ouro_http_result_t terminal;
   size_t body_max, body_seen, remaining;
   int deliver_error_body;
   unsigned char headers[OURO_HTTP_CLIENT_HEADER_BLOCK_MAX + 1U];
   size_t headers_len;
   char chunk_line[OURO_HTTP_CLIENT_CHUNK_LINE_MAX + 1U];
   size_t chunk_line_len;
   int chunk_saw_cr;
   ouro_http_response_t response;
   ouro_http_headers_fn headers_cb;
   ouro_http_body_fn body_cb;
   void *context;
   ouro_http_gate_t gate;
   int64_t deadline_ns;
};

static inline int token_char(unsigned char c)
{
   if (c < 0x80 && isalnum(c))
      return 1;
   return strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

#endif /* OUROBOROS_CONNECTION_HTTP_CLIENT_INTERNAL_H */
