#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "http_client_internal.h"

#include <limits.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>

static int64_t now_ns(void)
{
   return ouro_now_ns();
}

static ouro_http_result_t parser_fail(ouro_http_response_parser_t *p, ouro_http_result_t result);

static ouro_http_result_t parser_deadline(ouro_http_response_parser_t *p)
{
   if (p->deadline_ns)
   {
      int64_t now = now_ns();
      if (now < 0 || now >= p->deadline_ns)
         return parser_fail(p, OURO_HTTP_TIMEOUT);
   }
   return OURO_HTTP_MORE;
}


static int name_equal(const char *a, size_t an, const char *b)
{
   size_t bn = strlen(b);
   if (an != bn)
      return 0;
   for (size_t i = 0; i < an; i++)
      if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i]))
         return 0;
   return 1;
}

static ouro_http_result_t parser_fail(ouro_http_response_parser_t *p, ouro_http_result_t result)
{
   if (p->state == PARSER_ABORTED)
      return OURO_HTTP_CALLBACK_ABORT;
   if (p->state == PARSER_FAILED)
      return p->terminal;
   p->state = result == OURO_HTTP_CALLBACK_ABORT ? PARSER_ABORTED : PARSER_FAILED;
   p->terminal = result;
   return result;
}

static int parse_decimal(const char *s, size_t n, size_t *out)
{
   if (!n)
      return -1;
   size_t value = 0;
   for (size_t i = 0; i < n; i++)
   {
      if (s[i] < '0' || s[i] > '9')
         return -1;
      unsigned digit = (unsigned)(s[i] - '0');
      if (value > (SIZE_MAX - digit) / 10U)
         return -1;
      value = value * 10U + digit;
   }
   *out = value;
   return 0;
}

static void trim_ows(const char **value, size_t *length)
{
   while (*length && (**value == ' ' || **value == '\t'))
   {
      (*value)++;
      (*length)--;
   }
   while (*length && ((*value)[*length - 1] == ' ' || (*value)[*length - 1] == '\t'))
      (*length)--;
}

static int parse_status_line(const char *line, size_t length, int *status)
{
   if (length < 13 || memcmp(line, "HTTP/1.1 ", 9) != 0 || !isdigit((unsigned char)line[9]) ||
       !isdigit((unsigned char)line[10]) || !isdigit((unsigned char)line[11]) || line[12] != ' ')
      return -1;
   int value = (line[9] - '0') * 100 + (line[10] - '0') * 10 + line[11] - '0';
   if (value < 200 || value > 599 || (value >= 300 && value <= 399))
      return -1;
   for (size_t i = 13; i < length; i++)
      if (((unsigned char)line[i] < 0x20 && line[i] != '\t') || (unsigned char)line[i] == 0x7f)
         return -1;
   *status = value;
   return 0;
}

static ouro_http_result_t parse_headers(ouro_http_response_parser_t *p)
{
   char *block = (char *)p->headers;
   size_t at = 0, line_count = 0;
   int have_cl = 0, have_te = 0, have_ct = 0;
   while (at + 1 < p->headers_len)
   {
      size_t start = at;
      while (at + 1 < p->headers_len && !(block[at] == '\r' && block[at + 1] == '\n'))
         at++;
      if (at + 1 >= p->headers_len || at - start > OURO_HTTP_CLIENT_HEADER_LINE_MAX)
         return parser_fail(p, at - start > OURO_HTTP_CLIENT_HEADER_LINE_MAX ? OURO_HTTP_TOO_LARGE
                                                                    : OURO_HTTP_MALFORMED_RESPONSE);
      size_t length = at - start;
      at += 2;
      if (line_count++ == 0)
      {
         if (parse_status_line(block + start, length, &p->response.status) != 0)
            return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
         continue;
      }
      if (!length)
         break;
      if (line_count > OURO_HTTP_CLIENT_HEADER_COUNT_MAX + 1U || block[start] == ' ' || block[start] == '\t')
         return parser_fail(p, line_count > OURO_HTTP_CLIENT_HEADER_COUNT_MAX + 1U
                                   ? OURO_HTTP_TOO_LARGE
                                   : OURO_HTTP_MALFORMED_RESPONSE);
      size_t colon = 0;
      while (colon < length && block[start + colon] != ':')
      {
         if (!token_char((unsigned char)block[start + colon]))
            return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
         colon++;
      }
      if (!colon || colon == length)
         return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
      const char *value = block + start + colon + 1;
      size_t value_len = length - colon - 1;
      for (size_t i = 0; i < value_len; i++)
         if (((unsigned char)value[i] < 0x20 && value[i] != '\t') ||
             (unsigned char)value[i] == 0x7f)
            return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
      trim_ows(&value, &value_len);
      const char *name = block + start;
      if (name_equal(name, colon, "content-length"))
      {
         if (have_cl++ || parse_decimal(value, value_len, &p->response.content_length) != 0)
            return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
      }
      else if (name_equal(name, colon, "transfer-encoding"))
      {
         if (have_te++ || value_len != 7 || strncasecmp(value, "chunked", 7) != 0)
            return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
      }
      else if (name_equal(name, colon, "content-type"))
      {
         if (have_ct++ || !value_len || value_len >= sizeof(p->response.content_type))
            return parser_fail(p, have_ct > 1 || !value_len ? OURO_HTTP_MALFORMED_RESPONSE
                                                            : OURO_HTTP_TOO_LARGE);
         memcpy(p->response.content_type, value, value_len);
         p->response.content_type[value_len] = 0;
      }
   }
   if (at != p->headers_len || (have_cl && have_te) || (!have_cl && !have_te))
      return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
   if (have_cl)
   {
      if (p->response.content_length > p->body_max)
         return parser_fail(p, OURO_HTTP_TOO_LARGE);
      p->response.framing = OURO_HTTP_FRAMING_CONTENT_LENGTH;
      p->remaining = p->response.content_length;
      p->state = p->remaining ? PARSER_CONTENT_LENGTH : PARSER_DONE;
   }
   else
   {
      p->response.framing = OURO_HTTP_FRAMING_CHUNKED;
      p->state = PARSER_CHUNK_SIZE;
   }
   if (parser_deadline(p) != OURO_HTTP_MORE)
      return p->terminal;
   ouro_http_gate_t gate = p->headers_cb(&p->response, p->context);
   if (gate != OURO_HTTP_GATE_DELIVER && gate != OURO_HTTP_GATE_DISCARD && gate != OURO_HTTP_GATE_ABORT)
      return parser_fail(p, OURO_HTTP_CALLBACK_ABORT);
   if (gate == OURO_HTTP_GATE_ABORT)
      return parser_fail(p, OURO_HTTP_CALLBACK_ABORT);
   if (parser_deadline(p) != OURO_HTTP_MORE)
      return p->terminal;
   /* A non-2xx body is discarded unless the caller opted in — see
    * ouro_http_request_t.deliver_error_body. The opt-in exists because an OAuth token
    * endpoint's 400 body carries the error code and is the only place it appears. */
   p->gate = (p->response.status >= 200 && p->response.status <= 299) || p->deliver_error_body
                 ? gate
                 : OURO_HTTP_GATE_DISCARD;
   return OURO_HTTP_MORE;
}

ouro_http_result_t ouro_http_response_parser_init(ouro_http_response_parser_t **out, size_t body_max,
                                              ouro_http_headers_fn headers_cb,
                                              ouro_http_body_fn body_cb, void *context)
{
   if (!out || *out || !body_max || body_max > OURO_HTTP_CLIENT_BODY_MAX || !headers_cb || !body_cb)
      return OURO_HTTP_INVALID_ARGUMENT;
   ouro_http_response_parser_t *p = calloc(1, sizeof(*p));
   if (!p)
      return OURO_HTTP_INTERNAL_ERROR;
   p->body_max = body_max;
   p->headers_cb = headers_cb;
   p->body_cb = body_cb;
   p->context = context;
   p->state = PARSER_HEADERS;
   *out = p;
   return OURO_HTTP_OK;
}

void ouro_http_response_parser_deliver_error_body(ouro_http_response_parser_t *p, int deliver)
{
   if (p)
      p->deliver_error_body = deliver ? 1 : 0;
}

static ouro_http_result_t deliver(ouro_http_response_parser_t *p, const unsigned char *bytes,
                                size_t length)
{
   if (!length || p->gate == OURO_HTTP_GATE_DISCARD)
      return OURO_HTTP_MORE;
   if (parser_deadline(p) != OURO_HTTP_MORE)
      return p->terminal;
   ouro_http_body_action_t action = p->body_cb(bytes, length, p->context);
   if (action == OURO_HTTP_BODY_CALLER_ABORT)
      return parser_fail(p, OURO_HTTP_CALLBACK_ABORT);
   if (action != OURO_HTTP_BODY_CONTINUE)
      return parser_fail(p, OURO_HTTP_INTERNAL_ERROR);
   if (parser_deadline(p) != OURO_HTTP_MORE)
      return p->terminal;
   return OURO_HTTP_MORE;
}

static ouro_http_result_t parse_chunk_size(ouro_http_response_parser_t *p)
{
   if (!p->chunk_line_len)
      return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
   size_t value = 0;
   for (size_t i = 0; i < p->chunk_line_len; i++)
   {
      unsigned char c = (unsigned char)p->chunk_line[i];
      unsigned digit;
      if (c >= '0' && c <= '9')
         digit = c - '0';
      else if (c >= 'a' && c <= 'f')
         digit = c - 'a' + 10U;
      else if (c >= 'A' && c <= 'F')
         digit = c - 'A' + 10U;
      else
         return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE); /* extensions/OWS forbidden */
      if (value > (SIZE_MAX - digit) / 16U)
         return parser_fail(p, OURO_HTTP_TOO_LARGE);
      value = value * 16U + digit;
   }
   p->chunk_line_len = 0;
   p->chunk_saw_cr = 0;
   if (!value)
   {
      p->state = PARSER_TRAILER_CR;
      return OURO_HTTP_MORE;
   }
   if (value > p->body_max - p->body_seen)
      return parser_fail(p, OURO_HTTP_TOO_LARGE);
   p->remaining = value;
   p->state = PARSER_CHUNK_DATA;
   return OURO_HTTP_MORE;
}

ouro_http_result_t ouro_http_response_parser_feed(ouro_http_response_parser_t *p,
                                              const unsigned char *bytes, size_t length)
{
   if (!p || (!bytes && length))
      return OURO_HTTP_INVALID_ARGUMENT;
   if (p->state == PARSER_ABORTED || p->state == PARSER_FAILED)
      return p->terminal;
   if (p->state == PARSER_DONE && length)
      return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
   size_t at = 0;
   while (at < length)
   {
      if (p->state == PARSER_HEADERS)
      {
         unsigned char c = bytes[at++];
         if (p->headers_len == OURO_HTTP_CLIENT_HEADER_BLOCK_MAX)
            return parser_fail(p, OURO_HTTP_TOO_LARGE);
         if (c == '\n' && (!p->headers_len || p->headers[p->headers_len - 1] != '\r'))
            return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
         p->headers[p->headers_len++] = c;
         if (p->headers_len >= 4 && memcmp(p->headers + p->headers_len - 4, "\r\n\r\n", 4) == 0)
         {
            ouro_http_result_t result = parse_headers(p);
            if (result != OURO_HTTP_MORE)
               return result;
         }
         continue;
      }
      if (p->state == PARSER_CONTENT_LENGTH || p->state == PARSER_CHUNK_DATA)
      {
         size_t take = length - at;
         if (take > p->remaining)
            take = p->remaining;
         ouro_http_result_t result = deliver(p, bytes + at, take);
         if (result != OURO_HTTP_MORE)
            return result;
         at += take;
         p->remaining -= take;
         p->body_seen += take;
         if (!p->remaining)
            p->state = p->response.framing == OURO_HTTP_FRAMING_CONTENT_LENGTH ? PARSER_DONE
                                                                             : PARSER_CHUNK_DATA_CR;
         continue;
      }
      if (p->state == PARSER_CHUNK_SIZE)
      {
         unsigned char c = bytes[at++];
         if (p->chunk_saw_cr)
         {
            if (c != '\n')
               return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
            ouro_http_result_t result = parse_chunk_size(p);
            if (result != OURO_HTTP_MORE)
               return result;
         }
         else if (c == '\r')
            p->chunk_saw_cr = 1;
         else if (c == '\n')
            return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
         else
         {
            if (p->chunk_line_len == OURO_HTTP_CLIENT_CHUNK_LINE_MAX)
               return parser_fail(p, OURO_HTTP_TOO_LARGE);
            p->chunk_line[p->chunk_line_len++] = (char)c;
         }
         continue;
      }
      unsigned char c = bytes[at++];
      if (p->state == PARSER_CHUNK_DATA_CR)
      {
         if (c != '\r')
            return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
         p->state = PARSER_CHUNK_DATA_LF;
      }
      else if (p->state == PARSER_CHUNK_DATA_LF)
      {
         if (c != '\n')
            return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
         p->state = PARSER_CHUNK_SIZE;
      }
      else if (p->state == PARSER_TRAILER_CR)
      {
         if (c != '\r')
            return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE); /* nonempty trailers forbidden */
         p->state = PARSER_TRAILER_LF;
      }
      else if (p->state == PARSER_TRAILER_LF)
      {
         if (c != '\n')
            return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
         p->state = PARSER_DONE;
      }
      else
         return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
   }
   return OURO_HTTP_MORE;
}

ouro_http_result_t ouro_http_response_parser_finish_eof(ouro_http_response_parser_t *p)
{
   if (!p)
      return OURO_HTTP_INVALID_ARGUMENT;
   if (p->state == PARSER_ABORTED || p->state == PARSER_FAILED)
      return p->terminal;
   if (p->state != PARSER_DONE)
      return parser_fail(p, OURO_HTTP_MALFORMED_RESPONSE);
   return OURO_HTTP_OK;
}

void ouro_http_response_parser_free(ouro_http_response_parser_t **parser)
{
   if (!parser || !*parser)
      return;
   OPENSSL_cleanse(*parser, sizeof(**parser));
   free(*parser);
   *parser = NULL;
}
