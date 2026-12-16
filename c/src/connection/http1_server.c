#include "ouroboros/connection/http1_server.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

static int ascii_tolower(unsigned char c)
{
   return (c >= 'A' && c <= 'Z') ? (int)(c + ('a' - 'A')) : (int)c;
}

static int ascii_strncasecmp(const char *a, const char *b, size_t n)
{
   for (size_t i = 0; i < n; i++)
   {
      int ca = ascii_tolower((unsigned char)a[i]);
      int cb = ascii_tolower((unsigned char)b[i]);
      if (ca != cb || ca == 0)
         return ca - cb;
   }
   return 0;
}

static int header_name_char(unsigned char c)
{
   return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
          strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

static int is_ascii_space(unsigned char c)
{
   return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

/* Parse "METHOD TARGET HTTP/1.1" with exactly 3 whitespace-separated tokens,
 * method <= 15 chars, target <= 4096 chars starting with '/', version == "HTTP/1.1". */
static int parse_request_line(const char *line, size_t len)
{
   size_t i = 0;
   while (i < len && is_ascii_space((unsigned char)line[i]))
      i++;
   size_t m_start = i;
   while (i < len && !is_ascii_space((unsigned char)line[i]))
      i++;
   size_t m_len = i - m_start;
   if (m_len == 0 || m_len > 15)
      return 0;

   while (i < len && is_ascii_space((unsigned char)line[i]))
      i++;
   size_t t_start = i;
   while (i < len && !is_ascii_space((unsigned char)line[i]))
      i++;
   size_t t_len = i - t_start;
   if (t_len == 0 || t_len > 4096 || line[t_start] != '/')
      return 0;

   while (i < len && is_ascii_space((unsigned char)line[i]))
      i++;
   size_t v_start = i;
   while (i < len && !is_ascii_space((unsigned char)line[i]))
      i++;
   size_t v_len = i - v_start;
   if (v_len != 8 || memcmp(line + v_start, "HTTP/1.1", 8) != 0)
      return 0;

   while (i < len && is_ascii_space((unsigned char)line[i]))
      i++;
   return i == len;
}

int ouro_http1_request_framing_valid(const char *request, size_t total)
{
   if (!request)
      return 0;
   const char *head_end = strstr(request, "\r\n\r\n");
   if (!head_end)
      return 0;
   size_t head_len = (size_t)(head_end + 4 - request);
   for (size_t i = 0; i < head_len; i++)
      if (request[i] == '\0' ||
          (request[i] == '\r' && (i + 1 >= head_len || request[i + 1] != '\n')) ||
          (request[i] == '\n' && (i == 0 || request[i - 1] != '\r')))
         return 0;
   const char *line_end = strstr(request, "\r\n");
   if (!line_end || (size_t)(line_end - request) > 8192)
      return 0;
   if (!parse_request_line(request, (size_t)(line_end - request)))
      return 0;

   size_t content_len = 0;
   int have_cl = 0, have_connection = 0, have_host = 0, headers = 0;
   const char *p = line_end + 2;
   while (p < head_end)
   {
      const char *end = strstr(p, "\r\n");
      if (!end || end > head_end || ++headers > 64 || *p == ' ' || *p == '\t')
         return 0;
      const char *colon = memchr(p, ':', (size_t)(end - p));
      if (!colon || colon == p)
         return 0;
      for (const char *q = p; q < colon; q++)
         if (!header_name_char((unsigned char)*q))
            return 0;
      size_t name_len = (size_t)(colon - p);
      if (name_len == 17 && !ascii_strncasecmp(p, "Transfer-Encoding", 17))
         return 0;
      if (name_len == 4 && !ascii_strncasecmp(p, "Host", 4))
      {
         const char *value = colon + 1;
         while (value < end && (*value == ' ' || *value == '\t'))
            value++;
         if (have_host++ || value == end)
            return 0;
      }
      if (name_len == 10 && !ascii_strncasecmp(p, "Connection", 10) && have_connection++)
         return 0;
      if (name_len == 14 && !ascii_strncasecmp(p, "Content-Length", 14))
      {
         if (have_cl++)
            return 0;
         const char *value = colon + 1;
         while (value < end && (*value == ' ' || *value == '\t'))
            value++;
         if (value == end)
            return 0;
         for (const char *q = value; q < end; q++)
         {
            if (*q < '0' || *q > '9' || content_len > (SIZE_MAX - (size_t)(*q - '0')) / 10)
               return 0;
            content_len = content_len * 10 + (size_t)(*q - '0');
         }
      }
      p = end + 2;
   }
   return have_host == 1 && total <= head_len + content_len;
}

static int http_body_reserve(char **body, size_t *cap, size_t need, size_t hard)
{
   if (need <= *cap)
      return 1;
   if (need > hard)
      return 0;
   size_t next = *cap ? *cap : (size_t)OURO_HTTP1_BODY_INITIAL_ALLOC;
   while (next < need && next < hard - next)
      next *= 2;
   if (next < need)
      next = hard;
   if (next > hard)
      next = hard;
   char *grown = realloc(*body, next);
   if (!grown)
      return 0;
   *body = grown;
   *cap = next;
   return 1;
}

char *ouro_http1_read_body(ouro_http1_server_read_fn read_fn, void *ctx, const char *prefix,
                           int prefix_len, int declared, int *out_len)
{
   if (declared < 0)
      return NULL;
   size_t hard = (size_t)declared + 1;
   size_t cap = hard < OURO_HTTP1_BODY_INITIAL_ALLOC ? hard : (size_t)OURO_HTTP1_BODY_INITIAL_ALLOC;
   char *body = malloc(cap);
   if (!body)
      return NULL;

   int already = 0;
   if (prefix && prefix_len > 0)
   {
      if (!http_body_reserve(&body, &cap, (size_t)prefix_len + 1, hard))
      {
         free(body);
         return NULL;
      }
      memcpy(body, prefix, (size_t)prefix_len);
      already = prefix_len;
   }

   while (already < declared && read_fn)
   {
      if (!http_body_reserve(&body, &cap, (size_t)already + 2, hard))
      {
         free(body);
         return NULL;
      }
      int want = (int)(cap - 1 - (size_t)already);
      if (want > declared - already)
         want = declared - already;
      if (want <= 0)
         break;
      int n = read_fn(ctx, body + already, want);
      if (n <= 0)
         break;
      already += n;
   }

   body[already] = '\0';
   if (out_len)
      *out_len = already;
   return body;
}

#ifdef _WIN32

char *ouro_http1_uds_request(const char *sock_path, const char *method, const char *path,
                             const char *body, int *status_out)
{
   (void)sock_path;
   (void)method;
   (void)path;
   (void)body;
   if (status_out)
      *status_out = -1;
   return NULL;
}

#else

char *ouro_http1_uds_request(const char *sock_path, const char *method, const char *path,
                             const char *body, int *status_out)
{
   if (status_out)
      *status_out = 0;
   if (!sock_path || !sock_path[0] || !method || !path)
      return NULL;

   int fd = socket(AF_UNIX, SOCK_STREAM, 0);
   if (fd < 0)
      return NULL;
   struct sockaddr_un addr;
   memset(&addr, 0, sizeof(addr));
   addr.sun_family = AF_UNIX;
   if (strlen(sock_path) >= sizeof(addr.sun_path))
   {
      close(fd);
      return NULL;
   }
   snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
   if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
   {
      close(fd);
      return NULL;
   }

   int blen = body ? (int)strlen(body) : 0;
   char head[512];
   int hlen = snprintf(head, sizeof(head),
                       "%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                       "Content-Length: %d\r\nConnection: close\r\n\r\n",
                       method, path, blen);
   if (hlen < 0 || (size_t)hlen >= sizeof(head))
   {
      close(fd);
      return NULL;
   }

   int off = 0;
   while (off < hlen)
   {
      ssize_t n = write(fd, head + off, (size_t)(hlen - off));
      if (n <= 0)
      {
         close(fd);
         return NULL;
      }
      off += (int)n;
   }
   off = 0;
   while (off < blen)
   {
      ssize_t n = write(fd, body + off, (size_t)(blen - off));
      if (n <= 0)
      {
         close(fd);
         return NULL;
      }
      off += (int)n;
   }

   size_t cap = 8192, len = 0;
   char *resp = malloc(cap);
   if (!resp)
   {
      close(fd);
      return NULL;
   }
   for (;;)
   {
      if (len + 4096 > cap)
      {
         cap *= 2;
         char *grown = realloc(resp, cap);
         if (!grown)
         {
            free(resp);
            close(fd);
            return NULL;
         }
         resp = grown;
      }
      ssize_t n = read(fd, resp + len, 4096);
      if (n <= 0)
         break;
      len += (size_t)n;
   }
   close(fd);
   resp[len] = '\0';

   int status = 0;
   if (sscanf(resp, "HTTP/1.%*d %d", &status) != 1)
   {
      free(resp);
      return NULL;
   }
   if (status_out)
      *status_out = status;
   char *bstart = strstr(resp, "\r\n\r\n");
   char *out = bstart ? strdup(bstart + 4) : strdup("");
   free(resp);
   return out;
}

#endif
