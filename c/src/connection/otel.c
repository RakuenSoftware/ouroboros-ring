#include "ouroboros/connection/otel.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static char g_endpoint[512];
static char g_service_name[64];
static char g_scope_name[64];
static char g_trace_id[33];
static ouro_otel_hooks_t g_hooks;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

static ouro_otel_span_t g_pending[OURO_OTEL_MAX_PENDING];
static int g_pending_count = 0;

unsigned long long ouro_otel_now_ns(void)
{
   struct timespec ts;
   clock_gettime(CLOCK_REALTIME, &ts);
   return (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec;
}

static int default_random_bytes(void *buf, size_t len)
{
   int fd = open("/dev/urandom", O_RDONLY);
   if (fd < 0)
      return -1;
   unsigned char *p = (unsigned char *)buf;
   size_t got = 0;
   while (got < len)
   {
      ssize_t n = read(fd, p + got, len - got);
      if (n <= 0)
      {
         close(fd);
         return -1;
      }
      got += (size_t)n;
   }
   close(fd);
   return 0;
}

int ouro_otel_gen_hex_id(char *buf, size_t bytes)
{
   if (!buf || bytes == 0)
      return -1;
   unsigned char raw[16];
   if (bytes > sizeof(raw))
      bytes = sizeof(raw);

   pthread_mutex_lock(&g_mu);
   int (*rand_fn)(void *, size_t, void *) = g_hooks.random_bytes;
   void *ctx = g_hooks.ctx;
   pthread_mutex_unlock(&g_mu);

   int rc = rand_fn ? rand_fn(raw, bytes, ctx) : default_random_bytes(raw, bytes);
   if (rc != 0)
   {
      buf[0] = '\0';
      return -1;
   }
   for (size_t i = 0; i < bytes; i++)
      snprintf(buf + 2 * i, 3, "%02x", raw[i]);
   buf[2 * bytes] = '\0';
   return 0;
}

void ouro_otel_set_hooks(const ouro_otel_hooks_t *hooks)
{
   pthread_mutex_lock(&g_mu);
   if (hooks)
      g_hooks = *hooks;
   else
      memset(&g_hooks, 0, sizeof(g_hooks));
   pthread_mutex_unlock(&g_mu);
}

void ouro_otel_init(const char *endpoint, const char *service_name, const char *scope_name,
                    const char *session_id)
{
   pthread_mutex_lock(&g_mu);
   if (endpoint && endpoint[0])
   {
      snprintf(g_endpoint, sizeof(g_endpoint), "%s", endpoint);
      snprintf(g_service_name, sizeof(g_service_name), "%s",
               (service_name && service_name[0]) ? service_name : "ouroboros");
      snprintf(g_scope_name, sizeof(g_scope_name), "%s",
               (scope_name && scope_name[0]) ? scope_name : "ouroboros");

      if (session_id && session_id[0])
      {
         int out = 0;
         for (int i = 0; session_id[i] && out < 32; i++)
         {
            char c = session_id[i];
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
               g_trace_id[out++] = (char)(c | 0x20);
         }
         while (out < 32)
            g_trace_id[out++] = '0';
         g_trace_id[32] = '\0';
         pthread_mutex_unlock(&g_mu);
      }
      else
      {
         char tid[33];
         pthread_mutex_unlock(&g_mu);
         int ok = (ouro_otel_gen_hex_id(tid, 16) == 0);
         pthread_mutex_lock(&g_mu);
         if (ok)
            snprintf(g_trace_id, sizeof(g_trace_id), "%s", tid);
         else
            g_endpoint[0] = '\0';
         pthread_mutex_unlock(&g_mu);
      }
   }
   else
   {
      g_endpoint[0] = '\0';
      pthread_mutex_unlock(&g_mu);
   }
}

int ouro_otel_is_enabled(void)
{
   pthread_mutex_lock(&g_mu);
   int enabled = g_endpoint[0] != '\0';
   pthread_mutex_unlock(&g_mu);
   return enabled;
}

void ouro_otel_get_trace_id(char *out, size_t cap)
{
   if (!out || cap == 0)
      return;
   pthread_mutex_lock(&g_mu);
   snprintf(out, cap, "%s", g_trace_id);
   pthread_mutex_unlock(&g_mu);
}

void ouro_otel_span_start(ouro_otel_span_t *span, const char *name, const char *parent_span_id)
{
   if (!span)
      return;
   memset(span, 0, sizeof(*span));

   ouro_otel_get_trace_id(span->trace_id, sizeof(span->trace_id));

   if (ouro_otel_gen_hex_id(span->span_id, 8) != 0)
      return;

   if (parent_span_id && parent_span_id[0])
      snprintf(span->parent_span_id, sizeof(span->parent_span_id), "%s", parent_span_id);

   snprintf(span->name, sizeof(span->name), "%s", name ? name : "span");
   span->start_ns = ouro_otel_now_ns();
   span->status_code = 0;
   span->attr_count = 0;
}

void ouro_otel_span_attr_s(ouro_otel_span_t *span, const char *key, const char *value)
{
   if (!span || !key || span->attr_count >= OURO_OTEL_MAX_ATTRS)
      return;
   snprintf(span->attrs[span->attr_count].k, sizeof(span->attrs[0].k), "%s", key);
   snprintf(span->attrs[span->attr_count].v, sizeof(span->attrs[0].v), "%s", value ? value : "");
   span->attr_count++;
}

void ouro_otel_span_attr_i(ouro_otel_span_t *span, const char *key, long value)
{
   char buf[32];
   snprintf(buf, sizeof(buf), "%ld", value);
   ouro_otel_span_attr_s(span, key, buf);
}

void ouro_otel_span_enqueue(const ouro_otel_span_t *span)
{
   if (!span)
      return;
   pthread_mutex_lock(&g_mu);
   if (g_endpoint[0] == '\0')
   {
      pthread_mutex_unlock(&g_mu);
      return;
   }
   if (g_pending_count >= OURO_OTEL_MAX_PENDING)
   {
      memmove(g_pending, g_pending + 1,
              (size_t)(OURO_OTEL_MAX_PENDING - 1) * sizeof(ouro_otel_span_t));
      g_pending_count = OURO_OTEL_MAX_PENDING - 1;
   }
   g_pending[g_pending_count++] = *span;
   pthread_mutex_unlock(&g_mu);
}

void ouro_otel_span_end(ouro_otel_span_t *span, int error)
{
   if (!span || !ouro_otel_is_enabled())
      return;
   span->end_ns = ouro_otel_now_ns();
   span->status_code = error ? 2 : 1;
   ouro_otel_span_enqueue(span);
}

static int otel_append_raw(char **buf, size_t *len, size_t *cap, const char *s, size_t n)
{
   if (*len + n + 1 >= *cap)
   {
      size_t nc = *cap + n + 512;
      char *nb = realloc(*buf, nc);
      if (!nb)
         return 0;
      *buf = nb;
      *cap = nc;
   }
   memcpy(*buf + *len, s, n);
   *len += n;
   (*buf)[*len] = '\0';
   return 1;
}

static int otel_append_json_str(char **buf, size_t *len, size_t *cap, const char *s)
{
   if (!s)
      return 1;
   for (const unsigned char *p = (const unsigned char *)s; *p; p++)
   {
      char esc[8];
      size_t en = 0;
      switch (*p)
      {
      case '"':
         esc[0] = '\\';
         esc[1] = '"';
         en = 2;
         break;
      case '\\':
         esc[0] = '\\';
         esc[1] = '\\';
         en = 2;
         break;
      case '\b':
         esc[0] = '\\';
         esc[1] = 'b';
         en = 2;
         break;
      case '\f':
         esc[0] = '\\';
         esc[1] = 'f';
         en = 2;
         break;
      case '\n':
         esc[0] = '\\';
         esc[1] = 'n';
         en = 2;
         break;
      case '\r':
         esc[0] = '\\';
         esc[1] = 'r';
         en = 2;
         break;
      case '\t':
         esc[0] = '\\';
         esc[1] = 't';
         en = 2;
         break;
      default:
         if (*p < 0x20)
         {
            en = (size_t)snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)*p);
         }
         else
         {
            esc[0] = (char)*p;
            en = 1;
         }
         break;
      }
      if (!otel_append_raw(buf, len, cap, esc, en))
         return 0;
   }
   return 1;
}

static int append_span_json(char **buf, size_t *cap, size_t *len, const ouro_otel_span_t *s)
{
   const size_t CHUNK = 4096;

   if (*len + CHUNK >= *cap)
   {
      size_t new_cap = *cap + CHUNK * 4;
      char *nb = realloc(*buf, new_cap);
      if (!nb)
         return 0;
      *buf = nb;
      *cap = new_cap;
   }

   char tmp[512];
   size_t n;

   (*buf)[(*len)++] = '{';

   n = (size_t)snprintf(tmp, sizeof(tmp), "\"traceId\":\"%s\"", s->trace_id);
   if (*len + n + 1 >= *cap)
   {
      size_t nc = *cap + n + 512;
      char *nb = realloc(*buf, nc);
      if (!nb)
         return 0;
      *buf = nb;
      *cap = nc;
   }
   memcpy(*buf + *len, tmp, n);
   *len += n;

   n = (size_t)snprintf(tmp, sizeof(tmp), ",\"spanId\":\"%s\"", s->span_id);
   if (*len + n + 1 >= *cap)
   {
      size_t nc = *cap + n + 512;
      char *nb = realloc(*buf, nc);
      if (!nb)
         return 0;
      *buf = nb;
      *cap = nc;
   }
   memcpy(*buf + *len, tmp, n);
   *len += n;

   if (s->parent_span_id[0])
   {
      n = (size_t)snprintf(tmp, sizeof(tmp), ",\"parentSpanId\":\"%s\"", s->parent_span_id);
      if (*len + n + 1 >= *cap)
      {
         size_t nc = *cap + n + 512;
         char *nb = realloc(*buf, nc);
         if (!nb)
            return 0;
         *buf = nb;
         *cap = nc;
      }
      memcpy(*buf + *len, tmp, n);
      *len += n;
   }

   if (!otel_append_raw(buf, len, cap, ",\"name\":\"", 9) ||
       !otel_append_json_str(buf, len, cap, s->name))
      return 0;

   n = (size_t)snprintf(tmp, sizeof(tmp),
                        "\",\"kind\":1"
                        ",\"startTimeUnixNano\":\"%llu\""
                        ",\"endTimeUnixNano\":\"%llu\""
                        ",\"status\":{\"code\":%d}",
                        s->start_ns, s->end_ns, s->status_code);
   if (!otel_append_raw(buf, len, cap, tmp, n))
      return 0;

   if (s->attr_count > 0)
   {
      if (!otel_append_raw(buf, len, cap, ",\"attributes\":[", 15))
         return 0;

      for (int i = 0; i < s->attr_count; i++)
      {
         if (i > 0 && !otel_append_raw(buf, len, cap, ",", 1))
            return 0;
         if (!otel_append_raw(buf, len, cap, "{\"key\":\"", 8) ||
             !otel_append_json_str(buf, len, cap, s->attrs[i].k) ||
             !otel_append_raw(buf, len, cap, "\",\"value\":{\"stringValue\":\"", 26) ||
             !otel_append_json_str(buf, len, cap, s->attrs[i].v) ||
             !otel_append_raw(buf, len, cap, "\"}}", 3))
            return 0;
      }

      if (!otel_append_raw(buf, len, cap, "]", 1))
         return 0;
   }

   if (*len + 4 >= *cap)
   {
      size_t nc = *cap + 64;
      char *nb = realloc(*buf, nc);
      if (!nb)
         return 0;
      *buf = nb;
      *cap = nc;
   }
   (*buf)[(*len)++] = '}';
   (*buf)[*len] = '\0';
   return 1;
}

char *ouro_otel_build_json(const ouro_otel_span_t *spans, int count, const char *service_name,
                           const char *scope_name)
{
   if (!spans || count < 0)
      return NULL;
   const char *svc = (service_name && service_name[0]) ? service_name : "ouroboros";
   const char *scope = (scope_name && scope_name[0]) ? scope_name : "ouroboros";

   size_t cap = (size_t)count * 4096 + 512;
   char *buf = malloc(cap);
   if (!buf)
      return NULL;
   size_t len = 0;

   const char *hdr1 = "{\"resourceSpans\":[{\"resource\":{\"attributes\":["
                      "{\"key\":\"service.name\",\"value\":{\"stringValue\":\"";
   const char *hdr2 = "\"}}]},\"scopeSpans\":[{\"scope\":{\"name\":\"";
   const char *hdr3 = "\"},\"spans\":[";
   const char *ftr = "]}]}]}";

   if (!otel_append_raw(&buf, &len, &cap, hdr1, strlen(hdr1)) ||
       !otel_append_json_str(&buf, &len, &cap, svc) ||
       !otel_append_raw(&buf, &len, &cap, hdr2, strlen(hdr2)) ||
       !otel_append_json_str(&buf, &len, &cap, scope) ||
       !otel_append_raw(&buf, &len, &cap, hdr3, strlen(hdr3)))
   {
      free(buf);
      return NULL;
   }

   for (int i = 0; i < count; i++)
   {
      if (i > 0)
      {
         if (len + 4 >= cap)
         {
            size_t nc = cap + 64;
            char *nb = realloc(buf, nc);
            if (!nb)
            {
               free(buf);
               return NULL;
            }
            buf = nb;
            cap = nc;
         }
         buf[len++] = ',';
         buf[len] = '\0';
      }
      if (!append_span_json(&buf, &cap, &len, &spans[i]))
      {
         free(buf);
         return NULL;
      }
   }

   size_t f = strlen(ftr);
   if (len + f + 4 >= cap)
   {
      size_t nc = cap + f + 16;
      char *nb = realloc(buf, nc);
      if (!nb)
      {
         free(buf);
         return NULL;
      }
      buf = nb;
      cap = nc;
   }
   memcpy(buf + len, ftr, f);
   len += f;
   buf[len] = '\0';
   return buf;
}

void ouro_otel_flush(void)
{
   pthread_mutex_lock(&g_mu);
   if (g_endpoint[0] == '\0' || g_pending_count == 0)
   {
      pthread_mutex_unlock(&g_mu);
      return;
   }

   int count = g_pending_count;
   ouro_otel_span_t *copy = malloc((size_t)count * sizeof(ouro_otel_span_t));
   if (!copy)
   {
      g_pending_count = 0;
      pthread_mutex_unlock(&g_mu);
      return;
   }
   memcpy(copy, g_pending, (size_t)count * sizeof(ouro_otel_span_t));
   g_pending_count = 0;
   char endpoint[sizeof(g_endpoint)];
   snprintf(endpoint, sizeof(endpoint), "%s", g_endpoint);
   char svc_name[sizeof(g_service_name)];
   snprintf(svc_name, sizeof(g_service_name), "%s", g_service_name);
   char scope_name[sizeof(g_scope_name)];
   snprintf(scope_name, sizeof(scope_name), "%s", g_scope_name);
   int (*post_fn)(const char *, const char *, int, void *) = g_hooks.post_json;
   void (*log_fn)(const char *, void *) = g_hooks.log_debug;
   void *ctx = g_hooks.ctx;
   pthread_mutex_unlock(&g_mu);

   char *payload = ouro_otel_build_json(copy, count, svc_name, scope_name);
   free(copy);
   if (!payload)
      return;

   char url[sizeof(g_endpoint) + 16];
   snprintf(url, sizeof(url), "%s/v1/traces", endpoint);

   int http_status = post_fn ? post_fn(url, payload, 2000, ctx) : -1;
   free(payload);

   if (log_fn)
   {
      char msg[640];
      if (http_status < 0 || (http_status != 200 && http_status != 204))
         snprintf(msg, sizeof(msg), "export to %s returned %d (dropped %d spans)", url, http_status,
                  count);
      else
         snprintf(msg, sizeof(msg), "exported %d spans to %s", count, url);
      log_fn(msg, ctx);
   }
}
