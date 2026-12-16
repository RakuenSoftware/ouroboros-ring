/* telemetry_otlp.c: native C D16 OTLP/HTTP JSON logs exporter. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <ouroboros/telemetry_otlp.h>

#include <inttypes.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct
{
   char *data;
   size_t len;
   size_t cap;
   int oom;
} json_buf_t;

static void jbuf_reserve(json_buf_t *b, size_t need)
{
   if (b->oom)
      return;
   if (b->len + need + 1 <= b->cap)
      return;
   size_t ncap = b->cap ? b->cap : 4096;
   while (ncap < b->len + need + 1)
   {
      if (ncap > (SIZE_MAX / 2))
      {
         b->oom = 1;
         return;
      }
      ncap *= 2;
   }
   char *nb = (char *)realloc(b->data, ncap);
   if (!nb)
   {
      b->oom = 1;
      return;
   }
   b->data = nb;
   b->cap = ncap;
}

static void jbuf_raw(json_buf_t *b, const char *s, size_t n)
{
   jbuf_reserve(b, n);
   if (b->oom)
      return;
   memcpy(b->data + b->len, s, n);
   b->len += n;
   b->data[b->len] = '\0';
}

static void jbuf_str(json_buf_t *b, const char *s)
{
   jbuf_raw(b, s, strlen(s));
}

/* Append RFC 8259 quoted JSON string. */
static void jbuf_quoted(json_buf_t *b, const char *s)
{
   if (!s)
      s = "";
   jbuf_raw(b, "\"", 1);
   for (const unsigned char *p = (const unsigned char *)s; *p; p++)
   {
      unsigned char c = *p;
      if (c == '"')
         jbuf_raw(b, "\\\"", 2);
      else if (c == '\\')
         jbuf_raw(b, "\\\\", 2);
      else if (c == '\b')
         jbuf_raw(b, "\\b", 2);
      else if (c == '\f')
         jbuf_raw(b, "\\f", 2);
      else if (c == '\n')
         jbuf_raw(b, "\\n", 2);
      else if (c == '\r')
         jbuf_raw(b, "\\r", 2);
      else if (c == '\t')
         jbuf_raw(b, "\\t", 2);
      else if (c < 0x20)
      {
         char esc[7];
         snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
         jbuf_raw(b, esc, 6);
      }
      else
      {
         char ch = (char)c;
         jbuf_raw(b, &ch, 1);
      }
   }
   jbuf_raw(b, "\"", 1);
}

static void jbuf_u64_str(json_buf_t *b, uint64_t v)
{
   char tmp[32];
   int n = snprintf(tmp, sizeof(tmp), "\"%" PRIu64 "\"", v);
   if (n > 0)
      jbuf_raw(b, tmp, (size_t)n);
}

static void jbuf_attr_str(json_buf_t *b, int *first, const char *key, const char *val)
{
   if (!*first)
      jbuf_raw(b, ",", 1);
   *first = 0;
   jbuf_str(b, "{\"key\":");
   jbuf_quoted(b, key);
   jbuf_str(b, ",\"value\":{\"stringValue\":");
   jbuf_quoted(b, val);
   jbuf_str(b, "}}");
}

static void jbuf_attr_i64(json_buf_t *b, int *first, const char *key, int64_t val)
{
   if (!*first)
      jbuf_raw(b, ",", 1);
   *first = 0;
   char tmp[32];
   int n = snprintf(tmp, sizeof(tmp), "%" PRId64, val);
   jbuf_str(b, "{\"key\":");
   jbuf_quoted(b, key);
   jbuf_str(b, ",\"value\":{\"intValue\":\"");
   if (n > 0)
      jbuf_raw(b, tmp, (size_t)n);
   jbuf_str(b, "\"}}");
}

static void jbuf_attr_bool(json_buf_t *b, int *first, const char *key, int val)
{
   if (!*first)
      jbuf_raw(b, ",", 1);
   *first = 0;
   jbuf_str(b, "{\"key\":");
   jbuf_quoted(b, key);
   jbuf_str(b, ",\"value\":{\"boolValue\":");
   jbuf_str(b, val ? "true" : "false");
   jbuf_str(b, "}}");
}

static const char *frame_pattern(uint16_t flags)
{
   if (flags & OURO_F_NOTIFICATION)
      return "notification";
   if (flags & OURO_F_REQUEST)
      return "request";
   if (flags & OURO_F_REPLY)
      return "reply";
   if (flags & OURO_F_CANCEL)
      return "cancel";
   return "invalid";
}

static const char *frame_placement(uint16_t flags)
{
   if (flags & OURO_F_INLINE)
      return "inline";
   if (flags & OURO_F_ARENA)
      return "arena";
   return "none";
}

static uint64_t realtime_now_ns(void)
{
   struct timespec ts;
   if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
      return 0;
   return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void append_log_record(json_buf_t *b, const uint8_t *raw, uint64_t observed_ns)
{
   ouro_telemetry_record_t rec;
   ouro_telemetry_result_t rc = raw ? ouro_telemetry_decode(raw, &rec) : OURO_TELEMETRY_ERR_LAYOUT;

   jbuf_str(b, "{");
   if (rc != OURO_TELEMETRY_OK)
   {
      jbuf_str(b, "\"timeUnixNano\":");
      jbuf_u64_str(b, observed_ns);
      jbuf_str(b, ",\"observedTimeUnixNano\":");
      jbuf_u64_str(b, observed_ns);
      jbuf_str(b, ",\"severityNumber\":17,\"severityText\":\"ERROR\"");
      jbuf_str(b, ",\"eventName\":\"ouro.ring.malformed\"");
      jbuf_str(b, ",\"body\":{\"stringValue\":\"malformed ring telemetry record\"}");
      jbuf_str(b, ",\"attributes\":[]}");
      return;
   }

   jbuf_str(b, "\"timeUnixNano\":");
   jbuf_u64_str(b, rec.realtime_ns);
   jbuf_str(b, ",\"observedTimeUnixNano\":");
   jbuf_u64_str(b, observed_ns);

   if (rec.type == OURO_TELEMETRY_RECORD_GAP)
   {
      jbuf_str(b, ",\"severityNumber\":13,\"severityText\":\"WARN\"");
      jbuf_str(b, ",\"eventName\":\"ouro.ring.gap\"");
      jbuf_str(b, ",\"body\":{\"stringValue\":\"ring telemetry lost records\"}");
      jbuf_str(b, ",\"attributes\":[");
      int first = 1;
      jbuf_attr_i64(b, &first, "ouro.lost", (int64_t)rec.lost);
      jbuf_str(b, "]}");
      return;
   }

   const ouro_frame_t *f = &rec.frame;
   int warn = (f->event_kind == OURO_KIND_OVERFLOW || f->event_kind == OURO_KIND_PRODUCER_REAPED ||
               f->event_kind == OURO_KIND_CAPABILITY_DENIED);
   int control = (f->hdr_flags & OURO_F_CONTROL) != 0;

   if (warn)
      jbuf_str(b, ",\"severityNumber\":13,\"severityText\":\"WARN\"");
   else
      jbuf_str(b, ",\"severityNumber\":9,\"severityText\":\"INFO\"");

   jbuf_str(b, ",\"eventName\":\"ouro.ring.event\"");
   jbuf_str(b, ",\"body\":{\"stringValue\":\"ring event\"}");
   jbuf_str(b, ",\"attributes\":[");
   int first = 1;
   jbuf_attr_i64(b, &first, "ouro.seq", (int64_t)f->seq);
   jbuf_attr_i64(b, &first, "ouro.event.kind", (int64_t)f->event_kind);
   jbuf_attr_str(b, &first, "ouro.message.type", frame_pattern(f->hdr_flags));
   jbuf_attr_str(b, &first, "ouro.payload.placement", frame_placement(f->hdr_flags));
   jbuf_attr_i64(b, &first, "ouro.payload.bytes", (int64_t)f->payload_len);
   jbuf_attr_i64(b, &first, "ouro.principal_ref", (int64_t)f->principal_ref);
   jbuf_attr_i64(b, &first, "ouro.source.handle", (int64_t)f->src_handle);
   jbuf_attr_bool(b, &first, "ouro.control", control);
   if (f->correlation_id != 0)
      jbuf_attr_i64(b, &first, "ouro.correlation_id", (int64_t)f->correlation_id);
   if (control)
      jbuf_attr_i64(b, &first, "ouro.destination.handle", (int64_t)f->dst_handle);
   jbuf_str(b, "]}");
}

char *ouro_telemetry_otlp_build_json(const uint8_t *const *raw_records, size_t count,
                                     uint64_t observed_ns, const char *service_name,
                                     const char *scope_name, size_t *out_len)
{
   if (out_len)
      *out_len = 0;
   if (!service_name || !service_name[0])
      service_name = "ouroboros-ring";
   if (!scope_name || !scope_name[0])
      scope_name = "ouroboros-ring/telemetry-otlp";

   json_buf_t b = {0};
   jbuf_str(&b, "{\"resourceLogs\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\","
                "\"value\":{\"stringValue\":");
   jbuf_quoted(&b, service_name);
   jbuf_str(&b, "}}]},\"scopeLogs\":[{\"scope\":{\"name\":");
   jbuf_quoted(&b, scope_name);
   jbuf_str(&b, "},\"logRecords\":[");

   for (size_t i = 0; i < count; i++)
   {
      if (i > 0)
         jbuf_raw(&b, ",", 1);
      append_log_record(&b, raw_records ? raw_records[i] : NULL, observed_ns);
   }

   jbuf_str(&b, "]}]}]}");
   if (b.oom)
   {
      free(b.data);
      return NULL;
   }
   if (out_len)
      *out_len = b.len;
   return b.data;
}

int ouro_telemetry_otlp_drain(ouro_telemetry_reader_t *reader,
                              const ouro_telemetry_otlp_config_t *cfg, uint64_t *released_out)
{
   if (released_out)
      *released_out = 0;
   if (!reader || !cfg || !cfg->post_fn)
      return -1;

   uint64_t avail = ouro_telemetry_available(reader);
   if (avail == 0)
      return 0;

   size_t max_batch = cfg->max_batch ? cfg->max_batch : OURO_TELEMETRY_OTLP_DEFAULT_MAX_BATCH;
   size_t n = avail > (uint64_t)max_batch ? max_batch : (size_t)avail;

   const uint8_t **ptrs = (const uint8_t **)malloc(n * sizeof(*ptrs));
   if (!ptrs)
      return -1;
   for (size_t i = 0; i < n; i++)
      ptrs[i] = ouro_telemetry_peek(reader, (uint64_t)i);

   size_t json_len = 0;
   char *json = ouro_telemetry_otlp_build_json(ptrs, n, realtime_now_ns(), cfg->service_name,
                                               cfg->scope_name, &json_len);
   free(ptrs);
   if (!json)
      return -1;

   int status = cfg->post_fn(json, json_len, cfg->post_ctx);
   free(json);

   if (status < 200 || status >= 300)
      return -1;

   ouro_telemetry_release(reader, (uint64_t)n);
   if (released_out)
      *released_out = (uint64_t)n;
   return 0;
}

static int stop_requested(int stop_fd)
{
   if (stop_fd < 0)
      return 0;
   struct pollfd pfd = {.fd = stop_fd, .events = POLLIN};
   return poll(&pfd, 1, 0) > 0;
}

static void sleep_interruptible(int stop_fd, int ms)
{
   if (stop_fd >= 0)
   {
      struct pollfd pfd = {.fd = stop_fd, .events = POLLIN};
      (void)poll(&pfd, 1, ms);
      return;
   }
   struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L};
   nanosleep(&ts, NULL);
}

int ouro_telemetry_otlp_run(ouro_telemetry_reader_t *reader, int stop_fd,
                            const ouro_telemetry_otlp_config_t *cfg)
{
   if (!reader || !cfg || !cfg->post_fn)
      return -1;

   int backoff_ms = 0;
   for (;;)
   {
      if (stop_requested(stop_fd))
         return 0;

      uint64_t released = 0;
      if (ouro_telemetry_otlp_drain(reader, cfg, &released) != 0)
      {
         if (stop_requested(stop_fd))
            return 0;
         if (cfg->error_fn)
            cfg->error_fn("OTLP export failed; retrying with backoff", cfg->error_ctx);
         backoff_ms = backoff_ms == 0 ? 100 : (backoff_ms * 2 > 5000 ? 5000 : backoff_ms * 2);
         sleep_interruptible(stop_fd, backoff_ms);
         continue;
      }

      backoff_ms = 0;
      if (released > 0)
         continue;

      int wrc = ouro_telemetry_wait(reader, stop_fd, -1);
      if (stop_requested(stop_fd))
         return 0;
      if (wrc < 0)
         return 1;
   }
}
