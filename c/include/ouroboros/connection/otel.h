#ifndef OUROBOROS_CONNECTION_OTEL_H
#define OUROBOROS_CONNECTION_OTEL_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_OTEL_MAX_ATTRS 12
#define OURO_OTEL_MAX_PENDING 128

typedef struct
{
   char trace_id[33];       /* 128-bit lowercase hex, null-terminated */
   char span_id[17];        /* 64-bit lowercase hex, null-terminated */
   char parent_span_id[17]; /* empty string when this is a root span */
   char name[128];
   unsigned long long start_ns; /* nanoseconds since Unix epoch */
   unsigned long long end_ns;
   int status_code; /* 0=unset, 1=ok, 2=error */

   struct
   {
      char k[64];
      char v[256];
   } attrs[OURO_OTEL_MAX_ATTRS];
   int attr_count;
} ouro_otel_span_t;

typedef struct
{
   /* Required for export: POST JSON payload to url with timeout_ms.
    * Return HTTP status code (e.g. 200/204 on success) or < 0 on transport error. */
   int (*post_json)(const char *url, const char *payload, int timeout_ms, void *ctx);
   /* Optional: fill buf with len cryptographically random bytes; return 0 on success.
    * If NULL, reads from /dev/urandom on POSIX. */
   int (*random_bytes)(void *buf, size_t len, void *ctx);
   /* Optional: debug log callback. */
   void (*log_debug)(const char *msg, void *ctx);
   void *ctx;
} ouro_otel_hooks_t;

/* Register hooks used by ouro_otel_* (safe to call before ouro_otel_init). */
void ouro_otel_set_hooks(const ouro_otel_hooks_t *hooks);

/* Initialize OTLP/HTTP JSON trace export.
 * Pass endpoint == NULL or "" to disable.
 * service_name defaults to "ouroboros", scope_name defaults to "ouroboros".
 * session_id, if non-empty, derives a stable 128-bit hex trace_id. */
void ouro_otel_init(const char *endpoint, const char *service_name, const char *scope_name,
                    const char *session_id);

/* Returns 1 if export is enabled, 0 otherwise. */
int ouro_otel_is_enabled(void);

/* Current wall-clock time in nanoseconds since Unix epoch. */
unsigned long long ouro_otel_now_ns(void);

/* Generate 2*bytes lowercase hex chars (+ NUL) into buf (bytes <= 16). Returns 0 on success. */
int ouro_otel_gen_hex_id(char *buf, size_t bytes);

/* Copy current session trace_id into out (up to cap bytes). */
void ouro_otel_get_trace_id(char *out, size_t cap);

/* Begin a span with current trace_id, random span_id, optional parent_span_id, and start_ns. */
void ouro_otel_span_start(ouro_otel_span_t *span, const char *name, const char *parent_span_id);

/* Add string / integer attributes (silently ignored when full). */
void ouro_otel_span_attr_s(ouro_otel_span_t *span, const char *key, const char *value);
void ouro_otel_span_attr_i(ouro_otel_span_t *span, const char *key, long value);

/* Enqueue a pre-populated span into the pending ring buffer (no-op if disabled). */
void ouro_otel_span_enqueue(const ouro_otel_span_t *span);

/* Record end_ns, set status_code (error ? 2 : 1), and enqueue into pending buffer. */
void ouro_otel_span_end(ouro_otel_span_t *span, int error);

/* Build an OTLP/HTTP JSON payload for the given spans. Caller frees result. */
char *ouro_otel_build_json(const ouro_otel_span_t *spans, int count, const char *service_name,
                           const char *scope_name);

/* Drain pending spans and POST them to {endpoint}/v1/traces via post_json hook. */
void ouro_otel_flush(void);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_OTEL_H */
