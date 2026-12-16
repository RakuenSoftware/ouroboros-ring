/* ouro_telemetry_otlp.h: native C D16 OTLP/HTTP JSON logs exporter.
 *
 * Drains 128-byte content-free telemetry records from an ouro_telemetry_reader_t,
 * serializes them as an OTLP/HTTP JSON ExportLogsServiceRequest (/v1/logs),
 * delivers them via a caller-supplied POST callback, and releases records from
 * the ring only once the collector accepts them (HTTP 2xx).
 */
#ifndef OUROBOROS_TELEMETRY_OTLP_H
#define OUROBOROS_TELEMETRY_OTLP_H 1

#include <stddef.h>
#include <stdint.h>

#include <ouroboros/telemetry.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_TELEMETRY_OTLP_DEFAULT_MAX_BATCH 2048u

/* Deliver a JSON payload to the OTLP /v1/logs endpoint.
 * Return HTTP status code (200..299 = accepted), or < 0 on transport error. */
typedef int (*ouro_telemetry_otlp_post_fn)(const char *json_payload, size_t json_len, void *ctx);

/* Optional error reporting callback for ouro_telemetry_otlp_run(). */
typedef void (*ouro_telemetry_otlp_error_fn)(const char *msg, void *ctx);

typedef struct
{
   const char *service_name; /* default: "ouroboros-ring" */
   const char *scope_name;   /* default: "ouroboros-ring/telemetry-otlp" */
   size_t max_batch;         /* 0 -> OURO_TELEMETRY_OTLP_DEFAULT_MAX_BATCH */
   ouro_telemetry_otlp_post_fn post_fn;
   void *post_ctx;
   ouro_telemetry_otlp_error_fn error_fn;
   void *error_ctx;
} ouro_telemetry_otlp_config_t;

/* Serialize `count` raw 128-byte telemetry records into an OTLP/HTTP JSON
 * ExportLogsServiceRequest payload. Caller frees the returned NUL-terminated
 * string with free(). Sets *out_len (excluding NUL) when non-NULL.
 * Returns NULL on allocation failure. */
char *ouro_telemetry_otlp_build_json(const uint8_t *const *raw_records, size_t count,
                                     uint64_t observed_ns, const char *service_name,
                                     const char *scope_name, size_t *out_len);

/* Drain up to cfg->max_batch available records in one POST request, releasing
 * them from `reader` only when post_fn returns 2xx (200..299).
 * Returns 0 on success (including 0 available records), -1 on export/alloc failure. */
int ouro_telemetry_otlp_drain(ouro_telemetry_reader_t *reader,
                              const ouro_telemetry_otlp_config_t *cfg, uint64_t *released_out);

/* Run the continuous D16 export loop until `stop_fd` becomes readable (pass -1
 * for none) or the host goes away. Returns 0 on clean stop, 1 if the host
 * exited / epoch changed, or -1 on invalid arguments. */
int ouro_telemetry_otlp_run(ouro_telemetry_reader_t *reader, int stop_fd,
                            const ouro_telemetry_otlp_config_t *cfg);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_TELEMETRY_OTLP_H */
