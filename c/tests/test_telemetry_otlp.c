/* test_telemetry_otlp.c: unit + real-host tests for the C D16 OTLP exporter. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ouroboros/host.h>
#include <ouroboros/local_attach.h>
#include <ouroboros/telemetry.h>
#include <ouroboros/telemetry_otlp.h>
#include <ouroboros/version.h>

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct
{
   int status;
   int calls;
   char *last_body;
} mock_collector_t;

static int mock_post(const char *json, size_t len, void *ctx)
{
   mock_collector_t *m = (mock_collector_t *)ctx;
   m->calls++;
   free(m->last_body);
   m->last_body = (char *)malloc(len + 1);
   assert(m->last_body != NULL);
   memcpy(m->last_body, json, len + 1);
   return m->status;
}

static ouro_attach_status_t grant_exporter(void *ctx, ouro_host_t *host, uint32_t slot,
                                           const ouro_attach_request_t *req)
{
   (void)ctx;
   if (req->principal_ref == 7)
      assert(ouro_host_grant_telemetry(host, slot) == OURO_HOST_OK);
   return OURO_ATTACH_OK;
}

typedef struct
{
   ouro_host_t *h;
   int fd;
} serve_arg_t;

static void *serve_one(void *p)
{
   serve_arg_t *s = (serve_arg_t *)p;
   (void)ouro_host_serve_attach(s->h, s->fd);
   return NULL;
}

static void test_build_json_event_gap_malformed(void)
{
   uint8_t ev[OURO_TELEMETRY_RECORD_LEN];
   uint8_t gap[OURO_TELEMETRY_RECORD_LEN];
   uint8_t bad[OURO_TELEMETRY_RECORD_LEN];
   memset(bad, 0xFF, sizeof(bad));

   ouro_frame_t f = {
       .hdr_flags = OURO_F_NOTIFICATION | OURO_F_INLINE,
       .wire_version = OURO_WIRE_VERSION,
       .event_kind = 900,
       .seq = 42,
       .payload_len = 16,
       .payload_ref = OURO_WIRE_HDR_LEN,
       .src_handle = 3,
       .principal_ref = 77,
   };
   ouro_telemetry_encode(ev, OURO_TELEMETRY_RECORD_EVENT, 1700000000000000001ull, 0, &f);
   ouro_telemetry_encode(gap, OURO_TELEMETRY_RECORD_GAP, 1700000000000000002ull, 5, NULL);

   const uint8_t *recs[3] = {ev, gap, bad};
   size_t len = 0;
   char *json = ouro_telemetry_otlp_build_json(recs, 3, 1700000000000000999ull, "svc\"test",
                                               "scope\\test", &len);
   assert(json != NULL && len > 0);
   assert(strstr(json, "\"svc\\\"test\"") != NULL);
   assert(strstr(json, "\"scope\\\\test\"") != NULL);
   assert(strstr(json, "\"eventName\":\"ouro.ring.event\"") != NULL);
   assert(strstr(json, "\"key\":\"ouro.seq\",\"value\":{\"intValue\":\"42\"}") != NULL);
   assert(strstr(json, "\"key\":\"ouro.event.kind\",\"value\":{\"intValue\":\"900\"}") != NULL);
   assert(strstr(json, "\"key\":\"ouro.message.type\",\"value\":{\"stringValue\":\"notification\"}") !=
          NULL);
   assert(strstr(json, "\"eventName\":\"ouro.ring.gap\"") != NULL);
   assert(strstr(json, "\"key\":\"ouro.lost\",\"value\":{\"intValue\":\"5\"}") != NULL);
   assert(strstr(json, "\"eventName\":\"ouro.ring.malformed\"") != NULL);
   free(json);
}

static void test_drain_release_only_on_2xx(void)
{
   ouro_host_config_t hcfg;
   memset(&hcfg, 0, sizeof(hcfg));
   hcfg.max_slots = 4;
   hcfg.slot_size = 256;
   hcfg.inline_budget = 192;
   hcfg.queue_capacity = 64;
   hcfg.arena_size = 64 * 1024;

   ouro_host_t host;
   assert(ouro_host_create(&host, &hcfg, NULL, NULL) == OURO_HOST_OK);
   ouro_host_set_attach_hook(&host, grant_exporter, NULL);
   assert(ouro_host_telemetry_enable(&host, 64) == OURO_HOST_OK);

   int sv[2];
   assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
   serve_arg_t sa = {.h = &host, .fd = sv[1]};
   pthread_t thr;
   assert(pthread_create(&thr, NULL, serve_one, &sa) == 0);

   ouro_client_t exporter_client;
   ouro_telemetry_reader_t reader;
   int granted = 0;
   assert(ouro_client_attach_telemetry(sv[0], &exporter_client, 1, 7, &reader, &granted) ==
          OURO_CLIENT_OK);
   assert(granted == 1);
   pthread_join(thr, NULL);
   close(sv[0]);
   close(sv[1]);

   ouro_client_t producer;
   assert(ouro_host_attach_local(&host, &producer, 1) == OURO_CLIENT_OK);

   const char *secret_payload = "payload-must-never-leak";
   assert(ouro_client_publish(&producer, 1000, secret_payload, strlen(secret_payload)) ==
          OURO_CLIENT_OK);
   ouro_host_pump(&host);

   assert(ouro_telemetry_available(&reader) >= 1);

   mock_collector_t col = {.status = 503, .calls = 0, .last_body = NULL};
   ouro_telemetry_otlp_config_t cfg = {
       .service_name = "test-ring",
       .post_fn = mock_post,
       .post_ctx = &col,
   };

   /* Refused export must NOT release records */
   uint64_t released = 99;
   assert(ouro_telemetry_otlp_drain(&reader, &cfg, &released) != 0);
   assert(released == 0);
   assert(ouro_telemetry_available(&reader) >= 1);

   /* Accepted export releases records and contains no payload bytes */
   col.status = 200;
   assert(ouro_telemetry_otlp_drain(&reader, &cfg, &released) == 0);
   assert(released >= 1);
   assert(ouro_telemetry_available(&reader) == 0);
   assert(col.last_body != NULL);
   assert(strstr(col.last_body, "payload-must-never-leak") == NULL);
   assert(strstr(col.last_body, "\"key\":\"ouro.event.kind\",\"value\":{\"intValue\":\"1000\"}") !=
          NULL);

   free(col.last_body);
   ouro_client_detach(&producer);
   ouro_telemetry_reader_close(&reader);
   ouro_client_detach(&exporter_client);
   ouro_host_destroy(&host);
}

int main(void)
{
   assert(strcmp(ouro_version_string(), OURO_VERSION_STRING) == 0);
   assert(OURO_VERSION_MAJOR == 0 && OURO_VERSION_MINOR == 16);
   test_build_json_event_gap_malformed();
   test_drain_release_only_on_2xx();
   puts("telemetry_otlp tests: OTLP/HTTP JSON serialization and D16 drain passed");
   return 0;
}
