/* test_connection_v015.c: v0.15.0 connection tests (instance handles + otel JSON escaping). */
#include <ouroboros/connection/http1.h>
#include <ouroboros/connection/http1_server.h>
#include <ouroboros/connection/login_throttle.h>
#include <ouroboros/connection/otel.h>
#ifdef OURO_TEST_OPENSSL
#include <ouroboros/connection/kek_cache.h>
#endif

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef OURO_TEST_UNIX
static void test_login_throttle_instances(void)
{
   ouro_login_throttle_t *a = ouro_login_throttle_create();
   ouro_login_throttle_t *b = ouro_login_throttle_create();
   assert(a != NULL && b != NULL);

   ouro_login_throttle_inst_set_seed_for_test(a, 0x1111ULL);
   ouro_login_throttle_inst_set_seed_for_test(b, 0x2222ULL);

   /* Lock out alice on instance a */
   for (int i = 0; i < OURO_LOGIN_THROTTLE_BUDGET; i++)
      ouro_login_throttle_inst_record_failure(a, "10.0.0.1", "alice", 1000);

   assert(ouro_login_throttle_inst_check(a, "10.0.0.1", "alice", 1001) > 0);
   /* Instance b must remain completely unaffected */
   assert(ouro_login_throttle_inst_check(b, "10.0.0.1", "alice", 1001) == 0);

   /* Success on a clears alice & peer */
   ouro_login_throttle_inst_record_success(a, "10.0.0.1", "alice");
   assert(ouro_login_throttle_inst_check(a, "10.0.0.1", "alice", 1002) == 0);

   ouro_login_throttle_destroy(a);
   ouro_login_throttle_destroy(b);
   ouro_login_throttle_destroy(NULL);
}

#ifdef OURO_TEST_OPENSSL
static void test_kek_cache_instances(void)
{
   ouro_kek_cache_t *c1 = ouro_kek_cache_create();
   ouro_kek_cache_t *c2 = ouro_kek_cache_create();
   assert(c1 != NULL && c2 != NULL);

   uint8_t k1[OURO_KEK_LEN];
   uint8_t k2[OURO_KEK_LEN];
   uint8_t out[OURO_KEK_LEN];
   memset(k1, 0xA1, sizeof(k1));
   memset(k2, 0xB2, sizeof(k2));

   assert(ouro_kek_cache_inst_put(c1, "alice", k1, 5000) == 0);
   assert(ouro_kek_cache_inst_put(c2, "alice", k2, 5000) == 0);

   assert(ouro_kek_cache_inst_count(c1, 5001) == 1);
   assert(ouro_kek_cache_inst_has(c1, "alice", 5001) == 1);
   assert(ouro_kek_cache_inst_get(c1, "alice", 5001, out) == 0);
   assert(memcmp(out, k1, OURO_KEK_LEN) == 0);

   assert(ouro_kek_cache_inst_get(c2, "alice", 5001, out) == 0);
   assert(memcmp(out, k2, OURO_KEK_LEN) == 0);

   /* Evicting from c1 does not affect c2 */
   ouro_kek_cache_inst_evict(c1, "alice");
   assert(ouro_kek_cache_inst_has(c1, "alice", 5002) == 0);
   assert(ouro_kek_cache_inst_has(c2, "alice", 5002) == 1);

   /* TTL expiry on c2 */
   assert(ouro_kek_cache_inst_has(c2, "alice", 5000 + OURO_KEK_CACHE_TTL_SECONDS) == 0);
   assert(ouro_kek_cache_inst_count(c2, 5000 + OURO_KEK_CACHE_TTL_SECONDS) == 0);

   ouro_kek_cache_destroy(c1);
   ouro_kek_cache_destroy(c2);
   ouro_kek_cache_destroy(NULL);
}
#endif

static void test_otel_json_escaping(void)
{
   ouro_otel_span_t span;
   memset(&span, 0, sizeof(span));
   snprintf(span.trace_id, sizeof(span.trace_id), "0123456789abcdef0123456789abcdef");
   snprintf(span.span_id, sizeof(span.span_id), "0123456789abcdef");
   snprintf(span.name, sizeof(span.name), "span \"quoted\" \\ line\n\t\x01");
   span.start_ns = 100;
   span.end_ns = 200;
   span.status_code = 1;
   ouro_otel_span_attr_s(&span, "k\"1", "val\r\n\\\"\x02");

   char *json = ouro_otel_build_json(&span, 1, "svc\"name", "scope\\name");
   assert(json != NULL);
   assert(strstr(json, "\"svc\\\"name\"") != NULL);
   assert(strstr(json, "\"scope\\\\name\"") != NULL);
   assert(strstr(json, "\"span \\\"quoted\\\" \\\\ line\\n\\t\\u0001\"") != NULL);
   assert(strstr(json, "\"k\\\"1\"") != NULL);
   assert(strstr(json, "\"val\\r\\n\\\\\\\"\\u0002\"") != NULL);
   free(json);
}
#endif

int main(void)
{
   /* Verify typedef separation: both http1.h and http1_server.h coexist */
   ouro_http1_read_fn r1 = NULL;
   ouro_http1_server_read_fn r2 = NULL;
   (void)r1;
   (void)r2;

#ifdef OURO_TEST_UNIX
   test_login_throttle_instances();
#ifdef OURO_TEST_OPENSSL
   test_kek_cache_instances();
#endif
   test_otel_json_escaping();
#endif
   puts("connection v0.15 tests: instance handles, otel escaping, and typedef separation passed");
   return 0;
}
