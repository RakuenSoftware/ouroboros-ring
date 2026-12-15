#include "ouroboros/connection/retry.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifdef OURO_TEST_UNIX
#include "ouroboros/connection/breaker.h"
#include "ouroboros/connection/egress_guard.h"
#include <arpa/inet.h>
#endif

#ifdef OURO_TEST_OPENSSL
#include "ouroboros/connection/jwt_rsa.h"
#endif

static void test_retry(void)
{
   assert(ouro_retry_backoff_ms(0, 500, 10000) == 500);
   assert(ouro_retry_backoff_ms(1, 500, 10000) == 1000);
   assert(ouro_retry_backoff_ms(10, 500, 10000) == 10000);
   assert(ouro_retry_wait_ms(0, NULL, NULL) == 0);
}

#ifdef OURO_TEST_UNIX
static long g_fake_now = 1000;
static long fake_clock(void) { return g_fake_now; }

static void test_breaker_and_egress(void)
{
   ouro_breaker_t *b = ouro_breaker_create(4, 2, 30);
   assert(b != NULL);
   ouro_breaker_set_clock(b, fake_clock);
   assert(ouro_breaker_allow(b, "svc") == 1);
   ouro_breaker_report(b, "svc", 0);
   assert(ouro_breaker_is_open(b, "svc") == 0);
   ouro_breaker_report(b, "svc", 0);
   assert(ouro_breaker_is_open(b, "svc") == 1);
   assert(ouro_breaker_allow(b, "svc") == 0);
   g_fake_now += 31;
   assert(ouro_breaker_allow(b, "svc") == 1); /* single half-open probe */
   assert(ouro_breaker_allow(b, "svc") == 0); /* second concurrent probe blocked */
   ouro_breaker_report(b, "svc", 1);
   assert(ouro_breaker_is_open(b, "svc") == 0);
   ouro_breaker_destroy(b);

   /* SSRF checks: 169.254.169.254 blocked, 8.8.8.8 allowed */
   assert(ouro_egress_ipv4_blocked(0xa9fea9feu) == 1);
   assert(ouro_egress_ipv4_blocked(0x08080808u) == 0);

   struct in6_addr v6;
   assert(inet_pton(AF_INET6, "::ffff:169.254.169.254", &v6) == 1);
   assert(ouro_egress_ipv6_blocked(&v6) == 1);

   char scheme[16], host[128];
   int port = 0;
   const char *err = NULL;
   assert(ouro_egress_split_http_url("https://example.com:8443/v1", scheme, sizeof(scheme), host,
                                     sizeof(host), &port, &err) == 0);
   assert(strcmp(scheme, "https") == 0 && strcmp(host, "example.com") == 0 && port == 8443);
}
#endif

#ifdef OURO_TEST_OPENSSL
static void test_jwt_helpers(void)
{
   const char *h, *p, *s;
   size_t hl, pl, sl;
   const char *tok = "aaa.bbb.ccc";
   assert(ouro_jwt_split_compact(tok, strlen(tok), &h, &hl, &p, &pl, &s, &sl) == 1);
   assert(hl == 3 && pl == 3 && sl == 3);
   assert(ouro_jwt_split_compact("aaa.bbb", 7, &h, &hl, &p, &pl, &s, &sl) == 0);

   const char *json = "{\"exp\": 1700000000, \"sub\": \"user\"}";
   int64_t exp = 0;
   assert(ouro_json_raw_uint((const unsigned char *)json, strlen(json), "exp", &exp) == 1);
   assert(exp == 1700000000);
   assert(ouro_json_has_nul_escape((const unsigned char *)"{\"a\":\"\\u0000\"}", 14) == 1);
}
#endif

int main(void)
{
   test_retry();
#ifdef OURO_TEST_UNIX
   test_breaker_and_egress();
#endif
#ifdef OURO_TEST_OPENSSL
   test_jwt_helpers();
#endif
   return 0;
}
