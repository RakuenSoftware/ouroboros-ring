/* test_connection_v012.c: unit tests for v0.12.0 ouroboros-connection additions. */
#include "ouroboros/connection/proxy.h"
#ifdef OURO_TEST_UNIX
#include "ouroboros/connection/login_throttle.h"
#endif
#ifdef OURO_TEST_OPENSSL
#include "ouroboros/connection/http_client.h"
#include "ouroboros/connection/kek_cache.h"
#include "ouroboros/connection/witness_signer.h"
#include "ouroboros/connection/ws.h"
#endif

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_proxy(void)
{
    ouro_proxy_config_t cfg;
    assert(ouro_proxy_parse_url("http://user:pass@proxy.corp:3128", &cfg) == 0);
    assert(strcmp(cfg.host, "proxy.corp") == 0);
    assert(cfg.port == 3128);
    assert(strcmp(cfg.auth, "user:pass") == 0);

    ouro_proxy_bootstrap_t pb;
    memset(&pb, 0, sizeof(pb));
    pb.has_proxy = 1;
    snprintf(pb.no_proxy, sizeof(pb.no_proxy), "localhost,.internal.corp,exact.org");
    assert(ouro_proxy_should_use(&pb, "localhost") == 0);
    assert(ouro_proxy_should_use(&pb, "api.internal.corp") == 0);
    assert(ouro_proxy_should_use(&pb, "internal.corp") == 1);
    assert(ouro_proxy_should_use(&pb, "exact.org") == 0);
    assert(ouro_proxy_should_use(&pb, "sub.exact.org") == 0);
    assert(ouro_proxy_should_use(&pb, "example.com") == 1);
}

#ifdef OURO_TEST_UNIX
static void test_login_throttle(void)
{
    ouro_login_throttle_set_seed_for_test(42);
    ouro_login_throttle_set_peer("127.0.0.1");
    assert(ouro_login_throttle_peer_is_loopback() == 1);
    assert(ouro_login_throttle_check("alice", 1000) == 0);
    for (int i = 0; i < OURO_LOGIN_THROTTLE_BUDGET; i++)
        ouro_login_throttle_record_failure("alice", 1000 + i);
    assert(ouro_login_throttle_check("alice", 1005) > 0);
    ouro_login_throttle_record_success("alice");
    assert(ouro_login_throttle_check("alice", 1005) == 0);
    ouro_login_throttle_reset();
}
#endif

#ifdef OURO_TEST_OPENSSL
static void test_kek_cache(void)
{
    ouro_kek_cache_clear();
    uint8_t kek[OURO_KEK_LEN];
    memset(kek, 0xAB, sizeof(kek));
    assert(ouro_kek_cache_put("user:alice", kek, 100) == 0);
    assert(ouro_kek_cache_has("user:alice", 200) == 1);
    assert(ouro_kek_cache_count(200) == 1);
    uint8_t out[OURO_KEK_LEN];
    assert(ouro_kek_cache_get("user:alice", 200, out) == 0);
    assert(memcmp(out, kek, OURO_KEK_LEN) == 0);
    assert(ouro_kek_cache_get("user:alice", 100 + OURO_KEK_CACHE_TTL_SECONDS, out) == -1);
    ouro_kek_cache_clear();
}

static void test_witness_signer(void)
{
    uint8_t kek[32];
    memset(kek, 0x42, sizeof(kek));
    uint8_t pub1[32], id1[16], pub2[32], id2[16];
    assert(ouro_witness_signer_identity_from_kek(kek, "test-seed-v1", "test-id:", pub1, id1) == 0);
    assert(ouro_witness_signer_identity_from_kek(kek, "test-seed-v1", "test-id:", pub2, id2) == 0);
    assert(memcmp(pub1, pub2, 32) == 0);
    assert(memcmp(id1, id2, 16) == 0);

    uint8_t sig[64];
    const uint8_t msg[] = "checkpoint-root";
    assert(ouro_witness_signer_sign_from_kek(kek, "test-seed-v1", msg, sizeof(msg), sig) == 0);
}

static void test_ws_upgrade_detect(void)
{
    const char *req =
        "GET /v1/events HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    assert(ouro_ws_is_upgrade(req) == 1);
    assert(ouro_ws_is_upgrade("GET / HTTP/1.1\r\nHost: x\r\n\r\n") == 0);
}

static ouro_http_gate_t on_headers(const ouro_http_response_t *resp, void *ctx)
{
    int *status = (int *)ctx;
    *status = resp->status;
    return OURO_HTTP_GATE_DELIVER;
}

static ouro_http_body_action_t on_body(const unsigned char *bytes, size_t len, void *ctx)
{
    (void)bytes;
    (void)len;
    (void)ctx;
    return OURO_HTTP_BODY_CONTINUE;
}

static void test_http_client_parser(void)
{
    int status = 0;
    ouro_http_response_parser_t *p = NULL;
    assert(ouro_http_response_parser_init(&p, 1024, on_headers, on_body, &status) == OURO_HTTP_OK);
    const char *raw = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    assert(ouro_http_response_parser_feed(p, (const unsigned char *)raw, strlen(raw)) ==
           OURO_HTTP_MORE);
    assert(ouro_http_response_parser_finish_eof(p) == OURO_HTTP_OK);
    assert(status == 200);
    ouro_http_response_parser_free(&p);
}
#endif

int main(void)
{
    test_proxy();
#ifdef OURO_TEST_UNIX
    test_login_throttle();
#endif
#ifdef OURO_TEST_OPENSSL
    test_kek_cache();
    test_witness_signer();
    test_ws_upgrade_detect();
    test_http_client_parser();
#endif
    printf("test_connection_v012: PASS\n");
    return 0;
}
