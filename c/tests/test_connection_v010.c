#include "ouroboros/connection/http1_server.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef OURO_TEST_UNIX
#include "ouroboros/connection/otel.h"
#endif

#ifdef OURO_TEST_SERVER_TLS
#include "ouroboros/connection/pki.h"
#include "ouroboros/connection/server_tls.h"
#include <openssl/crypto.h>
#include <unistd.h>
#endif

typedef struct
{
   const char *data;
   size_t len;
   size_t off;
} mem_reader_t;

static int mem_read_cb(void *ctx, void *buf, int len)
{
   mem_reader_t *r = (mem_reader_t *)ctx;
   if (r->off >= r->len)
      return 0;
   size_t avail = r->len - r->off;
   size_t take = (size_t)len < avail ? (size_t)len : avail;
   if (take > 7)
      take = 7; /* exercise multi-chunk loop */
   memcpy(buf, r->data + r->off, take);
   r->off += take;
   return (int)take;
}

static void test_http1_framing_and_body(void)
{
   const char *ok_req = "POST /v1/ping HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nping";
   assert(ouro_http1_request_framing_valid(ok_req, strlen(ok_req)) == 1);

   const char *bad_te = "POST /v1/ping HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";
   assert(ouro_http1_request_framing_valid(bad_te, strlen(bad_te)) == 0);

   const char *bad_dup_cl =
       "POST /v1/ping HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n";
   assert(ouro_http1_request_framing_valid(bad_dup_cl, strlen(bad_dup_cl)) == 0);

   const char *bad_smuggle =
       "POST /v1/ping HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n1234";
   assert(ouro_http1_request_framing_valid(bad_smuggle, strlen(bad_smuggle)) == 0);

   mem_reader_t mr = {.data = "world-1234567890", .len = 16, .off = 0};
   int out_len = 0;
   char *body = ouro_http1_read_body(mem_read_cb, &mr, "hello-", 6, 22, &out_len);
   assert(body != NULL);
   assert(out_len == 22);
   assert(strcmp(body, "hello-world-1234567890") == 0);
   free(body);
}

#ifdef OURO_TEST_UNIX
static char g_otel_last_url[256];
static char g_otel_last_payload[8192];
static int g_otel_posts = 0;

static int mock_post_json(const char *url, const char *payload, int timeout_ms, void *ctx)
{
   (void)timeout_ms;
   (void)ctx;
   snprintf(g_otel_last_url, sizeof(g_otel_last_url), "%s", url);
   snprintf(g_otel_last_payload, sizeof(g_otel_last_payload), "%s", payload);
   g_otel_posts++;
   return 200;
}

static void test_otel_exporter(void)
{
   ouro_otel_hooks_t hooks = {.post_json = mock_post_json};
   ouro_otel_set_hooks(&hooks);
   ouro_otel_init("http://127.0.0.1:4318", "test-svc", "test.scope",
                  "12345678-1234-1234-1234-1234567890ab");
   assert(ouro_otel_is_enabled() == 1);

   ouro_otel_span_t sp;
   ouro_otel_span_start(&sp, "op.test", NULL);
   ouro_otel_span_attr_s(&sp, "k", "v");
   ouro_otel_span_attr_i(&sp, "n", 7);
   ouro_otel_span_end(&sp, 0);
   ouro_otel_flush();

   assert(g_otel_posts == 1);
   assert(strcmp(g_otel_last_url, "http://127.0.0.1:4318/v1/traces") == 0);
   assert(strstr(g_otel_last_payload, "\"service.name\"") != NULL);
   assert(strstr(g_otel_last_payload, "\"test-svc\"") != NULL);
   assert(strstr(g_otel_last_payload, "\"test.scope\"") != NULL);
   assert(strstr(g_otel_last_payload, "\"op.test\"") != NULL);
   assert(strstr(g_otel_last_payload, "123456781234123412341234567890ab") != NULL);

   ouro_otel_init(NULL, NULL, NULL, NULL);
   assert(ouro_otel_is_enabled() == 0);
}
#endif

#ifdef OURO_TEST_SERVER_TLS
static void test_pki_and_server_tls(void)
{
   char cn[128], san[512];
   ouro_pki_resolve_server_cn(NULL, "10.0.0.1, api.example.com", "fallback", cn, sizeof(cn));
   assert(strcmp(cn, "api.example.com") == 0);
   ouro_pki_build_server_san(cn, "10.0.0.1", san, sizeof(san));
   assert(strstr(san, "DNS:api.example.com") != NULL);
   assert(strstr(san, "IP:10.0.0.1") != NULL);

   /* Generate self-signed server cert */
   char *srv_cert = NULL, *srv_key = NULL;
   assert(ouro_pki_generate_self_signed_server_cert(cn, san, 30, &srv_cert, &srv_key) == 0);
   assert(srv_cert != NULL && srv_key != NULL);
   assert(ouro_pki_private_keys_equal(srv_key, srv_key) == 1);

   /* Generate CA, issue client cert, revoke it */
   ouro_pki_ca_t *ca = ouro_pki_ca_create();
   assert(ca != NULL);
   char *ca_cert = NULL, *ca_key = NULL;
   assert(ouro_pki_ca_generate(ca, "test-CA", 30, &ca_cert, &ca_key) == 0);
   assert(ouro_pki_ca_is_loaded(ca) == 1);

   char client_cert[8192], client_key[4096], serial[128];
   assert(ouro_pki_ca_issue_client(ca, "alice", 7, client_cert, sizeof(client_cert), client_key,
                                   sizeof(client_key), serial, sizeof(serial)) == 0);
   assert(serial[0] != '\0');
   assert(ouro_pki_ca_is_revoked(ca, serial) == 0);
   assert(ouro_pki_ca_revoked_add(ca, serial) == 0);
   assert(ouro_pki_ca_is_revoked(ca, serial) == 1);

   /* Write server cert/key + CA to temp files and initialize ouro_server_tls_t */
   char cert_path[128], key_path[128], ca_path[128];
   snprintf(cert_path, sizeof(cert_path), "/tmp/ouro_srv_%ld.crt", (long)getpid());
   snprintf(key_path, sizeof(key_path), "/tmp/ouro_srv_%ld.key", (long)getpid());
   snprintf(ca_path, sizeof(ca_path), "/tmp/ouro_ca_%ld.crt", (long)getpid());

   FILE *f = fopen(cert_path, "w");
   assert(f && fputs(srv_cert, f) >= 0 && fclose(f) == 0);
   f = fopen(key_path, "w");
   assert(f && fputs(srv_key, f) >= 0 && fclose(f) == 0);
   f = fopen(ca_path, "w");
   assert(f && fputs(ca_cert, f) >= 0 && fclose(f) == 0);

   assert(ouro_pki_cert_matches_key_file(cert_path, srv_key) == 0);

   ouro_server_tls_t *srv = ouro_server_tls_create(NULL);
   assert(srv != NULL);
   assert(ouro_server_tls_init(srv, cert_path, key_path, 1, ca_path) == 0);
   assert(ouro_server_tls_mtls_mode(srv) == 1);
   assert(ouro_server_tls_reload(srv) == 1);

   SSL_CTX *prep = ouro_server_tls_prepare_required(srv);
   assert(prep != NULL);
   assert(ouro_server_tls_activate_required(srv, prep) == 1);
   assert(ouro_server_tls_mtls_mode(srv) == 2);

   /* Strict mTLS context from captured PEMs */
   ouro_tls_captured_pem_t c_cert, c_key, c_ca;
   assert(ouro_tls_capture_pem_file(cert_path, 65536, &c_cert) == 0);
   assert(ouro_tls_capture_pem_file(key_path, 65536, &c_key) == 0);
   assert(ouro_tls_capture_pem_file(ca_path, 65536, &c_ca) == 0);
   SSL_CTX *strict_ctx = ouro_server_tls_build_strict_mtls_ctx(&c_cert, &c_key, &c_ca);
   assert(strict_ctx != NULL);
   SSL_CTX_free(strict_ctx);
   ouro_tls_captured_pem_clear(&c_cert);
   ouro_tls_captured_pem_clear(&c_key);
   ouro_tls_captured_pem_clear(&c_ca);

   ouro_server_tls_destroy(srv);
   ouro_pki_ca_destroy(ca);
   unlink(cert_path);
   assert(ouro_pki_erase_key_file(key_path) == 0);
   unlink(ca_path);
   OPENSSL_cleanse(srv_key, strlen(srv_key));
   OPENSSL_cleanse(ca_key, strlen(ca_key));
   free(srv_cert);
   free(srv_key);
   free(ca_cert);
   free(ca_key);
}
#endif

int main(void)
{
   test_http1_framing_and_body();
#ifdef OURO_TEST_UNIX
   test_otel_exporter();
#endif
#ifdef OURO_TEST_SERVER_TLS
   test_pki_and_server_tls();
#endif
   return 0;
}
