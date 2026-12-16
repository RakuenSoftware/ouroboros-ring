#include <ouroboros/connection/auth.h>
#include <ouroboros/connection/control.h>
#include <ouroboros/connection/endpoint.h>
#include <ouroboros/connection/http1.h>
#include <ouroboros/connection/native_tls.h>

#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct
{
   const char *data;
   size_t len;
   size_t pos;
} mem_reader_t;

static long mem_read(void *ctx, void *buf, size_t n)
{
   mem_reader_t *r = (mem_reader_t *)ctx;
   if (r->pos >= r->len)
      return 0;
   size_t avail = r->len - r->pos;
   size_t take = n < avail ? n : avail;
   memcpy(buf, r->data + r->pos, take);
   r->pos += take;
   return (long)take;
}

static int mem_write_noop(void *ctx, const void *buf, size_t n)
{
   (void)ctx;
   (void)buf;
   (void)n;
   return 0;
}

#ifdef OURO_TEST_NATIVE_TLS
static const char *custom_home(void)
{
   return "/tmp/ouroboros-test-home";
}
#endif

static void test_auth(void)
{
   assert(ouro_credential_equal("secret", "secret") == 1);
   assert(ouro_credential_equal("secret", "secreX") == 0);
   assert(ouro_credential_equal("secret", "secret2") == 0);
   assert(ouro_credential_equal(NULL, "") == 1);

   const char *tok = ouro_bearer_token("Bearer abc123");
   assert(tok != NULL && strcmp(tok, "abc123") == 0);
   tok = ouro_bearer_token("bearer   xyz");
   assert(tok != NULL && strcmp(tok, "xyz") == 0);
   assert(ouro_bearer_token("Basic abc") == NULL);
   assert(ouro_bearer_token("Bearer two words") == NULL);
   assert(ouro_bearer_token("Bearer ") == NULL);

   const char *span = NULL;
   size_t span_len = 0;
   assert(ouro_bearer_token_span("Bearer tok_1", 12, &span, &span_len) == 0);
   assert(span_len == 5 && memcmp(span, "tok_1", 5) == 0);

   char hdr[64];
   assert(ouro_bearer_value(hdr, sizeof(hdr), "tok_1") == 0);
   assert(strcmp(hdr, "Bearer tok_1") == 0);
   assert(ouro_bearer_value(hdr, sizeof(hdr), "") != 0);

   assert(ouro_host_is_loopback("127.0.0.1") == 1);
   assert(ouro_host_is_loopback("localhost") == 1);
   assert(ouro_host_is_loopback("::1") == 1);
   assert(ouro_host_is_loopback("192.168.1.100") == 0);

   assert(ouro_would_leak_credential(0, "192.168.1.100", "tok") == 1);
   assert(ouro_would_leak_credential(1, "192.168.1.100", "tok") == 0);
   assert(ouro_would_leak_credential(0, "127.0.0.1", "tok") == 0);
   assert(ouro_would_leak_credential(0, "192.168.1.100", "") == 0);
}

static void test_endpoint(void)
{
   ouro_endpoint_t ep;
   assert(ouro_endpoint_parse("https://example.com/v1", &ep) == 0);
   assert(ep.secure == 1 && strcmp(ep.host, "example.com") == 0 && strcmp(ep.port, "443") == 0);

   assert(ouro_endpoint_parse("http://127.0.0.1:8740/health", &ep) == 0);
   assert(ep.secure == 0 && strcmp(ep.host, "127.0.0.1") == 0 && strcmp(ep.port, "8740") == 0);

   assert(ouro_endpoint_parse("https://[::1]:8443/", &ep) == 0);
   assert(ep.secure == 1 && strcmp(ep.host, "::1") == 0 && strcmp(ep.port, "8443") == 0);

   assert(ouro_endpoint_parse("", &ep) != 0);
}

static void test_http1(void)
{
   const char *raw = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
   mem_reader_t r = {raw, strlen(raw), 0};
   ouro_http1_io_t io = {&r, mem_read, mem_write_noop};
   ouro_http1_response_t resp;
   assert(ouro_http1_response_read(&io, 4096, 8192, 1, &resp) == 0);
   assert(resp.status == 200);
   assert(resp.has_content_length == 1 && resp.content_length == 5);
   assert(resp.length == resp.header_length + 5);
   assert(memcmp(resp.data + resp.header_length, "hello", 5) == 0);
   ouro_http1_response_free(&resp);

   /* Transfer-Encoding: chunked must be rejected on strict unary exchange */
   const char *chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
   mem_reader_t r2 = {chunked, strlen(chunked), 0};
   ouro_http1_io_t io2 = {&r2, mem_read, mem_write_noop};
   assert(ouro_http1_response_read(&io2, 4096, 8192, 1, &resp) != 0);
}

#ifdef OURO_TEST_NATIVE_TLS
static void test_native_tls_resolver(void)
{
   ouro_native_tls_set_home_resolver(custom_home);
   char crt[256], key[256];
   /* Non-existent directory returns 0 (no client cert configured) */
   assert(ouro_native_tls_client_cert_eligible("/tmp/ouro-nonexistent-dir-999999", crt, sizeof(crt),
                                               key, sizeof(key)) == 0);
   ouro_native_tls_set_home_resolver(NULL);
}
#endif

int main(void)
{
   test_auth();
   test_endpoint();
   test_http1();
#ifdef OURO_TEST_NATIVE_TLS
   test_native_tls_resolver();
#endif
   puts("connection units: auth, endpoint, http1, and native_tls resolver checks passed");
   return 0;
}
