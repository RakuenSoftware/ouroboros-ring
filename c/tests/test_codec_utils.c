/* test_codec_utils.c: tests for dstr, sha256/hmac, sse, and diff in ouroboros-codec. */
#include <ouroboros/codec/diff.h>
#include <ouroboros/codec/dstr.h>
#include <ouroboros/codec/sha256.h>
#include <ouroboros/codec/sse.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_dstr(void)
{
   ouro_dstr_t s;
   ouro_dstr_init(&s);
   assert(ouro_dstr_len(&s) == 0);
   assert(strcmp(ouro_dstr_cstr(&s), "") == 0);
   ouro_dstr_append_str(&s, "hello");
   ouro_dstr_append_char(&s, ' ');
   ouro_dstr_appendf(&s, "%s %d", "world", 42);
   assert(ouro_dstr_equals_cstr(&s, "hello world 42"));
   char *stolen = ouro_dstr_steal(&s);
   assert(stolen && strcmp(stolen, "hello world 42") == 0);
   assert(ouro_dstr_len(&s) == 0);
   free(stolen);
   ouro_dstr_free(&s);
}

static void test_sha256(void)
{
   char hex[65];
   /* SHA-256("") */
   assert(ouro_sha256_hex(NULL, 0, hex) == 0);
   assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
   /* SHA-256("abc") */
   assert(ouro_sha256_hex("abc", 3, hex) == 0);
   assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
   /* RFC 4231 HMAC-SHA256 Test Case 2 */
   unsigned char mac[32];
   assert(ouro_hmac_sha256((const unsigned char *)"Jefe", 4,
                           (const unsigned char *)"what do ya want for nothing?", 28, mac) == 0);
   ouro_sha256_hex32(mac, hex);
   assert(strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0);
}

struct sse_collect
{
   int count;
   char last[64];
};

static int on_sse_line(const char *line, size_t len, void *ctx)
{
   struct sse_collect *c = ctx;
   c->count++;
   snprintf(c->last, sizeof c->last, "%.*s", (int)len, line);
   return 0;
}

static void test_sse(void)
{
   ouro_sse_parser_t p;
   ouro_sse_parser_init(&p);
   struct sse_collect c = {0, ""};
   assert(ouro_sse_parser_feed(&p, "data: hel", 9, on_sse_line, &c) == 0);
   assert(c.count == 0);
   assert(ouro_sse_parser_feed(&p, "lo\r\ndata: world\n", 16, on_sse_line, &c) == 0);
   assert(c.count == 2);
   assert(strcmp(c.last, "data: world") == 0);
   ouro_sse_parser_free(&p);
}

static void test_diff(void)
{
   const char *a = "one\ntwo\nthree\n";
   const char *b = "one\nTWO\nthree\nfour\n";
   ouro_diff_result_t r;
   assert(ouro_diff_compute(a, b, &r) == 0);
   assert(r.additions == 2 && r.deletions == 1 && r.hunk_count == 1);
   char *u = ouro_diff_format_unified(a, b, &r);
   assert(u && strstr(u, "-two\n") && strstr(u, "+TWO\n") && strstr(u, "+four\n"));
   free(u);
   char *sum = ouro_diff_format_summary(&r);
   assert(sum && strcmp(sum, "+2 -1, 1 hunk(s)") == 0);
   free(sum);
}

int main(void)
{
   test_dstr();
   test_sha256();
   test_sse();
   test_diff();
   puts("test_codec_utils: dstr, sha256, sse, and diff tests passed");
   return 0;
}
