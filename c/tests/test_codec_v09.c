/* test_codec_v09.c: unit tests for url, pkce, shlex, time, merkle, and gzip. */
#include <ouroboros/codec/gzip.h>
#include <ouroboros/codec/merkle.h>
#include <ouroboros/codec/pkce.h>
#include <ouroboros/codec/sha256.h>
#include <ouroboros/codec/shlex.h>
#include <ouroboros/codec/time.h>
#include <ouroboros/codec/url.h>

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int deterministic_rng(void *buf, size_t len)
{
   unsigned char *p = (unsigned char *)buf;
   for (size_t i = 0; i < len; i++)
      p[i] = (unsigned char)((i * 37 + 13) % 198);
   return 0;
}

static void test_url(void)
{
   char *u = ouro_url_normalize("git@GitHub.com:Org/Repo.git");
   assert(u && strcmp(u, "https://github.com/org/repo") == 0);
   free(u);

   u = ouro_url_normalize("ssh://git@gitlab.com:2222/Team/Sub//Proj.git/");
   assert(u && strcmp(u, "https://gitlab.com/team/sub/proj") == 0);
   free(u);

   assert(ouro_url_normalize("file:///etc/passwd") == NULL);
   assert(ouro_url_is_ssh("git@github.com:org/repo.git") == 1);
   assert(ouro_url_is_ssh("https://github.com/org/repo") == 0);
   assert(ouro_url_is_remote("https://github.com/org/repo") == 1);
   assert(ouro_url_is_remote("/local/path") == 0);

   char *p = ouro_url_workspace_parent("https://gitlab.com/a/b/c");
   assert(p && strcmp(p, "https://gitlab.com/a/b") == 0);
   free(p);
   assert(ouro_url_workspace_parent("https://gitlab.com/a") == NULL);
}

static void test_pkce(void)
{
   char verifier[65];
   assert(ouro_pkce_generate_verifier(verifier, 64, deterministic_rng) == 0);
   assert(strlen(verifier) == 64);

   /* RFC 7636 Appendix B test vector */
   const char *vec = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
   char chal[OURO_PKCE_CHALLENGE_LEN + 1];
   assert(ouro_pkce_s256_challenge(vec, chal, sizeof(chal)) == 0);
   assert(strcmp(chal, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM") == 0);

   ouro_pkce_auth_request_t req = {
       .authorize_url = "https://auth.example.com/authorize",
       .client_id = "cid",
       .redirect_uri = "http://127.0.0.1:8080/cb",
       .scope = "openid profile",
       .state = "st1",
       .code_challenge = chal,
       .nonce = "n1",
   };
   char url[512];
   int n = ouro_pkce_build_auth_url(&req, url, sizeof(url));
   assert(n > 0);
   assert(strstr(url, "code_challenge_method=S256") != NULL);
   assert(strstr(url, "scope=openid%20profile") != NULL);
   assert(strstr(url, "nonce=n1") != NULL);
}

static void test_shlex(void)
{
   char *toks[16];
   int n = ouro_shlex_split("echo 'hello world' | grep foo 2>>err.log", toks, 16);
   assert(n == 7);
   assert(strcmp(toks[0], "echo") == 0);
   assert(strcmp(toks[1], "hello world") == 0);
   assert(strcmp(toks[2], "|") == 0);
   assert(strcmp(toks[5], "2>>") == 0);
   for (int i = 0; i < n; i++)
      free(toks[i]);

   assert(ouro_has_shell_metachar("safe_arg-1.2") == 0);
   assert(ouro_has_shell_metachar("bad;rm") == 1);

   char *q = ouro_shell_quote("a'b");
   assert(q && strcmp(q, "'a'\\''b'") == 0);
   free(q);

   char tok[] = "a/b:c-1.0";
   ouro_sanitize_shell_token(tok);
   assert(strcmp(tok, "a_b_c-1.0") == 0);
   assert(ouro_is_safe_id("abc_123-xyz") == 1);
   assert(ouro_is_safe_id("bad/id") == 0);
}

static void test_time(void)
{
   char now[32];
   ouro_now_utc(now, sizeof(now));
   assert(strlen(now) == 20 && now[10] == 'T' && now[19] == 'Z');
   assert(ouro_parse_utc_ts("2026-01-02T03:04:05Z") == ouro_parse_utc_ts("2026-01-02 03:04:05"));
   assert(ouro_parse_utc_ts("1970-01-01T00:00:00Z") == 0);
   assert(ouro_parse_utc_ts("not-a-date") == 0);
}

static void test_merkle(void)
{
   ouro_smt_labels_t labels = {
       .node_label = "test-smt-node-v1",
       .empty_label = "test-smt-empty-v1",
   };
   uint8_t empty_root[32];
   assert(ouro_smt_root(&labels, NULL, 0, empty_root) == 0);

   ouro_smt_leaf_t leaves[2];
   memset(leaves, 0, sizeof(leaves));
   leaves[0].key[7] = 1;
   ouro_sha256_raw("leaf-0", 6, leaves[0].hash);
   leaves[1].key[7] = 2;
   ouro_sha256_raw("leaf-1", 6, leaves[1].hash);

   uint8_t root[32];
   assert(ouro_smt_root(&labels, leaves, 2, root) == 0);
   assert(memcmp(root, empty_root, 32) != 0);

   uint8_t proof[OURO_SMT_DEPTH][32];
   assert(ouro_smt_proof(&labels, leaves, 2, 1, proof) == 0);
   assert(ouro_smt_verify(&labels, leaves[1].key, leaves[1].hash, proof, root) == 1);

   leaves[1].hash[0] ^= 0xFF;
   assert(ouro_smt_verify(&labels, leaves[1].key, leaves[1].hash, proof, root) == 0);
}

static void test_gzip(void)
{
   if (!ouro_gzip_available())
      return;
   const char *msg = "hello ouroboros-codec gzip roundtrip!";
   unsigned char *gz = NULL;
   size_t gz_len = 0;
   assert(ouro_gzip_compress(msg, strlen(msg), &gz, &gz_len) == 0);
   assert(gz && gz_len > 0);

   unsigned char *out = NULL;
   size_t out_len = 0;
   assert(ouro_gzip_decompress(gz, gz_len, 4096, 100, &out, &out_len) == 0);
   assert(out && out_len == strlen(msg) && memcmp(out, msg, out_len) == 0);
   free(out);
   free(gz);
}

int main(void)
{
   test_url();
   test_pkce();
   test_shlex();
   test_time();
   test_merkle();
   test_gzip();
   puts("test_codec_v09: ok");
   return 0;
}
