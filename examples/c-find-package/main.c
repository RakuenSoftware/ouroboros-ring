/* Minimal standalone consumer verifying find_package(ouroboros-ring). */
#include <ouroboros/audit/worm_chain.h>
#include <ouroboros/codec/base64.h>
#include <ouroboros/codec/sha256.h>
#include <ouroboros/connection/login_throttle.h>
#include <ouroboros/platform/runtime_secret.h>

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
   /* Codec: Base64 + SHA-256 */
   char b64[32];
   size_t b64_len = 0;
   assert(ouro_codec_base64_encode((const unsigned char *)"hello", 5, b64, sizeof(b64),
                                   OURO_BASE64_STANDARD, &b64_len) == 1);
   assert(b64_len == 8 && strcmp(b64, "aGVsbG8=") == 0);

   char digest[65];
   assert(ouro_sha256_hex("hello", 5, digest) == 0);
   assert(strlen(digest) == 64);

   /* Connection: instance-scoped login throttle */
   ouro_login_throttle_t *lt = ouro_login_throttle_create();
   assert(lt != NULL);
   assert(ouro_login_throttle_inst_check(lt, "127.0.0.1", "demo", 1000) == 0);
   ouro_login_throttle_destroy(lt);

   /* Platform: instance-scoped runtime secret store */
   ouro_runtime_secret_store_t *store = ouro_runtime_secret_store_create();
   assert(store != NULL);
   assert(ouro_runtime_secret_store_put(store, "TOKEN", "value") == 0);
   assert(ouro_runtime_secret_store_has(store, "TOKEN") == 1);
   ouro_runtime_secret_store_destroy(store);

   /* Audit: WORM chain row hash */
   char row_hash[65];
   ouro_worm_row_hash_v1(NULL, 1, "system", "demo", "start", "app", "allow", "", "ok",
                         OURO_WORM_GENESIS_PREV, row_hash);
   assert(strlen(row_hash) == 64);

   puts("ouroboros-ring find_package example: OK");
   return 0;
}
