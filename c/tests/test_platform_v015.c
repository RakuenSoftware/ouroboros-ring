/* test_platform_v015.c: v0.15.0 platform tests (instance handles, event typedef, concurrency). */
#include <ouroboros/client.h>
#include <ouroboros/platform/blob_store.h>
#include <ouroboros/platform/event.h>
#include <ouroboros/platform/forensics.h>
#include <ouroboros/platform/hook_token.h>
#include <ouroboros/platform/runtime_secret.h>

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void test_hook_token_registry_instances(void)
{
   ouro_hook_token_registry_t *r1 = ouro_hook_token_registry_create();
   ouro_hook_token_registry_t *r2 = ouro_hook_token_registry_create();
   assert(r1 != NULL && r2 != NULL);

   char t1[OURO_HOOK_TOKEN_CAP];
   char t2[OURO_HOOK_TOKEN_CAP];
   assert(ouro_hook_token_registry_mint(r1, "sess-1", "cli", "alice", t1, NULL) == 0);
   assert(ouro_hook_token_registry_mint(r2, "sess-1", "cli", "alice", t2, NULL) == 0);
   assert(strcmp(t1, t2) != 0);

   assert(ouro_hook_token_registry_verify(r1, "sess-1", "cli", "alice", t1) == 1);
   assert(ouro_hook_token_registry_verify(r1, "sess-1", "cli", "alice", t2) == 0);
   assert(ouro_hook_token_registry_verify(r2, "sess-1", "cli", "alice", t2) == 1);

   ouro_hook_token_registry_revoke(r1, "sess-1", "cli", "alice");
   assert(ouro_hook_token_registry_verify(r1, "sess-1", "cli", "alice", t1) == 0);
   assert(ouro_hook_token_registry_verify(r2, "sess-1", "cli", "alice", t2) == 1);

   ouro_hook_token_registry_clear(r2);
   assert(ouro_hook_token_registry_verify(r2, "sess-1", "cli", "alice", t2) == 0);

   ouro_hook_token_registry_destroy(r1);
   ouro_hook_token_registry_destroy(r2);
   ouro_hook_token_registry_destroy(NULL);
}

static void test_runtime_secret_store_instances(void)
{
   ouro_runtime_secret_store_t *s1 = ouro_runtime_secret_store_create();
   ouro_runtime_secret_store_t *s2 = ouro_runtime_secret_store_create();
   assert(s1 != NULL && s2 != NULL);

   char buf[64];
   assert(ouro_runtime_secret_store_put(s1, "API_KEY", "secret-one") == 0);
   assert(ouro_runtime_secret_store_put(s2, "API_KEY", "secret-two") == 0);

   assert(ouro_runtime_secret_store_has(s1, "API_KEY") == 1);
   assert(ouro_runtime_secret_store_get(s1, "API_KEY", buf, sizeof(buf)) == 1);
   assert(strcmp(buf, "secret-one") == 0);

   assert(ouro_runtime_secret_store_get(s2, "API_KEY", buf, sizeof(buf)) == 1);
   assert(strcmp(buf, "secret-two") == 0);

   ouro_runtime_secret_store_remove(s1, "API_KEY");
   assert(ouro_runtime_secret_store_has(s1, "API_KEY") == 0);
   assert(ouro_runtime_secret_store_has(s2, "API_KEY") == 1);

   ouro_runtime_secret_store_clear(s2);
   assert(ouro_runtime_secret_store_has(s2, "API_KEY") == 0);

   ouro_runtime_secret_store_destroy(s1);
   ouro_runtime_secret_store_destroy(s2);
   ouro_runtime_secret_store_destroy(NULL);
}

typedef struct
{
   const char *root;
   int id;
   int failures;
} blob_worker_arg_t;

static void *blob_worker(void *arg)
{
   blob_worker_arg_t *w = (blob_worker_arg_t *)arg;
   char sha[65];
   char payload[64];
   for (int i = 0; i < 16; i++)
   {
      snprintf(sha, sizeof(sha), "%02x%062x", (unsigned)w->id, (unsigned)i);
      int n = snprintf(payload, sizeof(payload), "worker-%d-iter-%d", w->id, i);
      if (ouro_blob_store_put_hex(w->root, sha, payload, (size_t)n) != 0)
         w->failures++;
   }
   return NULL;
}

static void test_blob_store_concurrent_puts(void)
{
   char dir[] = "/tmp/ouro-v015-blob-XXXXXX";
   assert(mkdtemp(dir) != NULL);

   pthread_t threads[4];
   blob_worker_arg_t args[4];
   for (int i = 0; i < 4; i++)
   {
      args[i].root = dir;
      args[i].id = i;
      args[i].failures = 0;
      assert(pthread_create(&threads[i], NULL, blob_worker, &args[i]) == 0);
   }
   for (int i = 0; i < 4; i++)
   {
      assert(pthread_join(threads[i], NULL) == 0);
      assert(args[i].failures == 0);
   }

   char sha[65];
   for (int i = 0; i < 4; i++)
   {
      for (int j = 0; j < 16; j++)
      {
         snprintf(sha, sizeof(sha), "%02x%062x", (unsigned)i, (unsigned)j);
         assert(ouro_blob_store_exists(dir, sha) == 1);
         assert(ouro_blob_store_unlink(dir, sha) == 0);
      }
      char shard[512];
      snprintf(shard, sizeof(shard), "%s/%02x", dir, (unsigned)i);
      (void)rmdir(shard);
   }
   (void)rmdir(dir);
}

int main(void)
{
   /* Verify ouro_event_t (client.h) and ouro_evloop_event_t (platform/event.h) coexist */
   ouro_event_t ring_ev;
   ouro_evloop_event_t loop_ev;
   memset(&ring_ev, 0, sizeof(ring_ev));
   memset(&loop_ev, 0, sizeof(loop_ev));

   test_hook_token_registry_instances();
   test_runtime_secret_store_instances();
   test_blob_store_concurrent_puts();

   const char *fdir = ouro_forensics_dir();
   assert(fdir != NULL && fdir[0] != '\0');

   puts("platform v0.15 tests: instance handles, concurrent blob_store, and event typedef passed");
   return 0;
}
