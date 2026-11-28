#define _GNU_SOURCE
#include <ouroboros/audit/worm.h>

#include <assert.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void test_hmac_rfc4231(void)
{
   /* RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?" */
   const unsigned char key[] = "Jefe";
   const unsigned char data[] = "what do ya want for nothing?";
   unsigned char mac[32];
   char hex[65];
   assert(ouro_worm_hmac_sha256(key, 4, data, sizeof(data) - 1, mac) == 0);
   ouro_worm_hex32(mac, hex);
   assert(strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0);
}

static void test_row_hash_determinism(void)
{
   char h1[65], h2[65], h3[65];
   ouro_worm_row_hash_v1("aimee.audit.worm.v1", 1, "agent", "alice", "tool.run", "bash", "allow",
                         "", "{\"ok\":true}", OURO_WORM_GENESIS_PREV, h1);
   ouro_worm_row_hash_v1("aimee.audit.worm.v1", 1, "agent", "alice", "tool.run", "bash", "allow",
                         "", "{\"ok\":true}", OURO_WORM_GENESIS_PREV, h2);
   assert(strcmp(h1, h2) == 0);
   ouro_worm_row_hash_v1("other.domain.v1", 1, "agent", "alice", "tool.run", "bash", "allow", "",
                         "{\"ok\":true}", OURO_WORM_GENESIS_PREV, h3);
   assert(strcmp(h1, h3) != 0);

   ouro_worm_row_hash_v2("aimee.audit.worm.v2", 1, "2026-01-01T00:00:00Z", "agent", "alice", "", "",
                         "", 0, "", "tool.run", "bash", "allow", "", "{\"ok\":true}",
                         OURO_WORM_GENESIS_PREV, h1);
   ouro_worm_row_hash_v2("aimee.audit.worm.v2", 1, "2026-01-01T00:00:00Z", "agent", "alice", "", "",
                         "", 0, "", "tool.run", "bash", "allow", "", "{\"ok\":true}",
                         OURO_WORM_GENESIS_PREV, h2);
   assert(strcmp(h1, h2) == 0);
}

struct page_collect
{
   int count;
   long long first_seq;
};

static int collect_row(const ouro_worm_row_t *row, void *ctx)
{
   struct page_collect *c = ctx;
   if (c->count == 0)
      c->first_seq = row->seq;
   c->count++;
   return 0;
}

static int count_via_reader(sqlite3 *db, void *ctx)
{
   long *out = ctx;
   sqlite3_stmt *q = NULL;
   assert(sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM audit_event", -1, &q, NULL) == SQLITE_OK);
   assert(sqlite3_step(q) == SQLITE_ROW);
   *out = (long)sqlite3_column_int64(q, 0);
   sqlite3_finalize(q);
   return 0;
}

static void test_worm_lifecycle(void)
{
   char dir[] = "/tmp/ouro-audit-test-XXXXXX";
   assert(mkdtemp(dir) != NULL);

   char db_path[512], key_path[512], seal_dir[512];
   snprintf(db_path, sizeof db_path, "%s/audit/worm-live.db", dir);
   snprintf(key_path, sizeof key_path, "%s/.audit-chain-key", dir);
   snprintf(seal_dir, sizeof seal_dir, "%s/audit", dir);

   ouro_worm_config_t cfg = {
       .domain_v1 = "ouro.test.worm.v1",
       .domain_v2 = "ouro.test.worm.v2",
       .key_path = key_path,
       .seal_dir = seal_dir,
       .extra_index_sql = NULL,
   };

   ouro_worm_t *w = ouro_worm_open(db_path, &cfg);
   assert(w != NULL);
   assert(ouro_worm_count(w) == 0);

   char err[256] = "";
   long head = -1, ckpt = -1;
   assert(ouro_worm_startup_verify(w, err, sizeof err, &head, &ckpt) == 0);
   assert(head == 0 && ckpt == 0);

   assert(ouro_worm_append(w, "user", "alice", "file.read", "/etc/hosts", "allow", "{}") == 0);
   assert(ouro_worm_count(w) == 1);

   /* Idempotent append: same event_id + identical fields returns same seq. */
   long long seq1 = 0, seq2 = 0;
   assert(ouro_worm_append_idempotent(w, "evt-1", "2026-01-01T00:00:01Z", "host", "alice",
                                      "mem.write", "sub-1", "allow", "{\"k\":1}", &seq1) == 0);
   assert(seq1 == 2);
   assert(ouro_worm_append_idempotent(w, "evt-1", "2026-01-01T00:00:01Z", "host", "alice",
                                      "mem.write", "sub-1", "allow", "{\"k\":1}", &seq2) == 0);
   assert(seq2 == seq1);
   /* Reusing event_id with modified evidence fails closed. */
   assert(ouro_worm_append_idempotent(w, "evt-1", "2026-01-01T00:00:01Z", "host", "alice",
                                      "mem.write", "sub-1", "block", "{\"k\":1}", &seq2) == -1);

   /* Uncheckpointed rows -> AMBER. */
   assert(ouro_worm_verify(w, err, sizeof err, &head, &ckpt) == OURO_WORM_VERIFY_AMBER);
   assert(head == 2 && ckpt == 0);
   assert(ouro_worm_verified(w, err, sizeof err, &head, &ckpt) == OURO_WORM_VERIFY_AMBER);

   /* Checkpoint -> GREEN. */
   assert(ouro_worm_checkpoint(w) == 0);
   assert(ouro_worm_verify(w, err, sizeof err, &head, &ckpt) == OURO_WORM_VERIFY_GREEN);
   assert(head == 3 && ckpt == 3);

   /* Metric snapshot + page read + reader callback + dispatch owner. */
   assert(ouro_worm_metric_snapshot(w) == 0);
   struct page_collect pc = {0, 0};
   long total = 0;
   assert(ouro_worm_read_page(w, 0, 10, &total, collect_row, &pc) == 0);
   assert(total == 4 && pc.count == 4 && pc.first_seq == 4);

   long rcount = 0;
   assert(ouro_worm_with_reader(w, count_via_reader, &rcount) == 0);
   assert(rcount == 4);

   char owner1[33], owner2[33];
   assert(ouro_worm_dispatch_owner(w, owner1) == 0);
   assert(ouro_worm_dispatch_owner(w, owner2) == 0);
   assert(strcmp(owner1, owner2) == 0 && strlen(owner1) == 32);

   /* Seal + verify_file + verify_restored_archive. */
   char sealed[512] = "";
   int imm = -1;
   assert(ouro_worm_seal(w, sealed, sizeof sealed, &imm) == 0);
   assert(sealed[0] != '\0');
   assert(ouro_worm_verify_file(sealed, &cfg, err, sizeof err) == 0);

   /* Make sealed file read-only (0444) and verify as restored archive -> GREEN. */
   assert(chmod(sealed, 0444) == 0);
   assert(ouro_worm_verify_restored_archive(sealed, &cfg, err, sizeof err, &head, &ckpt) ==
          OURO_WORM_VERIFY_GREEN);
   assert(head == 5 && ckpt == 5);

   ouro_worm_close(w);

   /* Tamper with row 1 directly via SQLite (dropping trigger) -> verify catches RED. */
   sqlite3 *raw = NULL;
   assert(sqlite3_open(db_path, &raw) == SQLITE_OK);
   assert(sqlite3_exec(raw,
                       "DROP TRIGGER audit_event_no_update;"
                       "UPDATE audit_event SET verdict='block' WHERE seq=1;",
                       NULL, NULL, NULL) == SQLITE_OK);
   sqlite3_close(raw);

   w = ouro_worm_open(db_path, &cfg);
   assert(w != NULL);
   assert(ouro_worm_verify(w, err, sizeof err, &head, &ckpt) == OURO_WORM_VERIFY_RED);
   assert(strstr(err, "row_hash mismatch") != NULL);
   ouro_worm_close(w);

   chmod(sealed, 0600);
   unlink(sealed);
   unlink(db_path);
   char wal[528], shm[528], lock[544];
   snprintf(wal, sizeof wal, "%s-wal", db_path);
   snprintf(shm, sizeof shm, "%s-shm", db_path);
   snprintf(lock, sizeof lock, "%s.dispatch-owner", db_path);
   unlink(wal);
   unlink(shm);
   unlink(lock);
   unlink(key_path);
   rmdir(seal_dir);
   rmdir(dir);
}

int main(void)
{
   test_hmac_rfc4231();
   test_row_hash_determinism();
   test_worm_lifecycle();
   puts("test_audit_worm: all WORM audit chain and store tests passed");
   return 0;
}
