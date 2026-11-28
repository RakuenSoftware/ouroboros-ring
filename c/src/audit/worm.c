/* worm.c: SQLite WORM (write-once-read-many) tamper-evident audit store. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ouroboros/audit/worm.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h> /* FS_IOC_GETFLAGS/SETFLAGS, FS_IMMUTABLE_FL */
#include <pthread.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct ouro_worm
{
   pthread_mutex_t mu;
   sqlite3 *db;
   int dispatch_lock;
   pid_t dispatch_pid;
   char dispatch_owner[33];
   int verified;
   char domain_v1[128];
   char domain_v2[128];
   char key_path[PATH_MAX];
   char seal_dir[PATH_MAX];
   char *extra_index_sql;
};

static const char *WORM_SCHEMA_SQL =
    "CREATE TABLE IF NOT EXISTS audit_event ("
    "  seq INTEGER PRIMARY KEY,"
    "  ts TEXT NOT NULL,"
    "  hash_version TEXT NOT NULL DEFAULT 'v1-partial',"
    "  actor_role TEXT NOT NULL,"
    "  actor_principal TEXT NOT NULL,"
    "  actor_issuer TEXT NOT NULL DEFAULT '',"
    "  actor_subject TEXT NOT NULL DEFAULT '',"
    "  transport_cn TEXT NOT NULL DEFAULT '',"
    "  team_id INTEGER NOT NULL DEFAULT 0,"
    "  selected_default_from TEXT NOT NULL DEFAULT '',"
    "  action TEXT NOT NULL,"
    "  subject TEXT NOT NULL,"
    "  verdict TEXT NOT NULL,"
    "  detail TEXT NOT NULL,"
    "  key_id TEXT NOT NULL DEFAULT '',"
    "  event_id TEXT NOT NULL DEFAULT '',"
    "  prev_hash TEXT NOT NULL,"
    "  row_hash TEXT NOT NULL);"
    "CREATE TRIGGER IF NOT EXISTS audit_event_no_update BEFORE UPDATE ON audit_event"
    "  BEGIN SELECT RAISE(ABORT, 'WORM: audit_event is append-only'); END;"
    "CREATE TRIGGER IF NOT EXISTS audit_event_no_delete BEFORE DELETE ON audit_event"
    "  BEGIN SELECT RAISE(ABORT, 'WORM: audit_event is append-only'); END;";

static int worm_has_column(sqlite3 *db, const char *table, const char *column)
{
   char sql[128];
   snprintf(sql, sizeof sql, "PRAGMA table_info(%s)", table);
   sqlite3_stmt *q = NULL;
   if (sqlite3_prepare_v2(db, sql, -1, &q, NULL) != SQLITE_OK)
      return 0;
   int found = 0;
   while (sqlite3_step(q) == SQLITE_ROW)
   {
      const char *name = (const char *)sqlite3_column_text(q, 1);
      if (name && strcmp(name, column) == 0)
      {
         found = 1;
         break;
      }
   }
   sqlite3_finalize(q);
   return found;
}

static void ensure_parent_dir(const char *path)
{
   char buf[PATH_MAX];
   snprintf(buf, sizeof buf, "%s", path);
   char *slash = strrchr(buf, '/');
   if (!slash || slash == buf)
      return;
   *slash = '\0';
   for (char *p = buf + 1; *p; p++)
   {
      if (*p == '/')
      {
         *p = '\0';
         mkdir(buf, 0700);
         *p = '/';
      }
   }
   mkdir(buf, 0700);
}

int ouro_worm_runtime_supported(void)
{
   if (sqlite3_libversion_number() < 3051003)
   {
      fprintf(stderr, "ouro_worm: SQLite %s is unsupported; require 3.51.3 or later\n",
              sqlite3_libversion());
      return -1;
   }
   return 0;
}

static void resolve_domains(const ouro_worm_config_t *cfg, const char **d1, const char **d2)
{
   *d1 = (cfg && cfg->domain_v1 && cfg->domain_v1[0]) ? cfg->domain_v1
                                                      : OURO_WORM_DEFAULT_DOMAIN_V1;
   *d2 = (cfg && cfg->domain_v2 && cfg->domain_v2[0]) ? cfg->domain_v2
                                                      : OURO_WORM_DEFAULT_DOMAIN_V2;
}

ouro_worm_t *ouro_worm_open(const char *db_path, const ouro_worm_config_t *cfg)
{
   if (!db_path || !db_path[0])
      return NULL;
   ouro_worm_t *store = calloc(1, sizeof(*store));
   if (!store)
      return NULL;
   if (pthread_mutex_init(&store->mu, NULL) != 0)
   {
      free(store);
      return NULL;
   }
   store->dispatch_lock = -1;

   const char *d1 = NULL, *d2 = NULL;
   resolve_domains(cfg, &d1, &d2);
   snprintf(store->domain_v1, sizeof store->domain_v1, "%s", d1);
   snprintf(store->domain_v2, sizeof store->domain_v2, "%s", d2);
   if (cfg && cfg->key_path && cfg->key_path[0])
      snprintf(store->key_path, sizeof store->key_path, "%s", cfg->key_path);
   if (cfg && cfg->seal_dir && cfg->seal_dir[0])
      snprintf(store->seal_dir, sizeof store->seal_dir, "%s", cfg->seal_dir);
   else
   {
      snprintf(store->seal_dir, sizeof store->seal_dir, "%s", db_path);
      char *slash = strrchr(store->seal_dir, '/');
      if (slash && slash != store->seal_dir)
         *slash = '\0';
      else
         snprintf(store->seal_dir, sizeof store->seal_dir, ".");
   }
   if (cfg && cfg->extra_index_sql && cfg->extra_index_sql[0])
   {
      store->extra_index_sql = strdup(cfg->extra_index_sql);
      if (!store->extra_index_sql)
         goto fail;
   }

   if (strcmp(db_path, ":memory:") != 0)
      ensure_parent_dir(db_path);

   sqlite3 *db = NULL;
   int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
   if (sqlite3_open_v2(db_path, &db, flags, NULL) != SQLITE_OK)
   {
      fprintf(stderr, "ouro_worm: open failed: %s\n", db ? sqlite3_errmsg(db) : "(nil)");
      if (db)
         sqlite3_close(db);
      goto fail;
   }
   sqlite3_busy_timeout(db, 15000);
   char *emsg = NULL;
   if (sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL", NULL, NULL, &emsg) !=
       SQLITE_OK)
   {
      fprintf(stderr, "ouro_worm: durability configuration failed (%d): %s\n",
              sqlite3_extended_errcode(db), emsg ? emsg : sqlite3_errmsg(db));
      sqlite3_free(emsg);
      sqlite3_close(db);
      goto fail;
   }
   if (sqlite3_exec(db, WORM_SCHEMA_SQL, NULL, NULL, &emsg) != SQLITE_OK)
   {
      fprintf(stderr, "ouro_worm: schema apply failed: %s\n", emsg ? emsg : "(nil)");
      sqlite3_free(emsg);
      sqlite3_close(db);
      goto fail;
   }
   if (!worm_has_column(db, "audit_event", "event_id") &&
       sqlite3_exec(db, "ALTER TABLE audit_event ADD COLUMN event_id TEXT NOT NULL DEFAULT ''", NULL,
                    NULL, &emsg) != SQLITE_OK)
   {
      fprintf(stderr, "ouro_worm: event_id migration failed: %s\n", emsg ? emsg : "(nil)");
      sqlite3_free(emsg);
      sqlite3_close(db);
      goto fail;
   }
   if (sqlite3_exec(db,
                    "CREATE UNIQUE INDEX IF NOT EXISTS audit_event_event_id"
                    " ON audit_event(event_id) WHERE event_id <> ''",
                    NULL, NULL, &emsg) != SQLITE_OK)
   {
      fprintf(stderr, "ouro_worm: event_id index failed: %s\n", emsg ? emsg : "(nil)");
      sqlite3_free(emsg);
      sqlite3_close(db);
      goto fail;
   }
   static const char *const v2_columns[] = {
       "ALTER TABLE audit_event ADD COLUMN hash_version TEXT NOT NULL DEFAULT 'v1-partial'",
       "ALTER TABLE audit_event ADD COLUMN actor_issuer TEXT NOT NULL DEFAULT ''",
       "ALTER TABLE audit_event ADD COLUMN actor_subject TEXT NOT NULL DEFAULT ''",
       "ALTER TABLE audit_event ADD COLUMN transport_cn TEXT NOT NULL DEFAULT ''",
       "ALTER TABLE audit_event ADD COLUMN team_id INTEGER NOT NULL DEFAULT 0",
       "ALTER TABLE audit_event ADD COLUMN selected_default_from TEXT NOT NULL DEFAULT ''"};
   for (size_t i = 0; i < sizeof(v2_columns) / sizeof(v2_columns[0]); i++)
      (void)sqlite3_exec(db, v2_columns[i], NULL, NULL, NULL);

   store->db = db;
   return store;

fail:
   free(store->extra_index_sql);
   pthread_mutex_destroy(&store->mu);
   free(store);
   return NULL;
}

void ouro_worm_close(ouro_worm_t *store)
{
   if (!store)
      return;
   pthread_mutex_lock(&store->mu);
   if (store->dispatch_lock >= 0)
      close(store->dispatch_lock);
   store->dispatch_lock = -1;
   store->dispatch_owner[0] = '\0';
   store->verified = 0;
   if (store->db)
   {
      sqlite3_close(store->db);
      store->db = NULL;
   }
   pthread_mutex_unlock(&store->mu);
   free(store->extra_index_sql);
   pthread_mutex_destroy(&store->mu);
   free(store);
}

static int worm_text_equal(sqlite3_stmt *q, int column, const char *want)
{
   const char *have = (const char *)sqlite3_column_text(q, column);
   return strcmp(have ? have : "", want ? want : "") == 0;
}

static int worm_append_impl(ouro_worm_t *store, const char *event_id, const char *event_ts,
                            const char *actor_role, const char *actor_principal, const char *action,
                            const char *subject, const char *verdict, const char *detail,
                            long long *seq_out)
{
   if (!store || !action || !subject || !verdict)
      return -1;
   actor_role = actor_role ? actor_role : "";
   actor_principal = actor_principal ? actor_principal : "";
   event_id = event_id ? event_id : "";
   detail = detail ? detail : "";
   if (seq_out)
      *seq_out = 0;

   char detail_capped[OURO_WORM_DETAIL_MAX + 96];
   size_t dlen = strlen(detail);
   if (dlen > OURO_WORM_DETAIL_MAX)
   {
      snprintf(detail_capped, sizeof detail_capped, "%.*s\"[worm-truncated %zu bytes]\"",
               OURO_WORM_DETAIL_MAX, detail, dlen - (size_t)OURO_WORM_DETAIL_MAX);
      detail = detail_capped;
   }

   pthread_mutex_lock(&store->mu);
   int rc = -1;
   sqlite3 *db = store->db;
   if (!db)
      goto done;

   if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
      goto done;

   if (event_id[0])
   {
      sqlite3_stmt *existing = NULL;
      if (sqlite3_prepare_v2(
              db,
              "SELECT seq,ts,actor_role,actor_principal,action,subject,verdict,detail"
              " FROM audit_event WHERE event_id=?",
              -1, &existing, NULL) != SQLITE_OK)
      {
         sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
         goto done;
      }
      sqlite3_bind_text(existing, 1, event_id, -1, SQLITE_TRANSIENT);
      int found = sqlite3_step(existing);
      if (found == SQLITE_ROW)
      {
         long long prior_seq = sqlite3_column_int64(existing, 0);
         int same = worm_text_equal(existing, 1, event_ts) &&
                    worm_text_equal(existing, 2, actor_role) &&
                    worm_text_equal(existing, 3, actor_principal) &&
                    worm_text_equal(existing, 4, action) && worm_text_equal(existing, 5, subject) &&
                    worm_text_equal(existing, 6, verdict) && worm_text_equal(existing, 7, detail);
         sqlite3_finalize(existing);
         sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
         if (!same)
            goto done;
         if (seq_out)
            *seq_out = prior_seq;
         rc = 0;
         goto done;
      }
      sqlite3_finalize(existing);
      if (found != SQLITE_DONE)
      {
         sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
         goto done;
      }
   }

   long long seq = 1;
   char prev[65];
   snprintf(prev, sizeof prev, "%s", OURO_WORM_GENESIS_PREV);
   sqlite3_stmt *q = NULL;
   if (sqlite3_prepare_v2(db, "SELECT seq, row_hash FROM audit_event ORDER BY seq DESC LIMIT 1", -1,
                          &q, NULL) == SQLITE_OK)
   {
      if (sqlite3_step(q) == SQLITE_ROW)
      {
         seq = sqlite3_column_int64(q, 0) + 1;
         const unsigned char *ph = sqlite3_column_text(q, 1);
         if (ph)
            snprintf(prev, sizeof prev, "%s", (const char *)ph);
      }
   }
   sqlite3_finalize(q);

   char generated_ts[32];
   const char *ts = event_ts;
   if (!ts || !ts[0])
   {
      time_t now = time(NULL);
      struct tm tmv;
      gmtime_r(&now, &tmv);
      strftime(generated_ts, sizeof generated_ts, "%Y-%m-%dT%H:%M:%SZ", &tmv);
      ts = generated_ts;
   }

   char row_hash[65];
   ouro_worm_row_hash_v2(store->domain_v2, seq, ts, actor_role, actor_principal, "", "", "", 0, "",
                         action, subject, verdict, event_id, detail, prev, row_hash);

   sqlite3_stmt *ins = NULL;
   if (sqlite3_prepare_v2(
           db,
           "INSERT INTO audit_event(seq, ts, hash_version, actor_role, actor_principal, action,"
           " subject, verdict, detail, key_id, event_id, prev_hash, row_hash)"
           " VALUES(?,?,'v2-full',?,?,?,?,?,?,'',?,?,?)",
           -1, &ins, NULL) != SQLITE_OK)
   {
      sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
      goto done;
   }
   sqlite3_bind_int64(ins, 1, seq);
   sqlite3_bind_text(ins, 2, ts, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 3, actor_role, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 4, actor_principal, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 5, action, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 6, subject, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 7, verdict, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 8, detail, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 9, event_id, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 10, prev, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 11, row_hash, -1, SQLITE_TRANSIENT);
   int step = sqlite3_step(ins);
   sqlite3_finalize(ins);
   if (step != SQLITE_DONE)
   {
      sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
      goto done;
   }
   if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
   {
      sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
      goto done;
   }
   if (seq_out)
      *seq_out = seq;
   rc = 0;
done:
   pthread_mutex_unlock(&store->mu);
   return rc;
}

int ouro_worm_append(ouro_worm_t *store, const char *actor_role, const char *actor_principal,
                     const char *action, const char *subject, const char *verdict,
                     const char *detail)
{
   return worm_append_impl(store, "", NULL, actor_role, actor_principal, action, subject, verdict,
                           detail, NULL);
}

int ouro_worm_append_idempotent(ouro_worm_t *store, const char *event_id, const char *ts,
                                const char *actor_role, const char *actor_principal,
                                const char *action, const char *subject, const char *verdict,
                                const char *detail, long long *seq_out)
{
   if (!event_id || !event_id[0] || !ts || !ts[0])
      return -1;
   return worm_append_impl(store, event_id, ts, actor_role, actor_principal, action, subject,
                           verdict, detail, seq_out);
}

int ouro_worm_checkpoint(ouro_worm_t *store)
{
   if (!store || !store->key_path[0])
      return -1;
   unsigned char key[32];
   char key_id[17];
   if (ouro_worm_chain_key_load_at(store->key_path, key, key_id) != 0)
      return -1;

   pthread_mutex_lock(&store->mu);
   int rc = -1;
   sqlite3 *db = store->db;
   if (!db)
      goto done;

   if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
      goto done;

   long long seq = 1;
   char prev[65];
   snprintf(prev, sizeof prev, "%s", OURO_WORM_GENESIS_PREV);
   sqlite3_stmt *q = NULL;
   if (sqlite3_prepare_v2(db, "SELECT seq, row_hash FROM audit_event ORDER BY seq DESC LIMIT 1", -1,
                          &q, NULL) == SQLITE_OK)
   {
      if (sqlite3_step(q) == SQLITE_ROW)
      {
         seq = sqlite3_column_int64(q, 0) + 1;
         const unsigned char *ph = sqlite3_column_text(q, 1);
         if (ph)
            snprintf(prev, sizeof prev, "%s", (const char *)ph);
      }
   }
   sqlite3_finalize(q);

   long long head_seq = seq - 1;
   char mac_hex[65];
   ouro_worm_ckpt_mac(store->domain_v1, key, prev, head_seq, key_id, mac_hex);
   char detail[256];
   snprintf(detail, sizeof detail, "{\"key_id\":\"%s\",\"mac\":\"%s\"}", key_id, mac_hex);

   char ts[32];
   time_t now = time(NULL);
   struct tm tmv;
   gmtime_r(&now, &tmv);
   strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tmv);

   char row_hash[65];
   ouro_worm_row_hash_v2(store->domain_v2, seq, ts, "system", "", "", "", "", 0, "",
                         "chain.checkpoint", "", "ok", key_id, detail, prev, row_hash);

   sqlite3_stmt *ins = NULL;
   if (sqlite3_prepare_v2(db,
                          "INSERT INTO audit_event(seq, ts, hash_version, actor_role, "
                          "actor_principal, action, subject,"
                          " verdict, detail, key_id, prev_hash, row_hash)"
                          " VALUES(?,?,'v2-full','system','','chain.checkpoint','','ok',?,?,?,?)",
                          -1, &ins, NULL) != SQLITE_OK)
   {
      sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
      goto done;
   }
   sqlite3_bind_int64(ins, 1, seq);
   sqlite3_bind_text(ins, 2, ts, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 3, detail, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 4, key_id, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 5, prev, -1, SQLITE_TRANSIENT);
   sqlite3_bind_text(ins, 6, row_hash, -1, SQLITE_TRANSIENT);
   int step = sqlite3_step(ins);
   sqlite3_finalize(ins);
   if (step != SQLITE_DONE)
   {
      sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
      goto done;
   }
   if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
   {
      sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
      goto done;
   }
   rc = 0;
done:
   pthread_mutex_unlock(&store->mu);
   return rc;
}

/* Minimal strict JSON string-field extractor for checkpoint detail objects
 * ({"key_id":"...","mac":"..."}). Avoids pulling a JSON library into
 * ouroboros-audit while accepting either key order and whitespace. */
static int extract_json_string_field(const char *json, const char *field, char *out, size_t out_cap)
{
   if (!json || !field || !out || out_cap == 0)
      return -1;
   size_t flen = strlen(field);
   const char *p = json;
   while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
      p++;
   if (*p != '{')
      return -1;
   p++;
   for (;;)
   {
      while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
         p++;
      if (*p == '}' || *p == '\0')
         return -1;
      if (*p != '"')
         return -1;
      p++;
      const char *kstart = p;
      while (*p && *p != '"')
      {
         if (*p == '\\' && p[1])
            p += 2;
         else
            p++;
      }
      if (*p != '"')
         return -1;
      size_t klen = (size_t)(p - kstart);
      p++;
      while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
         p++;
      if (*p != ':')
         return -1;
      p++;
      while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
         p++;
      if (*p != '"')
         return -1;
      p++;
      const char *vstart = p;
      while (*p && *p != '"')
      {
         if (*p == '\\')
            return -1; /* hex/key_id values never contain escapes */
         p++;
      }
      if (*p != '"')
         return -1;
      size_t vlen = (size_t)(p - vstart);
      p++;
      if (klen == flen && memcmp(kstart, field, flen) == 0)
      {
         if (vlen >= out_cap)
            return -1;
         memcpy(out, vstart, vlen);
         out[vlen] = '\0';
         return 0;
      }
      while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
         p++;
      if (*p == ',')
      {
         p++;
         continue;
      }
      return -1;
   }
}

static int worm_ckpt_extract_mac(const char *detail, const char *want_key_id, char out[65])
{
   char kid[64];
   if (!detail || !want_key_id)
      return -1;
   if (extract_json_string_field(detail, "key_id", kid, sizeof kid) != 0)
      return -1;
   if (strcmp(kid, want_key_id) != 0)
      return -1;
   if (extract_json_string_field(detail, "mac", out, 65) != 0)
      return -1;
   return 0;
}

static int worm_verify_db(sqlite3 *db, const char *domain_v1, const char *domain_v2,
                          const char *key_path, char *err, size_t errlen)
{
   if (err && errlen)
      err[0] = '\0';
   sqlite3_stmt *q = NULL;
   const char *event_column = worm_has_column(db, "audit_event", "event_id") ? "event_id" : "''";
   char verify_sql[512];
   snprintf(verify_sql, sizeof(verify_sql),
            "SELECT seq,ts,hash_version,actor_role,actor_principal,actor_issuer,"
            " actor_subject,transport_cn,team_id,selected_default_from,action,subject,"
            " verdict,key_id,%s,detail,prev_hash,row_hash FROM audit_event ORDER BY seq ASC",
            event_column);
   if (sqlite3_prepare_v2(db, verify_sql, -1, &q, NULL) != SQLITE_OK)
   {
      if (err)
         snprintf(err, errlen, "query prepare failed");
      return -1;
   }
   int rc = 0;
   char prev[65];
   snprintf(prev, sizeof prev, "%s", OURO_WORM_GENESIS_PREV);
   long long expect = 1;
   unsigned char ckey[32];
   char ckey_id[17];
   int ckey_loaded = 0;
   int step_rc = SQLITE_OK;
   while ((step_rc = sqlite3_step(q)) == SQLITE_ROW)
   {
      long long seq = sqlite3_column_int64(q, 0);
      const char *ts = (const char *)sqlite3_column_text(q, 1);
      const char *version = (const char *)sqlite3_column_text(q, 2);
      const char *role = (const char *)sqlite3_column_text(q, 3);
      const char *principal = (const char *)sqlite3_column_text(q, 4);
      const char *issuer = (const char *)sqlite3_column_text(q, 5);
      const char *actor_subject = (const char *)sqlite3_column_text(q, 6);
      const char *transport = (const char *)sqlite3_column_text(q, 7);
      long long team_id = sqlite3_column_int64(q, 8);
      const char *selected_default = (const char *)sqlite3_column_text(q, 9);
      const char *action = (const char *)sqlite3_column_text(q, 10);
      const char *subject = (const char *)sqlite3_column_text(q, 11);
      const char *verdict = (const char *)sqlite3_column_text(q, 12);
      const char *key_id = (const char *)sqlite3_column_text(q, 13);
      const char *event_id = (const char *)sqlite3_column_text(q, 14);
      const char *detail = (const char *)sqlite3_column_text(q, 15);
      const char *stored_prev = (const char *)sqlite3_column_text(q, 16);
      const char *stored_row = (const char *)sqlite3_column_text(q, 17);
      if (seq != expect)
      {
         if (err)
            snprintf(err, errlen, "seq gap: expected %lld, got %lld", expect, seq);
         rc = -1;
         break;
      }
      if (!stored_prev || strcmp(stored_prev, prev) != 0)
      {
         if (err)
            snprintf(err, errlen, "prev_hash break at seq %lld", seq);
         rc = -1;
         break;
      }
      char rh[65];
      const char *binding = event_id && event_id[0] ? event_id : (key_id ? key_id : "");
      if (version && strcmp(version, "v2-full") == 0)
         ouro_worm_row_hash_v2(domain_v2, seq, ts ? ts : "", role ? role : "",
                               principal ? principal : "", issuer ? issuer : "",
                               actor_subject ? actor_subject : "", transport ? transport : "",
                               team_id, selected_default ? selected_default : "",
                               action ? action : "", subject ? subject : "", verdict ? verdict : "",
                               binding, detail ? detail : "", prev, rh);
      else
         ouro_worm_row_hash_v1(domain_v1, seq, role ? role : "", principal ? principal : "",
                               action ? action : "", subject ? subject : "", verdict ? verdict : "",
                               binding, detail ? detail : "", prev, rh);
      if (!stored_row || strcmp(rh, stored_row) != 0)
      {
         if (err)
            snprintf(err, errlen, "row_hash mismatch at seq %lld (tampered)", seq);
         rc = -1;
         break;
      }
      if (action && strcmp(action, "chain.checkpoint") == 0)
      {
         if (!ckey_loaded)
         {
            if (!key_path || !key_path[0] ||
                ouro_worm_chain_key_load_at(key_path, ckey, ckey_id) != 0)
            {
               if (err)
                  snprintf(err, errlen, "cannot load chain key to verify checkpoint at seq %lld",
                           seq);
               rc = -1;
               break;
            }
            ckey_loaded = 1;
         }
         char want[65];
         if (!key_id || strcmp(key_id, ckey_id) != 0 ||
             worm_ckpt_extract_mac(detail ? detail : "", ckey_id, want) != 0)
         {
            if (err)
               snprintf(err, errlen, "checkpoint at seq %lld has unknown/absent key or MAC", seq);
            rc = -1;
            break;
         }
         char got[65];
         ouro_worm_ckpt_mac(domain_v1, ckey, prev, seq - 1, ckey_id, got);
         if (strcmp(got, want) != 0)
         {
            if (err)
               snprintf(err, errlen, "checkpoint MAC mismatch at seq %lld (forged)", seq);
            rc = -1;
            break;
         }
      }
      snprintf(prev, sizeof prev, "%s", stored_row);
      expect = seq + 1;
   }
   if (rc == 0 && step_rc != SQLITE_DONE)
   {
      if (err)
         snprintf(err, errlen, "query failed while verifying chain");
      rc = -1;
   }
   sqlite3_finalize(q);
   return rc;
}

int ouro_worm_verify_chain(ouro_worm_t *store, char *err, size_t errlen)
{
   if (err && errlen)
      err[0] = '\0';
   if (!store)
   {
      if (err)
         snprintf(err, errlen, "store not open");
      return -1;
   }
   pthread_mutex_lock(&store->mu);
   if (!store->db)
   {
      if (err)
         snprintf(err, errlen, "store not open");
      pthread_mutex_unlock(&store->mu);
      return -1;
   }
   char path[PATH_MAX] = "";
   const char *name = sqlite3_db_filename(store->db, "main");
   if (name && name[0])
      snprintf(path, sizeof path, "%s", name);
   pthread_mutex_unlock(&store->mu);

   if (!path[0])
   {
      pthread_mutex_lock(&store->mu);
      int locked_rc = worm_verify_db(store->db, store->domain_v1, store->domain_v2,
                                     store->key_path, err, errlen);
      pthread_mutex_unlock(&store->mu);
      return locked_rc;
   }
   sqlite3 *reader = NULL;
   if (sqlite3_open_v2(path, &reader, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK)
   {
      if (err)
         snprintf(err, errlen, "cannot open the WORM store read-only for verification");
      if (reader)
         sqlite3_close(reader);
      return -1;
   }
   sqlite3_busy_timeout(reader, 5000);
   int rc = sqlite3_exec(reader, "BEGIN", NULL, NULL, NULL) == SQLITE_OK
                ? worm_verify_db(reader, store->domain_v1, store->domain_v2, store->key_path, err,
                                 errlen)
                : -1;
   if (rc != 0 && err && !err[0])
      snprintf(err, errlen, "cannot start a read transaction for verification");
   sqlite3_exec(reader, "COMMIT", NULL, NULL, NULL);
   sqlite3_close(reader);
   return rc;
}

int ouro_worm_verify_file(const char *db_path, const ouro_worm_config_t *cfg, char *err,
                          size_t errlen)
{
   if (err && errlen)
      err[0] = '\0';
   if (!db_path || !db_path[0])
   {
      if (err)
         snprintf(err, errlen, "empty sealed segment path");
      return -1;
   }
   const char *d1 = NULL, *d2 = NULL;
   resolve_domains(cfg, &d1, &d2);
   const char *kp = (cfg && cfg->key_path) ? cfg->key_path : "";
   sqlite3 *db = NULL;
   if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK)
   {
      if (err)
         snprintf(err, errlen, "cannot open sealed segment %s", db_path);
      if (db)
         sqlite3_close(db);
      return -1;
   }
   int rc = worm_verify_db(db, d1, d2, kp, err, errlen);
   sqlite3_close(db);
   return rc;
}

static pthread_mutex_t g_history_mu = PTHREAD_MUTEX_INITIALIZER;
static struct stat g_history_stat, g_history_key_stat;
static int g_history_cached = 0;
static int g_history_status = OURO_WORM_VERIFY_RED;
static long g_history_head = 0, g_history_checkpoint = 0;

static int worm_same_file(const struct stat *a, const struct stat *b)
{
   return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
          a->st_mode == b->st_mode && a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
          a->st_mtim.tv_nsec == b->st_mtim.tv_nsec && a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
          a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

int ouro_worm_verify_restored_archive(const char *archive_path, const ouro_worm_config_t *cfg,
                                      char *err, size_t errlen, long *head, long *checkpoint)
{
   if (err && errlen)
      err[0] = 0;
   if (head)
      *head = 0;
   if (checkpoint)
      *checkpoint = 0;
   if (!archive_path || !archive_path[0] || !cfg || !cfg->key_path || !cfg->key_path[0])
   {
      if (err && errlen)
         snprintf(err, errlen, "restored history path or key path is missing");
      return OURO_WORM_VERIFY_RED;
   }
   const char *d1 = NULL, *d2 = NULL;
   resolve_domains(cfg, &d1, &d2);

   char sidecar[PATH_MAX + 16];
   struct stat before, after, key_before, key_after;
   sqlite3 *db = NULL;
   int status = OURO_WORM_VERIFY_RED;
   pthread_mutex_lock(&g_history_mu);
   if (lstat(archive_path, &before) != 0 || !S_ISREG(before.st_mode) || (before.st_mode & 0222))
   {
      if (err && errlen)
         snprintf(err, errlen, "restored history is absent or not a sealed regular file");
      goto done;
   }
   const char *suffixes[] = {"-wal", "-journal"};
   for (size_t i = 0; i < sizeof suffixes / sizeof suffixes[0]; i++)
   {
      snprintf(sidecar, sizeof sidecar, "%s%s", archive_path, suffixes[i]);
      if (lstat(sidecar, &after) == 0 || errno != ENOENT)
      {
         if (err && errlen)
            snprintf(err, errlen, "restored history has an unresolved SQLite sidecar");
         goto done;
      }
   }
   if (lstat(cfg->key_path, &key_before) != 0 || !S_ISREG(key_before.st_mode) ||
       key_before.st_size != 32)
   {
      if (err && errlen)
         snprintf(err, errlen, "historical checkpoint key is unavailable");
      goto done;
   }
   if (g_history_cached && worm_same_file(&before, &g_history_stat) &&
       worm_same_file(&key_before, &g_history_key_stat))
   {
      status = g_history_status;
      if (head)
         *head = g_history_head;
      if (checkpoint)
         *checkpoint = g_history_checkpoint;
      goto done;
   }
   if (sqlite3_open_v2(archive_path, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL) !=
       SQLITE_OK)
      goto done;
   sqlite3_stmt *q = NULL;
   int standalone = 0;
   if (sqlite3_prepare_v2(db, "PRAGMA journal_mode", -1, &q, NULL) == SQLITE_OK &&
       sqlite3_step(q) == SQLITE_ROW)
   {
      const char *mode = (const char *)sqlite3_column_text(q, 0);
      standalone = mode && strcmp(mode, "delete") == 0;
   }
   sqlite3_finalize(q);
   q = NULL;
   if (!standalone || worm_verify_db(db, d1, d2, cfg->key_path, err, errlen) != 0)
      goto done;
   long hi = 0, ckpt = 0;
   if (sqlite3_prepare_v2(db,
                          "SELECT COALESCE(MAX(seq),0),COALESCE(MAX(CASE WHEN "
                          "action='chain.checkpoint' THEN seq END),0) FROM audit_event",
                          -1, &q, NULL) == SQLITE_OK &&
       sqlite3_step(q) == SQLITE_ROW)
   {
      hi = (long)sqlite3_column_int64(q, 0);
      ckpt = (long)sqlite3_column_int64(q, 1);
   }
   sqlite3_finalize(q);
   if (hi <= 0 || ckpt <= 0 || lstat(archive_path, &after) != 0 ||
       !worm_same_file(&before, &after) || lstat(cfg->key_path, &key_after) != 0 ||
       !worm_same_file(&key_before, &key_after))
   {
      if (err && errlen)
         snprintf(err, errlen,
                  "restored history is empty, unattested or changed during verification");
      goto done;
   }
   status = ckpt >= hi ? OURO_WORM_VERIFY_GREEN : OURO_WORM_VERIFY_AMBER;
   g_history_stat = after;
   g_history_key_stat = key_after;
   g_history_status = status;
   g_history_head = hi;
   g_history_checkpoint = ckpt;
   g_history_cached = 1;
   if (head)
      *head = hi;
   if (checkpoint)
      *checkpoint = ckpt;
done:
   if (db)
      sqlite3_close(db);
   if (status == OURO_WORM_VERIFY_RED)
   {
      g_history_cached = 0;
      if (err && errlen && !err[0])
         snprintf(err, errlen, "restored history verification failed");
   }
   pthread_mutex_unlock(&g_history_mu);
   return status;
}

static int worm_make_immutable(const char *path)
{
   int fd = open(path, O_RDONLY | O_CLOEXEC);
   if (fd < 0)
      return -1;
   int flags = 0;
   if (ioctl(fd, FS_IOC_GETFLAGS, &flags) < 0)
   {
      close(fd);
      return 1;
   }
   flags |= FS_IMMUTABLE_FL;
   int rc = ioctl(fd, FS_IOC_SETFLAGS, &flags);
   close(fd);
   return rc < 0 ? 1 : 0;
}

int ouro_worm_seal(ouro_worm_t *store, char *out_path, size_t out_cap, int *out_immutable)
{
   if (!store)
      return -1;
   (void)ouro_worm_checkpoint(store);
   pthread_mutex_lock(&store->mu);
   int rc = -1;
   char path[PATH_MAX] = "";
   if (!store->db)
      goto done;
   long long hi = 0;
   sqlite3_stmt *q = NULL;
   if (sqlite3_prepare_v2(store->db, "SELECT COALESCE(MAX(seq),0) FROM audit_event", -1, &q,
                          NULL) == SQLITE_OK &&
       sqlite3_step(q) == SQLITE_ROW)
      hi = sqlite3_column_int64(q, 0);
   sqlite3_finalize(q);

   if ((size_t)snprintf(path, sizeof path, "%s/audit-sealed-%lld.db", store->seal_dir, hi) >=
       sizeof path)
      goto done;
   ensure_parent_dir(path);
   unlink(path);
   char vsql[PATH_MAX + 32];
   snprintf(vsql, sizeof vsql, "VACUUM INTO '%s'", path);
   char *emsg = NULL;
   if (sqlite3_exec(store->db, vsql, NULL, NULL, &emsg) != SQLITE_OK)
   {
      fprintf(stderr, "ouro_worm: seal VACUUM INTO failed: %s\n", emsg ? emsg : "(nil)");
      sqlite3_free(emsg);
      goto done;
   }
   rc = 0;
done:
   pthread_mutex_unlock(&store->mu);
   if (rc != 0)
      return -1;
   int imm = worm_make_immutable(path);
   if (imm < 0)
      fprintf(stderr, "ouro_worm: sealed %s but could not set immutable flag\n", path);
   else if (imm == 1)
      fprintf(stderr,
              "ouro_worm: sealed %s crypto-only (no CAP_LINUX_IMMUTABLE / unsupported FS)\n", path);
   if (out_path && out_cap > 0)
      snprintf(out_path, out_cap, "%s", path);
   if (out_immutable)
      *out_immutable = (imm == 0);
   return 0;
}

static int worm_head_status(ouro_worm_t *store, char *err, size_t errlen, long *head_seq,
                            long *last_ckpt_seq)
{
   long head = 0, ckpt = 0;
   int query_ok = 0;
   pthread_mutex_lock(&store->mu);
   sqlite3_stmt *q = NULL;
   if (store->db &&
       sqlite3_prepare_v2(store->db,
                          "SELECT COALESCE((SELECT MAX(seq) FROM audit_event),0),"
                          " COALESCE((SELECT seq FROM audit_event WHERE action='chain.checkpoint'"
                          " ORDER BY seq DESC LIMIT 1),0)",
                          -1, &q, NULL) == SQLITE_OK &&
       sqlite3_step(q) == SQLITE_ROW)
   {
      head = (long)sqlite3_column_int64(q, 0);
      ckpt = (long)sqlite3_column_int64(q, 1);
      query_ok = 1;
   }
   sqlite3_finalize(q);
   pthread_mutex_unlock(&store->mu);
   if (!query_ok)
   {
      if (err && errlen)
         snprintf(err, errlen, "cannot read WORM verification head");
      return OURO_WORM_VERIFY_RED;
   }
   if (head_seq)
      *head_seq = head;
   if (last_ckpt_seq)
      *last_ckpt_seq = ckpt;
   if (head == 0)
   {
      if (err && errlen)
         snprintf(err, errlen, "chain empty — nothing verified");
      return OURO_WORM_VERIFY_RED;
   }
   return (ckpt >= head) ? OURO_WORM_VERIFY_GREEN : OURO_WORM_VERIFY_AMBER;
}

int ouro_worm_verify(ouro_worm_t *store, char *err, size_t errlen, long *head_seq,
                     long *last_ckpt_seq)
{
   if (!store)
      return OURO_WORM_VERIFY_RED;
   int intact = ouro_worm_verify_chain(store, err, errlen) == 0;
   pthread_mutex_lock(&store->mu);
   store->verified = intact;
   pthread_mutex_unlock(&store->mu);
   if (!intact)
      return OURO_WORM_VERIFY_RED;
   return worm_head_status(store, err, errlen, head_seq, last_ckpt_seq);
}

int ouro_worm_verified(ouro_worm_t *store, char *err, size_t errlen, long *head_seq,
                       long *last_ckpt_seq)
{
   if (err && errlen)
      err[0] = '\0';
   if (!store)
      return OURO_WORM_VERIFY_RED;
   pthread_mutex_lock(&store->mu);
   int verified = store->db && store->verified;
   pthread_mutex_unlock(&store->mu);
   if (!verified)
   {
      if (err && errlen)
         snprintf(err, errlen, "the WORM ledger has not passed a full verification");
      return OURO_WORM_VERIFY_RED;
   }
   return worm_head_status(store, err, errlen, head_seq, last_ckpt_seq);
}

static void worm_ensure_extra_indexes(ouro_worm_t *store)
{
   if (!store || !store->extra_index_sql)
      return;
   char *emsg = NULL;
   pthread_mutex_lock(&store->mu);
   if (store->db &&
       sqlite3_exec(store->db, store->extra_index_sql, NULL, NULL, &emsg) != SQLITE_OK)
      fprintf(stderr, "ouro_worm: extra index DDL failed: %s\n", emsg ? emsg : "(nil)");
   sqlite3_free(emsg);
   pthread_mutex_unlock(&store->mu);
}

int ouro_worm_startup_verify(ouro_worm_t *store, char *err, size_t errlen, long *head_seq,
                             long *last_ckpt_seq)
{
   if (!store)
      return -1;
   long count = ouro_worm_count(store);
   if (count == 0)
   {
      if (err && errlen)
         err[0] = '\0';
      if (head_seq)
         *head_seq = 0;
      if (last_ckpt_seq)
         *last_ckpt_seq = 0;
      pthread_mutex_lock(&store->mu);
      store->verified = 1;
      pthread_mutex_unlock(&store->mu);
      worm_ensure_extra_indexes(store);
      return 0;
   }
   if (count < 0)
   {
      if (err && errlen)
         snprintf(err, errlen, "cannot read WORM store at startup");
      return -1;
   }

   long head = 0, ckpt = 0;
   int status = ouro_worm_verify(store, err, errlen, &head, &ckpt);
   if (status == OURO_WORM_VERIFY_RED)
      return -1;

   if (head > 0 && ouro_worm_checkpoint(store) != 0)
   {
      if (err && errlen)
         snprintf(err, errlen, "startup checkpoint failed");
      return -1;
   }

   worm_ensure_extra_indexes(store);
   status = worm_head_status(store, err, errlen, &head, &ckpt);
   if (head_seq)
      *head_seq = head;
   if (last_ckpt_seq)
      *last_ckpt_seq = ckpt;
   if (status != OURO_WORM_VERIFY_GREEN)
   {
      if (err && errlen && !err[0])
         snprintf(err, errlen, "WORM store is not fully checkpoint-attested");
      return -1;
   }
   return 0;
}

static const char *col_str(sqlite3_stmt *q, int idx)
{
   const unsigned char *v = sqlite3_column_text(q, idx);
   return v ? (const char *)v : "";
}

int ouro_worm_read_page(ouro_worm_t *store, long offset, long limit, long *total,
                        ouro_worm_row_cb cb, void *ctx)
{
   if (total)
      *total = 0;
   if (!store)
      return -1;
   if (limit <= 0)
      limit = 500;
   if (offset < 0)
      offset = 0;
   pthread_mutex_lock(&store->mu);
   if (!store->db)
   {
      pthread_mutex_unlock(&store->mu);
      return -1;
   }
   if (total)
   {
      sqlite3_stmt *c = NULL;
      if (sqlite3_prepare_v2(store->db, "SELECT COUNT(*) FROM audit_event", -1, &c, NULL) ==
              SQLITE_OK &&
          sqlite3_step(c) == SQLITE_ROW)
         *total = (long)sqlite3_column_int64(c, 0);
      sqlite3_finalize(c);
   }
   sqlite3_stmt *q = NULL;
   int rc = 0;
   if (sqlite3_prepare_v2(
           store->db,
           "SELECT seq,ts,hash_version,actor_role,actor_principal,actor_issuer,"
           " actor_subject,transport_cn,team_id,selected_default_from,action,subject,"
           " verdict,detail,key_id FROM audit_event ORDER BY seq DESC LIMIT ? OFFSET ?",
           -1, &q, NULL) == SQLITE_OK)
   {
      sqlite3_bind_int64(q, 1, limit);
      sqlite3_bind_int64(q, 2, offset);
      while (sqlite3_step(q) == SQLITE_ROW)
      {
         if (!cb)
            continue;
         ouro_worm_row_t row = {
             .seq = sqlite3_column_int64(q, 0),
             .ts = col_str(q, 1),
             .hash_version = col_str(q, 2),
             .actor_role = col_str(q, 3),
             .actor_principal = col_str(q, 4),
             .actor_issuer = col_str(q, 5),
             .actor_subject = col_str(q, 6),
             .transport_cn = col_str(q, 7),
             .team_id = sqlite3_column_int64(q, 8),
             .selected_default_from = col_str(q, 9),
             .action = col_str(q, 10),
             .subject = col_str(q, 11),
             .verdict = col_str(q, 12),
             .detail = col_str(q, 13),
             .key_id = col_str(q, 14),
         };
         if (cb(&row, ctx) != 0)
            break;
      }
   }
   else
      rc = -1;
   sqlite3_finalize(q);
   pthread_mutex_unlock(&store->mu);
   return rc;
}

int ouro_worm_metric_snapshot(ouro_worm_t *store)
{
   if (!store)
      return -1;
   long total = 0, allow = 0, block = 0, rewrite = 0, approval = 0;
   pthread_mutex_lock(&store->mu);
   if (!store->db)
   {
      pthread_mutex_unlock(&store->mu);
      return -1;
   }
   sqlite3_stmt *q = NULL;
   if (sqlite3_prepare_v2(store->db, "SELECT verdict, COUNT(*) FROM audit_event GROUP BY verdict",
                          -1, &q, NULL) == SQLITE_OK)
   {
      while (sqlite3_step(q) == SQLITE_ROW)
      {
         const char *v = (const char *)sqlite3_column_text(q, 0);
         long n = (long)sqlite3_column_int64(q, 1);
         total += n;
         if (v && strcmp(v, "allow") == 0)
            allow = n;
         else if (v && strcmp(v, "block") == 0)
            block = n;
         else if (v && strcmp(v, "rewrite") == 0)
            rewrite = n;
         else if (v && strcmp(v, "approval_required") == 0)
            approval = n;
      }
   }
   sqlite3_finalize(q);
   pthread_mutex_unlock(&store->mu);

   char detail[320];
   snprintf(detail, sizeof detail,
            "{\"total\":%ld,\"allow\":%ld,\"block\":%ld,\"rewrite\":%ld,\"approval_required\":%ld}",
            total, allow, block, rewrite, approval);
   return ouro_worm_append(store, "system", "", "metric.snapshot", "", "ok", detail);
}

long ouro_worm_count(ouro_worm_t *store)
{
   if (!store)
      return -1;
   pthread_mutex_lock(&store->mu);
   if (!store->db)
   {
      pthread_mutex_unlock(&store->mu);
      return -1;
   }
   long n = -1;
   sqlite3_stmt *q = NULL;
   if (sqlite3_prepare_v2(store->db, "SELECT COUNT(*) FROM audit_event", -1, &q, NULL) == SQLITE_OK)
   {
      if (sqlite3_step(q) == SQLITE_ROW)
         n = (long)sqlite3_column_int64(q, 0);
   }
   if (n < 0)
      fprintf(stderr, "ouro_worm: count failed (%d): %s\n", sqlite3_extended_errcode(store->db),
              sqlite3_errmsg(store->db));
   sqlite3_finalize(q);
   pthread_mutex_unlock(&store->mu);
   return n;
}

int ouro_worm_dispatch_owner(ouro_worm_t *store, char out[33])
{
   if (!store || !out)
      return -1;
   pthread_mutex_lock(&store->mu);
   int rc = -1;
   if (!store->db)
      goto done;
   if (store->dispatch_lock >= 0 && store->dispatch_pid != getpid())
   {
      close(store->dispatch_lock);
      store->dispatch_lock = -1;
      store->dispatch_owner[0] = '\0';
   }
   if (store->dispatch_lock < 0)
   {
      const char *path = sqlite3_db_filename(store->db, "main");
      char lock_path[PATH_MAX];
      if (!path ||
          snprintf(lock_path, sizeof lock_path, "%s.dispatch-owner", path) >= (int)sizeof lock_path)
         goto done;
      int fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
      if (fd < 0)
         goto done;
      unsigned char random[16];
      if (flock(fd, LOCK_EX | LOCK_NB) != 0 ||
          getrandom(random, sizeof random, 0) != (ssize_t)sizeof random)
      {
         close(fd);
         goto done;
      }
      for (int i = 0; i < 16; i++)
         snprintf(store->dispatch_owner + 2 * i, 3, "%02x", random[i]);
      store->dispatch_lock = fd;
      store->dispatch_pid = getpid();
   }
   memcpy(out, store->dispatch_owner, 33);
   rc = 0;
done:
   pthread_mutex_unlock(&store->mu);
   return rc;
}

int ouro_worm_with_reader(ouro_worm_t *store, int (*fn)(struct sqlite3 *db, void *ctx), void *ctx)
{
   if (!store || !fn)
      return -1;
   char path[PATH_MAX] = "";
   pthread_mutex_lock(&store->mu);
   if (!store->db)
   {
      pthread_mutex_unlock(&store->mu);
      return -1;
   }
   const char *name = sqlite3_db_filename(store->db, "main");
   if (!name || !name[0])
   {
      int rc = fn(store->db, ctx);
      pthread_mutex_unlock(&store->mu);
      return rc;
   }
   snprintf(path, sizeof path, "%s", name);
   pthread_mutex_unlock(&store->mu);

   sqlite3 *reader = NULL;
   if (sqlite3_open_v2(path, &reader, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK)
   {
      if (reader)
         sqlite3_close(reader);
      return -1;
   }
   sqlite3_busy_timeout(reader, 5000);
   int rc = fn(reader, ctx);
   sqlite3_close(reader);
   return rc;
}
