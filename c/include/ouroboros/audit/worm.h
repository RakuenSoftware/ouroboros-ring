/* worm.h: SQLite WORM (write-once-read-many) tamper-evident audit store.
 *
 * Provides an append-only SQLite WAL ledger with:
 *   - Gap-free sequential IDs and SHA-256 hash chaining (v1 + v2-full)
 *   - DB-level append-only triggers
 *   - Idempotent producer-outbox append (event_id uniqueness + evidence check)
 *   - Keyed HMAC-SHA256 checkpoints (GREEN/AMBER/RED verification)
 *   - Point-in-time sealed snapshots (VACUUM INTO + best-effort FS_IMMUTABLE_FL)
 *   - Restored-archive verification with stat-validated caching
 *   - Process-lifetime exclusive dispatch-owner fence
 *   - Non-blocking WAL read-only snapshots for verification and caller queries
 */
#ifndef OUROBOROS_AUDIT_WORM_H
#define OUROBOROS_AUDIT_WORM_H 1

#include <stddef.h>

#include <ouroboros/audit/worm_chain.h>

#ifdef __cplusplus
extern "C"
{
#endif

   struct sqlite3;
   typedef struct ouro_worm ouro_worm_t;

#define OURO_WORM_VERIFY_GREEN 0 /* chain + MACs intact and head is checkpoint-attested */
#define OURO_WORM_VERIFY_AMBER 1 /* intact, but rows after newest checkpoint are unattested */
#define OURO_WORM_VERIFY_RED   2 /* break (hash, seq gap, or forged checkpoint MAC) */

   typedef struct
   {
      /* Hash-chain domain tags (NULL/empty -> OURO_WORM_DEFAULT_DOMAIN_V1/V2). */
      const char *domain_v1;
      const char *domain_v2;
      /* Path to 32-byte chain/checkpoint key file (0600, created on first use). */
      const char *key_path;
      /* Directory for audit-sealed-<seq>.db snapshots. If NULL/empty, uses the
       * parent directory of db_path. */
      const char *seal_dir;
      /* Optional DDL (e.g. caller-specific partial indexes) executed after
       * startup verification admits the chain. */
      const char *extra_index_sql;
   } ouro_worm_config_t;

   typedef struct
   {
      long long seq;
      const char *ts;
      const char *hash_version;
      const char *actor_role;
      const char *actor_principal;
      const char *actor_issuer;
      const char *actor_subject;
      const char *transport_cn;
      long long team_id;
      const char *selected_default_from;
      const char *action;
      const char *subject;
      const char *verdict;
      const char *detail;
      const char *key_id;
   } ouro_worm_row_t;

   /* Return 0 to continue iteration, non-zero to stop early. */
   typedef int (*ouro_worm_row_cb)(const ouro_worm_row_t *row, void *ctx);

   /* Production startup requires an SQLite runtime with the WAL-reset race fixed
    * (>= 3.51.3). Returns 0 if supported, -1 otherwise. */
   int ouro_worm_runtime_supported(void);

   /* Open (creating parent directories and schema if absent) a WORM store at
    * db_path. cfg may be NULL for defaults (in which case checkpoints require a
    * key_path). Returns NULL on failure. */
   ouro_worm_t *ouro_worm_open(const char *db_path, const ouro_worm_config_t *cfg);

   /* Close and free the store (idempotent for NULL). */
   void ouro_worm_close(ouro_worm_t *store);

   /* Append one governed action. Returns 0 on fsync-durable commit, -1 on error. */
   int ouro_worm_append(ouro_worm_t *store, const char *actor_role, const char *actor_principal,
                        const char *action, const char *subject, const char *verdict,
                        const char *detail);

   /* Append one event from a durable producer outbox with retry idempotency.
    * Repeating event_id with byte-identical fields returns the original seq;
    * reusing event_id with different fields fails closed (-1). */
   int ouro_worm_append_idempotent(ouro_worm_t *store, const char *event_id, const char *ts,
                                   const char *actor_role, const char *actor_principal,
                                   const char *action, const char *subject, const char *verdict,
                                   const char *detail, long long *seq_out);

   /* Append a chain.checkpoint row committing the current head under key_path. */
   int ouro_worm_checkpoint(ouro_worm_t *store);

   /* Recompute and verify the entire hash chain and every checkpoint MAC.
    * Returns 0 if intact, -1 on the first break (reason in err). */
   int ouro_worm_verify_chain(ouro_worm_t *store, char *err, size_t errlen);

   /* Full verify returning OURO_WORM_VERIFY_{GREEN,AMBER,RED}. */
   int ouro_worm_verify(ouro_worm_t *store, char *err, size_t errlen, long *head_seq,
                        long *last_ckpt_seq);

   /* Fast head status without rescanning: RED unless a full verify (or empty
    * startup_verify) has succeeded on this handle and none has failed since. */
   int ouro_worm_verified(ouro_worm_t *store, char *err, size_t errlen, long *head_seq,
                          long *last_ckpt_seq);

   /* Startup admission: admit an empty chain, or full-verify + checkpoint a
    * non-empty chain, then apply extra_index_sql. Returns 0 only on GREEN. */
   int ouro_worm_startup_verify(ouro_worm_t *store, char *err, size_t errlen, long *head_seq,
                                long *last_ckpt_seq);

   /* Verify a sealed snapshot file (read-only). Returns 0 if intact, -1 on break. */
   int ouro_worm_verify_file(const char *db_path, const ouro_worm_config_t *cfg, char *err,
                             size_t errlen);

   /* Verify an operator-installed read-only restored archive (no write perms, no
    * -wal/-journal sidecars, journal_mode=delete, valid chain + checkpoint MAC).
    * Returns OURO_WORM_VERIFY_{GREEN,AMBER,RED}. */
   int ouro_worm_verify_restored_archive(const char *archive_path, const ouro_worm_config_t *cfg,
                                         char *err, size_t errlen, long *head, long *checkpoint);

   /* Checkpoint, VACUUM INTO <seal_dir>/audit-sealed-<hi_seq>.db, and apply
    * best-effort FS_IMMUTABLE_FL. Returns 0 on success, -1 on failure. */
   int ouro_worm_seal(ouro_worm_t *store, char *out_path, size_t out_cap, int *out_immutable);

   /* Visit a page of the newest rows (seq DESC). Fills *total when non-NULL.
    * Returns 0 on success, -1 on failure. */
   int ouro_worm_read_page(ouro_worm_t *store, long offset, long limit, long *total,
                           ouro_worm_row_cb cb, void *ctx);

   /* Append a metric.snapshot row summarizing verdict counts. */
   int ouro_worm_metric_snapshot(ouro_worm_t *store);

   /* Number of rows in the store, or -1 on error. */
   long ouro_worm_count(ouro_worm_t *store);

   /* Acquire/return the exclusive process-lifetime dispatch-owner fence token
    * (32 hex chars + NUL). Returns 0 on success, -1 on contention/error. */
   int ouro_worm_dispatch_owner(ouro_worm_t *store, char out[33]);

   /* Execute a read-only callback against a WAL snapshot connection (or the
    * locked handle for in-memory stores). Returns callback's return value, or
    * -1 if the reader could not be opened. */
   int ouro_worm_with_reader(ouro_worm_t *store, int (*fn)(struct sqlite3 *db, void *ctx),
                             void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_AUDIT_WORM_H */
