/* Pure, storage-engine-agnostic WORM audit hash-chain and checkpoint MAC
 * primitives. Callers supply the domain tag and chain-key path so any service
 * or storage backend (SQLite, PostgreSQL, etc.) produces byte-identical hashes. */
#ifndef OUROBOROS_AUDIT_WORM_CHAIN_H
#define OUROBOROS_AUDIT_WORM_CHAIN_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_WORM_DEFAULT_DOMAIN_V1 "ouro.audit.worm.v1"
#define OURO_WORM_DEFAULT_DOMAIN_V2 "ouro.audit.worm.v2"

/* Genesis prev_hash: 32 zero bytes as 64 lowercase hex chars. */
#define OURO_WORM_GENESIS_PREV "0000000000000000000000000000000000000000000000000000000000000000"

/* Hard cap on a row's detail payload (bytes); oversized detail is truncated with
 * a visible marker folded into the hash. */
#define OURO_WORM_DETAIL_MAX 16384

   /* 32 raw bytes -> 64 lowercase hex chars + NUL. */
   void ouro_worm_hex32(const unsigned char in[32], char out[65]);

   /* Standard HMAC-SHA256. Returns 0 on success, -1 on error. */
   int ouro_worm_hmac_sha256(const unsigned char *key, size_t keylen, const unsigned char *msg,
                             size_t mlen, unsigned char mac[32]);

   /* v1 row_hash = SHA256( domain "\n" prev_hash "\n" <length-prefixed 8 fields> ).
    * Fields: (seq, actor_role, actor_principal, action, subject, verdict, key_id,
    * detail). If domain is NULL/empty, OURO_WORM_DEFAULT_DOMAIN_V1 is used. */
   void ouro_worm_row_hash_v1(const char *domain, long long seq, const char *actor_role,
                              const char *actor_principal, const char *action, const char *subject,
                              const char *verdict, const char *key_id, const char *detail,
                              const char *prev_hash, char out_hex[65]);

   /* v2 row_hash binds chronology and full attribution columns.
    * If domain is NULL/empty, OURO_WORM_DEFAULT_DOMAIN_V2 is used. */
   void ouro_worm_row_hash_v2(const char *domain, long long seq, const char *ts,
                              const char *actor_role, const char *actor_principal,
                              const char *actor_issuer, const char *actor_subject,
                              const char *transport_cn, long long team_id,
                              const char *selected_default_from, const char *action,
                              const char *subject, const char *verdict, const char *key_id,
                              const char *detail, const char *prev_hash, char out_hex[65]);

   /* Checkpoint MAC over (head_hash, head_seq, key_id) under domain "|ckpt|".
    * If domain is NULL/empty, OURO_WORM_DEFAULT_DOMAIN_V1 is used. */
   void ouro_worm_ckpt_mac(const char *domain, const unsigned char key[32], const char *head_hash,
                           long long head_seq, const char *key_id, char out_hex[65]);

   /* Load (creating atomically with 0600 from CSPRNG on first use) a 32-byte
    * chain key at key_path. key_id = first 16 hex chars of SHA256(key).
    * Returns 0 on success, -1 on failure. */
   int ouro_worm_chain_key_load_at(const char *key_path, unsigned char key[32], char key_id[17]);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_AUDIT_WORM_CHAIN_H */
