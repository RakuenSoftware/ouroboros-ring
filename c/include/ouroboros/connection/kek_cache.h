/*
 * ouroboros/connection/kek_cache.h — RAM-only, principal-keyed TTL key cache.
 *
 * Reject-don't-evict at capacity, OPENSSL_cleanse on every removal/expiry,
 * mutex-guarded, and pthread_atfork child wipe that fails closed until exec.
 */
#ifndef OUROBOROS_CONNECTION_KEK_CACHE_H
#define OUROBOROS_CONNECTION_KEK_CACHE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_KEK_LEN               32
#define OURO_KEK_PRINCIPAL_MAX     128
#define OURO_KEK_CACHE_SLOTS       64
#define OURO_KEK_CACHE_TTL_SECONDS 900

typedef struct ouro_kek_cache ouro_kek_cache_t;

/* Instance-scoped API for embedders managing independent caches. */
ouro_kek_cache_t *ouro_kek_cache_create(void);
void ouro_kek_cache_destroy(ouro_kek_cache_t *cache);
int ouro_kek_cache_inst_put(ouro_kek_cache_t *cache, const char *principal,
                            const uint8_t kek[OURO_KEK_LEN], long now_epoch);
int ouro_kek_cache_inst_get(ouro_kek_cache_t *cache, const char *principal, long now_epoch,
                            uint8_t kek_out[OURO_KEK_LEN]);
int ouro_kek_cache_inst_has(ouro_kek_cache_t *cache, const char *principal, long now_epoch);
void ouro_kek_cache_inst_evict(ouro_kek_cache_t *cache, const char *principal);
void ouro_kek_cache_inst_clear(ouro_kek_cache_t *cache);
int ouro_kek_cache_inst_count(ouro_kek_cache_t *cache, long now_epoch);

/* Process-default singleton convenience wrappers. */
int ouro_kek_cache_put(const char *principal, const uint8_t kek[OURO_KEK_LEN], long now_epoch);
int ouro_kek_cache_get(const char *principal, long now_epoch, uint8_t kek_out[OURO_KEK_LEN]);
int ouro_kek_cache_has(const char *principal, long now_epoch);
void ouro_kek_cache_evict(const char *principal);
void ouro_kek_cache_clear(void);
void ouro_kek_cache_after_fork_child(void);
int ouro_kek_cache_count(long now_epoch);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_KEK_CACHE_H */
