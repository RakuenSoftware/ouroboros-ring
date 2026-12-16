/*
 * ouroboros/connection/login_throttle.h — Fixed-memory, dual-table (peer IP +
 * username) brute-force login throttle.
 *
 * Fail-closed on table saturation, per-process random hash seed with
 * splitmix64 avalanche, sliding failure windows, exponential backoff capped
 * at OURO_LOGIN_THROTTLE_MAX_LOCK_SEC, thread-local peer context.
 */
#ifndef OUROBOROS_CONNECTION_LOGIN_THROTTLE_H
#define OUROBOROS_CONNECTION_LOGIN_THROTTLE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_LOGIN_THROTTLE_BUDGET        5
#define OURO_LOGIN_THROTTLE_WINDOW_SEC    900
#define OURO_LOGIN_THROTTLE_BASE_LOCK_SEC 30
#define OURO_LOGIN_THROTTLE_MAX_LOCK_SEC  900

typedef struct ouro_login_throttle ouro_login_throttle_t;

/* Instance-scoped API with explicit peer_ip (no thread-local state). */
ouro_login_throttle_t *ouro_login_throttle_create(void);
void ouro_login_throttle_destroy(ouro_login_throttle_t *lt);
int ouro_login_throttle_inst_check(ouro_login_throttle_t *lt, const char *peer_ip,
                                   const char *username, int64_t now);
void ouro_login_throttle_inst_record_failure(ouro_login_throttle_t *lt, const char *peer_ip,
                                             const char *username, int64_t now);
void ouro_login_throttle_inst_record_success(ouro_login_throttle_t *lt, const char *peer_ip,
                                             const char *username);
void ouro_login_throttle_inst_reset(ouro_login_throttle_t *lt);
void ouro_login_throttle_inst_set_seed_for_test(ouro_login_throttle_t *lt, uint64_t seed);

/* Process-default singleton convenience wrappers (use thread-local peer_ip). */
void ouro_login_throttle_set_peer(const char *peer_ip);
int ouro_login_throttle_peer_is_loopback(void);
int ouro_login_throttle_check(const char *username, int64_t now);
void ouro_login_throttle_record_failure(const char *username, int64_t now);
void ouro_login_throttle_record_success(const char *username);
void ouro_login_throttle_reset(void);
void ouro_login_throttle_set_seed_for_test(uint64_t seed);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_LOGIN_THROTTLE_H */
