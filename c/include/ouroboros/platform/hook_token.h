/*
 * ouroboros/platform/hook_token.h — Portable thread-safe session-scoped
 * bearer token registry with constant-time verification and 0600 file storage.
 */
#ifndef OUROBOROS_PLATFORM_HOOK_TOKEN_H
#define OUROBOROS_PLATFORM_HOOK_TOKEN_H

#include <stddef.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_HOOK_TOKEN_HEX_LEN 64
#define OURO_HOOK_TOKEN_CAP     (OURO_HOOK_TOKEN_HEX_LEN + 1)

typedef struct ouro_hook_token_registry ouro_hook_token_registry_t;

/* Instance-scoped registry API for embedders managing independent registries. */
ouro_hook_token_registry_t *ouro_hook_token_registry_create(void);
void ouro_hook_token_registry_destroy(ouro_hook_token_registry_t *reg);
int ouro_hook_token_registry_mint(ouro_hook_token_registry_t *reg, const char *session_id,
                                  const char *client, const char *principal,
                                  char out[OURO_HOOK_TOKEN_CAP], time_t *expires_at);
int ouro_hook_token_registry_verify(ouro_hook_token_registry_t *reg, const char *session_id,
                                    const char *client, const char *principal, const char *token);
void ouro_hook_token_registry_revoke(ouro_hook_token_registry_t *reg, const char *session_id,
                                     const char *client, const char *principal);
void ouro_hook_token_registry_clear(ouro_hook_token_registry_t *reg);

/* Process-default singleton convenience wrappers. */
int ouro_hook_token_mint(const char *session_id, const char *client, const char *principal,
                         char out[OURO_HOOK_TOKEN_CAP], time_t *expires_at);
int ouro_hook_token_verify(const char *session_id, const char *client, const char *principal,
                           const char *token);
void ouro_hook_token_revoke(const char *session_id, const char *client, const char *principal);
void ouro_hook_token_registry_reset(void);

int ouro_hook_token_store(const char *home, const char *session_id, const char *client,
                          const char *token);
int ouro_hook_token_load(const char *home, const char *session_id, const char *client,
                         char out[OURO_HOOK_TOKEN_CAP]);
int ouro_hook_token_delete(const char *home, const char *session_id, const char *client);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_HOOK_TOKEN_H */
