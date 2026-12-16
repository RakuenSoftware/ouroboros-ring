/*
 * ouroboros/connection/oidc_login.h — Pure OIDC Authorization Code + PKCE
 * relying-party core and constant-time TTL'd pending-login store.
 */
#ifndef OUROBOROS_CONNECTION_OIDC_LOGIN_H
#define OUROBOROS_CONNECTION_OIDC_LOGIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_OIDC_LOGIN_SECRET_LEN    43
#define OURO_OIDC_LOGIN_URL_MAX       2048
#define OURO_OIDC_LOGIN_NONCE_MAX     256
#define OURO_OIDC_LOGIN_CODE_MAX      512
#define OURO_OIDC_LOGIN_IDP_ERR_MAX   64
#define OURO_OIDC_LOGIN_TARGET_MAX    127
#define OURO_OIDC_LOGIN_STORE_SLOTS   64
#define OURO_OIDC_LOGIN_STORE_TTL_DEF 300
#define OURO_OIDC_LOGIN_STORE_TTL_MAX 900

typedef struct ouro_oidc_login_config {
    char issuer[256];
    char client_id[256];
    char authorize_url[512];
    char token_url[512];
    char redirect_uri[512];
    char scope[256];
} ouro_oidc_login_config_t;

typedef struct ouro_oidc_login_pending {
    char state[OURO_OIDC_LOGIN_SECRET_LEN + 1];
    char code_verifier[OURO_OIDC_LOGIN_SECRET_LEN + 1];
    char nonce[OURO_OIDC_LOGIN_SECRET_LEN + 1];
    char redirect_uri[512];
    char target_id[OURO_OIDC_LOGIN_TARGET_MAX + 1];
    int64_t scope_id;
} ouro_oidc_login_pending_t;

typedef enum {
    OURO_OIDC_LOGIN_OK = 0,
    OURO_OIDC_LOGIN_INVALID,
    OURO_OIDC_LOGIN_UNAVAILABLE,
    OURO_OIDC_LOGIN_STATE_MISMATCH,
    OURO_OIDC_LOGIN_NONCE_MISMATCH,
    OURO_OIDC_LOGIN_DISABLED,
    OURO_OIDC_LOGIN_IDP_ERROR
} ouro_oidc_login_result_t;

typedef struct ouro_oidc_login_callback {
    char code[OURO_OIDC_LOGIN_CODE_MAX + 1];
    char state[OURO_OIDC_LOGIN_SECRET_LEN + 1];
    char idp_error[OURO_OIDC_LOGIN_IDP_ERR_MAX + 1];
} ouro_oidc_login_callback_t;

typedef enum {
    OURO_OIDC_STORE_OK = 0,
    OURO_OIDC_STORE_INVALID,
    OURO_OIDC_STORE_FULL,
    OURO_OIDC_STORE_NOT_FOUND
} ouro_oidc_login_store_result_t;

typedef struct ouro_oidc_login_store ouro_oidc_login_store_t;

/* Configuration & URL helpers */
int ouro_oidc_login_config_valid(const ouro_oidc_login_config_t *cfg);
ouro_oidc_login_result_t ouro_oidc_token_url_split(const char *url, char *host_out, size_t host_cap,
                                                   char *path_out, size_t path_cap);

/* Start login: generate independent 256-bit state/verifier/nonce and build authorize URL. */
ouro_oidc_login_result_t ouro_oidc_login_start(const ouro_oidc_login_config_t *cfg,
                                               const char *target_id, int64_t scope_id,
                                               ouro_oidc_login_pending_t *pending, char *url_out,
                                               size_t url_cap);

/* Strict callback query parser (boundary-matched, duplicate-rejecting). */
ouro_oidc_login_result_t ouro_oidc_login_callback_parse(const char *query_string,
                                                        ouro_oidc_login_callback_t *out);
void ouro_oidc_login_callback_clear(ouro_oidc_login_callback_t *cb);
void ouro_oidc_login_pending_clear(ouro_oidc_login_pending_t *pending);

/* Constant-time state and nonce checks. */
ouro_oidc_login_result_t ouro_oidc_login_check_state(const ouro_oidc_login_pending_t *pending,
                                                     const char *state_from_callback);
ouro_oidc_login_result_t ouro_oidc_login_check_nonce_value(const ouro_oidc_login_pending_t *pending,
                                                           const char *claimed_nonce);

/* Thread-safe, single-use, constant-time pending-login store. */
ouro_oidc_login_store_t *ouro_oidc_login_store_create(void);
void ouro_oidc_login_store_destroy(ouro_oidc_login_store_t *store);
ouro_oidc_login_store_result_t ouro_oidc_login_store_put(ouro_oidc_login_store_t *store,
                                                         const ouro_oidc_login_pending_t *pending,
                                                         int64_t now, int ttl_seconds);
ouro_oidc_login_store_result_t ouro_oidc_login_store_take(ouro_oidc_login_store_t *store,
                                                          const char *state, int64_t now,
                                                          ouro_oidc_login_pending_t *out);
int ouro_oidc_login_store_sweep(ouro_oidc_login_store_t *store, int64_t now);
int ouro_oidc_login_store_count(ouro_oidc_login_store_t *store, int64_t now);
void ouro_oidc_login_store_reset(ouro_oidc_login_store_t *store);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_OIDC_LOGIN_H */
