#include "ouroboros/connection/oidc_login.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int b64url_encode(const unsigned char *in, size_t len, char *out, size_t cap)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t need = (len * 4 + 2) / 3;
    if (!in || !out || cap <= need)
        return -1;
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len)
            v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < len)
            v |= (uint32_t)in[i + 2];
        out[o++] = tbl[(v >> 18) & 0x3f];
        out[o++] = tbl[(v >> 12) & 0x3f];
        if (i + 1 < len)
            out[o++] = tbl[(v >> 6) & 0x3f];
        if (i + 2 < len)
            out[o++] = tbl[v & 0x3f];
    }
    out[o] = '\0';
    return 0;
}

static int url_append_encoded(char *out, size_t cap, size_t *pos, const char *s)
{
    static const char hex[] = "0123456789ABCDEF";
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            if (*pos + 2 > cap)
                return -1;
            out[(*pos)++] = (char)c;
        } else {
            if (*pos + 4 > cap)
                return -1;
            out[(*pos)++] = '%';
            out[(*pos)++] = hex[c >> 4];
            out[(*pos)++] = hex[c & 0x0f];
        }
    }
    out[*pos] = '\0';
    return 0;
}

static int url_append_raw(char *out, size_t cap, size_t *pos, const char *s)
{
    size_t n = strlen(s);
    if (*pos + n + 1 > cap)
        return -1;
    memcpy(out + *pos, s, n);
    *pos += n;
    out[*pos] = '\0';
    return 0;
}

static int url_append_param(char *out, size_t cap, size_t *pos, const char *sep, const char *key,
                            const char *val)
{
    if (url_append_raw(out, cap, pos, sep) != 0 || url_append_raw(out, cap, pos, key) != 0 ||
        url_append_raw(out, cap, pos, "=") != 0 || url_append_encoded(out, cap, pos, val) != 0)
        return -1;
    return 0;
}

static int plain_field(const char *s, size_t max, int required)
{
    if (!s)
        return !required;
    size_t n = strnlen(s, max + 1);
    if (n > max)
        return 0;
    if (n == 0)
        return !required;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c == 0x7f)
            return 0;
    }
    return 1;
}

static int scope_field(const char *s, size_t max)
{
    if (!s)
        return 1;
    size_t n = strnlen(s, max + 1);
    if (n > max)
        return 0;
    if (n == 0)
        return 1;
    if (s[0] == ' ' || s[n - 1] == ' ')
        return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f)
            return 0;
        if (c == ' ' && s[i + 1] == ' ')
            return 0;
    }
    return 1;
}

static int https_url(const char *s, size_t max, int allow_loopback_http)
{
    if (!plain_field(s, max, 1))
        return 0;
    if (!strncmp(s, "https://", 8))
        return s[8] != '\0';
    if (allow_loopback_http &&
        (!strncmp(s, "http://127.0.0.1", 16) || !strncmp(s, "http://localhost", 16) ||
         !strncmp(s, "http://[::1]", 12)))
        return 1;
    return 0;
}

int ouro_oidc_login_config_valid(const ouro_oidc_login_config_t *cfg)
{
    return cfg && plain_field(cfg->issuer, sizeof(cfg->issuer) - 1, 1) &&
           plain_field(cfg->client_id, sizeof(cfg->client_id) - 1, 1) &&
           https_url(cfg->authorize_url, sizeof(cfg->authorize_url) - 1, 0) &&
           https_url(cfg->token_url, sizeof(cfg->token_url) - 1, 0) &&
           ouro_oidc_token_url_split(cfg->token_url, NULL, 0, NULL, 0) == OURO_OIDC_LOGIN_OK &&
           https_url(cfg->redirect_uri, sizeof(cfg->redirect_uri) - 1, 1) &&
           scope_field(cfg->scope, sizeof(cfg->scope) - 1);
}

static int draw_secret(char out[OURO_OIDC_LOGIN_SECRET_LEN + 1])
{
    unsigned char raw[32];
    if (RAND_bytes(raw, sizeof(raw)) != 1)
        return -1;
    char encoded[64];
    if (b64url_encode(raw, sizeof(raw), encoded, sizeof(encoded)) != 0 ||
        strlen(encoded) != OURO_OIDC_LOGIN_SECRET_LEN) {
        OPENSSL_cleanse(raw, sizeof(raw));
        OPENSSL_cleanse(encoded, sizeof(encoded));
        return -1;
    }
    memcpy(out, encoded, OURO_OIDC_LOGIN_SECRET_LEN + 1);
    OPENSSL_cleanse(raw, sizeof(raw));
    OPENSSL_cleanse(encoded, sizeof(encoded));
    return 0;
}

ouro_oidc_login_result_t ouro_oidc_token_url_split(const char *url, char *host_out, size_t host_cap,
                                                   char *path_out, size_t path_cap)
{
    if (host_out && host_cap)
        host_out[0] = '\0';
    if (path_out && path_cap)
        path_out[0] = '\0';
    if (!url || strncmp(url, "https://", 8) != 0)
        return OURO_OIDC_LOGIN_INVALID;
    const char *host = url + 8;
    const char *slash = strchr(host, '/');
    size_t host_len = slash ? (size_t)(slash - host) : strlen(host);
    if (host_len == 0)
        return OURO_OIDC_LOGIN_INVALID;
    for (size_t i = 0; i < host_len; ++i) {
        unsigned char c = (unsigned char)host[i];
        if (c >= 0x80 || !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                           (c >= '0' && c <= '9') || c == '-' || c == '.'))
            return OURO_OIDC_LOGIN_INVALID;
    }
    if (host[0] == '.' || host[host_len - 1] == '.')
        return OURO_OIDC_LOGIN_INVALID;

    const char *path = slash ? slash : "/";
    size_t path_len = strlen(path);
    if (path[0] != '/' || path[1] == '/' || strchr(path, '?') || strchr(path, '#'))
        return OURO_OIDC_LOGIN_INVALID;
    for (size_t i = 0; i < path_len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20 || c >= 0x80 || c == ' ' || c == 0x7f)
            return OURO_OIDC_LOGIN_INVALID;
    }

    if (host_out) {
        if (host_len >= host_cap)
            return OURO_OIDC_LOGIN_INVALID;
        memcpy(host_out, host, host_len);
        host_out[host_len] = '\0';
    }
    if (path_out) {
        if (path_len >= path_cap) {
            if (host_out && host_cap)
                host_out[0] = '\0';
            return OURO_OIDC_LOGIN_INVALID;
        }
        memcpy(path_out, path, path_len + 1);
    }
    return OURO_OIDC_LOGIN_OK;
}

static int form_decode(const char *begin, const char *end, char *out, size_t cap)
{
    size_t n = 0;
    for (const char *p = begin; p < end; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c == '+') {
            c = ' ';
        } else if (c == '%') {
            if (end - p < 3)
                return -1;
            int hi = hex_value(p[1]), lo = hex_value(p[2]);
            if (hi < 0 || lo < 0)
                return -1;
            c = (unsigned char)((hi << 4) | lo);
            p += 2;
        }
        if (c == 0 || c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F))
            return -1;
        if (n + 1 >= cap)
            return -1;
        out[n++] = (char)c;
    }
    out[n] = '\0';
    return 0;
}

static int form_field(const char *qs, const char *key, char *out, size_t cap)
{
    if (cap)
        out[0] = '\0';
    if (!qs || !key)
        return 0;
    size_t keylen = strlen(key);
    int found = 0;
    for (const char *p = qs; *p;) {
        const char *amp = strchr(p, '&');
        const char *pair_end = amp ? amp : p + strlen(p);
        const char *eq = memchr(p, '=', (size_t)(pair_end - p));
        if (eq && (size_t)(eq - p) == keylen && memcmp(p, key, keylen) == 0) {
            if (found)
                return -1;
            found = 1;
            if (form_decode(eq + 1, pair_end, out, cap) != 0) {
                if (cap)
                    out[0] = '\0';
                return -1;
            }
        }
        if (!amp)
            break;
        p = amp + 1;
    }
    return found;
}

static int state_shape_valid(const char *s)
{
    if (strnlen(s, OURO_OIDC_LOGIN_SECRET_LEN + 1) != OURO_OIDC_LOGIN_SECRET_LEN)
        return 0;
    for (size_t i = 0; i < OURO_OIDC_LOGIN_SECRET_LEN; ++i) {
        unsigned char c = (unsigned char)s[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                 c == '-' || c == '_';
        if (!ok)
            return 0;
    }
    return 1;
}

void ouro_oidc_login_callback_clear(ouro_oidc_login_callback_t *cb)
{
    if (cb)
        OPENSSL_cleanse(cb, sizeof(*cb));
}

void ouro_oidc_login_pending_clear(ouro_oidc_login_pending_t *pending)
{
    if (pending)
        OPENSSL_cleanse(pending, sizeof(*pending));
}

ouro_oidc_login_result_t ouro_oidc_login_callback_parse(const char *query_string,
                                                        ouro_oidc_login_callback_t *out)
{
    if (!out)
        return OURO_OIDC_LOGIN_INVALID;
    memset(out, 0, sizeof(*out));
    if (!query_string)
        return OURO_OIDC_LOGIN_INVALID;

    char state[OURO_OIDC_LOGIN_SECRET_LEN + 1] = "";
    int had_state = form_field(query_string, "state", state, sizeof(state));
    if (had_state != 1 || !state_shape_valid(state)) {
        OPENSSL_cleanse(state, sizeof(state));
        return OURO_OIDC_LOGIN_INVALID;
    }

    char code[OURO_OIDC_LOGIN_CODE_MAX + 1] = "";
    int had_code = form_field(query_string, "code", code, sizeof(code));
    char idp_error[OURO_OIDC_LOGIN_IDP_ERR_MAX + 1] = "";
    int had_error = form_field(query_string, "error", idp_error, sizeof(idp_error));

    if (had_code < 0 || had_error < 0) {
        OPENSSL_cleanse(code, sizeof(code));
        OPENSSL_cleanse(idp_error, sizeof(idp_error));
        OPENSSL_cleanse(state, sizeof(state));
        memset(out, 0, sizeof(*out));
        return OURO_OIDC_LOGIN_INVALID;
    }
    if (had_error > 0) {
        snprintf(out->idp_error, sizeof(out->idp_error), "%s",
                 idp_error[0] ? idp_error : "unspecified");
        snprintf(out->state, sizeof(out->state), "%s", state);
        OPENSSL_cleanse(code, sizeof(code));
        OPENSSL_cleanse(state, sizeof(state));
        return OURO_OIDC_LOGIN_IDP_ERROR;
    }

    if (had_code != 1 || !code[0]) {
        OPENSSL_cleanse(code, sizeof(code));
        OPENSSL_cleanse(state, sizeof(state));
        return OURO_OIDC_LOGIN_INVALID;
    }
    snprintf(out->code, sizeof(out->code), "%s", code);
    snprintf(out->state, sizeof(out->state), "%s", state);
    OPENSSL_cleanse(code, sizeof(code));
    OPENSSL_cleanse(state, sizeof(state));
    return OURO_OIDC_LOGIN_OK;
}

static int target_id_valid(const char *s)
{
    if (!s)
        return 0;
    size_t n = strnlen(s, OURO_OIDC_LOGIN_TARGET_MAX + 1);
    if (n == 0 || n > OURO_OIDC_LOGIN_TARGET_MAX)
        return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        int alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (i == 0 ? !alnum : !(alnum || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

ouro_oidc_login_result_t ouro_oidc_login_start(const ouro_oidc_login_config_t *cfg,
                                               const char *target_id, int64_t scope_id,
                                               ouro_oidc_login_pending_t *pending, char *url_out,
                                               size_t url_cap)
{
    if (url_out && url_cap)
        url_out[0] = '\0';
    if (pending)
        memset(pending, 0, sizeof(*pending));
    if (!cfg || !pending || !url_out || url_cap == 0 || !ouro_oidc_login_config_valid(cfg) ||
        !target_id_valid(target_id) || scope_id < 1)
        return OURO_OIDC_LOGIN_INVALID;

    ouro_oidc_login_pending_t candidate;
    memset(&candidate, 0, sizeof(candidate));
    if (draw_secret(candidate.state) || draw_secret(candidate.code_verifier) ||
        draw_secret(candidate.nonce)) {
        OPENSSL_cleanse(&candidate, sizeof(candidate));
        return OURO_OIDC_LOGIN_UNAVAILABLE;
    }
    snprintf(candidate.redirect_uri, sizeof(candidate.redirect_uri), "%s", cfg->redirect_uri);
    snprintf(candidate.target_id, sizeof(candidate.target_id), "%s", target_id);
    candidate.scope_id = scope_id;

    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char *)candidate.code_verifier, strlen(candidate.code_verifier), digest);
    char challenge[64] = "";
    if (b64url_encode(digest, sizeof(digest), challenge, sizeof(challenge)) != 0) {
        OPENSSL_cleanse(digest, sizeof(digest));
        OPENSSL_cleanse(&candidate, sizeof(candidate));
        return OURO_OIDC_LOGIN_UNAVAILABLE;
    }
    OPENSSL_cleanse(digest, sizeof(digest));

    const char *scope = cfg->scope[0] ? cfg->scope : "openid";
    const char *first_sep = strchr(cfg->authorize_url, '?') ? "&" : "?";
    size_t pos = 0;
    int ok = url_append_raw(url_out, url_cap, &pos, cfg->authorize_url) == 0 &&
             url_append_param(url_out, url_cap, &pos, first_sep, "response_type", "code") == 0 &&
             url_append_param(url_out, url_cap, &pos, "&", "client_id", cfg->client_id) == 0 &&
             url_append_param(url_out, url_cap, &pos, "&", "redirect_uri", cfg->redirect_uri) == 0 &&
             url_append_param(url_out, url_cap, &pos, "&", "scope", scope) == 0 &&
             url_append_param(url_out, url_cap, &pos, "&", "state", candidate.state) == 0 &&
             url_append_param(url_out, url_cap, &pos, "&", "code_challenge", challenge) == 0 &&
             url_append_param(url_out, url_cap, &pos, "&", "code_challenge_method", "S256") == 0 &&
             url_append_param(url_out, url_cap, &pos, "&", "nonce", candidate.nonce) == 0;
    OPENSSL_cleanse(challenge, sizeof(challenge));
    if (!ok) {
        OPENSSL_cleanse(&candidate, sizeof(candidate));
        url_out[0] = '\0';
        return OURO_OIDC_LOGIN_UNAVAILABLE;
    }

    *pending = candidate;
    OPENSSL_cleanse(&candidate, sizeof(candidate));
    return OURO_OIDC_LOGIN_OK;
}

ouro_oidc_login_result_t ouro_oidc_login_check_state(const ouro_oidc_login_pending_t *pending,
                                                     const char *state_from_callback)
{
    if (!pending || !state_from_callback)
        return OURO_OIDC_LOGIN_INVALID;
    if (strnlen(pending->state, sizeof(pending->state)) != OURO_OIDC_LOGIN_SECRET_LEN)
        return OURO_OIDC_LOGIN_INVALID;
    if (strnlen(state_from_callback, OURO_OIDC_LOGIN_SECRET_LEN + 1) != OURO_OIDC_LOGIN_SECRET_LEN)
        return OURO_OIDC_LOGIN_STATE_MISMATCH;
    return CRYPTO_memcmp(pending->state, state_from_callback, OURO_OIDC_LOGIN_SECRET_LEN) == 0
               ? OURO_OIDC_LOGIN_OK
               : OURO_OIDC_LOGIN_STATE_MISMATCH;
}

ouro_oidc_login_result_t ouro_oidc_login_check_nonce_value(const ouro_oidc_login_pending_t *pending,
                                                           const char *claimed_nonce)
{
    if (!pending)
        return OURO_OIDC_LOGIN_INVALID;
    if (strnlen(pending->nonce, sizeof(pending->nonce)) != OURO_OIDC_LOGIN_SECRET_LEN)
        return OURO_OIDC_LOGIN_INVALID;
    if (!claimed_nonce ||
        strnlen(claimed_nonce, OURO_OIDC_LOGIN_SECRET_LEN + 1) != OURO_OIDC_LOGIN_SECRET_LEN)
        return OURO_OIDC_LOGIN_NONCE_MISMATCH;
    return CRYPTO_memcmp(pending->nonce, claimed_nonce, OURO_OIDC_LOGIN_SECRET_LEN) == 0
               ? OURO_OIDC_LOGIN_OK
               : OURO_OIDC_LOGIN_NONCE_MISMATCH;
}

/* --- Pending-login store --- */

typedef struct {
    ouro_oidc_login_pending_t pending;
    int64_t expires_at;
    int occupied;
} oidc_slot_t;

struct ouro_oidc_login_store {
    pthread_mutex_t lock;
    oidc_slot_t slots[OURO_OIDC_LOGIN_STORE_SLOTS];
};

static void slot_clear(oidc_slot_t *s)
{
    OPENSSL_cleanse(s, sizeof(*s));
}

static int sweep_locked(ouro_oidc_login_store_t *st, int64_t now)
{
    int reclaimed = 0;
    for (int i = 0; i < OURO_OIDC_LOGIN_STORE_SLOTS; ++i) {
        if (st->slots[i].occupied && st->slots[i].expires_at <= now) {
            slot_clear(&st->slots[i]);
            reclaimed++;
        }
    }
    return reclaimed;
}

static int pending_valid(const ouro_oidc_login_pending_t *p)
{
    return p && strnlen(p->state, sizeof(p->state)) == OURO_OIDC_LOGIN_SECRET_LEN &&
           strnlen(p->code_verifier, sizeof(p->code_verifier)) == OURO_OIDC_LOGIN_SECRET_LEN &&
           strnlen(p->nonce, sizeof(p->nonce)) == OURO_OIDC_LOGIN_SECRET_LEN;
}

ouro_oidc_login_store_t *ouro_oidc_login_store_create(void)
{
    ouro_oidc_login_store_t *st = calloc(1, sizeof(*st));
    if (!st)
        return NULL;
    pthread_mutex_init(&st->lock, NULL);
    return st;
}

void ouro_oidc_login_store_destroy(ouro_oidc_login_store_t *st)
{
    if (!st)
        return;
    pthread_mutex_lock(&st->lock);
    OPENSSL_cleanse(st->slots, sizeof(st->slots));
    pthread_mutex_unlock(&st->lock);
    pthread_mutex_destroy(&st->lock);
    free(st);
}

ouro_oidc_login_store_result_t ouro_oidc_login_store_put(ouro_oidc_login_store_t *st,
                                                         const ouro_oidc_login_pending_t *pending,
                                                         int64_t now, int ttl_seconds)
{
    if (!st || !pending_valid(pending) || ttl_seconds > OURO_OIDC_LOGIN_STORE_TTL_MAX)
        return OURO_OIDC_STORE_INVALID;
    if (ttl_seconds <= 0)
        ttl_seconds = OURO_OIDC_LOGIN_STORE_TTL_DEF;

    pthread_mutex_lock(&st->lock);
    sweep_locked(st, now);
    ouro_oidc_login_store_result_t rc = OURO_OIDC_STORE_FULL;
    for (int i = 0; i < OURO_OIDC_LOGIN_STORE_SLOTS; ++i) {
        if (st->slots[i].occupied) {
            if (CRYPTO_memcmp(st->slots[i].pending.state, pending->state,
                              OURO_OIDC_LOGIN_SECRET_LEN) == 0) {
                rc = OURO_OIDC_STORE_INVALID;
                break;
            }
            continue;
        }
        st->slots[i].pending = *pending;
        st->slots[i].expires_at = now + ttl_seconds;
        st->slots[i].occupied = 1;
        rc = OURO_OIDC_STORE_OK;
        break;
    }
    pthread_mutex_unlock(&st->lock);
    return rc;
}

ouro_oidc_login_store_result_t ouro_oidc_login_store_take(ouro_oidc_login_store_t *st,
                                                          const char *state, int64_t now,
                                                          ouro_oidc_login_pending_t *out)
{
    if (out)
        memset(out, 0, sizeof(*out));
    if (!st || !state || !out)
        return OURO_OIDC_STORE_INVALID;
    if (strnlen(state, OURO_OIDC_LOGIN_SECRET_LEN + 1) != OURO_OIDC_LOGIN_SECRET_LEN)
        return OURO_OIDC_STORE_NOT_FOUND;

    pthread_mutex_lock(&st->lock);
    int found = -1;
    for (int i = 0; i < OURO_OIDC_LOGIN_STORE_SLOTS; ++i) {
        int live = st->slots[i].occupied && st->slots[i].expires_at > now;
        int match =
            CRYPTO_memcmp(st->slots[i].pending.state, state, OURO_OIDC_LOGIN_SECRET_LEN) == 0;
        if (live && match && found < 0)
            found = i;
    }
    ouro_oidc_login_store_result_t rc = OURO_OIDC_STORE_NOT_FOUND;
    if (found >= 0) {
        *out = st->slots[found].pending;
        rc = OURO_OIDC_STORE_OK;
        slot_clear(&st->slots[found]);
    }
    sweep_locked(st, now);
    pthread_mutex_unlock(&st->lock);
    return rc;
}

int ouro_oidc_login_store_sweep(ouro_oidc_login_store_t *st, int64_t now)
{
    if (!st)
        return 0;
    pthread_mutex_lock(&st->lock);
    int reclaimed = sweep_locked(st, now);
    pthread_mutex_unlock(&st->lock);
    return reclaimed;
}

int ouro_oidc_login_store_count(ouro_oidc_login_store_t *st, int64_t now)
{
    if (!st)
        return 0;
    pthread_mutex_lock(&st->lock);
    int live = 0;
    for (int i = 0; i < OURO_OIDC_LOGIN_STORE_SLOTS; ++i) {
        if (st->slots[i].occupied && st->slots[i].expires_at > now)
            live++;
    }
    pthread_mutex_unlock(&st->lock);
    return live;
}

void ouro_oidc_login_store_reset(ouro_oidc_login_store_t *st)
{
    if (!st)
        return;
    pthread_mutex_lock(&st->lock);
    OPENSSL_cleanse(st->slots, sizeof(st->slots));
    pthread_mutex_unlock(&st->lock);
}
