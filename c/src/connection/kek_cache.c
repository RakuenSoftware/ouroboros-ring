/* kek_cache.c: RAM-only principal-keyed TTL KEK cache with atfork wipe. */
#include "ouroboros/connection/kek_cache.h"

#include <openssl/crypto.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int used;
    char principal[OURO_KEK_PRINCIPAL_MAX];
    uint8_t kek[OURO_KEK_LEN];
    long expires_epoch;
} kek_slot_t;

struct ouro_kek_cache {
    kek_slot_t slots[OURO_KEK_CACHE_SLOTS];
    pthread_mutex_t lock;
};

static struct ouro_kek_cache g_default_cache = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
};
static volatile sig_atomic_t g_fork_child_invalid;
static pthread_once_t g_atfork_once = PTHREAD_ONCE_INIT;
static int g_atfork_status = -1;

void ouro_kek_cache_after_fork_child(void)
{
    g_fork_child_invalid = 1;
    volatile unsigned char *p = (volatile unsigned char *)g_default_cache.slots;
    for (size_t i = 0; i < sizeof(g_default_cache.slots); i++)
        p[i] = 0;
}

static void register_atfork_once(void)
{
    g_atfork_status = pthread_atfork(NULL, NULL, ouro_kek_cache_after_fork_child);
}

static int cache_ready(void)
{
    return !g_fork_child_invalid && pthread_once(&g_atfork_once, register_atfork_once) == 0 &&
                   g_atfork_status == 0
               ? 0
               : -1;
}

static void slot_clear(kek_slot_t *s)
{
    OPENSSL_cleanse(s->kek, sizeof(s->kek));
    memset(s->principal, 0, sizeof(s->principal));
    s->expires_epoch = 0;
    s->used = 0;
}

static kek_slot_t *slot_find_live(ouro_kek_cache_t *c, const char *principal, long now_epoch)
{
    for (int i = 0; i < OURO_KEK_CACHE_SLOTS; i++) {
        kek_slot_t *s = &c->slots[i];
        if (!s->used || strcmp(s->principal, principal) != 0)
            continue;
        if (now_epoch >= s->expires_epoch) {
            slot_clear(s);
            return NULL;
        }
        return s;
    }
    return NULL;
}

ouro_kek_cache_t *ouro_kek_cache_create(void)
{
    if (cache_ready() != 0)
        return NULL;
    ouro_kek_cache_t *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    if (pthread_mutex_init(&c->lock, NULL) != 0) {
        free(c);
        return NULL;
    }
    return c;
}

void ouro_kek_cache_destroy(ouro_kek_cache_t *cache)
{
    if (!cache)
        return;
    pthread_mutex_lock(&cache->lock);
    for (int i = 0; i < OURO_KEK_CACHE_SLOTS; i++)
        slot_clear(&cache->slots[i]);
    pthread_mutex_unlock(&cache->lock);
    pthread_mutex_destroy(&cache->lock);
    free(cache);
}

int ouro_kek_cache_inst_put(ouro_kek_cache_t *cache, const char *principal,
                            const uint8_t kek[OURO_KEK_LEN], long now_epoch)
{
    if (cache_ready() != 0 || !cache || !principal || !principal[0] || !kek ||
        strlen(principal) >= OURO_KEK_PRINCIPAL_MAX)
        return -1;

    pthread_mutex_lock(&cache->lock);
    int rc = -1;

    kek_slot_t *s = slot_find_live(cache, principal, now_epoch);
    if (!s) {
        for (int i = 0; i < OURO_KEK_CACHE_SLOTS; i++) {
            if (cache->slots[i].used && now_epoch >= cache->slots[i].expires_epoch)
                slot_clear(&cache->slots[i]);
            if (!cache->slots[i].used && !s)
                s = &cache->slots[i];
        }
    }
    if (s) {
        s->used = 1;
        snprintf(s->principal, sizeof(s->principal), "%s", principal);
        memcpy(s->kek, kek, OURO_KEK_LEN);
        s->expires_epoch = now_epoch + OURO_KEK_CACHE_TTL_SECONDS;
        rc = 0;
    }

    pthread_mutex_unlock(&cache->lock);
    return rc;
}

int ouro_kek_cache_inst_get(ouro_kek_cache_t *cache, const char *principal, long now_epoch,
                            uint8_t kek_out[OURO_KEK_LEN])
{
    if (cache_ready() != 0 || !cache || !principal || !kek_out) {
        if (kek_out)
            OPENSSL_cleanse(kek_out, OURO_KEK_LEN);
        return -1;
    }
    pthread_mutex_lock(&cache->lock);
    kek_slot_t *s = slot_find_live(cache, principal, now_epoch);
    int rc = -1;
    if (s) {
        memcpy(kek_out, s->kek, OURO_KEK_LEN);
        rc = 0;
    }
    pthread_mutex_unlock(&cache->lock);
    if (rc != 0)
        OPENSSL_cleanse(kek_out, OURO_KEK_LEN);
    return rc;
}

int ouro_kek_cache_inst_has(ouro_kek_cache_t *cache, const char *principal, long now_epoch)
{
    if (cache_ready() != 0 || !cache || !principal)
        return 0;
    pthread_mutex_lock(&cache->lock);
    int has = slot_find_live(cache, principal, now_epoch) != NULL;
    pthread_mutex_unlock(&cache->lock);
    return has;
}

void ouro_kek_cache_inst_evict(ouro_kek_cache_t *cache, const char *principal)
{
    if (cache_ready() != 0 || !cache || !principal)
        return;
    pthread_mutex_lock(&cache->lock);
    for (int i = 0; i < OURO_KEK_CACHE_SLOTS; i++) {
        if (cache->slots[i].used && strcmp(cache->slots[i].principal, principal) == 0)
            slot_clear(&cache->slots[i]);
    }
    pthread_mutex_unlock(&cache->lock);
}

void ouro_kek_cache_inst_clear(ouro_kek_cache_t *cache)
{
    if (cache_ready() != 0 || !cache)
        return;
    pthread_mutex_lock(&cache->lock);
    for (int i = 0; i < OURO_KEK_CACHE_SLOTS; i++) {
        if (cache->slots[i].used)
            slot_clear(&cache->slots[i]);
    }
    pthread_mutex_unlock(&cache->lock);
}

int ouro_kek_cache_inst_count(ouro_kek_cache_t *cache, long now_epoch)
{
    if (cache_ready() != 0 || !cache)
        return 0;
    pthread_mutex_lock(&cache->lock);
    int n = 0;
    for (int i = 0; i < OURO_KEK_CACHE_SLOTS; i++) {
        if (!cache->slots[i].used)
            continue;
        if (now_epoch >= cache->slots[i].expires_epoch)
            slot_clear(&cache->slots[i]);
        else
            n++;
    }
    pthread_mutex_unlock(&cache->lock);
    return n;
}

int ouro_kek_cache_put(const char *principal, const uint8_t kek[OURO_KEK_LEN], long now_epoch)
{
    return ouro_kek_cache_inst_put(&g_default_cache, principal, kek, now_epoch);
}

int ouro_kek_cache_get(const char *principal, long now_epoch, uint8_t kek_out[OURO_KEK_LEN])
{
    return ouro_kek_cache_inst_get(&g_default_cache, principal, now_epoch, kek_out);
}

int ouro_kek_cache_has(const char *principal, long now_epoch)
{
    return ouro_kek_cache_inst_has(&g_default_cache, principal, now_epoch);
}

void ouro_kek_cache_evict(const char *principal)
{
    ouro_kek_cache_inst_evict(&g_default_cache, principal);
}

void ouro_kek_cache_clear(void)
{
    ouro_kek_cache_inst_clear(&g_default_cache);
}

int ouro_kek_cache_count(long now_epoch)
{
    return ouro_kek_cache_inst_count(&g_default_cache, now_epoch);
}
