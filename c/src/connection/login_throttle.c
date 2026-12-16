/* login_throttle.c: fixed-memory dual-table brute-force login throttle. */
#include "ouroboros/connection/login_throttle.h"
#include "ouroboros/connection/auth.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define OURO_LT_SLOTS       1024
#define OURO_LT_PROBE_LIMIT 8

typedef struct {
    uint64_t key;
    int64_t window_start;
    int64_t locked_until;
    int fails;
} lt_slot_t;

struct ouro_login_throttle {
    lt_slot_t peer[OURO_LT_SLOTS];
    lt_slot_t user[OURO_LT_SLOTS];
    pthread_mutex_t lock;
    uint64_t seed;
    int seed_initialized;
};

static struct ouro_login_throttle g_default_throttle = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
};
static _Thread_local char g_peer_ip[64];

static uint64_t generate_seed(const void *addr)
{
    uint64_t s = 0;
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) {
        if (fread(&s, 1, sizeof(s), f) != sizeof(s))
            s = 0;
        fclose(f);
    }
    if (!s)
        s = (uint64_t)(uintptr_t)addr ^ ((uint64_t)getpid() << 32) ^ (uint64_t)time(NULL);
    return s;
}

/* Caller must hold lt->lock. */
static uint64_t hash_key_locked(ouro_login_throttle_t *lt, const char *prefix, const char *s)
{
    if (!lt->seed_initialized) {
        lt->seed = generate_seed(lt);
        lt->seed_initialized = 1;
    }
    uint64_t h = 1469598103934665603ULL ^ lt->seed;
    for (const char *p = prefix; *p; ++p)
        h = (h ^ (unsigned char)*p) * 1099511628211ULL;
    for (const char *p = s; *p; ++p)
        h = (h ^ (unsigned char)*p) * 1099511628211ULL;

    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    h *= 0x94d049bb133111ebULL;
    h ^= h >> 31;
    return h ? h : 1;
}

static int expired(const lt_slot_t *s, int64_t now)
{
    if (now < s->window_start)
        return 1;
    return now >= s->locked_until &&
           (now - s->window_start) >= OURO_LOGIN_THROTTLE_WINDOW_SEC;
}

static int clamp_retry(int64_t seconds)
{
    if (seconds < 1)
        return 1;
    if (seconds > OURO_LOGIN_THROTTLE_MAX_LOCK_SEC)
        return OURO_LOGIN_THROTTLE_MAX_LOCK_SEC;
    return (int)seconds;
}

static lt_slot_t *take_slot(lt_slot_t *table, uint64_t key, int64_t now)
{
    size_t base = (size_t)(key % OURO_LT_SLOTS);
    lt_slot_t *reusable = NULL;
    for (size_t probe = 0; probe < OURO_LT_PROBE_LIMIT; probe++) {
        lt_slot_t *s = &table[(base + probe) % OURO_LT_SLOTS];
        if (s->key == key) {
            if (now < s->window_start) {
                s->window_start = now;
                s->locked_until = 0;
                s->fails = 0;
            }
            return s;
        }
        if (!reusable && (s->key == 0 || expired(s, now)))
            reusable = s;
    }
    if (reusable) {
        reusable->key = key;
        reusable->window_start = now;
        reusable->locked_until = 0;
        reusable->fails = 0;
        return reusable;
    }
    return NULL;
}

static int check_one(lt_slot_t *table, uint64_t key, int64_t now)
{
    lt_slot_t *s = take_slot(table, key, now);
    if (!s) {
        size_t base = (size_t)(key % OURO_LT_SLOTS);
        int retry = 1;
        for (size_t probe = 0; probe < OURO_LT_PROBE_LIMIT; probe++) {
            lt_slot_t *occ = &table[(base + probe) % OURO_LT_SLOTS];
            int64_t until = occ->locked_until > 0
                                ? occ->locked_until
                                : occ->window_start + OURO_LOGIN_THROTTLE_WINDOW_SEC;
            int candidate = clamp_retry(until - now);
            if (candidate > retry)
                retry = candidate;
        }
        return retry;
    }
    if (now < s->locked_until)
        return clamp_retry(s->locked_until - now);
    if (now < s->window_start || (now - s->window_start) >= OURO_LOGIN_THROTTLE_WINDOW_SEC) {
        s->window_start = now;
        s->fails = 0;
    }
    return 0;
}

static void fail_one(lt_slot_t *table, uint64_t key, int64_t now)
{
    lt_slot_t *s = take_slot(table, key, now);
    if (!s)
        return;
    if ((now < s->window_start || (now - s->window_start) >= OURO_LOGIN_THROTTLE_WINDOW_SEC) &&
        now >= s->locked_until) {
        s->window_start = now;
        s->fails = 0;
    }
    if (s->fails < 1000000)
        s->fails++;
    if (s->fails >= OURO_LOGIN_THROTTLE_BUDGET) {
        int over = s->fails - OURO_LOGIN_THROTTLE_BUDGET;
        if (over > 20)
            over = 20;
        int64_t lock = OURO_LOGIN_THROTTLE_BASE_LOCK_SEC;
        for (int i = 0; i < over && lock < OURO_LOGIN_THROTTLE_MAX_LOCK_SEC; ++i)
            lock *= 2;
        if (lock > OURO_LOGIN_THROTTLE_MAX_LOCK_SEC)
            lock = OURO_LOGIN_THROTTLE_MAX_LOCK_SEC;
        s->locked_until = now + lock;
    }
}

static void clear_one(lt_slot_t *table, uint64_t key)
{
    size_t base = (size_t)(key % OURO_LT_SLOTS);
    for (size_t probe = 0; probe < OURO_LT_PROBE_LIMIT; probe++) {
        lt_slot_t *s = &table[(base + probe) % OURO_LT_SLOTS];
        if (s->key != key)
            continue;
        s->key = 0;
        s->window_start = 0;
        s->locked_until = 0;
        s->fails = 0;
        return;
    }
}

static const char *normalize_peer(const char *peer_ip)
{
    return (peer_ip && peer_ip[0]) ? peer_ip : "<unknown-peer>";
}

static int64_t sane_now(int64_t now)
{
    return now < 0 ? 0 : now;
}

ouro_login_throttle_t *ouro_login_throttle_create(void)
{
    ouro_login_throttle_t *lt = calloc(1, sizeof(*lt));
    if (!lt)
        return NULL;
    if (pthread_mutex_init(&lt->lock, NULL) != 0) {
        free(lt);
        return NULL;
    }
    lt->seed = generate_seed(lt);
    lt->seed_initialized = 1;
    return lt;
}

void ouro_login_throttle_destroy(ouro_login_throttle_t *lt)
{
    if (!lt)
        return;
    pthread_mutex_destroy(&lt->lock);
    free(lt);
}

int ouro_login_throttle_inst_check(ouro_login_throttle_t *lt, const char *peer_ip,
                                   const char *username, int64_t now)
{
    if (!lt)
        return 0;
    if (!username)
        username = "";
    now = sane_now(now);
    pthread_mutex_lock(&lt->lock);
    int a = check_one(lt->peer, hash_key_locked(lt, "peer:", normalize_peer(peer_ip)), now);
    int b = check_one(lt->user, hash_key_locked(lt, "user:", username), now);
    pthread_mutex_unlock(&lt->lock);
    return a > b ? a : b;
}

void ouro_login_throttle_inst_record_failure(ouro_login_throttle_t *lt, const char *peer_ip,
                                             const char *username, int64_t now)
{
    if (!lt)
        return;
    if (!username)
        username = "";
    now = sane_now(now);
    pthread_mutex_lock(&lt->lock);
    fail_one(lt->peer, hash_key_locked(lt, "peer:", normalize_peer(peer_ip)), now);
    fail_one(lt->user, hash_key_locked(lt, "user:", username), now);
    pthread_mutex_unlock(&lt->lock);
}

void ouro_login_throttle_inst_record_success(ouro_login_throttle_t *lt, const char *peer_ip,
                                             const char *username)
{
    if (!lt)
        return;
    if (!username)
        username = "";
    pthread_mutex_lock(&lt->lock);
    clear_one(lt->peer, hash_key_locked(lt, "peer:", normalize_peer(peer_ip)));
    clear_one(lt->user, hash_key_locked(lt, "user:", username));
    pthread_mutex_unlock(&lt->lock);
}

void ouro_login_throttle_inst_reset(ouro_login_throttle_t *lt)
{
    if (!lt)
        return;
    pthread_mutex_lock(&lt->lock);
    memset(lt->peer, 0, sizeof(lt->peer));
    memset(lt->user, 0, sizeof(lt->user));
    pthread_mutex_unlock(&lt->lock);
}

void ouro_login_throttle_inst_set_seed_for_test(ouro_login_throttle_t *lt, uint64_t seed)
{
    if (!lt)
        return;
    pthread_mutex_lock(&lt->lock);
    lt->seed = seed;
    lt->seed_initialized = 1;
    memset(lt->peer, 0, sizeof(lt->peer));
    memset(lt->user, 0, sizeof(lt->user));
    pthread_mutex_unlock(&lt->lock);
}

void ouro_login_throttle_set_peer(const char *peer_ip)
{
    snprintf(g_peer_ip, sizeof(g_peer_ip), "%s", peer_ip ? peer_ip : "");
}

int ouro_login_throttle_peer_is_loopback(void)
{
    return g_peer_ip[0] ? ouro_host_is_loopback(g_peer_ip) : 0;
}

int ouro_login_throttle_check(const char *username, int64_t now)
{
    return ouro_login_throttle_inst_check(&g_default_throttle, g_peer_ip, username, now);
}

void ouro_login_throttle_record_failure(const char *username, int64_t now)
{
    ouro_login_throttle_inst_record_failure(&g_default_throttle, g_peer_ip, username, now);
}

void ouro_login_throttle_record_success(const char *username)
{
    ouro_login_throttle_inst_record_success(&g_default_throttle, g_peer_ip, username);
}

void ouro_login_throttle_reset(void)
{
    ouro_login_throttle_inst_reset(&g_default_throttle);
}

void ouro_login_throttle_set_seed_for_test(uint64_t seed)
{
    ouro_login_throttle_inst_set_seed_for_test(&g_default_throttle, seed);
}
