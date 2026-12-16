#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "ouroboros/platform/thread_pool.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    ouro_thread_pool_t *pool;
    int idx;
} worker_arg_t;

static pthread_key_t g_slot_key;
static pthread_once_t g_slot_once = PTHREAD_ONCE_INIT;

static void slot_key_init(void)
{
    pthread_key_create(&g_slot_key, NULL);
}

static int64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + (int64_t)ts.tv_nsec / 1000000;
}

static const char *default_kind_name(uint32_t kind)
{
    return kind == 0 ? "none" : "other";
}

static void *worker_thread(void *arg)
{
    worker_arg_t *wa = (worker_arg_t *)arg;
    ouro_thread_pool_t *pool = wa->pool;

    pthread_once(&g_slot_once, slot_key_init);
    pthread_setspecific(g_slot_key, &pool->slots[wa->idx]);

    for (;;) {
        pthread_mutex_lock(&pool->mutex);
        while (pool->queue_count == 0 && !pool->shutdown)
            pthread_cond_wait(&pool->work_available, &pool->mutex);
        if (pool->shutdown && pool->queue_count == 0) {
            pthread_mutex_unlock(&pool->mutex);
            break;
        }
        ouro_pool_work_item_t item = pool->queue[pool->queue_head];
        pool->queue_head = (pool->queue_head + 1) % OURO_POOL_QUEUE_SIZE;
        pool->queue_count--;
        if (pool->high_water_logged &&
            pool->queue_count <= (OURO_POOL_QUEUE_SIZE * OURO_POOL_QUEUE_LOW_PCT / 100))
            pool->high_water_logged = 0;
        pthread_mutex_unlock(&pool->mutex);

        if (item.fn)
            item.fn(item.arg);
        ouro_thread_pool_clear_job();
    }
    return NULL;
}

int ouro_thread_pool_init(ouro_thread_pool_t *pool, int num_threads, size_t stack_size,
                          ouro_pool_high_water_fn on_high_water, void *on_high_water_ctx)
{
    if (!pool)
        return -1;
    memset(pool, 0, sizeof(*pool));
    if (num_threads < 1)
        num_threads = 1;

    pool->threads = calloc((size_t)num_threads, sizeof(pthread_t));
    pool->slots = calloc((size_t)num_threads, sizeof(ouro_pool_slot_t));
    worker_arg_t *args = calloc((size_t)num_threads, sizeof(worker_arg_t));
    if (!pool->threads || !pool->slots || !args) {
        free(pool->threads);
        free(pool->slots);
        free(args);
        pool->threads = NULL;
        pool->slots = NULL;
        return -1;
    }
    pool->worker_args = args;
    pool->on_high_water = on_high_water;
    pool->on_high_water_ctx = on_high_water_ctx;

    pthread_mutex_init(&pool->mutex, NULL);
    pthread_cond_init(&pool->work_available, NULL);

    pthread_attr_t wattr;
    pthread_attr_t *wattr_p = NULL;
    int wattr_init = pthread_attr_init(&wattr) == 0;
    if (wattr_init && stack_size > 0) {
        if (pthread_attr_setstacksize(&wattr, stack_size) == 0)
            wattr_p = &wattr;
    }

    for (int i = 0; i < num_threads; i++) {
        args[i].pool = pool;
        args[i].idx = i;
        if (pthread_create(&pool->threads[i], wattr_p, worker_thread, &args[i]) != 0)
            break;
        pool->thread_count++;
    }
    if (wattr_init)
        pthread_attr_destroy(&wattr);

    if (pool->thread_count > 0)
        return 0;

    free(pool->threads);
    free(pool->slots);
    free(args);
    pool->threads = NULL;
    pool->slots = NULL;
    pool->worker_args = NULL;
    pthread_mutex_destroy(&pool->mutex);
    pthread_cond_destroy(&pool->work_available);
    return -1;
}

int ouro_thread_pool_submit(ouro_thread_pool_t *pool, void (*fn)(void *), void *arg)
{
    if (!pool)
        return OURO_POOL_SUBMIT_CLOSED;
    pthread_mutex_lock(&pool->mutex);
    if (pool->shutdown) {
        pthread_mutex_unlock(&pool->mutex);
        return OURO_POOL_SUBMIT_CLOSED;
    }
    if (pool->queue_count >= OURO_POOL_QUEUE_SIZE) {
        pthread_mutex_unlock(&pool->mutex);
        return OURO_POOL_SUBMIT_FULL;
    }

    pool->queue[pool->queue_tail].fn = fn;
    pool->queue[pool->queue_tail].arg = arg;
    pool->queue_tail = (pool->queue_tail + 1) % OURO_POOL_QUEUE_SIZE;
    pool->queue_count++;

    int log_high = 0;
    int log_count = pool->queue_count;
    ouro_pool_high_water_fn hw_fn = pool->on_high_water;
    void *hw_ctx = pool->on_high_water_ctx;
    if (!pool->high_water_logged &&
        pool->queue_count >= (OURO_POOL_QUEUE_SIZE * OURO_POOL_QUEUE_HIGH_PCT / 100)) {
        pool->high_water_logged = 1;
        log_high = 1;
    }
    pthread_cond_signal(&pool->work_available);
    pthread_mutex_unlock(&pool->mutex);

    if (log_high && hw_fn)
        hw_fn(log_count, OURO_POOL_QUEUE_SIZE, OURO_POOL_QUEUE_HIGH_PCT, hw_ctx);
    return OURO_POOL_SUBMIT_OK;
}

void ouro_thread_pool_close(ouro_thread_pool_t *pool)
{
    if (!pool)
        return;
    pthread_mutex_lock(&pool->mutex);
    pool->shutdown = 1;
    pthread_cond_broadcast(&pool->work_available);
    pthread_mutex_unlock(&pool->mutex);
}

void ouro_thread_pool_shutdown(ouro_thread_pool_t *pool)
{
    if (!pool)
        return;
    ouro_thread_pool_close(pool);
    for (int i = 0; i < pool->thread_count; i++)
        pthread_join(pool->threads[i], NULL);
    free(pool->threads);
    free(pool->slots);
    free(pool->worker_args);
    pool->threads = NULL;
    pool->slots = NULL;
    pool->worker_args = NULL;
    pthread_mutex_destroy(&pool->mutex);
    pthread_cond_destroy(&pool->work_available);
}

void ouro_thread_pool_set_job_v(uint32_t kind, const char *descriptor_fmt, va_list ap)
{
    pthread_once(&g_slot_once, slot_key_init);
    ouro_pool_slot_t *slot = (ouro_pool_slot_t *)pthread_getspecific(g_slot_key);
    if (!slot)
        return;

    char buf[OURO_POOL_SLOT_DESCRIPTOR_MAX];
    buf[0] = '\0';
    if (descriptor_fmt && descriptor_fmt[0]) {
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
#endif
        vsnprintf(buf, sizeof(buf), descriptor_fmt, ap);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
    }

    slot->active = 0;
    atomic_thread_fence(memory_order_seq_cst);
    slot->kind = kind;
    slot->started_ms = monotonic_ms();
    memcpy(slot->descriptor, buf, sizeof(slot->descriptor));
    slot->descriptor[sizeof(slot->descriptor) - 1] = '\0';
    atomic_thread_fence(memory_order_seq_cst);
    slot->active = 1;
}

void ouro_thread_pool_set_job(uint32_t kind, const char *descriptor_fmt, ...)
{
    va_list ap;
    va_start(ap, descriptor_fmt);
    ouro_thread_pool_set_job_v(kind, descriptor_fmt, ap);
    va_end(ap);
}

void ouro_thread_pool_clear_job(void)
{
    pthread_once(&g_slot_once, slot_key_init);
    ouro_pool_slot_t *slot = (ouro_pool_slot_t *)pthread_getspecific(g_slot_key);
    if (!slot)
        return;
    slot->active = 0;
    atomic_thread_fence(memory_order_seq_cst);
    slot->kind = 0;
    slot->descriptor[0] = '\0';
    slot->started_ms = 0;
}

int ouro_thread_pool_thread_count(const ouro_thread_pool_t *pool)
{
    return pool ? pool->thread_count : 0;
}

static void json_append_escaped(char *buf, size_t cap, size_t *pos, const char *s)
{
    if (!s)
        return;
    for (const char *p = s; *p && *pos + 8 < cap; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            buf[(*pos)++] = '\\';
            buf[(*pos)++] = (char)c;
        } else if (c == '\n') {
            buf[(*pos)++] = '\\';
            buf[(*pos)++] = 'n';
        } else if (c == '\r') {
            buf[(*pos)++] = '\\';
            buf[(*pos)++] = 'r';
        } else if (c == '\t') {
            buf[(*pos)++] = '\\';
            buf[(*pos)++] = 't';
        } else if (c < 0x20) {
            int wn = snprintf(buf + *pos, cap - *pos, "\\u%04x", (unsigned)c);
            if (wn > 0)
                *pos += (size_t)wn;
        } else {
            buf[(*pos)++] = (char)c;
        }
    }
}

char *ouro_thread_pool_slots_json(ouro_thread_pool_t *pool, ouro_pool_kind_name_fn kind_name_fn)
{
    if (!pool)
        return NULL;
    if (!kind_name_fn)
        kind_name_fn = default_kind_name;

    pthread_mutex_lock(&pool->mutex);
    int n = pool->thread_count;
    ouro_pool_slot_t *snap = calloc((size_t)(n > 0 ? n : 1), sizeof(ouro_pool_slot_t));
    if (!snap) {
        pthread_mutex_unlock(&pool->mutex);
        return NULL;
    }
    for (int i = 0; i < n; i++)
        snap[i] = pool->slots[i];
    pthread_mutex_unlock(&pool->mutex);

    size_t cap = (size_t)n * 320 + 32;
    char *out = malloc(cap);
    if (!out) {
        free(snap);
        return NULL;
    }

    int64_t now = monotonic_ms();
    size_t pos = 0;
    out[pos++] = '[';
    for (int i = 0; i < n; i++) {
        if (i > 0 && pos + 1 < cap)
            out[pos++] = ',';
        int elapsed = 0;
        if (snap[i].active && snap[i].started_ms > 0)
            elapsed = (int)((now - snap[i].started_ms) / 1000);
        const char *kname = kind_name_fn(snap[i].kind);
        int w = snprintf(out + pos, cap - pos,
                         "{\"index\":%d,\"active\":%s,\"kind\":\"%s\","
                         "\"elapsed_secs\":%d,\"descriptor\":\"",
                         i, snap[i].active ? "true" : "false", kname ? kname : "none", elapsed);
        if (w < 0 || (size_t)w >= cap - pos) {
            free(snap);
            free(out);
            return NULL;
        }
        pos += (size_t)w;
        json_append_escaped(out, cap, &pos, snap[i].descriptor);
        if (pos + 2 >= cap) {
            free(snap);
            free(out);
            return NULL;
        }
        out[pos++] = '"';
        out[pos++] = '}';
    }
    if (pos + 1 >= cap) {
        free(snap);
        free(out);
        return NULL;
    }
    out[pos++] = ']';
    out[pos] = '\0';
    free(snap);
    return out;
}

typedef struct {
    ouro_thread_pool_t *pool;
    char name[OURO_POOL_NAME_MAX];
} secondary_pool_t;

static secondary_pool_t g_secondary_pools[OURO_POOL_REGISTRY_MAX];
static pthread_mutex_t g_secondary_lock = PTHREAD_MUTEX_INITIALIZER;

void ouro_thread_pool_register_secondary(ouro_thread_pool_t *pool, const char *name)
{
    if (!pool || !name || !name[0])
        return;
    pthread_mutex_lock(&g_secondary_lock);
    int slot = -1;
    for (int i = 0; i < OURO_POOL_REGISTRY_MAX; i++) {
        if (g_secondary_pools[i].pool == pool) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        for (int i = 0; i < OURO_POOL_REGISTRY_MAX; i++) {
            if (g_secondary_pools[i].pool == NULL) {
                slot = i;
                break;
            }
        }
    }
    if (slot >= 0) {
        g_secondary_pools[slot].pool = pool;
        snprintf(g_secondary_pools[slot].name, sizeof(g_secondary_pools[slot].name), "%s", name);
    }
    pthread_mutex_unlock(&g_secondary_lock);
}

void ouro_thread_pool_unregister_secondary(ouro_thread_pool_t *pool)
{
    if (!pool)
        return;
    pthread_mutex_lock(&g_secondary_lock);
    for (int i = 0; i < OURO_POOL_REGISTRY_MAX; i++) {
        if (g_secondary_pools[i].pool == pool) {
            g_secondary_pools[i].pool = NULL;
            g_secondary_pools[i].name[0] = '\0';
            break;
        }
    }
    pthread_mutex_unlock(&g_secondary_lock);
}

char *ouro_thread_pool_secondary_pools_json(ouro_pool_kind_name_fn kind_name_fn)
{
    pthread_mutex_lock(&g_secondary_lock);
    secondary_pool_t snap[OURO_POOL_REGISTRY_MAX];
    for (int i = 0; i < OURO_POOL_REGISTRY_MAX; i++)
        snap[i] = g_secondary_pools[i];
    pthread_mutex_unlock(&g_secondary_lock);

    size_t cap = 64;
    for (int i = 0; i < OURO_POOL_REGISTRY_MAX; i++) {
        if (snap[i].pool)
            cap += 96 + (size_t)snap[i].pool->thread_count * 320;
    }
    char *out = malloc(cap);
    if (!out)
        return NULL;

    size_t pos = 0;
    out[pos++] = '[';
    int first = 1;
    for (int i = 0; i < OURO_POOL_REGISTRY_MAX; i++) {
        if (!snap[i].pool)
            continue;
        if (!first && pos + 1 < cap)
            out[pos++] = ',';
        first = 0;
        char *slots = ouro_thread_pool_slots_json(snap[i].pool, kind_name_fn);
        int w = snprintf(out + pos, cap - pos, "{\"name\":\"%s\",\"configured\":%d,\"slots\":%s}",
                         snap[i].name, ouro_thread_pool_thread_count(snap[i].pool),
                         slots ? slots : "[]");
        free(slots);
        if (w < 0 || (size_t)w >= cap - pos) {
            free(out);
            return NULL;
        }
        pos += (size_t)w;
    }
    if (pos + 1 >= cap) {
        free(out);
        return NULL;
    }
    out[pos++] = ']';
    out[pos] = '\0';
    return out;
}
