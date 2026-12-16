/*
 * ouroboros/platform/thread_pool.h — Bounded FIFO pthread worker pool with
 * two-phase shutdown, high/low-water hysteresis, per-worker TLS slot
 * introspection, and a secondary-pool diagnostic registry.
 */
#ifndef OUROBOROS_PLATFORM_THREAD_POOL_H
#define OUROBOROS_PLATFORM_THREAD_POOL_H

#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_POOL_QUEUE_SIZE          128
#define OURO_POOL_QUEUE_HIGH_PCT      80
#define OURO_POOL_QUEUE_LOW_PCT       50
#define OURO_POOL_SLOT_DESCRIPTOR_MAX 128
#define OURO_POOL_REGISTRY_MAX        8
#define OURO_POOL_NAME_MAX            32

typedef enum {
    OURO_POOL_SUBMIT_OK = 0,
    OURO_POOL_SUBMIT_FULL = -1,
    OURO_POOL_SUBMIT_CLOSED = -2
} ouro_pool_submit_result_t;

typedef struct ouro_pool_work_item {
    void (*fn)(void *arg);
    void *arg;
    int64_t deadline_ms;
} ouro_pool_work_item_t;

typedef struct ouro_pool_slot {
    int active;
    uint32_t kind;
    char descriptor[OURO_POOL_SLOT_DESCRIPTOR_MAX];
    int64_t started_ms;
} ouro_pool_slot_t;

typedef void (*ouro_pool_high_water_fn)(int queue_count, int queue_cap, int high_pct, void *ctx);
typedef const char *(*ouro_pool_kind_name_fn)(uint32_t kind);

typedef struct ouro_thread_pool {
    pthread_t *threads;
    int thread_count;
    ouro_pool_work_item_t queue[OURO_POOL_QUEUE_SIZE];
    int queue_head;
    int queue_tail;
    int queue_count;
    pthread_mutex_t mutex;
    pthread_cond_t work_available;
    int shutdown;
    int high_water_logged;
    ouro_pool_slot_t *slots;
    void *worker_args;
    ouro_pool_high_water_fn on_high_water;
    void *on_high_water_ctx;
} ouro_thread_pool_t;

/* Initialize a pool with num_threads workers and optional stack_size (0 = OS default).
 * Returns 0 on success, -1 on failure. */
int ouro_thread_pool_init(ouro_thread_pool_t *pool, int num_threads, size_t stack_size,
                          ouro_pool_high_water_fn on_high_water, void *on_high_water_ctx);

/* Submit work. Returns OURO_POOL_SUBMIT_OK, _FULL, or _CLOSED. */
int ouro_thread_pool_submit(ouro_thread_pool_t *pool, void (*fn)(void *), void *arg);

/* Close admission without waiting for queued/running work (idempotent). */
void ouro_thread_pool_close(ouro_thread_pool_t *pool);

/* Close admission, drain queued work, and join every worker thread. */
void ouro_thread_pool_shutdown(ouro_thread_pool_t *pool);

/* Worker-side active-job slot tracking (no-op on non-pool threads). */
void ouro_thread_pool_set_job(uint32_t kind, const char *descriptor_fmt, ...);
void ouro_thread_pool_set_job_v(uint32_t kind, const char *descriptor_fmt, va_list ap);
void ouro_thread_pool_clear_job(void);

/* Return configured worker thread count. */
int ouro_thread_pool_thread_count(const ouro_thread_pool_t *pool);

/* Snapshot pool slots as a heap-allocated JSON array string (caller frees).
 * kind_name_fn maps uint32_t kind -> string (NULL defaults to "none"/"other"). */
char *ouro_thread_pool_slots_json(ouro_thread_pool_t *pool, ouro_pool_kind_name_fn kind_name_fn);

/* Secondary-pool diagnostic registry. */
void ouro_thread_pool_register_secondary(ouro_thread_pool_t *pool, const char *name);
void ouro_thread_pool_unregister_secondary(ouro_thread_pool_t *pool);
char *ouro_thread_pool_secondary_pools_json(ouro_pool_kind_name_fn kind_name_fn);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_THREAD_POOL_H */
