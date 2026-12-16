#include "ouroboros/platform/thread_pool.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int started;
    int release;
    int completed;
} gate_t;

static void gate_job(void *arg)
{
    gate_t *g = (gate_t *)arg;
    ouro_thread_pool_set_job(1, "gate-%s", "job");

    pthread_mutex_lock(&g->mu);
    g->started++;
    pthread_cond_broadcast(&g->cv);
    while (!g->release)
        pthread_cond_wait(&g->cv, &g->mu);
    g->completed++;
    pthread_mutex_unlock(&g->mu);

    ouro_thread_pool_clear_job();
}

static const char *test_kind_name(uint32_t kind)
{
    if (kind == 1)
        return "gate";
    return "none";
}

static void on_hw(int count, int cap, int pct, void *ctx)
{
    int *hits = (int *)ctx;
    assert(count > 0 && cap == OURO_POOL_QUEUE_SIZE && pct == OURO_POOL_QUEUE_HIGH_PCT);
    (*hits)++;
}

static void noop_job(void *arg)
{
    int *counter = (int *)arg;
    __sync_fetch_and_add(counter, 1);
}

static void test_pool_lifecycle_and_slots(void)
{
    ouro_thread_pool_t pool;
    int hw_hits = 0;
    assert(ouro_thread_pool_init(&pool, 2, 0, on_hw, &hw_hits) == 0);
    assert(ouro_thread_pool_thread_count(&pool) == 2);

    ouro_thread_pool_register_secondary(&pool, "worker-test");

    gate_t g = {
        .mu = PTHREAD_MUTEX_INITIALIZER,
        .cv = PTHREAD_COND_INITIALIZER,
        .started = 0,
        .release = 0,
        .completed = 0,
    };

    assert(ouro_thread_pool_submit(&pool, gate_job, &g) == OURO_POOL_SUBMIT_OK);
    assert(ouro_thread_pool_submit(&pool, gate_job, &g) == OURO_POOL_SUBMIT_OK);

    pthread_mutex_lock(&g.mu);
    while (g.started < 2)
        pthread_cond_wait(&g.cv, &g.mu);
    pthread_mutex_unlock(&g.mu);

    char *slots = ouro_thread_pool_slots_json(&pool, test_kind_name);
    assert(slots != NULL);
    assert(strstr(slots, "\"kind\":\"gate\"") != NULL);
    assert(strstr(slots, "\"descriptor\":\"gate-job\"") != NULL);
    free(slots);

    char *sec = ouro_thread_pool_secondary_pools_json(test_kind_name);
    assert(sec != NULL);
    assert(strstr(sec, "\"name\":\"worker-test\"") != NULL);
    free(sec);

    /* Fill queue past high water mark while both workers are blocked. */
    int done_count = 0;
    int submitted = 0;
    for (int i = 0; i < OURO_POOL_QUEUE_SIZE + 5; i++) {
        int rc = ouro_thread_pool_submit(&pool, noop_job, &done_count);
        if (rc == OURO_POOL_SUBMIT_OK)
            submitted++;
        else
            assert(rc == OURO_POOL_SUBMIT_FULL);
    }
    assert(submitted == OURO_POOL_QUEUE_SIZE);
    assert(hw_hits == 1);

    /* Two-phase shutdown: close rejects new submits, then release lets queue drain. */
    ouro_thread_pool_close(&pool);
    assert(ouro_thread_pool_submit(&pool, noop_job, &done_count) == OURO_POOL_SUBMIT_CLOSED);

    pthread_mutex_lock(&g.mu);
    g.release = 1;
    pthread_cond_broadcast(&g.cv);
    pthread_mutex_unlock(&g.mu);

    ouro_thread_pool_unregister_secondary(&pool);
    ouro_thread_pool_shutdown(&pool);

    assert(g.completed == 2);
    assert(done_count == OURO_POOL_QUEUE_SIZE);

    pthread_cond_destroy(&g.cv);
    pthread_mutex_destroy(&g.mu);
}

int main(void)
{
    test_pool_lifecycle_and_slots();
    printf("test_platform_v014: PASS\n");
    return 0;
}
