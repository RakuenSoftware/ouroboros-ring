#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "ouroboros/platform/runtime_secret.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define OURO_RUNTIME_SECRET_MAX       1024
#define OURO_RUNTIME_SECRET_NAME_MAX  128
#define OURO_RUNTIME_SECRET_VALUE_MAX 4096

typedef struct {
    char name[OURO_RUNTIME_SECRET_NAME_MAX];
    char *value;
    size_t len;
} ouro_runtime_secret_entry_t;

struct ouro_runtime_secret_store {
    ouro_runtime_secret_entry_t entries[OURO_RUNTIME_SECRET_MAX];
    pthread_mutex_t lock;
};

static struct ouro_runtime_secret_store g_default_store = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
};

void ouro_runtime_secret_wipe(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--)
        *p++ = 0;
}

static void secret_free(ouro_runtime_secret_entry_t *entry)
{
    if (!entry || !entry->value)
        return;
    ouro_runtime_secret_wipe(entry->value, entry->len);
    (void)munlock(entry->value, entry->len + 1);
    free(entry->value);
    memset(entry, 0, sizeof(*entry));
}

ouro_runtime_secret_store_t *ouro_runtime_secret_store_create(void)
{
    ouro_runtime_secret_store_t *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    if (pthread_mutex_init(&s->lock, NULL) != 0) {
        free(s);
        return NULL;
    }
    return s;
}

void ouro_runtime_secret_store_destroy(ouro_runtime_secret_store_t *store)
{
    if (!store)
        return;
    pthread_mutex_lock(&store->lock);
    for (int i = 0; i < OURO_RUNTIME_SECRET_MAX; i++)
        secret_free(&store->entries[i]);
    pthread_mutex_unlock(&store->lock);
    pthread_mutex_destroy(&store->lock);
    free(store);
}

int ouro_runtime_secret_store_put(ouro_runtime_secret_store_t *store, const char *name,
                                  const char *value)
{
    if (!store || !name || !name[0] || !value || !value[0] ||
        strlen(name) >= OURO_RUNTIME_SECRET_NAME_MAX)
        return -1;
    size_t len = strlen(value);
    if (len >= OURO_RUNTIME_SECRET_VALUE_MAX)
        return -1;

    char *copy = malloc(len + 1);
    if (!copy)
        return -1;
    memcpy(copy, value, len + 1);
    (void)mlock(copy, len + 1);
#ifdef MADV_DONTDUMP
    (void)madvise(copy, len + 1, MADV_DONTDUMP);
#endif

    pthread_mutex_lock(&store->lock);
    ouro_runtime_secret_entry_t *slot = NULL;
    for (int i = 0; i < OURO_RUNTIME_SECRET_MAX; i++) {
        if (store->entries[i].value && strcmp(store->entries[i].name, name) == 0) {
            slot = &store->entries[i];
            break;
        }
        if (!slot && !store->entries[i].value)
            slot = &store->entries[i];
    }
    if (!slot) {
        pthread_mutex_unlock(&store->lock);
        ouro_runtime_secret_wipe(copy, len);
        (void)munlock(copy, len + 1);
        free(copy);
        return -1;
    }
    secret_free(slot);
    snprintf(slot->name, sizeof(slot->name), "%s", name);
    slot->value = copy;
    slot->len = len;
    pthread_mutex_unlock(&store->lock);
    return 0;
}

int ouro_runtime_secret_store_get(ouro_runtime_secret_store_t *store, const char *name, char *out,
                                  size_t out_len)
{
    if (out && out_len)
        out[0] = '\0';
    if (!store || !name || !out || out_len == 0)
        return 0;
    int found = 0;
    pthread_mutex_lock(&store->lock);
    for (int i = 0; i < OURO_RUNTIME_SECRET_MAX; i++) {
        if (store->entries[i].value && strcmp(store->entries[i].name, name) == 0) {
            if (store->entries[i].len < out_len) {
                memcpy(out, store->entries[i].value, store->entries[i].len + 1);
                found = 1;
            }
            break;
        }
    }
    pthread_mutex_unlock(&store->lock);
    return found;
}

int ouro_runtime_secret_store_has(ouro_runtime_secret_store_t *store, const char *name)
{
    if (!store || !name)
        return 0;
    int found = 0;
    pthread_mutex_lock(&store->lock);
    for (int i = 0; i < OURO_RUNTIME_SECRET_MAX; i++) {
        if (store->entries[i].value && strcmp(store->entries[i].name, name) == 0) {
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&store->lock);
    return found;
}

void ouro_runtime_secret_store_remove(ouro_runtime_secret_store_t *store, const char *name)
{
    if (!store || !name)
        return;
    pthread_mutex_lock(&store->lock);
    for (int i = 0; i < OURO_RUNTIME_SECRET_MAX; i++) {
        if (store->entries[i].value && strcmp(store->entries[i].name, name) == 0) {
            secret_free(&store->entries[i]);
            break;
        }
    }
    pthread_mutex_unlock(&store->lock);
}

void ouro_runtime_secret_store_clear(ouro_runtime_secret_store_t *store)
{
    if (!store)
        return;
    pthread_mutex_lock(&store->lock);
    for (int i = 0; i < OURO_RUNTIME_SECRET_MAX; i++)
        secret_free(&store->entries[i]);
    pthread_mutex_unlock(&store->lock);
}

int ouro_runtime_secret_store(const char *name, const char *value)
{
    return ouro_runtime_secret_store_put(&g_default_store, name, value);
}

int ouro_runtime_secret_get(const char *name, char *out, size_t out_len)
{
    return ouro_runtime_secret_store_get(&g_default_store, name, out, out_len);
}

int ouro_runtime_secret_has(const char *name)
{
    return ouro_runtime_secret_store_has(&g_default_store, name);
}

void ouro_runtime_secret_remove(const char *name)
{
    ouro_runtime_secret_store_remove(&g_default_store, name);
}

void ouro_runtime_secret_clear(void)
{
    ouro_runtime_secret_store_clear(&g_default_store);
}
