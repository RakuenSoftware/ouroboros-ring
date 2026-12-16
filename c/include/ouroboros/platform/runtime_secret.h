/*
 * ouroboros/platform/runtime_secret.h — Process-memory mlock/MADV_DONTDUMP
 * cache for runtime credentials.
 */
#ifndef OUROBOROS_PLATFORM_RUNTIME_SECRET_H
#define OUROBOROS_PLATFORM_RUNTIME_SECRET_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ouro_runtime_secret_store ouro_runtime_secret_store_t;

void ouro_runtime_secret_wipe(void *ptr, size_t len);

/* Instance-scoped API for embedders managing independent secret stores. */
ouro_runtime_secret_store_t *ouro_runtime_secret_store_create(void);
void ouro_runtime_secret_store_destroy(ouro_runtime_secret_store_t *store);
int ouro_runtime_secret_store_put(ouro_runtime_secret_store_t *store, const char *name,
                                  const char *value);
int ouro_runtime_secret_store_get(ouro_runtime_secret_store_t *store, const char *name, char *out,
                                  size_t out_len);
int ouro_runtime_secret_store_has(ouro_runtime_secret_store_t *store, const char *name);
void ouro_runtime_secret_store_remove(ouro_runtime_secret_store_t *store, const char *name);
void ouro_runtime_secret_store_clear(ouro_runtime_secret_store_t *store);

/* Process-default singleton convenience wrappers. */
int ouro_runtime_secret_store(const char *name, const char *value);
int ouro_runtime_secret_get(const char *name, char *out, size_t out_len);
int ouro_runtime_secret_has(const char *name);
void ouro_runtime_secret_remove(const char *name);
void ouro_runtime_secret_clear(void);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_RUNTIME_SECRET_H */
