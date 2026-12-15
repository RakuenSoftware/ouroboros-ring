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

void ouro_runtime_secret_wipe(void *ptr, size_t len);
int ouro_runtime_secret_store(const char *name, const char *value);
int ouro_runtime_secret_get(const char *name, char *out, size_t out_len);
int ouro_runtime_secret_has(const char *name);
void ouro_runtime_secret_remove(const char *name);
void ouro_runtime_secret_clear(void);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_RUNTIME_SECRET_H */
