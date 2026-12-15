/* secret_store.h: optional Linux libsecret OS keyring backend. */
#ifndef OUROBOROS_PLATFORM_SECRET_STORE_H
#define OUROBOROS_PLATFORM_SECRET_STORE_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

   /* Return 1 if libsecret keyring is compiled in and passes a round-trip probe, else 0. */
   int ouro_secret_libsecret_probe(const char *schema_name, const char *probe_service,
                                   const char *probe_key);

   int ouro_secret_libsecret_store(const char *schema_name, const char *label_prefix,
                                   const char *service, const char *key, const char *value);

   int ouro_secret_libsecret_load(const char *schema_name, const char *service, const char *key,
                                  char *buf, size_t len);

   int ouro_secret_libsecret_remove(const char *schema_name, const char *service, const char *key);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_SECRET_STORE_H */
