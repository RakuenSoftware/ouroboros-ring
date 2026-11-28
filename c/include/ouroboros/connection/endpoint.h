#ifndef OUROBOROS_CONNECTION_ENDPOINT_H
#define OUROBOROS_CONNECTION_ENDPOINT_H 1

#include <stddef.h>

#define OURO_HOST_MAX 255
#define OURO_PORT_MAX 15

typedef struct
{
   char host[OURO_HOST_MAX + 1];
   char port[OURO_PORT_MAX + 1];
   int secure;
} ouro_endpoint_t;

#ifdef __cplusplus
extern "C"
{
#endif

   /* Parse http[s]://host[:port][/...] or the legacy host[:port] form. IPv6
    * literals must use URL brackets. Missing ports default to 80/443. */
   int ouro_endpoint_parse(const char *value, ouro_endpoint_t *out);

#ifdef __cplusplus
}
#endif

#endif
