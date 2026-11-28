#include "native_tls_internal.h"
#include <ouroboros/connection/native_tls.h>

#include <stddef.h>

static _Thread_local const char *call_home;
static ouro_native_tls_home_fn registered_home_resolver;

void ouro_native_tls_set_home_resolver(ouro_native_tls_home_fn resolver)
{
   registered_home_resolver = resolver;
}

ouro_native_tls_t *ouro_native_tls_connect_home(int fd, const char *host, const char *home)
{
   const char *previous = call_home;
   call_home = home;
   ouro_native_tls_t *result = ouro_native_tls_connect(fd, host);
   call_home = previous;
   return result;
}

const char *ouro_native_tls_home(void)
{
   if (call_home)
      return call_home;
   if (registered_home_resolver)
      return registered_home_resolver();
   return NULL;
}
