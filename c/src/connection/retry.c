#include "ouroboros/connection/retry.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

int ouro_retry_backoff_ms(int attempt, int base_ms, int max_ms)
{
   if (base_ms <= 0)
      base_ms = 500;
   if (max_ms <= 0)
      max_ms = 30000;
   if (attempt < 0)
      attempt = 0;

   int delay = base_ms;
   for (int i = 0; i < attempt; i++)
   {
      if (delay > max_ms / 2)
      {
         delay = max_ms;
         break;
      }
      delay *= 2;
   }
   if (delay > max_ms)
      delay = max_ms;
   return delay;
}

int64_t ouro_retry_now_ms(void)
{
#ifdef _WIN32
   return (int64_t)GetTickCount64();
#else
   struct timespec ts = {0, 0};
   clock_gettime(CLOCK_MONOTONIC, &ts);
   return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

int ouro_retry_wait_ms(int delay_ms, int (*is_cancelled)(void *ctx), void *ctx)
{
   while (delay_ms > 0)
   {
      if (is_cancelled && is_cancelled(ctx))
         return -1;
      int slice = delay_ms < 100 ? delay_ms : 100;
#ifdef _WIN32
      Sleep((DWORD)slice);
#else
      struct timespec nap = {slice / 1000, (long)(slice % 1000) * 1000000L};
      while (nanosleep(&nap, &nap) != 0)
         if (is_cancelled && is_cancelled(ctx))
            return -1;
#endif
      delay_ms -= slice;
   }
   return (is_cancelled && is_cancelled(ctx)) ? -1 : 0;
}
