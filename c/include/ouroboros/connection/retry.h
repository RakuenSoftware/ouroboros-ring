/* retry.h: overflow-safe exponential backoff and cancellable retry wait helpers. */
#ifndef OUROBOROS_CONNECTION_RETRY_H
#define OUROBOROS_CONNECTION_RETRY_H 1

#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

   /* Compute overflow-safe exponential backoff in ms: min(base_ms * 2^attempt, max_ms). */
   int ouro_retry_backoff_ms(int attempt, int base_ms, int max_ms);

   /* Monotonic clock in milliseconds (0 on unsupported platform). */
   int64_t ouro_retry_now_ms(void);

   /* Sleep for delay_ms in 100ms slices, returning -1 early if is_cancelled(ctx) != 0.
    * Returns 0 when the full delay elapsed without cancellation. */
   int ouro_retry_wait_ms(int delay_ms, int (*is_cancelled)(void *ctx), void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_RETRY_H */
