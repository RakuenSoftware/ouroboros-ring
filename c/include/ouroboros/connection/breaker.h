/* breaker.h: thread-safe named circuit breaker (closed / open / half-open). */
#ifndef OUROBOROS_CONNECTION_BREAKER_H
#define OUROBOROS_CONNECTION_BREAKER_H 1

#ifdef __cplusplus
extern "C"
{
#endif

   typedef struct ouro_breaker ouro_breaker_t;

   /* Create a circuit breaker table with up to max_entries named endpoints,
    * opening after `threshold` consecutive failures for `cooldown_sec` seconds. */
   ouro_breaker_t *ouro_breaker_create(int max_entries, int threshold, long cooldown_sec);
   void ouro_breaker_destroy(ouro_breaker_t *b);

   /* Return 1 if a call to `name` is permitted (closed, or single half-open probe). */
   int ouro_breaker_allow(ouro_breaker_t *b, const char *name);

   /* Record success (ok != 0) or failure (ok == 0) for `name`. */
   void ouro_breaker_report(ouro_breaker_t *b, const char *name, int ok);

   /* Return 1 if `name` is currently in its open cooldown window. */
   int ouro_breaker_is_open(ouro_breaker_t *b, const char *name);

   /* Reset all entries. */
   void ouro_breaker_reset_all(ouro_breaker_t *b);

   /* Override clock for deterministic testing (NULL restores time(NULL)). */
   void ouro_breaker_set_clock(ouro_breaker_t *b, long (*now_fn)(void));

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_BREAKER_H */
