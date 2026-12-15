#include "ouroboros/connection/breaker.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define OURO_BREAKER_NAME_MAX 64

typedef struct
{
   char name[OURO_BREAKER_NAME_MAX];
   int consecutive_failures;
   long opened_at;
   int probe_taken;
} breaker_entry_t;

struct ouro_breaker
{
   pthread_mutex_t mu;
   breaker_entry_t *entries;
   int max_entries;
   int count;
   int threshold;
   long cooldown_sec;
   long (*clock_fn)(void);
};

static long breaker_now(const ouro_breaker_t *b)
{
   return b->clock_fn ? b->clock_fn() : (long)time(NULL);
}

static breaker_entry_t *find_or_add_locked(ouro_breaker_t *b, const char *name)
{
   if (!name || !name[0])
      return NULL;
   for (int i = 0; i < b->count; i++)
      if (strcmp(b->entries[i].name, name) == 0)
         return &b->entries[i];
   if (b->count >= b->max_entries)
      return NULL;
   breaker_entry_t *e = &b->entries[b->count++];
   memset(e, 0, sizeof(*e));
   snprintf(e->name, sizeof(e->name), "%s", name);
   return e;
}

ouro_breaker_t *ouro_breaker_create(int max_entries, int threshold, long cooldown_sec)
{
   if (max_entries <= 0)
      max_entries = 16;
   if (threshold <= 0)
      threshold = 3;
   if (cooldown_sec <= 0)
      cooldown_sec = 60;
   ouro_breaker_t *b = calloc(1, sizeof(*b));
   if (!b)
      return NULL;
   b->entries = calloc((size_t)max_entries, sizeof(breaker_entry_t));
   if (!b->entries)
   {
      free(b);
      return NULL;
   }
   pthread_mutex_init(&b->mu, NULL);
   b->max_entries = max_entries;
   b->threshold = threshold;
   b->cooldown_sec = cooldown_sec;
   return b;
}

void ouro_breaker_destroy(ouro_breaker_t *b)
{
   if (!b)
      return;
   pthread_mutex_destroy(&b->mu);
   free(b->entries);
   free(b);
}

int ouro_breaker_allow(ouro_breaker_t *b, const char *name)
{
   if (!b)
      return 1;
   pthread_mutex_lock(&b->mu);
   breaker_entry_t *e = find_or_add_locked(b, name);
   int allow = 1;
   if (e && e->opened_at != 0)
   {
      if (breaker_now(b) - e->opened_at < b->cooldown_sec)
         allow = 0;
      else if (e->probe_taken)
         allow = 0;
      else
      {
         e->probe_taken = 1;
         allow = 1;
      }
   }
   pthread_mutex_unlock(&b->mu);
   return allow;
}

void ouro_breaker_report(ouro_breaker_t *b, const char *name, int ok)
{
   if (!b)
      return;
   pthread_mutex_lock(&b->mu);
   breaker_entry_t *e = find_or_add_locked(b, name);
   if (e)
   {
      if (ok)
      {
         e->consecutive_failures = 0;
         e->opened_at = 0;
         e->probe_taken = 0;
      }
      else
      {
         if (e->consecutive_failures < b->threshold)
            e->consecutive_failures++;
         if (e->consecutive_failures >= b->threshold)
            e->opened_at = breaker_now(b);
         e->probe_taken = 0;
      }
   }
   pthread_mutex_unlock(&b->mu);
}

int ouro_breaker_is_open(ouro_breaker_t *b, const char *name)
{
   if (!b)
      return 0;
   pthread_mutex_lock(&b->mu);
   breaker_entry_t *e = find_or_add_locked(b, name);
   int open = 0;
   if (e && e->opened_at != 0)
      open = (breaker_now(b) - e->opened_at < b->cooldown_sec);
   pthread_mutex_unlock(&b->mu);
   return open;
}

void ouro_breaker_reset_all(ouro_breaker_t *b)
{
   if (!b)
      return;
   pthread_mutex_lock(&b->mu);
   memset(b->entries, 0, (size_t)b->max_entries * sizeof(breaker_entry_t));
   b->count = 0;
   pthread_mutex_unlock(&b->mu);
}

void ouro_breaker_set_clock(ouro_breaker_t *b, long (*now_fn)(void))
{
   if (!b)
      return;
   pthread_mutex_lock(&b->mu);
   b->clock_fn = now_fn;
   pthread_mutex_unlock(&b->mu);
}
