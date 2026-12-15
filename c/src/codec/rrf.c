#include "ouroboros/codec/rrf.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct
{
   char id[256];
   double score;
   int structural_weight;
   int signal_hits;
   double trust;
} rrf_acc_t;

static int rrf_cmp(const void *a, const void *b)
{
   const rrf_acc_t *x = (const rrf_acc_t *)a;
   const rrf_acc_t *y = (const rrf_acc_t *)b;
   if (x->score > y->score)
      return -1;
   if (x->score < y->score)
      return 1;
   if (x->structural_weight != y->structural_weight)
      return (x->structural_weight < y->structural_weight) -
             (x->structural_weight > y->structural_weight);
   if (x->trust < y->trust)
      return 1;
   if (x->trust > y->trust)
      return -1;
   return strcmp(x->id, y->id);
}

int ouro_rrf_fuse_trust(const ouro_rrf_signal_t *signals, int n, double k,
                        const ouro_rrf_trust_t *trust, int n_trust, ouro_rrf_result_t *out, int max)
{
   if (!signals || n < 0 || !isfinite(k) || k <= 0.0 || !out || max <= 0)
      return -1;

   long long total = 0;
   for (int s = 0; s < n; s++)
      if (signals[s].items && signals[s].count > 0 && isfinite(signals[s].weight) &&
          signals[s].weight > 0.0)
         total += signals[s].count;
   if (total <= 0)
      return 0;

   rrf_acc_t *acc = calloc((size_t)total, sizeof(*acc));
   if (!acc)
      return -1;
   int nacc = 0;

   for (int s = 0; s < n; s++)
   {
      const ouro_rrf_signal_t *sig = &signals[s];
      if (!sig->items || sig->count <= 0 || !isfinite(sig->weight) || sig->weight <= 0.0)
         continue;
      for (int i = 0; i < sig->count; i++)
      {
         const char *id = sig->items[i].id;
         if (!id[0])
            continue;
         double contribution = sig->weight / (k + (double)(i + 1));

         int found = -1;
         for (int j = 0; j < nacc; j++)
            if (strcmp(acc[j].id, id) == 0)
            {
               found = j;
               break;
            }
         if (found < 0)
         {
            found = nacc++;
            snprintf(acc[found].id, sizeof(acc[found].id), "%s", id);
            acc[found].score = 0.0;
            acc[found].structural_weight = sig->items[i].structural_weight;
            acc[found].signal_hits = 0;
            acc[found].trust = 0.0;
         }
         acc[found].score += contribution;
         acc[found].signal_hits++;
         if (sig->items[i].structural_weight > acc[found].structural_weight)
            acc[found].structural_weight = sig->items[i].structural_weight;
      }
   }

   if (trust && n_trust > 0)
      for (int j = 0; j < nacc; j++)
         for (int t = 0; t < n_trust; t++)
            if (strcmp(acc[j].id, trust[t].id) == 0)
            {
               acc[j].trust = trust[t].trust;
               break;
            }

   qsort(acc, (size_t)nacc, sizeof(*acc), rrf_cmp);

   int w = nacc < max ? nacc : max;
   for (int i = 0; i < w; i++)
   {
      snprintf(out[i].id, sizeof(out[i].id), "%s", acc[i].id);
      out[i].score = acc[i].score;
      out[i].structural_weight = acc[i].structural_weight;
      out[i].signal_hits = acc[i].signal_hits;
   }
   free(acc);
   return w;
}

int ouro_rrf_fuse(const ouro_rrf_signal_t *signals, int n, double k, ouro_rrf_result_t *out,
                  int max)
{
   return ouro_rrf_fuse_trust(signals, n, k, NULL, 0, out, max);
}
