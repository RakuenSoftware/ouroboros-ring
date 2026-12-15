/* rrf.h: portable Reciprocal Rank Fusion over ranked candidate lists. */
#ifndef OUROBOROS_CODEC_RRF_H
#define OUROBOROS_CODEC_RRF_H 1

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_RRF_DEFAULT_K 60.0

   typedef struct
   {
      char id[256];
      int structural_weight;
   } ouro_rrf_item_t;

   typedef struct
   {
      const ouro_rrf_item_t *items;
      int count;
      double weight;
      const char *label;
   } ouro_rrf_signal_t;

   typedef struct
   {
      char id[256];
      double score;
      int structural_weight;
      int signal_hits;
   } ouro_rrf_result_t;

   typedef struct
   {
      char id[256];
      double trust;
   } ouro_rrf_trust_t;

   int ouro_rrf_fuse(const ouro_rrf_signal_t *signals, int n, double k, ouro_rrf_result_t *out,
                     int max);
   int ouro_rrf_fuse_trust(const ouro_rrf_signal_t *signals, int n, double k,
                           const ouro_rrf_trust_t *trust, int n_trust, ouro_rrf_result_t *out,
                           int max);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_RRF_H */
