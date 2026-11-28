/* diff.h: portable structured line-level LCS diff and unified-diff formatter. */
#ifndef OUROBOROS_CODEC_DIFF_H
#define OUROBOROS_CODEC_DIFF_H 1

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_DIFF_MAX_HUNKS     64
#define OURO_DIFF_MAX_LINES     1000
#define OURO_DIFF_CONTEXT_LINES 3

   typedef struct
   {
      int old_start; /* 1-based line number in old text */
      int old_count;
      int new_start; /* 1-based line number in new text */
      int new_count;
      int additions;
      int deletions;
   } ouro_diff_hunk_t;

   typedef struct
   {
      ouro_diff_hunk_t hunks[OURO_DIFF_MAX_HUNKS];
      int hunk_count;
      int additions;
      int deletions;
      int truncated;
   } ouro_diff_result_t;

   int ouro_diff_compute(const char *old_text, const char *new_text, ouro_diff_result_t *result);
   char *ouro_diff_format_unified(const char *old_text, const char *new_text,
                                  const ouro_diff_result_t *result);
   char *ouro_diff_format_summary(const ouro_diff_result_t *result);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_DIFF_H */
