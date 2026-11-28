/* diff.c: portable line-level LCS diff and unified-diff formatter. */
#include <ouroboros/codec/diff.h>
#include <ouroboros/codec/dstr.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *ouro_strdup(const char *s)
{
   size_t len = strlen(s);
   char *copy = malloc(len + 1);
   if (copy)
      memcpy(copy, s, len + 1);
   return copy;
}

static int split_lines(const char *text, const char ***lines_out, int **lens_out)
{
   if (!text || !*text)
   {
      *lines_out = NULL;
      *lens_out = NULL;
      return 0;
   }

   int count = 0;
   const char *p = text;
   while (*p)
   {
      const char *end = strchr(p, '\n');
      if (end)
      {
         count++;
         p = end + 1;
      }
      else
      {
         count++;
         break;
      }
   }

   const char **lines = malloc((size_t)count * sizeof(char *));
   int *lens = malloc((size_t)count * sizeof(int));
   if (!lines || !lens)
   {
      free(lines);
      free(lens);
      *lines_out = NULL;
      *lens_out = NULL;
      return 0;
   }

   p = text;
   for (int i = 0; i < count; i++)
   {
      lines[i] = p;
      const char *end = strchr(p, '\n');
      if (end)
      {
         lens[i] = (int)(end - p);
         p = end + 1;
      }
      else
      {
         lens[i] = (int)strlen(p);
         p += lens[i];
      }
   }

   *lines_out = lines;
   *lens_out = lens;
   return count;
}

static int lines_equal(const char *a, int alen, const char *b, int blen)
{
   return alen == blen && memcmp(a, b, (size_t)alen) == 0;
}

static int compute_lcs_flags(const char **old_lines, const int *old_lens, int old_count,
                             const char **new_lines, const int *new_lens, int new_count,
                             int *old_in_lcs, int *new_in_lcs)
{
   size_t table_size = (size_t)(old_count + 1) * (size_t)(new_count + 1);
   int *lcs = calloc(table_size, sizeof(int));
   if (!lcs)
      return -1;

   int ncols = new_count + 1;

   for (int i = 1; i <= old_count; i++)
   {
      for (int j = 1; j <= new_count; j++)
      {
         if (lines_equal(old_lines[i - 1], old_lens[i - 1], new_lines[j - 1], new_lens[j - 1]))
            lcs[i * ncols + j] = lcs[(i - 1) * ncols + (j - 1)] + 1;
         else if (lcs[(i - 1) * ncols + j] >= lcs[i * ncols + (j - 1)])
            lcs[i * ncols + j] = lcs[(i - 1) * ncols + j];
         else
            lcs[i * ncols + j] = lcs[i * ncols + (j - 1)];
      }
   }

   memset(old_in_lcs, 0, (size_t)old_count * sizeof(int));
   memset(new_in_lcs, 0, (size_t)new_count * sizeof(int));

   int i = old_count, j = new_count;
   while (i > 0 && j > 0)
   {
      if (lines_equal(old_lines[i - 1], old_lens[i - 1], new_lines[j - 1], new_lens[j - 1]))
      {
         old_in_lcs[i - 1] = 1;
         new_in_lcs[j - 1] = 1;
         i--;
         j--;
      }
      else if (lcs[(i - 1) * ncols + j] >= lcs[i * ncols + (j - 1)])
         i--;
      else
         j--;
   }

   free(lcs);
   return 0;
}

static void generate_hunks(const char **old_lines, const int *old_lens, int old_count,
                           const char **new_lines, const int *new_lens, int new_count,
                           const int *old_in_lcs, const int *new_in_lcs, ouro_diff_result_t *result)
{
   (void)old_lines;
   (void)old_lens;
   (void)new_lines;
   (void)new_lens;

   int max_edits = old_count + new_count;
   int *edit_type = malloc((size_t)max_edits * sizeof(int));
   int *edit_old_line = malloc((size_t)max_edits * sizeof(int));
   int *edit_new_line = malloc((size_t)max_edits * sizeof(int));
   if (!edit_type || !edit_old_line || !edit_new_line)
   {
      free(edit_type);
      free(edit_old_line);
      free(edit_new_line);
      return;
   }

   int edit_count = 0;
   int oi = 0, ni = 0;

   while (oi < old_count || ni < new_count)
   {
      if (oi < old_count && old_in_lcs[oi] && ni < new_count && new_in_lcs[ni])
      {
         edit_type[edit_count] = 0;
         edit_old_line[edit_count] = oi;
         edit_new_line[edit_count] = ni;
         edit_count++;
         oi++;
         ni++;
      }
      else
      {
         while (oi < old_count && !old_in_lcs[oi])
         {
            edit_type[edit_count] = 1;
            edit_old_line[edit_count] = oi;
            edit_new_line[edit_count] = -1;
            edit_count++;
            oi++;
         }
         while (ni < new_count && !new_in_lcs[ni])
         {
            edit_type[edit_count] = 2;
            edit_old_line[edit_count] = -1;
            edit_new_line[edit_count] = ni;
            edit_count++;
            ni++;
         }
      }
   }

   int ctx = OURO_DIFF_CONTEXT_LINES;
   result->hunk_count = 0;

   int e = 0;
   while (e < edit_count && result->hunk_count < OURO_DIFF_MAX_HUNKS)
   {
      if (edit_type[e] == 0)
      {
         e++;
         continue;
      }

      int hunk_start = e;
      for (int back = 1; back <= ctx && hunk_start > 0; back++)
      {
         if (edit_type[hunk_start - 1] == 0)
            hunk_start--;
      }

      int hunk_end = e;
      while (hunk_end < edit_count)
      {
         while (hunk_end < edit_count && edit_type[hunk_end] != 0)
            hunk_end++;

         int ctx_run = 0;
         int peek = hunk_end;
         while (peek < edit_count && edit_type[peek] == 0)
         {
            ctx_run++;
            peek++;
         }

         if (peek < edit_count && ctx_run <= 2 * ctx)
         {
            hunk_end = peek;
            continue;
         }

         int trail = ctx_run < ctx ? ctx_run : ctx;
         hunk_end += trail;
         break;
      }

      ouro_diff_hunk_t *h = &result->hunks[result->hunk_count];
      h->additions = 0;
      h->deletions = 0;
      h->old_start = 0;
      h->old_count = 0;
      h->new_start = 0;
      h->new_count = 0;

      for (int k = hunk_start; k < hunk_end; k++)
      {
         if (edit_type[k] == 0)
         {
            if (h->old_count == 0 && h->new_count == 0 && h->additions == 0 && h->deletions == 0)
            {
               h->old_start = edit_old_line[k] + 1;
               h->new_start = edit_new_line[k] + 1;
            }
            h->old_count++;
            h->new_count++;
         }
         else if (edit_type[k] == 1)
         {
            if (h->old_count == 0 && h->new_count == 0 && h->additions == 0 && h->deletions == 0)
               h->old_start = edit_old_line[k] + 1;
            h->old_count++;
            h->deletions++;
         }
         else
         {
            if (h->old_count == 0 && h->new_count == 0 && h->additions == 0 && h->deletions == 0)
               h->new_start = edit_new_line[k] + 1;
            h->new_count++;
            h->additions++;
         }
      }

      if (h->old_start == 0 && h->old_count > 0)
         h->old_start = 1;
      if (h->new_start == 0 && h->new_count > 0)
         h->new_start = 1;

      result->additions += h->additions;
      result->deletions += h->deletions;
      result->hunk_count++;

      e = hunk_end;
   }

   if (result->hunk_count >= OURO_DIFF_MAX_HUNKS)
   {
      while (e < edit_count)
      {
         if (edit_type[e] == 1)
            result->deletions++;
         else if (edit_type[e] == 2)
            result->additions++;
         e++;
      }
      result->truncated = 1;
   }

   free(edit_type);
   free(edit_old_line);
   free(edit_new_line);
}

int ouro_diff_compute(const char *old_text, const char *new_text, ouro_diff_result_t *result)
{
   memset(result, 0, sizeof(*result));

   if (!old_text)
      old_text = "";
   if (!new_text)
      new_text = "";

   if (strcmp(old_text, new_text) == 0)
      return 0;

   const char **old_lines = NULL, **new_lines = NULL;
   int *old_lens = NULL, *new_lens = NULL;
   int old_count = split_lines(old_text, &old_lines, &old_lens);
   int new_count = split_lines(new_text, &new_lines, &new_lens);

   if (old_count > OURO_DIFF_MAX_LINES || new_count > OURO_DIFF_MAX_LINES)
   {
      result->additions = new_count;
      result->deletions = old_count;
      result->truncated = 1;
      free(old_lines);
      free(old_lens);
      free(new_lines);
      free(new_lens);
      return 0;
   }

   if (old_count == 0)
   {
      result->additions = new_count;
      if (new_count > 0)
      {
         result->hunk_count = 1;
         result->hunks[0].old_start = 0;
         result->hunks[0].old_count = 0;
         result->hunks[0].new_start = 1;
         result->hunks[0].new_count = new_count;
         result->hunks[0].additions = new_count;
         result->hunks[0].deletions = 0;
      }
      free(old_lines);
      free(old_lens);
      free(new_lines);
      free(new_lens);
      return 0;
   }

   if (new_count == 0)
   {
      result->deletions = old_count;
      result->hunk_count = 1;
      result->hunks[0].old_start = 1;
      result->hunks[0].old_count = old_count;
      result->hunks[0].new_start = 0;
      result->hunks[0].new_count = 0;
      result->hunks[0].additions = 0;
      result->hunks[0].deletions = old_count;
      free(old_lines);
      free(old_lens);
      free(new_lines);
      free(new_lens);
      return 0;
   }

   int *old_in_lcs = calloc((size_t)old_count, sizeof(int));
   int *new_in_lcs = calloc((size_t)new_count, sizeof(int));
   if (!old_in_lcs || !new_in_lcs)
   {
      free(old_lines);
      free(old_lens);
      free(new_lines);
      free(new_lens);
      free(old_in_lcs);
      free(new_in_lcs);
      return -1;
   }

   int rc = compute_lcs_flags(old_lines, old_lens, old_count, new_lines, new_lens, new_count,
                              old_in_lcs, new_in_lcs);
   if (rc != 0)
   {
      free(old_lines);
      free(old_lens);
      free(new_lines);
      free(new_lens);
      free(old_in_lcs);
      free(new_in_lcs);
      return -1;
   }

   generate_hunks(old_lines, old_lens, old_count, new_lines, new_lens, new_count, old_in_lcs,
                  new_in_lcs, result);

   free(old_lines);
   free(old_lens);
   free(new_lines);
   free(new_lens);
   free(old_in_lcs);
   free(new_in_lcs);
   return 0;
}

char *ouro_diff_format_unified(const char *old_text, const char *new_text,
                               const ouro_diff_result_t *result)
{
   if (!result || result->hunk_count == 0)
      return ouro_strdup("");

   if (!old_text)
      old_text = "";
   if (!new_text)
      new_text = "";

   const char **old_lines = NULL, **new_lines = NULL;
   int *old_lens = NULL, *new_lens = NULL;
   int old_count = split_lines(old_text, &old_lines, &old_lens);
   int new_count = split_lines(new_text, &new_lines, &new_lens);

   ouro_dstr_t out;
   ouro_dstr_init(&out);

   if (old_count == 0 && new_count > 0)
   {
      ouro_dstr_appendf(&out, "@@ -0,0 +1,%d @@\n", new_count);
      for (int i = 0; i < new_count; i++)
      {
         ouro_dstr_append_char(&out, '+');
         ouro_dstr_append(&out, new_lines[i], (size_t)new_lens[i]);
         ouro_dstr_append_char(&out, '\n');
      }
      free(old_lines);
      free(old_lens);
      free(new_lines);
      free(new_lens);
      return ouro_dstr_steal(&out);
   }

   if (new_count == 0 && old_count > 0)
   {
      ouro_dstr_appendf(&out, "@@ -1,%d +0,0 @@\n", old_count);
      for (int i = 0; i < old_count; i++)
      {
         ouro_dstr_append_char(&out, '-');
         ouro_dstr_append(&out, old_lines[i], (size_t)old_lens[i]);
         ouro_dstr_append_char(&out, '\n');
      }
      free(old_lines);
      free(old_lens);
      free(new_lines);
      free(new_lens);
      return ouro_dstr_steal(&out);
   }

   int *old_in_lcs = NULL, *new_in_lcs = NULL;
   if (old_count <= OURO_DIFF_MAX_LINES && new_count <= OURO_DIFF_MAX_LINES)
   {
      old_in_lcs = calloc((size_t)old_count, sizeof(int));
      new_in_lcs = calloc((size_t)new_count, sizeof(int));
      if (old_in_lcs && new_in_lcs)
         compute_lcs_flags(old_lines, old_lens, old_count, new_lines, new_lens, new_count,
                           old_in_lcs, new_in_lcs);
   }

   for (int h = 0; h < result->hunk_count; h++)
   {
      const ouro_diff_hunk_t *hk = &result->hunks[h];
      ouro_dstr_appendf(&out, "@@ -%d,%d +%d,%d @@\n", hk->old_start, hk->old_count, hk->new_start,
                        hk->new_count);

      if (!old_in_lcs || !new_in_lcs)
      {
         ouro_dstr_append_str(&out, " (diff too large for line-level output)\n");
         continue;
      }

      int oi = hk->old_start > 0 ? hk->old_start - 1 : 0;
      int ni = hk->new_start > 0 ? hk->new_start - 1 : 0;
      int oi_end = oi + hk->old_count;
      int ni_end = ni + hk->new_count;
      if (oi_end > old_count)
         oi_end = old_count;
      if (ni_end > new_count)
         ni_end = new_count;

      while (oi < oi_end || ni < ni_end)
      {
         if (oi < oi_end && old_in_lcs[oi] && ni < ni_end && new_in_lcs[ni])
         {
            ouro_dstr_append_char(&out, ' ');
            ouro_dstr_append(&out, old_lines[oi], (size_t)old_lens[oi]);
            ouro_dstr_append_char(&out, '\n');
            oi++;
            ni++;
         }
         else
         {
            while (oi < oi_end && !old_in_lcs[oi])
            {
               ouro_dstr_append_char(&out, '-');
               ouro_dstr_append(&out, old_lines[oi], (size_t)old_lens[oi]);
               ouro_dstr_append_char(&out, '\n');
               oi++;
            }
            while (ni < ni_end && !new_in_lcs[ni])
            {
               ouro_dstr_append_char(&out, '+');
               ouro_dstr_append(&out, new_lines[ni], (size_t)new_lens[ni]);
               ouro_dstr_append_char(&out, '\n');
               ni++;
            }
         }
      }
   }

   if (result->truncated)
      ouro_dstr_append_str(&out, "(diff truncated)\n");

   free(old_lines);
   free(old_lens);
   free(new_lines);
   free(new_lens);
   free(old_in_lcs);
   free(new_in_lcs);
   return ouro_dstr_steal(&out);
}

char *ouro_diff_format_summary(const ouro_diff_result_t *result)
{
   if (!result || (result->additions == 0 && result->deletions == 0))
      return ouro_strdup("no changes");

   char buf[128];
   if (result->truncated)
      snprintf(buf, sizeof(buf), "+%d -%d, %d hunk(s) (truncated)", result->additions,
               result->deletions, result->hunk_count);
   else
      snprintf(buf, sizeof(buf), "+%d -%d, %d hunk(s)", result->additions, result->deletions,
               result->hunk_count);
   return ouro_strdup(buf);
}
