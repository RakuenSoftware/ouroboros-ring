/* text.c: portable UTF-8 validation/sanitization and search tokenization helpers. */
#include <ouroboros/codec/text.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *dup_str(const char *s)
{
   size_t n = strlen(s) + 1;
   char *p = malloc(n);
   if (p)
      memcpy(p, s, n);
   return p;
}

static const char *const g_stopwords[] = {
    "the",   "a",      "an",     "and",     "or",    "but",   "in",      "on",   "at",   "to",
    "for",   "of",     "with",   "by",      "from",  "is",    "are",     "was",  "were", "be",
    "been",  "being",  "have",   "has",     "had",   "do",    "does",    "did",  "will", "would",
    "could", "should", "may",    "might",   "can",   "shall", "not",     "no",   "nor",  "so",
    "if",    "then",   "than",   "too",     "very",  "just",  "about",   "up",   "out",  "into",
    "over",  "after",  "before", "between", "under", "again", "further", "once", "here", "there",
    "when",  "where",  "why",    "how",     "all",   "each",  "every",   "both", "few",  "more",
    "most",  "other",  "some",   "such",    "only",  "own",   "same",    "that", "this", "these",
    "those", "it",     "its",    NULL};

static int is_stopword(const char *word)
{
   for (int i = 0; g_stopwords[i]; i++)
   {
      if (strcmp(word, g_stopwords[i]) == 0)
         return 1;
   }
   return 0;
}

void ouro_utf8_trim_partial(char *s)
{
   if (!s || !s[0])
      return;

   size_t len = strlen(s);
   for (size_t back = 1; back <= 4 && back <= len; back++)
   {
      size_t i = len - back;
      unsigned char c = (unsigned char)s[i];
      if ((c & 0xC0) == 0x80)
         continue;

      size_t need = (c & 0x80) == 0x00   ? 1
                    : (c & 0xE0) == 0xC0 ? 2
                    : (c & 0xF0) == 0xE0 ? 3
                    : (c & 0xF8) == 0xF0 ? 4
                                         : 0;
      if (need == 0 || back < need)
         s[i] = '\0';
      return;
   }
}

size_t ouro_utf8_sanitize(char *s)
{
   if (!s)
      return 0;

   size_t replaced = 0;
   for (size_t i = 0; s[i];)
   {
      unsigned char c = (unsigned char)s[i];
      size_t need = 0;
      if (c <= 0x7f)
         need = 1;
      else if (c >= 0xc2 && c <= 0xdf)
         need = 2;
      else if (c >= 0xe0 && c <= 0xef)
         need = 3;
      else if (c >= 0xf0 && c <= 0xf4)
         need = 4;

      int valid = need != 0;
      for (size_t j = 1; valid && j < need; j++)
         valid = s[i + j] && ((unsigned char)s[i + j] & 0xc0) == 0x80;

      if (valid && need == 3)
      {
         unsigned char second = (unsigned char)s[i + 1];
         if ((c == 0xe0 && second < 0xa0) || (c == 0xed && second > 0x9f))
            valid = 0;
      }
      if (valid && need == 4)
      {
         unsigned char second = (unsigned char)s[i + 1];
         if ((c == 0xf0 && second < 0x90) || (c == 0xf4 && second > 0x8f))
            valid = 0;
      }

      if (valid)
      {
         i += need;
         continue;
      }
      s[i++] = '?';
      replaced++;
   }
   return replaced;
}

int ouro_utf8_is_valid(const char *s)
{
   if (!s)
      return 1;

   for (size_t i = 0; s[i];)
   {
      unsigned char c = (unsigned char)s[i];
      size_t need = 0;
      if (c <= 0x7f)
         need = 1;
      else if (c >= 0xc2 && c <= 0xdf)
         need = 2;
      else if (c >= 0xe0 && c <= 0xef)
         need = 3;
      else if (c >= 0xf0 && c <= 0xf4)
         need = 4;

      if (need == 0)
         return 0;
      for (size_t j = 1; j < need; j++)
         if (!s[i + j] || ((unsigned char)s[i + j] & 0xc0) != 0x80)
            return 0;

      if (need == 3)
      {
         unsigned char second = (unsigned char)s[i + 1];
         if ((c == 0xe0 && second < 0xa0) || (c == 0xed && second > 0x9f))
            return 0;
      }
      if (need == 4)
      {
         unsigned char second = (unsigned char)s[i + 1];
         if ((c == 0xf0 && second < 0x90) || (c == 0xf4 && second > 0x8f))
            return 0;
      }

      i += need;
   }
   return 1;
}

size_t ouro_utf8_chunk_len(const char *s, size_t remaining, size_t max_bytes)
{
   if (!s || remaining == 0 || max_bytes == 0)
      return 0;

   size_t take = remaining < max_bytes ? remaining : max_bytes;
   if (take == remaining)
      return take;

   while (take > 0 && ((unsigned char)s[take] & 0xc0) == 0x80)
      take--;
   return take;
}

int ouro_split_camel_case(const char *s, char **out, int max_parts)
{
   if (!s || !out || max_parts <= 0)
      return 0;

   int count = 0;
   const char *start = s;
   size_t len = strlen(s);

   for (size_t i = 1; i <= len && count < max_parts; i++)
   {
      int split = 0;
      if (i == len)
      {
         split = 1;
      }
      else if (isupper((unsigned char)s[i]) && !isupper((unsigned char)s[i - 1]))
      {
         split = 1;
      }
      else if (isupper((unsigned char)s[i]) && isupper((unsigned char)s[i - 1]) && i + 1 < len &&
               islower((unsigned char)s[i + 1]))
      {
         split = 1;
      }
      else if (s[i] == '_')
      {
         size_t plen = (size_t)(&s[i] - start);
         if (plen > 0)
         {
            char *part = malloc(plen + 1);
            if (!part)
               return count;
            memcpy(part, start, plen);
            part[plen] = '\0';
            out[count++] = part;
         }
         start = &s[i + 1];
         continue;
      }

      if (split)
      {
         size_t plen = (size_t)(&s[i] - start);
         if (plen > 0)
         {
            char *part = malloc(plen + 1);
            if (!part)
               return count;
            memcpy(part, start, plen);
            part[plen] = '\0';
            out[count++] = part;
         }
         start = &s[i];
      }
   }

   return count;
}

int ouro_tokenize_for_search(const char *text, char **out, int max_tokens)
{
   if (!text || !out || max_tokens <= 0)
      return 0;

   char buf[4096];
   size_t bi = 0;

   for (size_t i = 0; text[i] && bi < sizeof(buf) - 1; i++)
   {
      if (isalnum((unsigned char)text[i]))
         buf[bi++] = (char)tolower((unsigned char)text[i]);
      else
         buf[bi++] = ' ';
   }
   buf[bi] = '\0';

   int count = 0;
   char *sp = buf;
   while (*sp && count < max_tokens)
   {
      while (*sp == ' ')
         sp++;
      if (!*sp)
         break;

      char *start = sp;
      while (*sp && *sp != ' ')
         sp++;
      size_t tlen = (size_t)(sp - start);

      char tmp[256];
      if (tlen >= sizeof(tmp))
         tlen = sizeof(tmp) - 1;
      memcpy(tmp, start, tlen);
      tmp[tlen] = '\0';

      if (tlen >= 3 && !is_stopword(tmp))
      {
         char *parts[16];
         int has_upper = 0;
         for (size_t ci = 0; ci < tlen; ci++)
         {
            if (isupper((unsigned char)start[ci]))
            {
               has_upper = 1;
               break;
            }
         }

         char *dup = dup_str(tmp);
         if (!dup)
            break;
         out[count++] = dup;

         if (has_upper)
         {
            char orig[256];
            memcpy(orig, start, tlen);
            orig[tlen] = '\0';
            int nparts = ouro_split_camel_case(orig, parts, 16);
            for (int pi = 0; pi < nparts && count < max_tokens; pi++)
            {
               for (char *cp = parts[pi]; *cp; cp++)
                  *cp = (char)tolower((unsigned char)*cp);
               if (strlen(parts[pi]) >= 3 && !is_stopword(parts[pi]))
               {
                  char *pdup = dup_str(parts[pi]);
                  if (pdup)
                     out[count++] = pdup;
               }
               free(parts[pi]);
            }
         }
      }
   }

   return count;
}
