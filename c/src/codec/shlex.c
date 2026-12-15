/* shlex.c: shell tokenization, quoting, and identifier sanitization. */
#include <ouroboros/codec/shlex.h>

#include <ctype.h>
#include <stdint.h>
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

int ouro_shlex_split(const char *command, char **out, int max_tokens)
{
   if (!command || !out || max_tokens <= 0)
      return 0;

   int count = 0;
   const char *p = command;

   while (*p && count < max_tokens)
   {
      while (*p == ' ' || *p == '\t')
         p++;
      if (!*p)
         break;

      if (*p == '2' && p[1] == '>')
      {
         char op[4] = {'2', '>', '\0', '\0'};
         if (p[2] == '>')
         {
            op[2] = '>';
            p += 3;
         }
         else
         {
            p += 2;
         }
         out[count] = dup_str(op);
         if (!out[count])
            break;
         count++;
         continue;
      }

      if (*p == '|' || *p == '>' || *p == '<' || *p == '&' || *p == ';')
      {
         char op[4] = {*p, '\0', '\0', '\0'};
         if (p[1] == p[0])
         {
            op[1] = p[1];
            p += 2;
         }
         else if (*p == '>' && p[1] == '&')
         {
            op[1] = '&';
            p += 2;
         }
         else
         {
            p++;
         }
         out[count] = dup_str(op);
         if (!out[count])
            break;
         count++;
         continue;
      }

      char token[4096];
      size_t ti = 0;
      char quote = 0;

      while (*p && ti < sizeof(token) - 1)
      {
         if (quote)
         {
            if (*p == quote)
            {
               quote = 0;
               p++;
            }
            else if (*p == '\\' && quote == '"' && p[1])
            {
               p++;
               token[ti++] = *p++;
            }
            else
            {
               token[ti++] = *p++;
            }
         }
         else
         {
            if (*p == '\'' || *p == '"')
            {
               quote = *p++;
            }
            else if (*p == '\\' && p[1])
            {
               p++;
               token[ti++] = *p++;
            }
            else if (*p == ' ' || *p == '\t' || *p == '|' || *p == '>' || *p == '<' || *p == '&' ||
                     *p == ';')
            {
               break;
            }
            else
            {
               token[ti++] = *p++;
            }
         }
      }
      token[ti] = '\0';

      if (ti > 0)
      {
         out[count] = dup_str(token);
         if (!out[count])
            break;
         count++;
      }
   }

   return count;
}

int ouro_has_shell_metachar(const char *s)
{
   if (!s)
      return 0;
   for (; *s; s++)
   {
      switch (*s)
      {
      case ';':
      case '|':
      case '&':
      case '$':
      case '`':
      case '(':
      case ')':
      case '{':
      case '}':
      case '<':
      case '>':
      case '\n':
      case '\r':
      case '\'':
      case '"':
      case '\\':
         return 1;
      default:
         break;
      }
   }
   return 0;
}

char *ouro_shell_quote(const char *raw)
{
   if (!raw)
      return dup_str("''");
   size_t len = strlen(raw);
   if (len > (SIZE_MAX - 3) / 4)
      return NULL;
   char *esc = malloc(len * 4 + 3);
   if (!esc)
      return NULL;
   size_t j = 0;
   esc[j++] = '\'';
   for (size_t i = 0; i < len; i++)
   {
      if (raw[i] == '\'')
      {
         esc[j++] = '\'';
         esc[j++] = '\\';
         esc[j++] = '\'';
         esc[j++] = '\'';
      }
      else
      {
         esc[j++] = raw[i];
      }
   }
   esc[j++] = '\'';
   esc[j] = '\0';
   return esc;
}

void ouro_sanitize_shell_token(char *s)
{
   if (!s)
      return;
   for (; *s; s++)
   {
      if (isalnum((unsigned char)*s) || *s == '-' || *s == '_' || *s == '.')
         continue;
      *s = '_';
   }
}

int ouro_is_safe_id(const char *s)
{
   if (!s || !s[0] || strlen(s) > 128)
      return 0;
   for (const char *p = s; *p; p++)
   {
      if (isalnum((unsigned char)*p) || *p == '-' || *p == '_')
         continue;
      return 0;
   }
   return 1;
}
