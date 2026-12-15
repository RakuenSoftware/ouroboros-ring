/* opt.c: portable CLI option parsing, bounded stream reading, and buffer formatting. */
#include <ouroboros/codec/opt.h>

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

static int is_bool_flag(const char *name, const char **bool_flags)
{
   if (!bool_flags)
      return 0;
   for (int i = 0; bool_flags[i]; i++)
   {
      if (strcmp(name, bool_flags[i]) == 0)
         return 1;
   }
   return 0;
}

void ouro_opt_parse(int argc, char **argv, const char **bool_flags, ouro_opt_parsed_t *out)
{
   if (!out)
      return;
   memset(out, 0, sizeof(*out));

   for (int i = 0; i < argc; i++)
   {
      if (strncmp(argv[i], "--", 2) == 0 && argv[i][2] != '\0')
      {
         const char *flag = argv[i] + 2;
         const char *eq = strchr(flag, '=');

         if (out->flag_count >= OURO_OPT_MAX_FLAGS)
            continue;

         ouro_opt_flag_t *f = &out->flags[out->flag_count];
         if (eq)
         {
            f->name = flag;
            f->value = eq + 1;
            f->is_bool = 0;
         }
         else if (is_bool_flag(flag, bool_flags))
         {
            f->name = flag;
            f->value = "";
            f->is_bool = 1;
         }
         else if (i + 1 < argc && argv[i + 1][0] != '-')
         {
            f->name = flag;
            f->value = argv[++i];
            f->is_bool = 0;
         }
         else
         {
            f->name = flag;
            f->value = "";
            f->is_bool = 1;
         }
         out->flag_count++;
      }
      else
      {
         if (out->pos_count < OURO_OPT_MAX_POSITIONAL)
            out->positional[out->pos_count++] = argv[i];
      }
   }
}

const char *ouro_opt_get(const ouro_opt_parsed_t *opts, const char *name)
{
   if (!opts || !name)
      return NULL;
   size_t nlen = strlen(name);
   for (int i = 0; i < opts->flag_count; i++)
   {
      const char *fn = opts->flags[i].name;
      if (strncmp(fn, name, nlen) == 0 && (fn[nlen] == '\0' || fn[nlen] == '='))
         return opts->flags[i].value;
   }
   return NULL;
}

int ouro_opt_has(const ouro_opt_parsed_t *opts, const char *name)
{
   return ouro_opt_get(opts, name) != NULL;
}

const char *ouro_opt_pos(const ouro_opt_parsed_t *opts, int index)
{
   if (!opts || index < 0 || index >= opts->pos_count)
      return NULL;
   return opts->positional[index];
}

int ouro_opt_get_int(const ouro_opt_parsed_t *opts, const char *name, int default_val)
{
   const char *v = ouro_opt_get(opts, name);
   return v ? atoi(v) : default_val;
}

int ouro_opt_get_flag(const ouro_opt_parsed_t *opts, const char *name)
{
   return ouro_opt_has(opts, name);
}

char *ouro_read_stream_limited(FILE *stream, size_t maximum, size_t *length)
{
   if (length)
      *length = 0;
   if (!stream || !maximum || maximum == (size_t)-1)
      return NULL;
   size_t capacity = maximum < 16384 ? maximum + 1 : 16384;
   size_t used = 0;
   char *buffer = malloc(capacity);
   if (!buffer)
      return NULL;
   for (;;)
   {
      if (used == maximum)
      {
         if (fgetc(stream) != EOF || ferror(stream))
            goto fail;
         break;
      }
      if (used == capacity - 1)
      {
         size_t next = capacity > (maximum + 1) / 2 ? maximum + 1 : capacity * 2;
         char *grown = realloc(buffer, next);
         if (!grown)
            goto fail;
         buffer = grown;
         capacity = next;
      }
      size_t n = fread(buffer + used, 1, capacity - used - 1, stream);
      used += n;
      if (ferror(stream))
         goto fail;
      if (feof(stream))
         break;
   }
   buffer[used] = '\0';
   if (length)
      *length = used;
   return buffer;
fail:
   free(buffer);
   return NULL;
}

int ouro_str_appendf(char *buf, int pos, int cap, const char *fmt, ...)
{
   if (!buf || pos < 0)
      return pos < 0 ? 0 : pos;
   if (pos >= cap)
      return cap;
   va_list ap;
   va_start(ap, fmt);
   int n = vsnprintf(buf + pos, (size_t)(cap - pos), fmt, ap);
   va_end(ap);
   if (n < 0)
      return pos;
   pos += n;
   return pos > cap ? cap : pos;
}
