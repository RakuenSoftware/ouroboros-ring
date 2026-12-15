/* opt.h: portable CLI option parsing, bounded stream reading, and buffer formatting. */
#ifndef OUROBOROS_CODEC_OPT_H
#define OUROBOROS_CODEC_OPT_H 1

#include <stddef.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_OPT_MAX_POSITIONAL 16
#define OURO_OPT_MAX_FLAGS      32

   typedef struct
   {
      const char *name;
      const char *value;
      int is_bool;
   } ouro_opt_flag_t;

   typedef struct
   {
      ouro_opt_flag_t flags[OURO_OPT_MAX_FLAGS];
      int flag_count;
      const char *positional[OURO_OPT_MAX_POSITIONAL];
      int pos_count;
   } ouro_opt_parsed_t;

   void ouro_opt_parse(int argc, char **argv, const char **bool_flags, ouro_opt_parsed_t *out);
   const char *ouro_opt_get(const ouro_opt_parsed_t *opts, const char *name);
   int ouro_opt_has(const ouro_opt_parsed_t *opts, const char *name);
   const char *ouro_opt_pos(const ouro_opt_parsed_t *opts, int index);
   int ouro_opt_get_int(const ouro_opt_parsed_t *opts, const char *name, int default_val);
   int ouro_opt_get_flag(const ouro_opt_parsed_t *opts, const char *name);

   /* Read up to |maximum| bytes from |stream| into a NUL-terminated heap buffer.
    * Returns NULL if stream exceeds |maximum| bytes, on I/O error, or OOM. */
   char *ouro_read_stream_limited(FILE *stream, size_t maximum, size_t *length);

   /* Append formatted text into |buf| at |pos| (capacity |cap|). Returns new clamped pos. */
   int ouro_str_appendf(char *buf, int pos, int cap, const char *fmt, ...)
#if defined(__GNUC__) || defined(__clang__)
       __attribute__((format(printf, 4, 5)))
#endif
       ;

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_OPT_H */
