/* dstr.h: lightweight portable dynamic string buffer. */
#ifndef OUROBOROS_CODEC_DSTR_H
#define OUROBOROS_CODEC_DSTR_H 1

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C"
{
#endif

#if defined(__GNUC__) || defined(__clang__)
#define OURO_DSTR_PRINTF_ATTR(fmt_idx, arg_idx) __attribute__((format(printf, fmt_idx, arg_idx)))
#else
#define OURO_DSTR_PRINTF_ATTR(fmt_idx, arg_idx)
#endif

   typedef struct
   {
      char *data;
      size_t len;
      size_t cap;
   } ouro_dstr_t;

   void ouro_dstr_init(ouro_dstr_t *s);
   void ouro_dstr_free(ouro_dstr_t *s);
   void ouro_dstr_append(ouro_dstr_t *s, const char *data, size_t len);
   void ouro_dstr_append_str(ouro_dstr_t *s, const char *str);
   void ouro_dstr_append_char(ouro_dstr_t *s, char c);
   OURO_DSTR_PRINTF_ATTR(2, 3) void ouro_dstr_appendf(ouro_dstr_t *s, const char *fmt, ...);
   void ouro_dstr_vappendf(ouro_dstr_t *s, const char *fmt, va_list ap);
   void ouro_dstr_reset(ouro_dstr_t *s);
   void ouro_dstr_reserve(ouro_dstr_t *s, size_t additional);
   char *ouro_dstr_steal(ouro_dstr_t *s);
   int ouro_dstr_read_stream(ouro_dstr_t *s, FILE *fp);
   int ouro_dstr_read_file(ouro_dstr_t *s, const char *path);
   int ouro_dstr_equals_cstr(const ouro_dstr_t *s, const char *cstr);

   static inline const char *ouro_dstr_cstr(const ouro_dstr_t *s)
   {
      return s->data ? s->data : "";
   }

   static inline size_t ouro_dstr_len(const ouro_dstr_t *s)
   {
      return s->len;
   }

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_DSTR_H */
