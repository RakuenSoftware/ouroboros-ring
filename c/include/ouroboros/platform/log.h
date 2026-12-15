/* log.h: thread-safe leveled structured logging with rotating sinks (POSIX). */
#ifndef OUROBOROS_PLATFORM_LOG_H
#define OUROBOROS_PLATFORM_LOG_H 1

#include <stdarg.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

   typedef enum
   {
      OURO_LOG_ERROR = 0,
      OURO_LOG_WARN = 1,
      OURO_LOG_INFO = 2,
      OURO_LOG_DEBUG = 3
   } ouro_log_level_t;

   /* Initialize global log level, optionally overridden by |env_var| (may be NULL). */
   void ouro_log_init(ouro_log_level_t level, const char *env_var);

   /* Configure a rotating file path for stderr (when stderr is redirected to |path|).
    * Pass NULL or "" to disable rotation. */
   void ouro_log_set_rotating_sink(const char *path);

   void ouro_log_set_level(ouro_log_level_t level);
   ouro_log_level_t ouro_log_get_level(void);

   /* Parse "error" | "warn" | "info" | "debug" (case-insensitive). Returns 0 or -1. */
   int ouro_log_parse_level(const char *str, ouro_log_level_t *out);

   void ouro_logv(ouro_log_level_t level, const char *module, const char *fmt, va_list ap)
#if defined(__GNUC__) || defined(__clang__)
       __attribute__((format(printf, 3, 0)))
#endif
       ;
   void ouro_log(ouro_log_level_t level, const char *module, const char *fmt, ...)
#if defined(__GNUC__) || defined(__clang__)
       __attribute__((format(printf, 3, 4)))
#endif
       ;

   /* RFC 8259 §7 bounded JSON string escape (handles quotes, backslash, control bytes). */
   void ouro_log_json_escape(char *dst, size_t dstsz, const char *src);

   /* Format current UTC timestamp as YYYY-MM-DDTHH:MM:SSZ. */
   void ouro_log_format_utc(char *buf, size_t len);

   /* Rotate |path| through .0 .. .(max_files-1) if its size >= max_size. */
   void ouro_log_rotate_file(const char *path, size_t max_size, int max_files);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_LOG_H */
