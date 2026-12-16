/* log.c: thread-safe leveled structured logging with rotating sinks (POSIX). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ouroboros/platform/log.h>

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>

#define OURO_SERVER_LOG_MAX_SIZE    (64 * 1024 * 1024)
#define OURO_SERVER_LOG_MAX_FILES   5
#define OURO_SERVER_LOG_CHECK_EVERY 512

static _Atomic int g_level = OURO_LOG_INFO;
static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static char g_rotating_path[4096];

static const char *const g_level_names[] = {"ERROR", "WARN", "INFO", "DEBUG"};

int ouro_log_parse_level(const char *str, ouro_log_level_t *out)
{
   if (!str || !out)
      return -1;
   if (strcasecmp(str, "error") == 0)
      *out = OURO_LOG_ERROR;
   else if (strcasecmp(str, "warn") == 0)
      *out = OURO_LOG_WARN;
   else if (strcasecmp(str, "info") == 0)
      *out = OURO_LOG_INFO;
   else if (strcasecmp(str, "debug") == 0)
      *out = OURO_LOG_DEBUG;
   else
      return -1;
   return 0;
}

void ouro_log_init(ouro_log_level_t level, const char *env_var)
{
   ouro_log_level_t chosen = level;
   if (env_var && env_var[0])
   {
      const char *env = getenv(env_var);
      if (env)
      {
         ouro_log_level_t parsed;
         if (ouro_log_parse_level(env, &parsed) == 0)
            chosen = parsed;
      }
   }
   atomic_store_explicit(&g_level, (int)chosen, memory_order_relaxed);
}

void ouro_log_set_level(ouro_log_level_t level)
{
   atomic_store_explicit(&g_level, (int)level, memory_order_relaxed);
}

ouro_log_level_t ouro_log_get_level(void)
{
   return (ouro_log_level_t)atomic_load_explicit(&g_level, memory_order_relaxed);
}

void ouro_log_format_utc(char *buf, size_t len)
{
   if (!buf || len == 0)
      return;
   time_t t = time(NULL);
   struct tm tm_buf;
   gmtime_r(&t, &tm_buf);
   strftime(buf, len, "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
}

void ouro_log_rotate_file(const char *path, size_t max_size, int max_files)
{
   if (!path || !path[0] || max_files <= 0)
      return;
   struct stat st;
   if (stat(path, &st) != 0 || (size_t)st.st_size < max_size)
      return;

   char old_path[4096], new_path[4096];
   for (int i = max_files - 1; i >= 0; i--)
   {
      if (i == 0)
         snprintf(old_path, sizeof(old_path), "%s", path);
      else
         snprintf(old_path, sizeof(old_path), "%s.%d", path, i - 1);
      snprintf(new_path, sizeof(new_path), "%s.%d", path, i);
      if (i == max_files - 1)
         remove(new_path);
      rename(old_path, new_path);
   }
}

static void rotating_sink_rotate_locked(const char *path)
{
   struct stat st;
   if (stat(path, &st) != 0 || (size_t)st.st_size < OURO_SERVER_LOG_MAX_SIZE)
      return;

   ouro_log_rotate_file(path, OURO_SERVER_LOG_MAX_SIZE, OURO_SERVER_LOG_MAX_FILES);

   FILE *reopened = freopen(path, "a", stderr);
   if (reopened)
      setvbuf(stderr, NULL, _IOLBF, 0);
}

void ouro_log_set_rotating_sink(const char *path)
{
   pthread_mutex_lock(&g_log_mutex);
   if (path && path[0])
      snprintf(g_rotating_path, sizeof(g_rotating_path), "%s", path);
   else
      g_rotating_path[0] = '\0';
   pthread_mutex_unlock(&g_log_mutex);
}

void ouro_logv(ouro_log_level_t level, const char *module, const char *fmt, va_list ap)
{
   if (level > ouro_log_get_level())
      return;

   char ts[32];
   ouro_log_format_utc(ts, sizeof(ts));

   pthread_mutex_lock(&g_log_mutex);

   if (g_rotating_path[0])
   {
      static unsigned since_check;
      if (++since_check >= OURO_SERVER_LOG_CHECK_EVERY)
      {
         since_check = 0;
         rotating_sink_rotate_locked(g_rotating_path);
      }
   }

   int idx = (level >= OURO_LOG_ERROR && level <= OURO_LOG_DEBUG) ? (int)level : 2;
   fprintf(stderr, "%s %-5s %s: ", ts, g_level_names[idx], module ? module : "ouro");
   vfprintf(stderr, fmt, ap);
   fprintf(stderr, "\n");

   pthread_mutex_unlock(&g_log_mutex);
}

void ouro_log(ouro_log_level_t level, const char *module, const char *fmt, ...)
{
   if (level > ouro_log_get_level())
      return;
   va_list ap;
   va_start(ap, fmt);
   ouro_logv(level, module, fmt, ap);
   va_end(ap);
}

void ouro_log_json_escape(char *dst, size_t dstsz, const char *src)
{
   if (!dst || dstsz == 0)
      return;
   size_t ep = 0;
   if (!src)
      src = "";
   for (size_t i = 0; src[i] && ep + 6 < dstsz; i++)
   {
      unsigned char c = (unsigned char)src[i];
      if (c == '"' || c == '\\')
      {
         dst[ep++] = '\\';
         dst[ep++] = (char)c;
      }
      else if (c == '\n')
      {
         dst[ep++] = '\\';
         dst[ep++] = 'n';
      }
      else if (c == '\r')
      {
         dst[ep++] = '\\';
         dst[ep++] = 'r';
      }
      else if (c == '\t')
      {
         dst[ep++] = '\\';
         dst[ep++] = 't';
      }
      else if (c < 0x20)
      {
         ep += (size_t)snprintf(dst + ep, dstsz - ep, "\\u%04x", c);
      }
      else
      {
         dst[ep++] = (char)c;
      }
   }
   dst[ep] = '\0';
}
