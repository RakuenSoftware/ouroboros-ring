/* forensics.h: durable POSIX daemon shutdown / signal forensics store. */
#ifndef OUROBOROS_PLATFORM_FORENSICS_H
#define OUROBOROS_PLATFORM_FORENSICS_H 1

#include <stddef.h>
#include <sys/types.h>
#include <time.h>

#ifdef __cplusplus
extern "C"
{
#endif

   typedef struct
   {
      char signal_name[16];
      int signal_number;
      pid_t sender_pid;
      char sender_comm[64];
      char daemon[24];
      pid_t daemon_pid;
      long uptime_s;
      int inflight_turns;
      int inflight_jobs;
      int inflight_workers;
      long rss_kb;
      time_t at;
      int unclean_exit;
      char process_tree[512];
   } ouro_shutdown_ctx_t;

   /* Configure directory resolution: optional env var override and default subdir
    * under $HOME (e.g. ".cache/myapp/forensics"). */
   void ouro_forensics_configure(const char *env_var, const char *home_rel_subdir);
   const char *ouro_forensics_dir(void);

   const char *ouro_forensics_signal_name(int sig);
   void ouro_forensics_snapshot(ouro_shutdown_ctx_t *out, const char *daemon, int sig,
                                const void *siginfo, time_t started_at, int inflight_turns,
                                int inflight_jobs, int inflight_workers);
   int ouro_forensics_write_record(const ouro_shutdown_ctx_t *ctx);
   int ouro_forensics_spawn_async_diagnostic(const ouro_shutdown_ctx_t *ctx);
   int ouro_forensics_record_signal(const char *daemon, int sig, const void *siginfo,
                                    time_t started_at, int inflight_turns, int inflight_jobs,
                                    int inflight_workers);
   int ouro_forensics_mark_started(const char *daemon, time_t started_at);
   int ouro_forensics_mark_stopped(const char *daemon, pid_t pid);
   int ouro_forensics_record_unclean_exits(void);
   int ouro_forensics_list_recent(ouro_shutdown_ctx_t *rows, size_t cap);
   int ouro_forensics_rotate(int keep);
   void ouro_forensics_format_summary(const ouro_shutdown_ctx_t *ctx, char *buf, size_t buflen);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_FORENSICS_H */
