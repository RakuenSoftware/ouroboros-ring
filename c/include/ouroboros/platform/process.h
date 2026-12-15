/* process.h: POSIX process spawning, bounded capture, and signal helpers. */
#ifndef OUROBOROS_PLATFORM_PROCESS_H
#define OUROBOROS_PLATFORM_PROCESS_H 1

#include <stddef.h>
#ifdef _WIN32
typedef int ouro_pid_t;
#else
#include <sys/types.h>
typedef pid_t ouro_pid_t;
#endif

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_EXEC_TIMEOUT (-2)

   typedef int (*ouro_process_cancel_fn_t)(void *ctx);
   typedef void (*ouro_signal_handler_t)(int signum);

   /* Double-fork daemon spawn (detached, stdio -> /dev/null on POSIX; DETACHED_PROCESS on Windows).
    * Returns child PID (>0) on success, -1 on error. */
   ouro_pid_t ouro_spawn_daemon(const char *const argv[]);

#ifndef _WIN32
   /* Double-fork detached shell command (/bin/sh -c cmd) with setsid() and
    * stdio redirected to /dev/null. Reaps intermediate child immediately so no
    * zombie is left behind. Returns 0 on fork success, -1 on error. */
   int ouro_spawn_detached_shell(const char *cmd);
#endif

   /* Run |cmd| via /bin/sh -c and capture combined stdout/stderr.
    * |out| is heap-allocated and NUL-terminated (caller frees).
    * |timeout_ms| <= 0 means no timeout.
    * Returns exit code, or -1 on error/timeout/cancellation. */
   int ouro_exec_capture(const char *cmd, char **out, size_t *out_len, int timeout_ms);
   int ouro_exec_capture_cancellable(const char *cmd, char **out, size_t *out_len, int timeout_ms,
                                     ouro_process_cancel_fn_t cancel_fn, void *cancel_ctx);

   /* Run |cmd| via /bin/sh -c, feed |input| to stdin, capture combined stdout/stderr.
    * |timeout_ms| <= 0 defaults to 120000 ms.
    * Returns exit code, or -1 on error/timeout. */
   int ouro_exec_pipe(const char *cmd, const char *input, size_t input_len, char **out,
                      size_t *out_len, int timeout_ms);

#ifndef _WIN32
   /* Run |argv| directly (no shell) with optional |cwd|, replacement |envp|,
    * optional inherited fd dup2'd to |target_fd|, bounded |max_out|, and
    * optional wall-clock |timeout_ms|.
    * Returns exit code, OURO_EXEC_TIMEOUT on timeout, or -1 on error. */
   int ouro_exec_capture_argv(const char *const argv[], const char *cwd, char *const envp[],
                              char **out_buf, size_t max_out, int timeout_ms, int inherit_fd,
                              int target_fd);
#endif

   /* Full path of the current executable (/proc/self/exe on Linux,
    * _NSGetExecutablePath on macOS). Returns 0 or -1. */
   int ouro_get_exe_path(char *buf, size_t size);

   int ouro_setenv(const char *name, const char *value);
   unsigned int ouro_getuid(void);
   void ouro_signal_term(ouro_signal_handler_t handler);
   void ouro_signal_int(ouro_signal_handler_t handler);
   int ouro_signal_send_term(int pid);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_PROCESS_H */
