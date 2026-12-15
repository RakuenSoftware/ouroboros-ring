/* proc_mgr.h: managed POSIX background process supervisor with output ring buffers. */
#ifndef OUROBOROS_PLATFORM_PROC_MGR_H
#define OUROBOROS_PLATFORM_PROC_MGR_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_PROC_MAX_CONCURRENT    5
#define OURO_PROC_OUTPUT_RING_LINES 500
#define OURO_PROC_MAX_LINE_LEN      1024

   /* Fork and exec |command| via /bin/sh -c with optional |cwd|.
    * Returns positive process ID on success, -1 on error (reason in |errbuf|). */
   int ouro_proc_start(const char *command, const char *cwd, char *errbuf, size_t errbuf_size);

   /* Retrieve the last |tail_lines| lines of combined stdout/stderr for |id|.
    * Returns 0 on success, -1 if not found. */
   int ouro_proc_get_output(int id, int tail_lines, char *out, size_t out_size);

   /* Send SIGTERM to |id| and reap it. Returns 0 on success, -1 if not found/exited. */
   int ouro_proc_kill(int id);

   /* Write a JSON array of all tracked processes into |out|. Returns 0 or -1. */
   int ouro_proc_list(char *out, size_t out_size);

   /* Terminate all running managed processes and stop the reader thread. */
   void ouro_proc_cleanup_all(void);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_PROC_MGR_H */
