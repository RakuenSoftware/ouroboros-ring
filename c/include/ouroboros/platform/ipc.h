/* ipc.h: portable POSIX Unix-domain-socket IPC endpoints with peer credentials. */
#ifndef OUROBOROS_PLATFORM_IPC_H
#define OUROBOROS_PLATFORM_IPC_H 1

#ifndef _WIN32
#include <sys/types.h>
#endif

#ifdef __cplusplus
extern "C"
{
#endif

#ifdef _WIN32
   typedef struct
   {
      unsigned long uid;
      unsigned long gid;
      unsigned long pid;
   } ouro_peer_cred_t;
#else
#ifndef _WIN32
#include <sys/types.h>
#endif
   typedef struct
   {
      uid_t uid;
      gid_t gid;
      pid_t pid; /* 0 where the OS does not report it (macOS) */
   } ouro_peer_cred_t;
#endif

   /* Create a non-blocking listening socket at path (parent directory created,
    * socket mode 0600). Returns the fd, or -1. */
   int ouro_ipc_listen(const char *path, int backlog);

   /* Accept a close-on-exec, non-blocking connection. Returns the fd, or -1. */
   int ouro_ipc_accept(int listen_fd);

   /* Connect with a timeout in milliseconds. Returns a blocking fd, or -1. */
   int ouro_ipc_connect(const char *path, int timeout_ms);

   /* Non-blocking connect probe: 0 if a server answers, -1 otherwise. */
   int ouro_ipc_probe(const char *path);

   void ouro_ipc_close(int fd);

   /* Peer credentials of a connected socket. Returns 0, or -1 if unsupported. */
   int ouro_ipc_peer_cred(int fd, ouro_peer_cred_t *out);

   /* Remove path if it is a socket (never a symlink) that nothing answers on. */
   void ouro_ipc_cleanup_stale(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_IPC_H */
