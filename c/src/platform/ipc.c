/* ipc.c: POSIX Unix-domain-socket IPC endpoints with peer credentials. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ouroboros/platform/ipc.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int unix_stream_socket(void)
{
#ifdef SOCK_CLOEXEC
   int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
   int fd = socket(AF_UNIX, SOCK_STREAM, 0);
#endif
   if (fd < 0)
      return -1;
#ifndef SOCK_CLOEXEC
   int flags = fcntl(fd, F_GETFD, 0);
   if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0)
   {
      close(fd);
      return -1;
   }
#endif
   return fd;
}

static int set_nonblocking(int fd)
{
   int flags = fcntl(fd, F_GETFL, 0);
   return flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ? -1 : 0;
}

int ouro_ipc_listen(const char *path, int backlog)
{
   char dir[4096];
   snprintf(dir, sizeof(dir), "%s", path);
   char *slash = strrchr(dir, '/');
   if (slash)
   {
      *slash = '\0';
      mkdir(dir, 0700);
   }

   int fd = unix_stream_socket();
   if (fd < 0)
      return -1;
   if (set_nonblocking(fd) != 0)
   {
      close(fd);
      return -1;
   }

   struct sockaddr_un addr;
   memset(&addr, 0, sizeof(addr));
   addr.sun_family = AF_UNIX;
   snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

   mode_t old_umask = umask(0077);
   int rc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
   umask(old_umask);
   if (rc < 0)
   {
      close(fd);
      return -1;
   }
   if (listen(fd, backlog) < 0)
   {
      close(fd);
      unlink(path);
      return -1;
   }
   chmod(path, 0600);
   return fd;
}

int ouro_ipc_accept(int listen_fd)
{
#if defined(__linux__) && defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK)
   int fd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
#else
   int fd = accept(listen_fd, NULL, NULL);
   if (fd >= 0)
   {
      int flags = fcntl(fd, F_GETFD, 0);
      if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0 || set_nonblocking(fd) != 0)
      {
         close(fd);
         fd = -1;
      }
   }
#endif
   return fd < 0 ? -1 : fd;
}

int ouro_ipc_connect(const char *path, int timeout_ms)
{
   int fd = unix_stream_socket();
   if (fd < 0)
      return -1;

   int flags = fcntl(fd, F_GETFL, 0);
   if (flags >= 0)
      fcntl(fd, F_SETFL, flags | O_NONBLOCK);

   struct sockaddr_un addr;
   memset(&addr, 0, sizeof(addr));
   addr.sun_family = AF_UNIX;
   snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

   int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
   if (rc != 0)
   {
      if (errno != EINPROGRESS)
      {
         close(fd);
         return -1;
      }
      struct pollfd pfd = {.fd = fd, .events = POLLOUT};
      rc = poll(&pfd, 1, timeout_ms);
      if (rc <= 0)
      {
         close(fd);
         return -1;
      }
      int err = 0;
      socklen_t errlen = sizeof(err);
      getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen);
      if (err != 0)
      {
         close(fd);
         return -1;
      }
   }
   if (flags >= 0)
      fcntl(fd, F_SETFL, flags);
   return fd;
}

int ouro_ipc_probe(const char *path)
{
   int fd = unix_stream_socket();
   if (fd < 0)
      return -1;
   if (set_nonblocking(fd) != 0)
   {
      close(fd);
      return -1;
   }
   struct sockaddr_un addr;
   memset(&addr, 0, sizeof(addr));
   addr.sun_family = AF_UNIX;
   snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
   int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
   close(fd);
   return rc;
}

void ouro_ipc_close(int fd)
{
   if (fd >= 0)
      close(fd);
}

int ouro_ipc_peer_cred(int fd, ouro_peer_cred_t *out)
{
#if defined(__linux__)
   struct ucred cred;
   socklen_t len = sizeof(cred);
   if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0)
      return -1;
   out->uid = cred.uid;
   out->gid = cred.gid;
   out->pid = cred.pid;
   return 0;
#elif defined(__APPLE__)
   uid_t uid;
   gid_t gid;
   if (getpeereid(fd, &uid, &gid) != 0)
      return -1;
   out->uid = uid;
   out->gid = gid;
   out->pid = 0;
   return 0;
#else
   (void)fd;
   (void)out;
   return -1;
#endif
}

void ouro_ipc_cleanup_stale(const char *path)
{
   struct stat st;
   if (lstat(path, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISSOCK(st.st_mode))
      return;
   if (ouro_ipc_probe(path) == 0)
      return;
   unlink(path);
}
