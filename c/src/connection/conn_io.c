/* conn_io.c: fd -> SSL registry and transport-aware connection I/O (POSIX). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ouroboros/connection/conn_io.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

/* fds are small ints; a flat array keyed by fd is O(1). A fd outside the range
 * falls back to the raw path and never crashes. */
#define OURO_CONN_IO_MAX_FD 65536

static SSL *g_fd_ssl[OURO_CONN_IO_MAX_FD];
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

void ouro_conn_io_set_ssl(int fd, SSL *ssl)
{
   if (fd < 0 || fd >= OURO_CONN_IO_MAX_FD)
      return;
   pthread_mutex_lock(&g_mu);
   g_fd_ssl[fd] = ssl;
   pthread_mutex_unlock(&g_mu);
}

void ouro_conn_io_clear(int fd)
{
   ouro_conn_io_set_ssl(fd, NULL);
}

/* A pointer-sized load is atomic on supported platforms; the read path stays
 * lock-free so the hot I/O loop is not serialized. set/clear hold the mutex. */
static SSL *ssl_for(int fd)
{
   if (fd < 0 || fd >= OURO_CONN_IO_MAX_FD)
      return NULL;
   return g_fd_ssl[fd];
}

int ouro_conn_io_has_ssl(int fd)
{
   return ssl_for(fd) != NULL;
}

SSL *ouro_conn_io_get_ssl(int fd)
{
   return ssl_for(fd);
}

int ouro_conn_io_read(int fd, void *buf, int n)
{
   SSL *s = ssl_for(fd);
   if (s)
      return SSL_read(s, buf, n);
   return (int)read(fd, buf, (size_t)n);
}

int ouro_conn_io_write_all(int fd, const void *buf, int n)
{
   SSL *s = ssl_for(fd);
   const char *p = (const char *)buf;
   int off = 0;
   while (off < n)
   {
      int w = s ? SSL_write(s, p + off, n - off) : (int)write(fd, p + off, (size_t)(n - off));
      if (w <= 0)
         return -1;
      off += w;
   }
   return off;
}

int ouro_conn_accept(int listen_fd)
{
   int fd = -1;
#ifdef SOCK_CLOEXEC
   fd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
   if (fd >= 0 || errno != ENOSYS)
      return fd;
#endif
   fd = accept(listen_fd, NULL, NULL);
   if (fd >= 0)
   {
      int flags = fcntl(fd, F_GETFD);
      if (flags >= 0)
         (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
   }
   return fd;
}
