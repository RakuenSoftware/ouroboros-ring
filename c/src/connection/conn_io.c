/* conn_io.c: fd -> SSL registry and transport-aware connection I/O (POSIX). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ouroboros/connection/conn_io.h>

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <unistd.h>

/* fds are small ints; a flat array keyed by fd is O(1). A fd outside the range
 * falls back to the raw path and never crashes. */
#define OURO_CONN_IO_MAX_FD 65536

static _Atomic(SSL *) g_fd_ssl[OURO_CONN_IO_MAX_FD];

void ouro_conn_io_set_ssl(int fd, SSL *ssl)
{
   if (fd < 0 || fd >= OURO_CONN_IO_MAX_FD)
      return;
   atomic_store_explicit(&g_fd_ssl[fd], ssl, memory_order_release);
}

void ouro_conn_io_clear(int fd)
{
   ouro_conn_io_set_ssl(fd, NULL);
}

static SSL *ssl_for(int fd)
{
   if (fd < 0 || fd >= OURO_CONN_IO_MAX_FD)
      return NULL;
   return atomic_load_explicit(&g_fd_ssl[fd], memory_order_acquire);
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
   ssize_t r;
   do
   {
      r = read(fd, buf, (size_t)n);
   } while (r < 0 && errno == EINTR);
   return (int)r;
}

int ouro_conn_io_write_all(int fd, const void *buf, int n)
{
   SSL *s = ssl_for(fd);
   const char *p = (const char *)buf;
   int off = 0;
   while (off < n)
   {
      ssize_t w;
      if (s)
      {
         w = SSL_write(s, p + off, n - off);
      }
      else
      {
#ifdef MSG_NOSIGNAL
         w = send(fd, p + off, (size_t)(n - off), MSG_NOSIGNAL);
         if (w < 0 && errno == ENOTSOCK)
            w = write(fd, p + off, (size_t)(n - off));
#else
         w = write(fd, p + off, (size_t)(n - off));
#endif
         if (w < 0 && errno == EINTR)
            continue;
      }
      if (w <= 0)
         return -1;
      off += (int)w;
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
