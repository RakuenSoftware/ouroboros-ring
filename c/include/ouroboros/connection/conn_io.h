/* conn_io.h: fd -> SSL registry and transport-aware connection I/O for POSIX
 * servers.
 *
 * A server that keeps plain `int fd` handler signatures can still let a
 * connection ride TLS: a fd with a registered SSL* reads and writes through
 * SSL_read/SSL_write, any other fd through raw read/write. With nothing
 * registered, behavior is byte-identical to the raw path. Each fd's SSL must be
 * used by one thread at a time (the handler, or a worker after hand-off). */
#ifndef OUROBOROS_CONNECTION_CONN_IO_H
#define OUROBOROS_CONNECTION_CONN_IO_H 1

#include <openssl/ssl.h>

#ifdef __cplusplus
extern "C"
{
#endif

   /* Register / clear the SSL backing fd. NULL reverts the fd to the raw path.
    * Idempotent and bounds-checked: an out-of-range fd is ignored. */
   void ouro_conn_io_set_ssl(int fd, SSL *ssl);
   void ouro_conn_io_clear(int fd);

   /* Bytes read (0 EOF, <0 error); write_all returns n, or -1. */
   int ouro_conn_io_read(int fd, void *buf, int n);
   int ouro_conn_io_write_all(int fd, const void *buf, int n);

   /* 1 if fd has a registered SSL, else 0. */
   int ouro_conn_io_has_ssl(int fd);

   /* The registered SSL for fd, or NULL. */
   SSL *ouro_conn_io_get_ssl(int fd);

   /* accept() with close-on-exec set atomically (accept4), falling back to
    * accept()+fcntl where unavailable. Every accepted connection should come
    * through here so a forked child cannot inherit a client's socket. Returns
    * the fd, or -1 with errno set. */
   int ouro_conn_accept(int listen_fd);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_CONN_IO_H */
