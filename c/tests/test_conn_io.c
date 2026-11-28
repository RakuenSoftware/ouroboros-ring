#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ouroboros/connection/conn_io.h>

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(void)
{
   int sv[2];
   assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

   /* Nothing registered: the raw path. */
   assert(!ouro_conn_io_has_ssl(sv[0]) && ouro_conn_io_get_ssl(sv[0]) == NULL);
   assert(ouro_conn_io_write_all(sv[0], "hello", 5) == 5);
   char buf[8] = {0};
   assert(ouro_conn_io_read(sv[1], buf, 5) == 5 && memcmp(buf, "hello", 5) == 0);

   /* Out-of-range and negative fds are ignored, never a crash. */
   ouro_conn_io_set_ssl(-1, NULL);
   ouro_conn_io_set_ssl(1 << 20, NULL);
   ouro_conn_io_clear(1 << 20);
   assert(!ouro_conn_io_has_ssl(-1) && !ouro_conn_io_has_ssl(1 << 20));

   /* A failed write (closed peer / bad fd) reports -1. */
   assert(ouro_conn_io_write_all(-1, "x", 1) == -1);

   /* Accepted descriptors are close-on-exec. */
   int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
   assert(lfd >= 0);
   char path[64];
   snprintf(path, sizeof path, "/tmp/ouro-conn-io-%d.sock", (int)getpid());
   unlink(path);
   struct sockaddr_un addr;
   memset(&addr, 0, sizeof addr);
   addr.sun_family = AF_UNIX;
   snprintf(addr.sun_path, sizeof addr.sun_path, "%s", path);
   assert(bind(lfd, (struct sockaddr *)&addr, sizeof addr) == 0);
   assert(listen(lfd, 1) == 0);
   int cfd = socket(AF_UNIX, SOCK_STREAM, 0);
   assert(connect(cfd, (struct sockaddr *)&addr, sizeof addr) == 0);
   int afd = ouro_conn_accept(lfd);
   assert(afd >= 0);
   int fdflags = fcntl(afd, F_GETFD);
   assert(fdflags >= 0 && (fdflags & FD_CLOEXEC));

   close(afd);
   close(cfd);
   close(lfd);
   unlink(path);
   close(sv[0]);
   close(sv[1]);
   puts("test_conn_io: raw-path I/O, bounds, and close-on-exec accept passed");
   return 0;
}
