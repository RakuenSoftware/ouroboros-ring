#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ouroboros/platform/event.h>
#include <ouroboros/platform/ipc.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
   char dir[] = "/tmp/ouro-platform-XXXXXX";
   assert(mkdtemp(dir));
   char path[256];
   snprintf(path, sizeof path, "%s/sub/ipc.sock", dir);

   int lfd = ouro_ipc_listen(path, 4);
   assert(lfd >= 0);
   assert(ouro_ipc_probe(path) == 0);
   /* The probe left one already-closed connection queued; drain it. */
   int probed = -1;
   for (int i = 0; i < 100 && probed < 0; i++)
   {
      probed = ouro_ipc_accept(lfd);
      if (probed < 0)
         usleep(10000);
   }
   assert(probed >= 0);
   ouro_ipc_close(probed);

   int cfd = ouro_ipc_connect(path, 1000);
   assert(cfd >= 0);
   int sfd = -1;
   for (int i = 0; i < 100 && sfd < 0; i++)
   {
      sfd = ouro_ipc_accept(lfd);
      if (sfd < 0)
         usleep(10000);
   }
   assert(sfd >= 0);

   ouro_peer_cred_t cred;
   assert(ouro_ipc_peer_cred(sfd, &cred) == 0);
   assert(cred.uid == getuid());

   assert(write(cfd, "hi", 2) == 2);
   char buf[4] = {0};
   int got = 0;
   for (int i = 0; i < 100 && got < 2; i++)
   {
      ssize_t n = read(sfd, buf + got, (size_t)(2 - got));
      if (n > 0)
         got += (int)n;
      else
         usleep(10000);
   }
   assert(got == 2 && memcmp(buf, "hi", 2) == 0);

#ifdef __linux__
   ouro_evloop_t loop;
   assert(ouro_evloop_create(&loop) == 0);
   ouro_evloop_destroy(&loop);
   assert(loop.epoll_fd == -1);
#endif

   ouro_ipc_close(cfd);
   ouro_ipc_close(sfd);
   ouro_ipc_close(lfd);

   /* The socket file is now stale: nothing answers, cleanup removes it. */
   ouro_ipc_cleanup_stale(path);
   assert(ouro_ipc_probe(path) != 0);
   assert(access(path, F_OK) != 0);

   char sub[256];
   snprintf(sub, sizeof sub, "%s/sub", dir);
   rmdir(sub);
   rmdir(dir);
   puts("test_platform_ipc: ipc listen/accept/connect/peer-cred/stale cleanup passed");
   return 0;
}
