/* event.c: epoll-based event loop (Linux). */
#include <ouroboros/platform/event.h>

#include <sys/epoll.h>
#include <unistd.h>

int ouro_evloop_create(ouro_evloop_t *loop)
{
   loop->epoll_fd = epoll_create1(0);
   return loop->epoll_fd < 0 ? -1 : 0;
}

void ouro_evloop_destroy(ouro_evloop_t *loop)
{
   if (loop->epoll_fd >= 0)
   {
      close(loop->epoll_fd);
      loop->epoll_fd = -1;
   }
}

static uint32_t to_epoll(uint32_t flags)
{
   uint32_t ev = 0;
   if (flags & OURO_EV_IN)
      ev |= EPOLLIN;
   if (flags & OURO_EV_OUT)
      ev |= EPOLLOUT;
   return ev;
}

int ouro_evloop_mod(ouro_evloop_t *loop, int fd, uint32_t events)
{
   struct epoll_event ev = {.events = to_epoll(events), .data.fd = fd};
   return epoll_ctl(loop->epoll_fd, EPOLL_CTL_MOD, fd, &ev);
}
