/* event.h: Linux epoll event-loop handle. */
#ifndef OUROBOROS_PLATFORM_EVENT_H
#define OUROBOROS_PLATFORM_EVENT_H 1

#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_EV_IN  (1u << 0)
#define OURO_EV_OUT (1u << 1)
#define OURO_EV_ERR (1u << 2)
#define OURO_EV_HUP (1u << 3)

   typedef struct
   {
      int fd;
      uint32_t events;
   } ouro_evloop_event_t;

   typedef struct
   {
      int epoll_fd;
   } ouro_evloop_t;

   int ouro_evloop_create(ouro_evloop_t *loop);
   void ouro_evloop_destroy(ouro_evloop_t *loop);
   int ouro_evloop_mod(ouro_evloop_t *loop, int fd, uint32_t events);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_EVENT_H */
