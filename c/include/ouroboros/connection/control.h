#ifndef OUROBOROS_CONNECTION_CONTROL_H
#define OUROBOROS_CONNECTION_CONTROL_H 1

#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

   typedef int (*ouro_cancel_fn)(void *context);

   typedef enum
   {
      OURO_OK = 0,
      OURO_EOF = 1,
      OURO_INVALID = -1,
      OURO_TIMEOUT = -2,
      OURO_CANCELLED = -3,
      OURO_IO_ERROR = -4,
      OURO_TLS_ERROR = -5
   } ouro_result_t;

   typedef enum
   {
      OURO_WAIT_READ = 1,
      OURO_WAIT_WRITE = 2
   } ouro_wait_t;

   /* One absolute monotonic deadline and optional cancellation source shared by
    * connect, TLS handshake, read, and write. deadline_ns == 0 means no deadline.
    * cancel_poll_ms bounds cancellation latency while an fd is idle. */
   typedef struct
   {
      int64_t deadline_ns;
      int cancel_poll_ms;
      ouro_cancel_fn cancelled;
      void *cancel_context;
   } ouro_io_control_t;

   int64_t ouro_now_ns(void);
   ouro_result_t ouro_io_control_init(ouro_io_control_t *control,
                                                int64_t deadline_ns, int cancel_poll_ms,
                                                ouro_cancel_fn cancelled,
                                                void *cancel_context);
   ouro_result_t ouro_io_control_init_timeout(ouro_io_control_t *control,
                                                        int timeout_ms, int cancel_poll_ms,
                                                        ouro_cancel_fn cancelled,
                                                        void *cancel_context);
   ouro_result_t ouro_io_control_check(const ouro_io_control_t *control);
   int ouro_io_control_remaining_ms(const ouro_io_control_t *control);
   ouro_result_t ouro_wait_fd(int fd, ouro_wait_t events,
                                           const ouro_io_control_t *control);

#ifdef __cplusplus
}
#endif

#endif
