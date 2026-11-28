#ifndef OUROBOROS_CONNECTION_SOCKET_H
#define OUROBOROS_CONNECTION_SOCKET_H 1

#include <stddef.h>
#include <ouroboros/connection/control.h>

#ifndef _WIN32
struct addrinfo;
#endif

#ifdef __cplusplus
extern "C"
{
#endif

   /* Portable blocking TCP stream used by networked C clients and servers.
    * The connect timeout bounds each address attempt; <= 0 selects 10 seconds. */
   int ouro_socket_connect(const char *host, const char *port, int timeout_ms);

   /* Nonblocking IPv4 loopback listener. Port zero selects an ephemeral port.
    * Accepted streams are blocking and are not inherited by spawned clients. */
   int ouro_socket_listen_loopback(unsigned port, unsigned *bound_port);
   int ouro_socket_accept(int listener);
   void ouro_socket_shutdown(int fd);
   /* Nonblocking EOF probe for a stream whose request body is fully consumed. */
   int ouro_socket_peer_closed(int fd);

   enum
   {
      OURO_CONNECT_NUMERIC_HOST = 1U << 0,
      OURO_CONNECT_NONBLOCKING = 1U << 1
   };
   /* One candidate address's share of the remaining connect budget. Exposed for
      the unit test: the starvation it prevents cannot be reproduced portably
      through the socket path, because that needs a first address that HANGS and
      a test can only conjure one that REFUSES -- which the broken code handled
      correctly. */
   int ouro_connect_slice_ms(int remaining_ms, int candidates, int attempted);

   ouro_result_t ouro_socket_connect_controlled(const char *host, const char *port,
                                                            unsigned flags,
                                                            const ouro_io_control_t *control,
                                                            int *out_fd);
#ifndef _WIN32
   ouro_result_t ouro_socket_connect_addresses(const struct addrinfo *addresses,
                                                           unsigned flags,
                                                           const ouro_io_control_t *control,
                                                           int *out_fd);
#endif

   /* Apply blocking send/receive timeouts to an established stream. A
    * non-positive timeout disables that direction's timeout. */
   int ouro_socket_set_timeouts(int fd, int receive_timeout_ms, int send_timeout_ms);

   /* Send the complete buffer, suppressing SIGPIPE where available. Controlled
    * I/O requires a nonblocking descriptor so its deadline/cancellation source
    * can interrupt readiness waits; controlled connect can return one. */
   int ouro_socket_write_all(int fd, const void *buffer, size_t length);
   ouro_result_t ouro_socket_write_all_controlled(int fd, const void *buffer,
                                                              size_t length,
                                                              const ouro_io_control_t *control,
                                                              size_t *bytes_written);

   /* Read up to length bytes. Returns zero on orderly close and -1 on error. */
   long ouro_socket_read(int fd, void *buffer, size_t length);
   ouro_result_t ouro_socket_read_controlled(int fd, void *buffer, size_t length,
                                                         const ouro_io_control_t *control,
                                                         size_t *bytes_read);

   /* Returns 1 when readable, 0 on timeout, and -1 on error/hangup. */
   int ouro_socket_wait_readable(int fd, int timeout_ms);

   void ouro_socket_close(int fd);

#ifdef __cplusplus
}
#endif

#endif
