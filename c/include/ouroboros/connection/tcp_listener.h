/*
 * ouroboros/connection/tcp_listener.h — Bounded concurrent IPv4 TCP listener
 * with either slot-before-accept detached workers or a fixed-size queued
 * worker pool.
 */
#ifndef OUROBOROS_CONNECTION_TCP_LISTENER_H
#define OUROBOROS_CONNECTION_TCP_LISTENER_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    OURO_TCP_LISTEN_OK = 0,
    OURO_TCP_LISTEN_ERROR = -1,
    OURO_TCP_LISTEN_EADDRINUSE = -2
} ouro_tcp_listen_rc_t;

typedef enum {
    /* Claim a worker slot before accept(); spawn detached thread per connection. */
    OURO_TCP_MODE_SLOT_PER_ACCEPT = 0,
    /* Pre-spawn max_workers threads draining a bounded queue; drop on saturation. */
    OURO_TCP_MODE_QUEUED_POOL = 1
} ouro_tcp_listener_mode_t;

/* Called on a worker thread for each accepted socket. peer_ip is dotted IPv4 or "".
 * The listener closes fd after the callback returns. */
typedef void (*ouro_tcp_conn_handler_fn)(int fd, const char *peer_ip, void *user_ctx);

typedef struct ouro_tcp_listener_config {
    int port;                      /* 0 = ephemeral, 1..65535 = fixed port */
    int bind_any;                  /* 0 = 127.0.0.1, non-zero = 0.0.0.0 */
    int backlog;                   /* <= 0 defaults to 64 */
    int max_workers;               /* <= 0 defaults to 16 */
    int queue_cap;                 /* OURO_TCP_MODE_QUEUED_POOL only; <= 0 defaults to max_workers */
    size_t worker_stack_size;      /* 0 = OS default */
    int io_timeout_s;              /* > 0 sets SO_RCVTIMEO and SO_SNDTIMEO */
    int tcp_nodelay;               /* non-zero sets TCP_NODELAY */
    ouro_tcp_listener_mode_t mode;
    ouro_tcp_conn_handler_fn handler;
    void *user_ctx;
} ouro_tcp_listener_config_t;

typedef struct ouro_tcp_listener ouro_tcp_listener_t;

ouro_tcp_listen_rc_t ouro_tcp_listener_start(const ouro_tcp_listener_config_t *cfg,
                                             ouro_tcp_listener_t **out);
int ouro_tcp_listener_bound_port(const ouro_tcp_listener_t *listener);
void ouro_tcp_listener_stats(ouro_tcp_listener_t *listener, int *limit_out, int *live_out,
                             int *queued_out);
void ouro_tcp_listener_stop(ouro_tcp_listener_t *listener);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_TCP_LISTENER_H */
