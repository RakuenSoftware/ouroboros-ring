/*
 * ouroboros/platform/tcp_forwarder.h — Loopback TCP <-> UNIX domain socket
 * splice forwarder for sandboxed processes.
 */
#ifndef OUROBOROS_PLATFORM_TCP_FORWARDER_H
#define OUROBOROS_PLATFORM_TCP_FORWARDER_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ouro_tcp_forwarder_config {
    int listen_port;          /* 1..65535 */
    const char *uds_path;     /* destination UNIX domain socket path */
    int max_children;         /* <= 0 defaults to 256 */
    int idle_timeout_ms;      /* <= 0 defaults to 300000 (5 min) */
} ouro_tcp_forwarder_config_t;

/* Run the loopback 127.0.0.1:<listen_port> <-> <uds_path> forwarder loop.
 * Returns 0 on clean loop exit, non-zero on setup failure. */
int ouro_tcp_forwarder_run(const ouro_tcp_forwarder_config_t *cfg);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_TCP_FORWARDER_H */
