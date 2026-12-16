/*
 * ouroboros/connection/ws.h — RFC 6455 WebSocket server handshake and framing.
 *
 * Detects HTTP Upgrade: websocket requests, computes Sec-WebSocket-Accept
 * (SHA-1 + Base64), and sends/receives RFC 6455 frames with client unmasking,
 * 16/64-bit extended lengths, and automatic ping -> pong handling.
 */
#ifndef OUROBOROS_CONNECTION_WS_H
#define OUROBOROS_CONNECTION_WS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_WS_OP_TEXT   0x1
#define OURO_WS_OP_BINARY 0x2
#define OURO_WS_OP_CLOSE  0x8
#define OURO_WS_OP_PING   0x9
#define OURO_WS_OP_PONG   0xA

/* Returns 1 if req_buf contains Upgrade: websocket and Sec-WebSocket-Key. */
int ouro_ws_is_upgrade(const char *req_buf);

/* Complete RFC 6455 101 Switching Protocols handshake on fd. Returns 0 or -1. */
int ouro_ws_handshake(int fd, const char *req_buf);

/* Send one unmasked server frame (FIN set). Returns 0 on success, -1 on error. */
int ouro_ws_send(int fd, unsigned char opcode, const char *payload, size_t len);

/* Read one client frame with poll timeout_ms.
 * Returns: >0 payload length (NUL-terminated in out), 0 on close/EOF,
 *          -1 on error/oversized frame, -2 on timeout or handled ping. */
int ouro_ws_recv(int fd, char *out, int cap, int timeout_ms);

/* --- Client-side RFC 6455 WebSocket (plain HTTP or TLS) --- */

typedef struct ouro_ws_client ouro_ws_client_t;

/* Connect to base_url (http:// or https://) and perform RFC 6455 Upgrade on path.
 * bearer_token and ca_bundle_path are optional (may be NULL/empty).
 * Refuses sending a bearer token over cleartext to a non-loopback host.
 * Returns a heap handle on 101 Switching Protocols, or NULL on failure. */
ouro_ws_client_t *ouro_ws_client_open(const char *base_url, const char *path,
                                      const char *bearer_token, const char *ca_bundle_path,
                                      int connect_timeout_ms);

/* Send one masked client frame (FIN set). Returns 0 on success, -1 on error. */
int ouro_ws_client_send(ouro_ws_client_t *client, unsigned char opcode, const char *payload,
                        size_t len);

/* Read one server frame payload into out (NUL-terminated).
 * Skips oversized frames and ping/pong control frames.
 * Returns >0 payload length, 0 on close/EOF/error. */
int ouro_ws_client_read(ouro_ws_client_t *client, char *out, int cap);

/* Close and free a WebSocket client connection. Safe on NULL. */
void ouro_ws_client_close(ouro_ws_client_t *client);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_WS_H */
