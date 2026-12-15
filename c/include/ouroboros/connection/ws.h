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

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_WS_H */
