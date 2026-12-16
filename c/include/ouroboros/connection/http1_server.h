#ifndef OUROBOROS_CONNECTION_HTTP1_SERVER_H
#define OUROBOROS_CONNECTION_HTTP1_SERVER_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_HTTP1_BODY_INITIAL_ALLOC (64u * 1024u)

/* Read callback for ouro_http1_read_body: return > 0 bytes read, <= 0 on EOF/error. */
typedef int (*ouro_http1_server_read_fn)(void *ctx, void *buf, int len);

/* Validate one unambiguous HTTP/1.1 message boundary before authentication or
 * dispatch. Rejects bare CR/LF, NUL bytes, Transfer-Encoding, duplicate Host /
 * Connection / Content-Length headers, >64 headers, invalid header names, and
 * pipelined/smuggled trailing bytes beyond head_len + content_len.
 * Returns 1 if valid, 0 otherwise. */
int ouro_http1_request_framing_valid(const char *request, size_t total);

/* Read a `declared`-byte request body: the `prefix_len` bytes already buffered
 * with the headers, followed by bytes read via `read_fn(ctx, ...)`.
 * Allocates lazily (starting at OURO_HTTP1_BODY_INITIAL_ALLOC, doubling up to
 * declared + 1) so an unverified Content-Length claim cannot pin memory.
 * Returns a heap-allocated NUL-terminated buffer with actual byte count in
 * *out_len (may be < declared on short read), or NULL on allocation failure. */
char *ouro_http1_read_body(ouro_http1_server_read_fn read_fn, void *ctx, const char *prefix,
                           int prefix_len, int declared, int *out_len);

/* Minimal HTTP/1.1 JSON request over an AF_UNIX stream socket (Connection: close).
 * On Windows, sets *status_out = -1 and returns NULL.
 * On POSIX, returns a heap-allocated response body (caller frees) and sets
 * *status_out to the parsed HTTP status code, or NULL on error. */
char *ouro_http1_uds_request(const char *sock_path, const char *method, const char *path,
                             const char *body, int *status_out);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_HTTP1_SERVER_H */
