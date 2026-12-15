/*
 * ouroboros/connection/http_client.h — Strict, one-shot, binary-safe HTTPS/1.1
 * streaming client with out-of-process DNS resolution and deadline enforcement.
 */
#ifndef OUROBOROS_CONNECTION_HTTP_CLIENT_H
#define OUROBOROS_CONNECTION_HTTP_CLIENT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_HTTP_CLIENT_HEADER_BLOCK_MAX    (32U * 1024U)
#define OURO_HTTP_CLIENT_HEADER_LINE_MAX     8192U
#define OURO_HTTP_CLIENT_HEADER_COUNT_MAX    64U
#define OURO_HTTP_CLIENT_CHUNK_LINE_MAX      128U
#define OURO_HTTP_CLIENT_BODY_MAX            (16U * 1024U * 1024U)
#define OURO_HTTP_CLIENT_REQUEST_HEADERS_MAX 32U

typedef enum {
    OURO_HTTP_OK = 0,
    OURO_HTTP_MORE = 1,
    OURO_HTTP_INVALID_ARGUMENT = -1,
    OURO_HTTP_RESOLVE_ERROR = -2,
    OURO_HTTP_CONNECT_ERROR = -3,
    OURO_HTTP_TLS_ERROR = -4,
    OURO_HTTP_IO_ERROR = -5,
    OURO_HTTP_TIMEOUT = -6,
    OURO_HTTP_MALFORMED_RESPONSE = -7,
    OURO_HTTP_TOO_LARGE = -8,
    OURO_HTTP_CALLBACK_ABORT = -9,
    OURO_HTTP_INTERNAL_ERROR = -10
} ouro_http_result_t;

typedef enum {
    OURO_HTTP_GATE_DELIVER = 0,
    OURO_HTTP_GATE_DISCARD = 1,
    OURO_HTTP_GATE_ABORT = 2
} ouro_http_gate_t;

typedef enum {
    OURO_HTTP_FRAMING_NONE = 0,
    OURO_HTTP_FRAMING_CONTENT_LENGTH,
    OURO_HTTP_FRAMING_CHUNKED
} ouro_http_framing_t;

typedef struct {
    const char *name;
    const char *value;
} ouro_http_header_t;

typedef struct {
    int status;
    ouro_http_framing_t framing;
    size_t content_length;
    char content_type[128];
} ouro_http_response_t;

typedef ouro_http_gate_t (*ouro_http_headers_fn)(const ouro_http_response_t *response,
                                                 void *context);

typedef enum {
    OURO_HTTP_BODY_CONTINUE = 0,
    OURO_HTTP_BODY_CALLER_ABORT = 1
} ouro_http_body_action_t;

typedef ouro_http_body_action_t (*ouro_http_body_fn)(const unsigned char *bytes, size_t length,
                                                     void *context);

typedef struct {
    const char *authority;
    const char *method;
    const char *target;
    const ouro_http_header_t *headers;
    size_t header_count;
    const unsigned char *body;
    size_t body_len;
    size_t response_body_max;
    int connect_timeout_ms;
    int total_timeout_ms;
    int deliver_error_body;
} ouro_http_request_t;

/* Set the sibling binary basename for out-of-process DNS resolution
 * (default: "aimee-kb-resolver"). Must be a plain filename without '/'. */
void ouro_http_client_set_resolver_helper(const char *basename);

ouro_http_result_t ouro_http_request_validate(const ouro_http_request_t *request);

typedef struct ouro_http_response_parser ouro_http_response_parser_t;

void ouro_http_response_parser_deliver_error_body(ouro_http_response_parser_t *parser,
                                                  int deliver);
ouro_http_result_t ouro_http_response_parser_init(ouro_http_response_parser_t **parser,
                                                  size_t body_max,
                                                  ouro_http_headers_fn headers_cb,
                                                  ouro_http_body_fn body_cb, void *context);
ouro_http_result_t ouro_http_response_parser_feed(ouro_http_response_parser_t *parser,
                                                  const unsigned char *bytes, size_t length);
ouro_http_result_t ouro_http_response_parser_finish_eof(ouro_http_response_parser_t *parser);
void ouro_http_response_parser_free(ouro_http_response_parser_t **parser);

ouro_http_result_t ouro_http_tls_exchange(const ouro_http_request_t *request,
                                          ouro_http_response_t *response,
                                          ouro_http_headers_fn headers_cb,
                                          ouro_http_body_fn body_cb, void *context);

/* Test helpers verifying MSG_NOSIGNAL BIO write behavior without SIGPIPE. */
int ouro_http_client_nosigpipe_bio_write(int fd);
int ouro_http_client_nosigpipe_ssl_fd(int fd);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_HTTP_CLIENT_H */
