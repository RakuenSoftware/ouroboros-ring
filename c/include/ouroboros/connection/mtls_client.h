/*
 * ouroboros/connection/mtls_client.h — Strict-EKU mutual-TLS context builders,
 * peer certificate inspection, cert-expiry checks, and persistent session-resuming
 * HTTP/1.1 mTLS client.
 */
#ifndef OUROBOROS_CONNECTION_MTLS_CLIENT_H
#define OUROBOROS_CONNECTION_MTLS_CLIENT_H

#include <openssl/ssl.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ouro_mtls_conn ouro_mtls_conn_t;

/* Return 1 if cert_pem has exactly one EKU OID matching serverAuth (server_role != 0)
 * or clientAuth (server_role == 0). */
int ouro_mtls_cert_has_exact_role(const char *cert_pem, int server_role);

/* Build a TLS 1.2+ server SSL_CTX with exact-EKU server identity and SSL_VERIFY_PEER
 * client verification (requiring exact clientAuth EKU when a client cert is presented).
 * session_id_ctx may be NULL (defaults to "ouro-mtls"). */
SSL_CTX *ouro_mtls_server_ctx(const char *ca_cert_pem, const char *server_cert_pem,
                              const char *server_key_pem, const char *session_id_ctx);

/* Build a TLS 1.2+ client SSL_CTX verifying serverAuth EKU against ca_cert_pem.
 * client_cert_pem and client_key_pem may both be NULL for server-auth-only bootstrap. */
SSL_CTX *ouro_mtls_client_ctx(const char *ca_cert_pem, const char *client_cert_pem,
                              const char *client_key_pem);

/* Peer certificate inspection helpers on a completed handshake SSL*. */
int ouro_mtls_peer_cn(SSL *ssl, char *out, size_t cap);
int ouro_mtls_peer_fingerprint(SSL *ssl, char *hex_out, size_t cap);
int ouro_mtls_peer_issuer(SSL *ssl, char *out, size_t cap);
int ouro_mtls_peer_serial(SSL *ssl, char *out, size_t cap);

/* Return 1 if cert_pem expires within `seconds`, 0 if valid longer, -1 on parse error. */
int ouro_mtls_cert_expires_within(const char *cert_pem, long seconds);

/* Persistent mTLS HTTP/1.1 client connections. */
ouro_mtls_conn_t *ouro_mtls_conn_open(const char *host, int port, const char *ca_cert_pem,
                                      const char *client_cert_pem, const char *client_key_pem);
ouro_mtls_conn_t *ouro_mtls_conn_open_ctx(const char *host, int port, SSL_CTX *ctx);
ouro_mtls_conn_t *ouro_mtls_conn_open_session(const char *host, int port, SSL_CTX *ctx,
                                              SSL_SESSION *session);
int ouro_mtls_conn_set_timeout(ouro_mtls_conn_t *conn, int timeout_ms);
int ouro_mtls_conn_session_reused(const ouro_mtls_conn_t *conn);
SSL_SESSION *ouro_mtls_conn_get1_session(const ouro_mtls_conn_t *conn);

int ouro_mtls_conn_request_with_type(ouro_mtls_conn_t *conn, const char *method, const char *path,
                                     const char *body, const char *authorization,
                                     const char *content_type, int close_after, char *resp_out,
                                     size_t resp_cap, int *status_out, int *reusable_out);
int ouro_mtls_conn_request(ouro_mtls_conn_t *conn, const char *method, const char *path,
                           const char *body, const char *authorization, int close_after,
                           char *resp_out, size_t resp_cap, int *status_out, int *reusable_out);
void ouro_mtls_conn_close(ouro_mtls_conn_t *conn);

/* One-shot mTLS HTTP/1.1 request helpers. */
int ouro_mtls_request_auth(const char *host, int port, const char *ca_cert_pem,
                           const char *client_cert_pem, const char *client_key_pem,
                           const char *method, const char *path, const char *body,
                           const char *authorization, char *resp_out, size_t resp_cap,
                           int *status_out);
int ouro_mtls_request(const char *host, int port, const char *ca_cert_pem,
                      const char *client_cert_pem, const char *client_key_pem, const char *method,
                      const char *path, const char *body, char *resp_out, size_t resp_cap,
                      int *status_out);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_MTLS_CLIENT_H */
