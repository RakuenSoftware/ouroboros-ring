#ifndef OUROBOROS_CONNECTION_SERVER_TLS_H
#define OUROBOROS_CONNECTION_SERVER_TLS_H 1

#include <openssl/ssl.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ouro_server_tls ouro_server_tls_t;

typedef struct
{
   unsigned char *bytes;
   size_t len;
   unsigned char hash[32];
} ouro_tls_captured_pem_t;

typedef struct
{
   char cn[257];
   char issuer[601];
   char serial_norm[129];
   char fingerprint[65];
   char channel_binding[65];
} ouro_tls_peer_cert_t;

typedef struct
{
   /* Optional: load private key PEM into out (up to cap bytes) when key_path is NULL/empty.
    * Return 0 on success, non-zero on failure. */
   int (*load_key_pem)(char *out, size_t cap, void *ctx);
   /* Optional: extra validation of the server's own leaf certificate. Return 1 if valid, 0 to reject. */
   int (*validate_server_cert)(X509 *cert, void *ctx);
   /* Optional: return 1 if client cert serial (uppercase BN_bn2hex) is revoked, else 0. */
   int (*is_revoked)(const char *serial_hex, void *ctx);
   /* Optional: log callback (level: 0=debug, 1=info, 2=warn, 3=error). */
   void (*log_msg)(int level, const char *msg, void *ctx);
   /* Optional: OpenSSL session ID context string (defaults to "ouroboros-tls"). */
   const char *session_id_ctx;
   void *ctx;
} ouro_server_tls_hooks_t;

/* TOCTOU-free PEM capture (O_NOFOLLOW, regular file, bounded) + SHA-256 hash. */
int ouro_tls_capture_pem_file(const char *path, size_t max_bytes, ouro_tls_captured_pem_t *out);
int ouro_tls_capture_pem_mem(const char *value, size_t max_bytes, ouro_tls_captured_pem_t *out);
void ouro_tls_captured_pem_clear(ouro_tls_captured_pem_t *pem);

/* Strict X.509 EKU / KeyUsage checks. */
int ouro_tls_cert_has_exact_eku(X509 *cert, int required_nid);
int ouro_tls_cert_has_end_entity_ku(X509 *cert, int exact_digital_signature);

/* Load PEM material into an SSL_CTX. */
int ouro_tls_ctx_use_private_key_pem(SSL_CTX *ctx, const char *pem);
int ouro_tls_ctx_use_captured_chain(SSL_CTX *ctx, const ouro_tls_captured_pem_t *pem);
int ouro_tls_ctx_use_captured_key(SSL_CTX *ctx, const ouro_tls_captured_pem_t *pem);
int ouro_tls_ctx_use_captured_ca(SSL_CTX *ctx, const ouro_tls_captured_pem_t *pem);

/* ALPN selection callback advertising "http/1.1" only (NOACK on no overlap). */
int ouro_tls_alpn_select_http11(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                                const unsigned char *in, unsigned int inlen, void *arg);

/* Peer / local certificate inspection helpers. */
int ouro_tls_peer_identity(SSL *ssl, char *cn_out, size_t cn_len, char *serial_out,
                           size_t serial_len);
/* Extract peer leaf cert fields plus optional RFC 5705 channel binding (if exporter_label != NULL). */
int ouro_tls_peer_cert(SSL *ssl, const char *exporter_label, ouro_tls_peer_cert_t *out);
int ouro_tls_local_cert(SSL *ssl, ouro_tls_peer_cert_t *out);

/* Build a hardened transport-required mTLS SSL_CTX (no tickets, no compression,
 * no renegotiation, no session cache, security level 2, verify depth 6, exact serverAuth EKU). */
SSL_CTX *ouro_server_tls_build_strict_mtls_ctx(const ouro_tls_captured_pem_t *cert,
                                               const ouro_tls_captured_pem_t *key,
                                               const ouro_tls_captured_pem_t *ca);

/* Run a bounded TLS server handshake on fd using an existing SSL_CTX (caller owns returned SSL*). */
SSL *ouro_server_tls_accept_ctx(SSL_CTX *ctx, int fd, int timeout_sec);

/* Stateful server TLS manager with validate-or-keep reload and prepare/activate mTLS promotion. */
ouro_server_tls_t *ouro_server_tls_create(const ouro_server_tls_hooks_t *hooks);
void ouro_server_tls_destroy(ouro_server_tls_t *srv);

/* Initialize the server SSL_CTX (idempotent once initialized).
 * mtls_mode: 0=off, 1=optional, 2=application-required. Returns 0 on success, -1 on failure. */
int ouro_server_tls_init(ouro_server_tls_t *srv, const char *cert_path, const char *key_path,
                         int mtls_mode, const char *client_ca_path);

/* Live cert reload (validate-or-keep). Returns 1=reloaded, 0=not enabled, -1=kept old. */
int ouro_server_tls_reload(ouro_server_tls_t *srv);

/* Current effective mTLS mode (0/1/2). */
int ouro_server_tls_mtls_mode(ouro_server_tls_t *srv);

/* Two-phase promotion to mtls_mode=2 (locks transition mutex across prepare -> activate/discard). */
SSL_CTX *ouro_server_tls_prepare_required(ouro_server_tls_t *srv);
int ouro_server_tls_activate_required(ouro_server_tls_t *srv, SSL_CTX *prepared);
void ouro_server_tls_discard_prepared(ouro_server_tls_t *srv, SSL_CTX *prepared);

/* Accept a TLS connection on fd using srv's current SSL_CTX. */
SSL *ouro_server_tls_accept(ouro_server_tls_t *srv, int fd, int timeout_sec);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_SERVER_TLS_H */
