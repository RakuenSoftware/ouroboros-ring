/* Portable native TLS client contract owned by ouroboros-connection.
 * OpenSSL, Secure Transport, and Schannel implement this same API. */
#ifndef OUROBOROS_CONNECTION_NATIVE_TLS_H
#define OUROBOROS_CONNECTION_NATIVE_TLS_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

   typedef struct ouro_native_tls ouro_native_tls_t;

   /* Optional process-wide resolver returning the default trust/identity
    * directory when ouro_native_tls_connect() is called without an explicit
    * home path. Consumers register their own config directory resolver here;
    * ouroboros itself reads no application-specific environment variables. */
   typedef const char *(*ouro_native_tls_home_fn)(void);
   void ouro_native_tls_set_home_resolver(ouro_native_tls_home_fn resolver);

   /* Perform a TLS handshake over the already-connected socket |fd|, using |host|
    * for SNI and hostname verification. Returns an opaque handle (caller frees
    * via ouro_native_tls_free; the fd is NOT closed here) or NULL on failure. */
   ouro_native_tls_t *ouro_native_tls_connect(int fd, const char *host);
   /* Same identity/trust owner with an explicit call-scoped client directory. */
   ouro_native_tls_t *ouro_native_tls_connect_home(int fd, const char *host, const char *home);

   /* Write exactly |len| bytes. Returns 0 on success, -1 on error. */
   int ouro_native_tls_write_all(ouro_native_tls_t *t, const void *buf, size_t len);

   /* Read up to |len| bytes. Returns count (0 on clean close), -1 on error. */
   long ouro_native_tls_read(ouro_native_tls_t *t, void *buf, size_t len);

   /* Shut down and free the handle (does not close the underlying fd). */
   void ouro_native_tls_free(ouro_native_tls_t *t);

   /* Decide whether client mTLS material under |home| should be presented as
    * this client's certificate, filling the resolved <home>/tls/client.{crt,key}
    * paths. Returns 1 (present: both exist, key is owner-only), 0 (none
    * configured), or -1 (refused: the key is group/world-readable — fail
    * closed). Pure; the OpenSSL backend calls it before the handshake. Exposed
    * for unit testing the fail-closed permission gate. */
   int ouro_native_tls_client_cert_eligible(const char *home, char *crt, size_t crt_n, char *key,
                                      size_t key_n);

   /* Suppress presenting the stored mTLS identity for subsequent handshakes in
    * this process (off by default; process-local, never touches disk).
    *
    * trust-on-first-use tooling uses this to retry a failed trust probe WITHOUT the
    * stored certificate. A client cert the server refuses — typically one minted
    * by a PREVIOUS server instance's client-CA, after the server was
    * re-provisioned — is otherwise indistinguishable from an unreachable host:
    * TLS 1.3 sends client-auth failures only after the client's handshake has
    * already completed, so the connect succeeds and the *read* fails with no
    * status. Retrying suppressed turns that ambiguity into a definite answer.
    *
    * This deliberately bypasses the fail-closed permission gate, so it must stay
    * scoped to a diagnostic probe: turn it on, probe, turn it off. Never leave it
    * set across ordinary requests, which would silently downgrade a broken mTLS
    * deployment to bearer-only TLS — exactly what the gate exists to prevent. */
   void ouro_native_tls_suppress_client_cert(int on);

   /* Open a fresh TLS connection to |host|:|port| WITHOUT verifying the server,
    * and return its leaf certificate as PEM (caller free()s *pem_out) plus the
    * SHA-256 fingerprint as uppercase colon-hex in |fp_out|. For trust-on-first-use
    * tooling to pin a self-signed/private server (trust-on-first-use): the
    * caller surfaces the fingerprint for an out-of-band check and writes the PEM
    * to <home>/remote-ca.pem, which ouro_native_tls_connect then trusts with
    * verification still ON. Returns 0 on success, -1 on failure (incl. platforms
    * where it is not yet implemented). */
   int ouro_native_tls_fetch_peer_cert(const char *host, const char *port, char **pem_out, char *fp_out,
                                 size_t fp_n);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_NATIVE_TLS_H */
