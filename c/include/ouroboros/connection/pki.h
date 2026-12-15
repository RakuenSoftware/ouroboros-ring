#ifndef OUROBOROS_CONNECTION_PKI_H
#define OUROBOROS_CONNECTION_PKI_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ouro_pki_ca ouro_pki_ca_t;

/* Resolve a stable CN for a self-signed server certificate.
 * Precedence:
 *   1. cn_override (if non-empty)
 *   2. first non-IP token of extra_san
 *   3. first token of extra_san
 *   4. gethostname()
 *   5. fallback_cn (or "localhost" if NULL/empty)
 */
void ouro_pki_resolve_server_cn(const char *cn_override, const char *extra_san,
                                const char *fallback_cn, char *out, size_t cap);

/* Build an OpenSSL SubjectAltName extension string into out:
 *   <IP:|DNS:>cn,DNS:localhost,IP:127.0.0.1,IP:0:0:0:0:0:0:0:1[,extra...]
 * Each comma/space-separated token in extra may be pre-typed (IP:/DNS:/email:/URI:)
 * or bare (auto-classified as IP: or DNS:). Truncation-safe (drops overflowing entries). */
void ouro_pki_build_server_san(const char *cn, const char *extra, char *out, size_t cap);

/* Generate a self-signed EC P-256 server certificate with serverAuth EKU and SAN.
 * On success returns 0 and sets *cert_pem_out and *key_pem_out (caller must cleanse
 * *key_pem_out and free both). Returns -1 on failure. */
int ouro_pki_generate_self_signed_server_cert(const char *cn, const char *san, int validity_days,
                                              char **cert_pem_out, char **key_pem_out);

/* Return 0 if the PEM certificate at cert_path matches key_pem, else -1. */
int ouro_pki_cert_matches_key_file(const char *cert_path, const char *key_pem);

/* Return 1 if PEM private keys a and b are cryptographically equal, else 0. */
int ouro_pki_private_keys_equal(const char *pem_a, const char *pem_b);

/* Read a bounded regular key file without following symlinks (O_NOFOLLOW).
 * Returns 0 on success (NUL-terminated in out), -1 on failure. */
int ouro_pki_read_bounded_key_file(const char *path, char *out, size_t cap);

/* Securely erase a regular, single-link, non-symlink key file (zero + fsync + truncate + unlink).
 * Returns 0 on success (or ENOENT), -1 on failure. */
int ouro_pki_erase_key_file(const char *path);

/* Create / destroy an in-memory EC P-256 client CA + revocation snapshot holder. */
ouro_pki_ca_t *ouro_pki_ca_create(void);
void ouro_pki_ca_destroy(ouro_pki_ca_t *ca);

/* Return 1 if CA cert and private key are loaded, 0 otherwise. */
int ouro_pki_ca_is_loaded(ouro_pki_ca_t *ca);

/* Load an existing CA from a cert PEM file and a private key PEM string. Returns 0 on success. */
int ouro_pki_ca_load_cert_file_and_key_pem(ouro_pki_ca_t *ca, const char *cert_path,
                                           const char *key_pem);

/* Generate a new EC P-256 CA, install it into ca, and return heap-allocated PEM strings
 * (caller must cleanse *key_pem_out and free both). Returns 0 on success, -1 on failure. */
int ouro_pki_ca_generate(ouro_pki_ca_t *ca, const char *cn, int validity_days, char **cert_pem_out,
                         char **key_pem_out);

/* Issue a clientAuth leaf certificate + new EC P-256 key signed by ca.
 * Writes PEMs and uppercase hex serial (matching OpenSSL BN_bn2hex) into caller buffers.
 * Returns 0 on success, -1 on failure. */
int ouro_pki_ca_issue_client(ouro_pki_ca_t *ca, const char *cn, int validity_days, char *cert_pem,
                             size_t cert_len, char *key_pem, size_t key_len, char *serial_out,
                             size_t serial_len);

/* Verify a PEM CSR and sign a clientAuth leaf certificate with ca.
 * Writes cert PEM and uppercase hex serial into caller buffers. Returns 0 on success, -1 on error. */
int ouro_pki_ca_sign_client_csr(ouro_pki_ca_t *ca, const char *cn, int validity_days,
                                const char *csr_pem, char *cert_pem, size_t cert_len,
                                char *serial_out, size_t serial_len);

/* Thread-safe in-memory revocation snapshot (consulted in TLS verify callbacks). */
void ouro_pki_ca_revoked_clear(ouro_pki_ca_t *ca);
int ouro_pki_ca_revoked_add(ouro_pki_ca_t *ca, const char *serial);
int ouro_pki_ca_is_revoked(ouro_pki_ca_t *ca, const char *serial);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_PKI_H */
