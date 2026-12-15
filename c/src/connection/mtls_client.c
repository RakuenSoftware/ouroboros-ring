#include "ouroboros/connection/mtls_client.h"
#include "ouroboros/connection/socket.h"
#include "ouroboros/connection/tls_openssl.h"

#include <openssl/bn.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define OURO_MTLS_CLIENT_HEAD_MAX (64 * 1024)

struct ouro_mtls_conn {
    SSL_CTX *ctx;
    SSL *ssl;
    int fd;
    char host[256];
};

static int exact_cert_eku(X509 *cert, int required_nid)
{
    int pos = cert ? X509_get_ext_by_NID(cert, NID_ext_key_usage, -1) : -1;
    if (pos < 0 || X509_get_ext_by_NID(cert, NID_ext_key_usage, pos) >= 0)
        return 0;
    EXTENDED_KEY_USAGE *eku = X509_get_ext_d2i(cert, NID_ext_key_usage, NULL, NULL);
    int ok = eku && sk_ASN1_OBJECT_num(eku) == 1 &&
             OBJ_obj2nid(sk_ASN1_OBJECT_value(eku, 0)) == required_nid;
    EXTENDED_KEY_USAGE_free(eku);
    return ok;
}

int ouro_mtls_cert_has_exact_role(const char *cert_pem, int server_role)
{
    BIO *bio = cert_pem ? BIO_new_mem_buf(cert_pem, -1) : NULL;
    X509 *cert = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
    BIO_free(bio);
    int ok = exact_cert_eku(cert, server_role ? NID_server_auth : NID_client_auth);
    X509_free(cert);
    return ok;
}

static int verify_leaf_eku(int preverify_ok, X509_STORE_CTX *store, int required_nid)
{
    if (!preverify_ok)
        return 0;
    if (X509_STORE_CTX_get_error_depth(store) != 0)
        return 1;
    if (exact_cert_eku(X509_STORE_CTX_get_current_cert(store), required_nid))
        return 1;
    X509_STORE_CTX_set_error(store, X509_V_ERR_INVALID_PURPOSE);
    return 0;
}

static int verify_client_leaf(int preverify_ok, X509_STORE_CTX *store)
{
    return verify_leaf_eku(preverify_ok, store, NID_client_auth);
}

static int verify_server_leaf(int preverify_ok, X509_STORE_CTX *store)
{
    return verify_leaf_eku(preverify_ok, store, NID_server_auth);
}

static int ctx_load_identity(SSL_CTX *ctx, const char *cert_pem, const char *key_pem,
                             const char *ca_pem, int identity_eku)
{
    if (!ca_pem)
        return -1;
    if (!!cert_pem != !!key_pem)
        return -1;
    int want_identity = (cert_pem && key_pem);
    if (want_identity && (!ouro_mtls_cert_has_exact_role(cert_pem, identity_eku == NID_server_auth) ||
                          ouro_tls_use_identity_pem(ctx, cert_pem, key_pem) != 0))
        return -1;
    return ouro_tls_trust_pem(ctx, ca_pem);
}

SSL_CTX *ouro_mtls_server_ctx(const char *ca_cert_pem, const char *server_cert_pem,
                              const char *server_key_pem, const char *session_id_ctx)
{
    SSL_CTX *ctx = ouro_tls_server_context();
    if (!ctx)
        return NULL;
    if (ctx_load_identity(ctx, server_cert_pem, server_key_pem, ca_cert_pem, NID_server_auth) != 0) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, verify_client_leaf);
    const char *sid = (session_id_ctx && session_id_ctx[0]) ? session_id_ctx : "ouro-mtls";
    size_t sid_len = strlen(sid);
    if (sid_len > SSL_MAX_SID_CTX_LENGTH ||
        SSL_CTX_set_session_id_context(ctx, (const unsigned char *)sid, (unsigned int)sid_len) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
    return ctx;
}

SSL_CTX *ouro_mtls_client_ctx(const char *ca_cert_pem, const char *client_cert_pem,
                              const char *client_key_pem)
{
    SSL_CTX *ctx = ouro_tls_client_context();
    if (!ctx)
        return NULL;
    if (ctx_load_identity(ctx, client_cert_pem, client_key_pem, ca_cert_pem, NID_client_auth) != 0) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, verify_server_leaf);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
    return ctx;
}

int ouro_mtls_peer_cn(SSL *ssl, char *out, size_t cap)
{
    if (!ssl || !out || cap == 0)
        return -1;
    out[0] = '\0';
    X509 *peer = SSL_get1_peer_certificate(ssl);
    if (!peer)
        return -1;
    const X509_NAME *name = X509_get_subject_name(peer);
    int idx = name ? X509_NAME_get_index_by_NID(name, NID_commonName, -1) : -1;
    const X509_NAME_ENTRY *entry = idx >= 0 ? X509_NAME_get_entry(name, idx) : NULL;
    const ASN1_STRING *data = entry ? X509_NAME_ENTRY_get_data(entry) : NULL;
    const unsigned char *bytes = data ? ASN1_STRING_get0_data(data) : NULL;
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    int len = data ? (int)ASN1_STRING_get_length(data) : -1;
#else
    int len = data ? ASN1_STRING_length(data) : -1;
#endif
    int rc = -1;
    if (bytes && len > 0 && (size_t)len < cap && memchr(bytes, '\0', (size_t)len) == NULL) {
        memcpy(out, bytes, (size_t)len);
        out[len] = '\0';
        rc = 0;
    }
    X509_free(peer);
    return rc;
}

int ouro_mtls_peer_fingerprint(SSL *ssl, char *hex_out, size_t cap)
{
    if (!ssl || !hex_out || cap < 65)
        return -1;
    X509 *peer = SSL_get1_peer_certificate(ssl);
    if (!peer)
        return -1;
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    int rc = -1;
    if (X509_digest(peer, EVP_sha256(), md, &mdlen) == 1 && mdlen == 32) {
        for (unsigned int i = 0; i < mdlen; i++)
            snprintf(hex_out + i * 2, 3, "%02x", md[i]);
        hex_out[64] = '\0';
        rc = 0;
    }
    X509_free(peer);
    return rc;
}

int ouro_mtls_peer_issuer(SSL *ssl, char *out, size_t cap)
{
    if (!ssl || !out || cap == 0)
        return -1;
    out[0] = '\0';
    X509 *peer = SSL_get1_peer_certificate(ssl);
    if (!peer)
        return -1;
    char *dn = X509_NAME_oneline(X509_get_issuer_name(peer), NULL, 0);
    int rc = -1;
    if (dn) {
        size_t n = strlen(dn);
        if (n < cap) {
            memcpy(out, dn, n + 1);
            rc = 0;
        }
        OPENSSL_free(dn);
    }
    X509_free(peer);
    return rc;
}

int ouro_mtls_peer_serial(SSL *ssl, char *out, size_t cap)
{
    if (!ssl || !out || cap == 0)
        return -1;
    out[0] = '\0';
    X509 *peer = SSL_get1_peer_certificate(ssl);
    if (!peer)
        return -1;
    int rc = -1;
    ASN1_INTEGER *ser = X509_get_serialNumber(peer);
    BIGNUM *bn = ser ? ASN1_INTEGER_to_BN(ser, NULL) : NULL;
    if (bn) {
        char *hex = BN_bn2hex(bn);
        if (hex) {
            size_t n = strlen(hex);
            if (n < cap) {
                memcpy(out, hex, n + 1);
                rc = 0;
            }
            OPENSSL_free(hex);
        }
        BN_free(bn);
    }
    X509_free(peer);
    return rc;
}

int ouro_mtls_cert_expires_within(const char *cert_pem, long seconds)
{
    if (!cert_pem || !cert_pem[0])
        return -1;
    BIO *b = BIO_new_mem_buf(cert_pem, -1);
    X509 *cert = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    if (!cert)
        return -1;
    time_t future = time(NULL) + seconds;
    ASN1_TIME *t_future = ASN1_TIME_set(NULL, future);
    int days = 0, secs = 0;
    int ok = t_future && ASN1_TIME_diff(&days, &secs, t_future, X509_get0_notAfter(cert)) == 1;
    ASN1_TIME_free(t_future);
    X509_free(cert);
    if (!ok)
        return -1;
    /* notAfter is before future iff (days < 0 || secs < 0). */
    return (days < 0 || secs < 0) ? 1 : 0;
}

static int response_token(const char *start, const char *end, const char *token)
{
    size_t token_len = strlen(token);
    while (start < end) {
        while (start < end && (*start == ' ' || *start == '\t' || *start == ','))
            start++;
        const char *item_end = start;
        while (item_end < end && *item_end != ',')
            item_end++;
        const char *trimmed_end = item_end;
        while (trimmed_end > start && (trimmed_end[-1] == ' ' || trimmed_end[-1] == '\t'))
            trimmed_end--;
        if ((size_t)(trimmed_end - start) == token_len && !strncasecmp(start, token, token_len))
            return 1;
        start = item_end < end ? item_end + 1 : end;
    }
    return 0;
}

static int response_header_name_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

static int read_content_length_response(SSL *ssl, char *resp_out, size_t resp_cap, int *status_out,
                                        int *reusable_out)
{
    if (resp_cap == 0 || resp_cap > SIZE_MAX - OURO_MTLS_CLIENT_HEAD_MAX - 1)
        return -1;
    size_t raw_cap = OURO_MTLS_CLIENT_HEAD_MAX + resp_cap + 1;
    char *raw = malloc(raw_cap);
    if (!raw)
        return -1;
    int rc = -1, status = 0, have_length = 0, connection_close = 0;
    size_t total = 0, head_len = 0, content_len = 0;
    while (total < OURO_MTLS_CLIENT_HEAD_MAX) {
        long n = ouro_tls_read(ssl, raw + total, OURO_MTLS_CLIENT_HEAD_MAX - total);
        if (n <= 0)
            goto done;
        total += (size_t)n;
        raw[total] = '\0';
        char *end = strstr(raw, "\r\n\r\n");
        if (end) {
            head_len = (size_t)(end + 4 - raw);
            break;
        }
    }
    if (!head_len || head_len > OURO_MTLS_CLIENT_HEAD_MAX)
        goto done;
    for (size_t i = 0; i < head_len; i++) {
        if (raw[i] == '\0' || (raw[i] == '\r' && (i + 1 >= head_len || raw[i + 1] != '\n')) ||
            (raw[i] == '\n' && (i == 0 || raw[i - 1] != '\r')))
            goto done;
    }

    char *line_end = strstr(raw, "\r\n");
    char extra;
    if (!line_end)
        goto done;
    *line_end = '\0';
    int fields = sscanf(raw, "HTTP/1.1 %d %c", &status, &extra);
    *line_end = '\r';
    if (fields < 1 || status < 100 || status > 599)
        goto done;

    char *p = line_end + 2;
    char *headers_end = raw + head_len - 2;
    int header_count = 0;
    while (p < headers_end && !(p[0] == '\r' && p[1] == '\n')) {
        if (++header_count > 64)
            goto done;
        char *e = strstr(p, "\r\n");
        char *colon = e ? memchr(p, ':', (size_t)(e - p)) : NULL;
        if (!e || e > headers_end || !colon || colon == p || p[0] == ' ' || p[0] == '\t')
            goto done;
        for (char *q = p; q < colon; q++) {
            if (!response_header_name_char((unsigned char)*q))
                goto done;
        }
        for (char *q = colon + 1; q < e; q++) {
            if (((unsigned char)*q < 0x20 && *q != '\t') || (unsigned char)*q == 0x7f)
                goto done;
        }
        size_t name_len = (size_t)(colon - p);
        if (name_len == 17 && !strncasecmp(p, "Transfer-Encoding", 17))
            goto done;
        if (name_len == 14 && !strncasecmp(p, "Content-Length", 14)) {
            if (have_length)
                goto done;
            have_length = 1;
            char *v = colon + 1;
            while (v < e && (*v == ' ' || *v == '\t'))
                v++;
            char *ve = e;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
                ve--;
            if (v == ve || (ve - v > 1 && *v == '0'))
                goto done;
            size_t value = 0;
            for (char *q = v; q < ve; q++) {
                if (*q < '0' || *q > '9' || value > (resp_cap - 1) / 10)
                    goto done;
                value = value * 10 + (size_t)(*q - '0');
            }
            content_len = value;
        }
        if (name_len == 10 && !strncasecmp(p, "Connection", 10) &&
            response_token(colon + 1, e, "close"))
            connection_close = 1;
        p = e + 2;
    }
    if (!have_length || content_len >= resp_cap || total > head_len + content_len)
        goto done;
    while (total < head_len + content_len) {
        long n = ouro_tls_read(ssl, raw + total, head_len + content_len - total);
        if (n <= 0)
            goto done;
        total += (size_t)n;
    }
    memcpy(resp_out, raw + head_len, content_len);
    resp_out[content_len] = '\0';
    if (status_out)
        *status_out = status;
    if (reusable_out)
        *reusable_out = !connection_close;
    rc = 0;

done:
    free(raw);
    return rc;
}

static ouro_mtls_conn_t *conn_open_owned_ctx(const char *host, int port, SSL_CTX *ctx,
                                             SSL_SESSION *session)
{
    if (!host || !host[0] || strlen(host) >= 256 || port <= 0 || port > 65535 || !ctx) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    ouro_mtls_conn_t *conn = calloc(1, sizeof(*conn));
    if (!conn) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    conn->fd = -1;
    conn->ctx = ctx;

    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    conn->fd = ouro_socket_connect(host, portstr, 30000);
    if (conn->fd < 0)
        goto fail;
    if (ouro_socket_set_timeouts(conn->fd, 30000, 30000) != 0)
        goto fail;
    conn->ssl = ouro_tls_client_session_new(conn->ctx, conn->fd, host, 1);
    if (!conn->ssl)
        goto fail;
    if (session && SSL_set_session(conn->ssl, session) != 1)
        goto fail;
    if (ouro_tls_handshake_client(conn->ssl) != 0)
        goto fail;
    snprintf(conn->host, sizeof(conn->host), "%s", host);
    return conn;

fail:
    ouro_mtls_conn_close(conn);
    return NULL;
}

ouro_mtls_conn_t *ouro_mtls_conn_open(const char *host, int port, const char *ca_cert_pem,
                                      const char *client_cert_pem, const char *client_key_pem)
{
    SSL_CTX *ctx = ouro_mtls_client_ctx(ca_cert_pem, client_cert_pem, client_key_pem);
    return conn_open_owned_ctx(host, port, ctx, NULL);
}

ouro_mtls_conn_t *ouro_mtls_conn_open_ctx(const char *host, int port, SSL_CTX *ctx)
{
    if (!ctx || SSL_CTX_up_ref(ctx) != 1)
        return NULL;
    return conn_open_owned_ctx(host, port, ctx, NULL);
}

ouro_mtls_conn_t *ouro_mtls_conn_open_session(const char *host, int port, SSL_CTX *ctx,
                                              SSL_SESSION *session)
{
    if (!ctx || SSL_CTX_up_ref(ctx) != 1)
        return NULL;
    return conn_open_owned_ctx(host, port, ctx, session);
}

int ouro_mtls_conn_set_timeout(ouro_mtls_conn_t *conn, int timeout_ms)
{
    if (!conn || conn->fd < 0 || timeout_ms <= 0)
        return -1;
    return ouro_socket_set_timeouts(conn->fd, timeout_ms, timeout_ms);
}

int ouro_mtls_conn_session_reused(const ouro_mtls_conn_t *conn)
{
    return conn && conn->ssl ? SSL_session_reused(conn->ssl) : 0;
}

SSL_SESSION *ouro_mtls_conn_get1_session(const ouro_mtls_conn_t *conn)
{
    return conn && conn->ssl ? SSL_get1_session(conn->ssl) : NULL;
}

int ouro_mtls_conn_request_with_type(ouro_mtls_conn_t *conn, const char *method, const char *path,
                                     const char *body, const char *authorization,
                                     const char *content_type, int close_after, char *resp_out,
                                     size_t resp_cap, int *status_out, int *reusable_out)
{
    if (reusable_out)
        *reusable_out = 0;
    if (!conn || !conn->ssl || !method || !path || !resp_out || resp_cap == 0)
        return -1;
    const char *b = body ? body : "";
    size_t blen = strlen(b);
    int bodyless = strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0;
    if (bodyless && blen != 0)
        return -1;
    const char *type_header =
        (content_type && content_type[0]) ? content_type : "Content-Type: application/json";
    if (strchr(type_header, '\r') || strchr(type_header, '\n'))
        return -1;
    size_t cap = strlen(method) + strlen(path) + strlen(conn->host) + blen +
                 (authorization ? strlen(authorization) : 0) + strlen(type_header) + 192;
    char *req = malloc(cap);
    if (!req)
        return -1;
    int rn = bodyless ? snprintf(req, cap, "%s %s HTTP/1.1\r\nHost: %s\r\n%sConnection: %s\r\n\r\n",
                                 method, path, conn->host, authorization ? authorization : "",
                                 close_after ? "close" : "keep-alive")
                      : snprintf(req, cap,
                                 "%s %s HTTP/1.1\r\nHost: %s\r\n%s%s\r\n"
                                 "Content-Length: %zu\r\nConnection: %s\r\n\r\n%s",
                                 method, path, conn->host, authorization ? authorization : "",
                                 type_header, blen, close_after ? "close" : "keep-alive", b);
    int rc = (rn > 0 && (size_t)rn < cap && ouro_tls_write_all(conn->ssl, req, (size_t)rn) == 0)
                 ? read_content_length_response(conn->ssl, resp_out, resp_cap, status_out,
                                                reusable_out)
                 : -1;
    free(req);
    if (close_after && reusable_out)
        *reusable_out = 0;
    return rc;
}

int ouro_mtls_conn_request(ouro_mtls_conn_t *conn, const char *method, const char *path,
                           const char *body, const char *authorization, int close_after,
                           char *resp_out, size_t resp_cap, int *status_out, int *reusable_out)
{
    return ouro_mtls_conn_request_with_type(conn, method, path, body, authorization, NULL,
                                            close_after, resp_out, resp_cap, status_out,
                                            reusable_out);
}

void ouro_mtls_conn_close(ouro_mtls_conn_t *conn)
{
    if (!conn)
        return;
    if (conn->ssl)
        ouro_tls_session_free(conn->ssl);
    if (conn->fd >= 0)
        ouro_socket_close(conn->fd);
    SSL_CTX_free(conn->ctx);
    free(conn);
}

int ouro_mtls_request_auth(const char *host, int port, const char *ca_cert_pem,
                           const char *client_cert_pem, const char *client_key_pem,
                           const char *method, const char *path, const char *body,
                           const char *authorization, char *resp_out, size_t resp_cap,
                           int *status_out)
{
    if (!host || !host[0] || port <= 0 || port > 65535 || !ca_cert_pem || !method || !path ||
        !resp_out || resp_cap == 0)
        return -1;
    ouro_mtls_conn_t *conn =
        ouro_mtls_conn_open(host, port, ca_cert_pem, client_cert_pem, client_key_pem);
    if (!conn)
        return -1;
    int reusable = 0;
    int rc = ouro_mtls_conn_request(conn, method, path, body, authorization, 1, resp_out, resp_cap,
                                    status_out, &reusable);
    ouro_mtls_conn_close(conn);
    return rc;
}

int ouro_mtls_request(const char *host, int port, const char *ca_cert_pem,
                      const char *client_cert_pem, const char *client_key_pem, const char *method,
                      const char *path, const char *body, char *resp_out, size_t resp_cap,
                      int *status_out)
{
    return ouro_mtls_request_auth(host, port, ca_cert_pem, client_cert_pem, client_key_pem, method,
                                  path, body, NULL, resp_out, resp_cap, status_out);
}
