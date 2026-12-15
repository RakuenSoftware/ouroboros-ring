/*
 * ouroboros/connection/proxy.h — Enterprise proxy and CA bundle discovery
 * from environment, proxy URL parser, and curl-compatible NO_PROXY matcher.
 *
 * Portable C11 (Linux, macOS, Windows).
 */
#ifndef OUROBOROS_CONNECTION_PROXY_H
#define OUROBOROS_CONNECTION_PROXY_H

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_PROXY_HOST_LEN      256
#define OURO_PROXY_AUTH_LEN      256
#define OURO_PROXY_NO_PROXY_LEN  4096
#define OURO_PROXY_CA_BUNDLE_LEN 1024

typedef struct {
    char host[OURO_PROXY_HOST_LEN];
    int port;
    char auth[OURO_PROXY_AUTH_LEN];
} ouro_proxy_config_t;

typedef struct {
    ouro_proxy_config_t https_proxy;
    int has_proxy;
    char no_proxy[OURO_PROXY_NO_PROXY_LEN];
    char ca_bundle[OURO_PROXY_CA_BUNDLE_LEN];
} ouro_proxy_bootstrap_t;

/* Parse "http://host:port", "http://user:pass@host:port", or "host:port". */
int ouro_proxy_parse_url(const char *url, ouro_proxy_config_t *out);

/* Initialize pb from environment (HTTPS_PROXY/HTTP_PROXY, NO_PROXY, SSL_CERT_FILE
 * and standard aliases), merging built-in loopback defaults plus optional
 * NULL-terminated extra_no_proxy entries. */
void ouro_proxy_bootstrap_init(ouro_proxy_bootstrap_t *pb,
                               const char *const *extra_no_proxy);

/* Returns 1 if requests to host should use the proxy, 0 if bypassed by NO_PROXY. */
int ouro_proxy_should_use(const ouro_proxy_bootstrap_t *pb, const char *host);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_PROXY_H */
