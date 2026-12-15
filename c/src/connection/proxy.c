/* proxy.c: enterprise proxy & CA bundle discovery and NO_PROXY matching. */
#include "ouroboros/connection/proxy.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const OURO_NO_PROXY_LOOPBACK[] = {
    "localhost", "127.0.0.1", "::1", "0.0.0.0", NULL,
};

static int ascii_strncasecmp(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        int la = tolower(ca);
        int lb = tolower(cb);
        if (la != lb)
            return la - lb;
        if (ca == '\0')
            return 0;
    }
    return 0;
}

static void str_lower(char *s, size_t n)
{
    for (size_t i = 0; i < n && s[i]; i++)
        s[i] = (char)tolower((unsigned char)s[i]);
}

static const char *ltrim(const char *s)
{
    while (*s && isspace((unsigned char)*s))
        s++;
    return s;
}

static const char *getenv_first(const char *const *names)
{
    for (int i = 0; names[i]; i++) {
        const char *v = getenv(names[i]);
        if (v && v[0])
            return v;
    }
    return NULL;
}

int ouro_proxy_parse_url(const char *url, ouro_proxy_config_t *out)
{
    if (!url || !*url || !out)
        return -1;

    memset(out, 0, sizeof(*out));
    out->port = 8080;

    const char *p = url;
    if (strncmp(p, "http://", 7) == 0)
        p += 7;
    else if (strncmp(p, "https://", 8) == 0)
        p += 8;

    const char *at = strchr(p, '@');
    if (at) {
        size_t auth_len = (size_t)(at - p);
        if (auth_len >= OURO_PROXY_AUTH_LEN)
            auth_len = OURO_PROXY_AUTH_LEN - 1;
        memcpy(out->auth, p, auth_len);
        out->auth[auth_len] = '\0';
        p = at + 1;
    }

    const char *colon = strchr(p, ':');
    if (colon) {
        size_t host_len = (size_t)(colon - p);
        if (host_len >= OURO_PROXY_HOST_LEN)
            host_len = OURO_PROXY_HOST_LEN - 1;
        memcpy(out->host, p, host_len);
        out->host[host_len] = '\0';
        out->port = atoi(colon + 1);
        if (out->port <= 0 || out->port > 65535)
            out->port = 8080;
    } else {
        size_t host_len = strlen(p);
        const char *slash = strchr(p, '/');
        if (slash)
            host_len = (size_t)(slash - p);
        if (host_len >= OURO_PROXY_HOST_LEN)
            host_len = OURO_PROXY_HOST_LEN - 1;
        memcpy(out->host, p, host_len);
        out->host[host_len] = '\0';
    }

    if (!out->host[0])
        return -1;

    str_lower(out->host, sizeof(out->host));
    return 0;
}

static void noproxy_append(char *buf, size_t cap, const char *entry)
{
    size_t cur_len = strlen(buf);

    const char *cmp = entry;
    if (*cmp == '.')
        cmp++;

    const char *scan = buf;
    while (*scan) {
        const char *end = strchr(scan, ',');
        size_t elen = end ? (size_t)(end - scan) : strlen(scan);
        const char *ecmp = scan;
        if (*ecmp == '.')
            ecmp++;
        if (strlen(cmp) == (elen - (size_t)(ecmp - scan)) &&
            ascii_strncasecmp(ecmp, cmp, strlen(cmp)) == 0)
            return;
        scan += elen;
        if (*scan == ',')
            scan++;
    }

    size_t entry_len = strlen(entry);
    size_t needed = (cur_len ? 1 : 0) + entry_len + 1;
    if (cur_len + needed > cap)
        return;

    if (cur_len)
        buf[cur_len++] = ',';
    memcpy(buf + cur_len, entry, entry_len + 1);
}

static void build_no_proxy(char *buf, size_t cap, const char *user_noproxy,
                           const char *const *extra_no_proxy)
{
    buf[0] = '\0';

    if (user_noproxy && user_noproxy[0]) {
        const char *p = user_noproxy;
        while (*p) {
            const char *comma = strchr(p, ',');
            size_t len = comma ? (size_t)(comma - p) : strlen(p);
            char tok[OURO_PROXY_HOST_LEN];
            if (len >= sizeof(tok))
                len = sizeof(tok) - 1;
            memcpy(tok, p, len);
            tok[len] = '\0';

            const char *trimmed = ltrim(tok);
            char clean[OURO_PROXY_HOST_LEN];
            snprintf(clean, sizeof(clean), "%s", trimmed);
            char *end = clean + strlen(clean);
            while (end > clean && isspace((unsigned char)end[-1]))
                *--end = '\0';
            if (clean[0])
                noproxy_append(buf, cap, clean);

            if (!comma)
                break;
            p = comma + 1;
        }
    }

    for (int i = 0; OURO_NO_PROXY_LOOPBACK[i]; i++)
        noproxy_append(buf, cap, OURO_NO_PROXY_LOOPBACK[i]);

    if (extra_no_proxy) {
        for (int i = 0; extra_no_proxy[i]; i++)
            noproxy_append(buf, cap, extra_no_proxy[i]);
    }
}

int ouro_proxy_should_use(const ouro_proxy_bootstrap_t *pb, const char *host)
{
    if (!pb || !pb->has_proxy || !host || !host[0])
        return 0;

    char lhost[OURO_PROXY_HOST_LEN];
    snprintf(lhost, sizeof(lhost), "%s", host);
    str_lower(lhost, sizeof(lhost));
    size_t hlen = strlen(lhost);

    const char *p = pb->no_proxy;
    while (*p) {
        while (*p == ',' || isspace((unsigned char)*p))
            p++;
        if (!*p)
            break;

        const char *tok_start = p;
        while (*p && *p != ',')
            p++;
        size_t tok_len = (size_t)(p - tok_start);

        while (tok_len && isspace((unsigned char)tok_start[tok_len - 1]))
            tok_len--;
        if (!tok_len)
            continue;

        int leading_dot = (tok_start[0] == '.');
        const char *match_str = tok_start + (leading_dot ? 1 : 0);
        size_t match_len = tok_len - (size_t)leading_dot;

        if (!leading_dot) {
            if (hlen == match_len && ascii_strncasecmp(lhost, match_str, match_len) == 0)
                return 0;
            if (hlen > match_len + 1 && lhost[hlen - match_len - 1] == '.' &&
                ascii_strncasecmp(lhost + hlen - match_len, match_str, match_len) == 0)
                return 0;
        } else {
            if (hlen > match_len + 1 && lhost[hlen - match_len - 1] == '.' &&
                ascii_strncasecmp(lhost + hlen - match_len, match_str, match_len) == 0)
                return 0;
        }
    }

    return 1;
}

void ouro_proxy_bootstrap_init(ouro_proxy_bootstrap_t *pb,
                               const char *const *extra_no_proxy)
{
    if (!pb)
        return;
    memset(pb, 0, sizeof(*pb));

    static const char *const PROXY_VARS[] = {
        "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", NULL,
    };
    const char *proxy_url = getenv_first(PROXY_VARS);
    if (proxy_url && ouro_proxy_parse_url(proxy_url, &pb->https_proxy) == 0)
        pb->has_proxy = 1;

    static const char *const NOPROXY_VARS[] = {"NO_PROXY", "no_proxy", NULL};
    const char *user_noproxy = getenv_first(NOPROXY_VARS);
    build_no_proxy(pb->no_proxy, sizeof(pb->no_proxy), user_noproxy, extra_no_proxy);

    static const char *const CA_VARS[] = {
        "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "CURL_CA_BUNDLE", NULL,
    };
    const char *ca = getenv_first(CA_VARS);
    if (ca && ca[0])
        snprintf(pb->ca_bundle, sizeof(pb->ca_bundle), "%s", ca);
}
