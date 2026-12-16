/* ws.c: RFC 6455 WebSocket server handshake and frame codec. */
#include "ouroboros/connection/ws.h"
#include "ouroboros/connection/auth.h"
#include "ouroboros/connection/endpoint.h"
#include "ouroboros/connection/socket.h"
#include "ouroboros/connection/tls_openssl.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>

#define OURO_WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

static int ws_write_all(int fd, const char *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, buf + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0)
            return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int header_value(const char *buf, const char *name, char *out, size_t cap)
{
    size_t nlen = strlen(name);
    const char *p = buf;
    while ((p = strstr(p, "\r\n")) != NULL) {
        p += 2;
        if (strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            while (*v == ' ')
                v++;
            const char *end = strpbrk(v, "\r\n");
            size_t len = end ? (size_t)(end - v) : strlen(v);
            if (len >= cap)
                len = cap - 1;
            memcpy(out, v, len);
            out[len] = '\0';
            return 1;
        }
    }
    return 0;
}

int ouro_ws_is_upgrade(const char *req_buf)
{
    if (!req_buf)
        return 0;
    char up[64] = {0}, key[128] = {0};
    if (!header_value(req_buf, "Upgrade", up, sizeof(up)))
        return 0;
    if (strcasecmp(up, "websocket") != 0)
        return 0;
    return header_value(req_buf, "Sec-WebSocket-Key", key, sizeof(key));
}

int ouro_ws_handshake(int fd, const char *req_buf)
{
    if (fd < 0 || !req_buf)
        return -1;
    char key[128] = {0};
    if (!header_value(req_buf, "Sec-WebSocket-Key", key, sizeof(key)))
        return -1;

    char concat[256];
    int cn = snprintf(concat, sizeof(concat), "%s%s", key, OURO_WS_GUID);
    if (cn <= 0 || (size_t)cn >= sizeof(concat))
        return -1;

    unsigned char sha[SHA_DIGEST_LENGTH];
    SHA1((const unsigned char *)concat, (size_t)cn, sha);
    char accept[64] = {0};
    EVP_EncodeBlock((unsigned char *)accept, sha, SHA_DIGEST_LENGTH);

    char resp[256];
    int rn = snprintf(resp, sizeof(resp),
                      "HTTP/1.1 101 Switching Protocols\r\n"
                      "Upgrade: websocket\r\n"
                      "Connection: Upgrade\r\n"
                      "Sec-WebSocket-Accept: %s\r\n\r\n",
                      accept);
    if (rn <= 0 || (size_t)rn >= sizeof(resp))
        return -1;
    return ws_write_all(fd, resp, (size_t)rn);
}

static pthread_mutex_t g_ws_write_mtx = PTHREAD_MUTEX_INITIALIZER;

int ouro_ws_send(int fd, unsigned char opcode, const char *payload, size_t len)
{
    if (fd < 0 || (!payload && len > 0))
        return -1;
    unsigned char hdr[10];
    size_t h = 0;
    hdr[0] = (unsigned char)(0x80 | (opcode & 0x0f));
    if (len < 126) {
        hdr[1] = (unsigned char)len;
        h = 2;
    } else if (len < 65536) {
        hdr[1] = 126;
        hdr[2] = (unsigned char)((len >> 8) & 0xff);
        hdr[3] = (unsigned char)(len & 0xff);
        h = 4;
    } else {
        hdr[1] = 127;
        for (int i = 0; i < 8; i++)
            hdr[2 + i] = (unsigned char)((len >> (8 * (7 - i))) & 0xff);
        h = 10;
    }
    pthread_mutex_lock(&g_ws_write_mtx);
    int rc = ws_write_all(fd, (const char *)hdr, h);
    if (rc == 0 && len > 0)
        rc = ws_write_all(fd, payload, len);
    pthread_mutex_unlock(&g_ws_write_mtx);
    return rc;
}

static int read_n(int fd, unsigned char *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return 0;
        }
        if (r == 0)
            return 0;
        got += (size_t)r;
    }
    return 1;
}

int ouro_ws_recv(int fd, char *out, int cap, int timeout_ms)
{
    if (fd < 0 || !out || cap <= 1)
        return -1;
    struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr == 0)
        return -2;
    if (pr < 0)
        return -1;

    unsigned char h[2];
    if (!read_n(fd, h, 2))
        return 0;
    unsigned char opcode = h[0] & 0x0f;
    int masked = (h[1] & 0x80) != 0;
    uint64_t len = h[1] & 0x7f;
    if (len == 126) {
        unsigned char e[2];
        if (!read_n(fd, e, 2))
            return 0;
        len = ((uint64_t)e[0] << 8) | e[1];
    } else if (len == 127) {
        unsigned char e[8];
        if (!read_n(fd, e, 8))
            return 0;
        len = 0;
        for (int i = 0; i < 8; i++)
            len = (len << 8) | e[i];
    }
    unsigned char mask[4] = {0};
    if (masked && !read_n(fd, mask, 4))
        return 0;

    if (len > (uint64_t)(cap - 1)) {
        unsigned char drop[512];
        uint64_t rem = len;
        while (rem > 0) {
            size_t chunk = rem < sizeof(drop) ? (size_t)rem : sizeof(drop);
            if (!read_n(fd, drop, chunk))
                return 0;
            rem -= chunk;
        }
        return -1;
    }
    if (len > 0 && !read_n(fd, (unsigned char *)out, (size_t)len))
        return 0;
    if (masked) {
        for (uint64_t i = 0; i < len; i++)
            out[i] ^= (char)mask[i % 4];
    }
    out[len] = '\0';

    if (opcode == OURO_WS_OP_CLOSE)
        return 0;
    if (opcode == OURO_WS_OP_PING) {
        (void)ouro_ws_send(fd, OURO_WS_OP_PONG, out, (size_t)len);
        return -2;
    }
    return (int)len;
}

/* --- Client-side RFC 6455 WebSocket --- */

struct ouro_ws_client {
    int fd;
    SSL *ssl;
    SSL_CTX *ctx;
};

static int client_write_all(ouro_ws_client_t *c, const void *buf, size_t len)
{
    return c->ssl ? ouro_tls_write_all(c->ssl, buf, len)
                  : ouro_socket_write_all(c->fd, buf, len);
}

static int client_read(ouro_ws_client_t *c, void *buf, int len)
{
    long r = c->ssl ? ouro_tls_read(c->ssl, buf, (size_t)len)
                    : ouro_socket_read(c->fd, buf, (size_t)len);
    return r > INT32_MAX ? -1 : (int)r;
}

static int client_read_n(ouro_ws_client_t *c, unsigned char *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        int r = client_read(c, buf + got, (int)(n - got));
        if (r <= 0)
            return 0;
        got += (size_t)r;
    }
    return 1;
}

void ouro_ws_client_close(ouro_ws_client_t *c)
{
    if (!c)
        return;
    if (c->ssl) {
        ouro_tls_session_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ctx) {
        SSL_CTX_free(c->ctx);
        c->ctx = NULL;
    }
    if (c->fd >= 0) {
        ouro_socket_close(c->fd);
        c->fd = -1;
    }
    free(c);
}

ouro_ws_client_t *ouro_ws_client_open(const char *base_url, const char *path,
                                      const char *bearer_token, const char *ca_bundle_path,
                                      int connect_timeout_ms)
{
    if (!base_url || !base_url[0] || !path || path[0] != '/')
        return NULL;
    if (connect_timeout_ms <= 0)
        connect_timeout_ms = 10000;

    ouro_endpoint_t ep;
    if (ouro_endpoint_parse(base_url, &ep) != 0)
        return NULL;
    int port = atoi(ep.port);
    if (port <= 0 || port > 65535)
        return NULL;

    if (bearer_token && bearer_token[0] &&
        ouro_would_leak_credential(ep.secure, ep.host, bearer_token))
        return NULL;

    ouro_ws_client_t *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    c->fd = ouro_socket_connect(ep.host, ep.port, connect_timeout_ms);
    if (c->fd < 0) {
        free(c);
        return NULL;
    }

    if (ep.secure) {
        c->ctx = ouro_tls_client_context();
        if (!c->ctx) {
            ouro_ws_client_close(c);
            return NULL;
        }
        SSL_CTX_set_default_verify_paths(c->ctx);
        SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);
        if (ca_bundle_path && ca_bundle_path[0] &&
            ouro_tls_trust_file(c->ctx, ca_bundle_path) != 0) {
            ouro_ws_client_close(c);
            return NULL;
        }
        c->ssl = ouro_tls_client_session_new(c->ctx, c->fd, ep.host, 1);
        if (!c->ssl || ouro_tls_handshake_client(c->ssl) != 0 ||
            SSL_get_verify_result(c->ssl) != X509_V_OK) {
            ouro_ws_client_close(c);
            return NULL;
        }
    }

    unsigned char rnd[16];
    if (RAND_bytes(rnd, sizeof(rnd)) != 1) {
        ouro_ws_client_close(c);
        return NULL;
    }
    char key[32] = {0};
    EVP_EncodeBlock((unsigned char *)key, rnd, sizeof(rnd));

    char authorization[544] = "";
    if (bearer_token && bearer_token[0] &&
        ouro_bearer_value(authorization, sizeof(authorization), bearer_token) != 0) {
        ouro_ws_client_close(c);
        return NULL;
    }

    char req[1024];
    int rn = snprintf(req, sizeof(req),
                      "GET %s HTTP/1.1\r\nHost: %s:%d\r\n"
                      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                      "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n%s%s%s\r\n",
                      path, ep.host, port, key, authorization[0] ? "Authorization: " : "",
                      authorization, authorization[0] ? "\r\n" : "");
    OPENSSL_cleanse(authorization, sizeof(authorization));
    if (rn <= 0 || (size_t)rn >= sizeof(req) || client_write_all(c, req, (size_t)rn) != 0) {
        OPENSSL_cleanse(req, sizeof(req));
        ouro_ws_client_close(c);
        return NULL;
    }
    OPENSSL_cleanse(req, sizeof(req));

    char buf[1024];
    int total = 0;
    while (total < (int)sizeof(buf) - 1) {
        int r = client_read(c, buf + total, (int)sizeof(buf) - 1 - total);
        if (r <= 0) {
            ouro_ws_client_close(c);
            return NULL;
        }
        total += r;
        buf[total] = '\0';
        if (strstr(buf, "\r\n\r\n"))
            break;
    }
    if (!strstr(buf, " 101 ")) {
        ouro_ws_client_close(c);
        return NULL;
    }
    return c;
}

int ouro_ws_client_send(ouro_ws_client_t *c, unsigned char opcode, const char *payload, size_t len)
{
    if (!c || (!payload && len > 0))
        return -1;
    unsigned char mask[4];
    if (RAND_bytes(mask, sizeof(mask)) != 1)
        return -1;

    unsigned char hdr[14];
    size_t h = 0;
    hdr[0] = (unsigned char)(0x80 | (opcode & 0x0f));
    if (len < 126) {
        hdr[1] = (unsigned char)(0x80 | len);
        h = 2;
    } else if (len < 65536) {
        hdr[1] = (unsigned char)(0x80 | 126);
        hdr[2] = (unsigned char)((len >> 8) & 0xff);
        hdr[3] = (unsigned char)(len & 0xff);
        h = 4;
    } else {
        hdr[1] = (unsigned char)(0x80 | 127);
        for (int i = 0; i < 8; i++)
            hdr[2 + i] = (unsigned char)((len >> (8 * (7 - i))) & 0xff);
        h = 10;
    }
    memcpy(hdr + h, mask, 4);
    h += 4;

    if (client_write_all(c, hdr, h) != 0)
        return -1;
    if (len == 0)
        return 0;

    unsigned char chunk[1024];
    size_t off = 0;
    while (off < len) {
        size_t n = len - off;
        if (n > sizeof(chunk))
            n = sizeof(chunk);
        for (size_t i = 0; i < n; i++)
            chunk[i] = (unsigned char)payload[off + i] ^ mask[(off + i) % 4];
        if (client_write_all(c, chunk, n) != 0)
            return -1;
        off += n;
    }
    return 0;
}

int ouro_ws_client_read(ouro_ws_client_t *c, char *out, int cap)
{
    if (!c || !out || cap <= 1)
        return 0;
    for (;;) {
        unsigned char h[2];
        if (!client_read_n(c, h, 2))
            return 0;
        unsigned char opcode = h[0] & 0x0f;
        uint64_t len = h[1] & 0x7f;
        if (len == 126) {
            unsigned char e[2];
            if (!client_read_n(c, e, 2))
                return 0;
            len = ((uint64_t)e[0] << 8) | e[1];
        } else if (len == 127) {
            unsigned char e[8];
            if (!client_read_n(c, e, 8))
                return 0;
            len = 0;
            for (int i = 0; i < 8; i++)
                len = (len << 8) | e[i];
        }
        if (len > (uint64_t)(cap - 1)) {
            unsigned char drop[512];
            uint64_t rem = len;
            while (rem > 0) {
                size_t chunk = rem < sizeof(drop) ? (size_t)rem : sizeof(drop);
                if (!client_read_n(c, drop, chunk))
                    return 0;
                rem -= chunk;
            }
            continue;
        }
        if (len > 0 && !client_read_n(c, (unsigned char *)out, (size_t)len))
            return 0;
        out[len] = '\0';
        if (opcode == OURO_WS_OP_CLOSE)
            return 0;
        if (opcode == OURO_WS_OP_PING || opcode == OURO_WS_OP_PONG)
            continue;
        return (int)len;
    }
}
