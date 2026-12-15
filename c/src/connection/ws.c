/* ws.c: RFC 6455 WebSocket server handshake and frame codec. */
#include "ouroboros/connection/ws.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/sha.h>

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
