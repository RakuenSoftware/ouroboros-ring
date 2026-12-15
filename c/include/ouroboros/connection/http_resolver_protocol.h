/*
 * ouroboros/connection/http_resolver_protocol.h — Binary wire protocol for
 * out-of-process DNS resolution helper used by ouroboros-connection http_client.
 */
#ifndef OUROBOROS_CONNECTION_HTTP_RESOLVER_PROTOCOL_H
#define OUROBOROS_CONNECTION_HTTP_RESOLVER_PROTOCOL_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_RESOLVER_REQUEST_MAGIC  0x41525351U /* ARSQ */
#define OURO_RESOLVER_RESPONSE_MAGIC 0x41525350U /* ARSP */
#define OURO_RESOLVER_VERSION        1U
#define OURO_RESOLVER_FLAG_HANG_TEST 0x01U
#define OURO_RESOLVER_HOST_MAX       255U
#define OURO_RESOLVER_SERVICE_MAX    15U
#define OURO_RESOLVER_ADDRESS_MAX    16U
#define OURO_RESOLVER_RECORD_MAX     16U
#define OURO_RESOLVER_WIRE_MAX       512U

enum {
    OURO_RESOLVER_STATUS_OK = 0,
    OURO_RESOLVER_STATUS_NOT_FOUND = 1,
    OURO_RESOLVER_STATUS_PROTOCOL = 2
};

static inline void ouro_resolver_put_u32(unsigned char *p, uint32_t value)
{
    p[0] = (unsigned char)(value >> 24);
    p[1] = (unsigned char)(value >> 16);
    p[2] = (unsigned char)(value >> 8);
    p[3] = (unsigned char)value;
}

static inline uint32_t ouro_resolver_get_u32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static inline void ouro_resolver_put_u16(unsigned char *p, uint16_t value)
{
    p[0] = (unsigned char)(value >> 8);
    p[1] = (unsigned char)value;
}

static inline uint16_t ouro_resolver_get_u16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

#ifndef _WIN32
/* Entry point for an out-of-process DNS resolver helper binary.
 * Reads one binary ARSQ request from stdin, resolves via getaddrinfo(),
 * writes one ARSP response to stdout, and returns an exit code (0=ok, 2=proto, 3=io). */
int ouro_dns_resolver_main(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_HTTP_RESOLVER_PROTOCOL_H */
