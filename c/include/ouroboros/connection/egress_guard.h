/* egress_guard.h: SSRF egress IPv4/IPv6 deny-list, IPv6 transition normalization,
 * HTTP/HTTPS URL splitter, and DNS-pinned resolution (POSIX). */
#ifndef OUROBOROS_CONNECTION_EGRESS_GUARD_H
#define OUROBOROS_CONNECTION_EGRESS_GUARD_H 1

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#ifdef __cplusplus
extern "C"
{
#endif

   /* Extract the embedded IPv4 address (host byte order) from an IPv6 transition
    * address (v4-mapped, NAT64 well-known/local-use, 6to4, Teredo, v4-compatible).
    * Returns 1 if embedded IPv4 extracted, 0 for native IPv6 (incl. :: and ::1). */
   int ouro_ip_embedded_ipv4(const struct in6_addr *a, uint32_t *out_v4);

   /* Return 1 if address is in a private/reserved/link-local/metadata/multicast range. */
   int ouro_egress_ipv4_blocked(uint32_t host_order_ip);
   int ouro_egress_ipv6_blocked(const struct in6_addr *a);
   int ouro_egress_addr_blocked(const struct sockaddr *sa);

   /* Split "http(s)://host[:port]/..." into scheme, host, and port. Returns 0 or -1. */
   int ouro_egress_split_http_url(const char *url, char *scheme, size_t scheme_cap, char *host,
                                  size_t host_cap, int *port, const char **err);

   /* Resolve host once via getaddrinfo, validate against SSRF deny-list (unless
    * allow_private != 0), and write the chosen numeric IP into pinned_ip[64].
    * Returns 0 on success, -1 on failure (with *err set). */
   int ouro_egress_resolve_pinned(const char *host, int allow_private, char pinned_ip[64],
                                  const char **err);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_EGRESS_GUARD_H */
