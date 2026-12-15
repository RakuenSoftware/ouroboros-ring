#include "ouroboros/connection/egress_guard.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int ouro_ip_embedded_ipv4(const struct in6_addr *a, uint32_t *out_v4)
{
   if (!a || !out_v4)
      return 0;
   const uint8_t *b = a->s6_addr;
   uint32_t tail =
       ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) | ((uint32_t)b[14] << 8) | (uint32_t)b[15];

   int top12_zero = 1;
   for (int i = 0; i < 12; i++)
      if (b[i])
      {
         top12_zero = 0;
         break;
      }

   /* ::ffff:0:0/96 IPv4-mapped */
   int mapped_prefix = 1;
   for (int i = 0; i < 10; i++)
      if (b[i])
      {
         mapped_prefix = 0;
         break;
      }
   if (mapped_prefix && b[10] == 0xff && b[11] == 0xff)
   {
      *out_v4 = tail;
      return 1;
   }

   /* 64:ff9b::/96 well-known NAT64, and 64:ff9b:1::/48 local-use NAT64 */
   if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b)
   {
      int wellknown_zero = 1;
      for (int i = 4; i < 12; i++)
         if (b[i])
         {
            wellknown_zero = 0;
            break;
         }
      int localuse = b[4] == 0x00 && b[5] == 0x01;
      for (int i = 6; i < 12 && localuse; i++)
         if (b[i])
            localuse = 0;
      if (wellknown_zero || localuse)
      {
         *out_v4 = tail;
         return 1;
      }
   }

   /* 2002::/16 6to4 */
   if (b[0] == 0x20 && b[1] == 0x02)
   {
      *out_v4 =
          ((uint32_t)b[2] << 24) | ((uint32_t)b[3] << 16) | ((uint32_t)b[4] << 8) | (uint32_t)b[5];
      return 1;
   }

   /* 2001::/32 Teredo */
   if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00)
   {
      *out_v4 = ~tail;
      return 1;
   }

   /* ::a.b.c.d IPv4-compatible (excluding :: and ::1) */
   if (top12_zero && tail > 1)
   {
      *out_v4 = tail;
      return 1;
   }

   return 0;
}

int ouro_egress_ipv4_blocked(uint32_t a)
{
   static const struct
   {
      uint32_t network;
      unsigned bits;
   } blocked[] = {
       {0x00000000u, 8},  /* 0.0.0.0/8 */
       {0x0a000000u, 8},  /* 10/8 private */
       {0x64400000u, 10}, /* 100.64/10 CGNAT */
       {0x7f000000u, 8},  /* 127/8 loopback */
       {0xa9fe0000u, 16}, /* 169.254/16 link-local / metadata */
       {0xac100000u, 12}, /* 172.16/12 private */
       {0xc0000000u, 24}, /* 192.0.0/24 IETF */
       {0xc0000200u, 24}, /* 192.0.2/24 TEST-NET-1 */
       {0xc0586300u, 24}, /* 192.88.99/24 6to4 relay */
       {0xc0a80000u, 16}, /* 192.168/16 private */
       {0xc6120000u, 15}, /* 198.18/15 benchmarking */
       {0xc6336400u, 24}, /* 198.51.100/24 TEST-NET-2 */
       {0xcb007100u, 24}, /* 203.0.113/24 TEST-NET-3 */
       {0xe0000000u, 4},  /* 224/4 multicast */
       {0xf0000000u, 4},  /* 240/4 reserved */
   };
   for (size_t i = 0; i < sizeof(blocked) / sizeof(blocked[0]); i++)
   {
      uint32_t mask = blocked[i].bits == 0 ? 0u : (~0u << (32 - blocked[i].bits));
      if ((a & mask) == blocked[i].network)
         return 1;
   }
   return 0;
}

int ouro_egress_ipv6_blocked(const struct in6_addr *a)
{
   if (!a)
      return 1;
   const uint8_t *b = a->s6_addr;
   int all_zero = 1;
   for (int i = 0; i < 15; i++)
      if (b[i])
      {
         all_zero = 0;
         break;
      }
   if (all_zero && (b[15] == 0 || b[15] == 1))
      return 1;
   if ((b[0] & 0xfe) == 0xfc)
      return 1;
   if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
      return 1;
   if (b[0] == 0xff)
      return 1;
   uint32_t embedded = 0;
   if (ouro_ip_embedded_ipv4(a, &embedded))
      return ouro_egress_ipv4_blocked(embedded);
   return 0;
}

int ouro_egress_addr_blocked(const struct sockaddr *sa)
{
   if (!sa)
      return 1;
   if (sa->sa_family == AF_INET)
      return ouro_egress_ipv4_blocked(ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr));
   if (sa->sa_family == AF_INET6)
      return ouro_egress_ipv6_blocked(&((const struct sockaddr_in6 *)sa)->sin6_addr);
   return 1;
}

int ouro_egress_split_http_url(const char *url, char *scheme, size_t scheme_cap, char *host,
                               size_t host_cap, int *port, const char **err)
{
   const char *local_err = NULL;
   if (!err)
      err = &local_err;
   *err = NULL;
   if (!url || !scheme || scheme_cap < 6 || !host || host_cap < 2 || !port)
   {
      *err = "invalid arguments";
      return -1;
   }
   const char *p;
   int ssl;
   if (strncmp(url, "https://", 8) == 0)
   {
      snprintf(scheme, scheme_cap, "https");
      p = url + 8;
      ssl = 1;
   }
   else if (strncmp(url, "http://", 7) == 0)
   {
      snprintf(scheme, scheme_cap, "http");
      p = url + 7;
      ssl = 0;
   }
   else
   {
      *err = "only http/https URLs are allowed";
      return -1;
   }
   const char *slash = strchr(p, '/');
   const char *colon = strchr(p, ':');
   size_t hlen;
   *port = ssl ? 443 : 80;
   if (colon && (!slash || colon < slash))
   {
      hlen = (size_t)(colon - p);
      *port = atoi(colon + 1);
   }
   else
      hlen = slash ? (size_t)(slash - p) : strlen(p);
   if (hlen == 0 || hlen >= host_cap)
   {
      *err = "malformed host";
      return -1;
   }
   memcpy(host, p, hlen);
   host[hlen] = '\0';
   return 0;
}

int ouro_egress_resolve_pinned(const char *host, int allow_private, char pinned_ip[64],
                               const char **err)
{
   const char *local_err = NULL;
   if (!err)
      err = &local_err;
   *err = NULL;
   if (!host || !host[0] || !pinned_ip)
   {
      *err = "malformed host";
      return -1;
   }
   pinned_ip[0] = '\0';

   struct addrinfo hints;
   memset(&hints, 0, sizeof(hints));
   hints.ai_family = AF_UNSPEC;
   hints.ai_socktype = SOCK_STREAM;
   struct addrinfo *res = NULL;
   if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res)
   {
      *err = "host did not resolve";
      return -1;
   }

   int ok = 0;
   for (struct addrinfo *ai = res; ai; ai = ai->ai_next)
   {
      if (!allow_private && ouro_egress_addr_blocked(ai->ai_addr))
         continue;
      const void *addr = NULL;
      if (ai->ai_family == AF_INET)
         addr = &((const struct sockaddr_in *)ai->ai_addr)->sin_addr;
      else if (ai->ai_family == AF_INET6)
         addr = &((const struct sockaddr_in6 *)ai->ai_addr)->sin6_addr;
      if (addr && inet_ntop(ai->ai_family, addr, pinned_ip, 64))
      {
         ok = 1;
         break;
      }
   }
   freeaddrinfo(res);
   if (!ok)
   {
      *err = allow_private ? "dns resolution failed"
                           : "host resolves only to private/reserved addresses (blocked)";
      return -1;
   }
   return 0;
}
