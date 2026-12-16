/* ouroboros_ring_otlp.c: native C D16 telemetry exporter CLI.
 *
 * Attaches to a host's ring socket as the telemetry consumer and exports
 * every 128-byte content-free telemetry record as OTLP/HTTP JSON (/v1/logs).
 *
 * Exit codes: 0 stopped by signal, 1 setup failed, 3 host went away.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <ouroboros/client.h>
#include <ouroboros/connection/endpoint.h>
#include <ouroboros/connection/http1.h>
#include <ouroboros/connection/socket.h>
#include <ouroboros/telemetry.h>
#include <ouroboros/telemetry_otlp.h>
#ifdef OURO_WITH_NATIVE_TLS
#include <ouroboros/connection/native_tls.h>
#endif

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int g_stop_efd = -1;

static void on_signal(int sig)
{
   (void)sig;
   if (g_stop_efd >= 0)
   {
      uint64_t one = 1;
      ssize_t ignored = write(g_stop_efd, &one, sizeof(one));
      (void)ignored;
   }
}

typedef struct
{
   ouro_endpoint_t ep;
   char path[512];
   int timeout_ms;
} otlp_http_ctx_t;

typedef struct
{
   int fd;
#ifdef OURO_WITH_NATIVE_TLS
   ouro_native_tls_t *tls;
#endif
} conn_io_t;

static long conn_read(void *ctx, void *buf, size_t len)
{
   conn_io_t *c = (conn_io_t *)ctx;
#ifdef OURO_WITH_NATIVE_TLS
   if (c->tls)
      return ouro_native_tls_read(c->tls, buf, len);
#endif
   return ouro_socket_read(c->fd, buf, len);
}

static int conn_write_all(void *ctx, const void *buf, size_t len)
{
   conn_io_t *c = (conn_io_t *)ctx;
#ifdef OURO_WITH_NATIVE_TLS
   if (c->tls)
      return ouro_native_tls_write_all(c->tls, buf, len);
#endif
   return ouro_socket_write_all(c->fd, buf, len);
}

static int otlp_post_json(const char *json_payload, size_t json_len, void *ctx)
{
   const otlp_http_ctx_t *h = (const otlp_http_ctx_t *)ctx;
   int fd = ouro_socket_connect(h->ep.host, h->ep.port, h->timeout_ms);
   if (fd < 0)
      return -1;

   conn_io_t cio = {.fd = fd};
#ifdef OURO_WITH_NATIVE_TLS
   if (h->ep.secure)
   {
      cio.tls = ouro_native_tls_connect(fd, h->ep.host);
      if (!cio.tls)
      {
         ouro_socket_close(fd);
         return -1;
      }
   }
#else
   if (h->ep.secure)
   {
      ouro_socket_close(fd);
      return -1;
   }
#endif

   char hdr[1024];
   int hn = snprintf(hdr, sizeof(hdr),
                     "POST %s HTTP/1.1\r\n"
                     "Host: %s:%s\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n\r\n",
                     h->path, h->ep.host, h->ep.port, json_len);
   int status = -1;
   if (hn > 0 && (size_t)hn < sizeof(hdr) && conn_write_all(&cio, hdr, (size_t)hn) == 0 &&
       conn_write_all(&cio, json_payload, json_len) == 0)
   {
      ouro_http1_io_t io = {.context = &cio, .read = conn_read, .write_all = conn_write_all};
      ouro_http1_response_t resp;
      if (ouro_http1_response_read(&io, 8192, 65536, 1, &resp) == 0)
      {
         status = resp.status;
         ouro_http1_response_free(&resp);
      }
   }

#ifdef OURO_WITH_NATIVE_TLS
   if (cio.tls)
      ouro_native_tls_free(cio.tls);
#endif
   ouro_socket_close(fd);
   return status;
}

static void log_err(const char *msg, void *ctx)
{
   (void)ctx;
   fprintf(stderr, "ouroboros-ring-otlp: %s\n", msg);
}

static int connect_unix_socket(const char *path)
{
   int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
   if (fd < 0)
      return -1;
   struct sockaddr_un sa;
   memset(&sa, 0, sizeof(sa));
   sa.sun_family = AF_UNIX;
   if (strlen(path) >= sizeof(sa.sun_path))
   {
      close(fd);
      return -1;
   }
   snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
   if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0)
   {
      close(fd);
      return -1;
   }
   return fd;
}

static int parse_otlp_endpoint(const char *raw, otlp_http_ctx_t *out)
{
   if (!raw || !raw[0])
      raw = "http://127.0.0.1:4318/v1/logs";
   if (ouro_endpoint_parse(raw, &out->ep) != 0)
      return -1;

   /* Extract path from URL if present, otherwise default to /v1/logs. */
   const char *p = strstr(raw, "://");
   p = p ? p + 3 : raw;
   const char *slash = strchr(p, '/');
   if (slash && slash[1] != '\0')
      snprintf(out->path, sizeof(out->path), "%s", slash);
   else
      snprintf(out->path, sizeof(out->path), "/v1/logs");
   out->timeout_ms = 10000;
   return 0;
}

int main(int argc, char **argv)
{
   const char *sock_path = NULL;
   uint32_t principal_class = 0;
   uint32_t principal_ref = 0;
   const char *service_name = getenv("OTEL_SERVICE_NAME");
   if (!service_name || !service_name[0])
      service_name = "ouroboros-ring";

   for (int i = 1; i < argc; i++)
   {
      if ((strcmp(argv[i], "-socket") == 0 || strcmp(argv[i], "--socket") == 0) && i + 1 < argc)
         sock_path = argv[++i];
      else if ((strcmp(argv[i], "-principal-class") == 0 ||
                strcmp(argv[i], "--principal-class") == 0) &&
               i + 1 < argc)
         principal_class = (uint32_t)strtoul(argv[++i], NULL, 10);
      else if ((strcmp(argv[i], "-principal-ref") == 0 ||
                strcmp(argv[i], "--principal-ref") == 0) &&
               i + 1 < argc)
         principal_ref = (uint32_t)strtoul(argv[++i], NULL, 10);
      else if ((strcmp(argv[i], "-service-name") == 0 || strcmp(argv[i], "--service-name") == 0) &&
               i + 1 < argc)
         service_name = argv[++i];
   }

   if (!sock_path || !sock_path[0])
   {
      fprintf(stderr, "ouroboros-ring-otlp: --socket is required\n");
      return 1;
   }

   const char *endpoint = getenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT");
   if (!endpoint || !endpoint[0])
      endpoint = getenv("OTEL_EXPORTER_OTLP_ENDPOINT");
   otlp_http_ctx_t hctx;
   if (parse_otlp_endpoint(endpoint, &hctx) != 0)
   {
      fprintf(stderr, "ouroboros-ring-otlp: invalid OTLP endpoint\n");
      return 1;
   }

   g_stop_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
   if (g_stop_efd < 0)
      return 1;
   signal(SIGINT, on_signal);
   signal(SIGTERM, on_signal);
   signal(SIGPIPE, SIG_IGN);

   int sfd = connect_unix_socket(sock_path);
   if (sfd < 0)
   {
      fprintf(stderr, "ouroboros-ring-otlp: connect %s: %s\n", sock_path, strerror(errno));
      close(g_stop_efd);
      return 1;
   }

   ouro_client_t client;
   ouro_telemetry_reader_t reader;
   int granted = 0;
   ouro_client_result_t arc =
       ouro_client_attach_telemetry(sfd, &client, principal_class, principal_ref, &reader, &granted);
   close(sfd);
   if (arc != OURO_CLIENT_OK || !granted)
   {
      fprintf(stderr, "ouroboros-ring-otlp: attach telemetry failed (rc=%d granted=%d)\n", (int)arc,
              granted);
      if (arc == OURO_CLIENT_OK)
         ouro_client_detach(&client);
      close(g_stop_efd);
      return 1;
   }

   ouro_telemetry_otlp_config_t cfg = {
       .service_name = service_name,
       .scope_name = "ouroboros-ring/telemetry-otlp",
       .max_batch = OURO_TELEMETRY_OTLP_DEFAULT_MAX_BATCH,
       .post_fn = otlp_post_json,
       .post_ctx = &hctx,
       .error_fn = log_err,
       .error_ctx = NULL,
   };

   int rc = ouro_telemetry_otlp_run(&reader, g_stop_efd, &cfg);
   ouro_telemetry_reader_close(&reader);
   ouro_client_detach(&client);
   close(g_stop_efd);

   if (rc == 1)
   {
      fprintf(stderr, "ouroboros-ring-otlp: the host went away\n");
      return 3;
   }
   return rc == 0 ? 0 : 1;
}
