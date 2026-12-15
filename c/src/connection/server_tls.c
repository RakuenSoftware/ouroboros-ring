#include "ouroboros/connection/server_tls.h"
#include "ouroboros/connection/tls_openssl.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#define OURO_TLS_PATH_MAX 4096

struct ouro_server_tls
{
   pthread_mutex_t transition_mu;
   pthread_mutex_t ctx_mu;
   SSL_CTX *ctx;
   char cert_path[OURO_TLS_PATH_MAX];
   char key_path[OURO_TLS_PATH_MAX];
   char client_ca_path[OURO_TLS_PATH_MAX];
   int mtls_mode;
   ouro_server_tls_hooks_t hooks;
   char session_id_ctx[64];
};

static pthread_once_t g_ex_idx_once = PTHREAD_ONCE_INIT;
static int g_ex_idx = -1;

static void init_ex_idx(void)
{
   g_ex_idx = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, NULL);
}

static void srv_log(const ouro_server_tls_t *srv, int level, const char *fmt, ...)
{
   if (!srv || !srv->hooks.log_msg)
      return;
   char buf[1024];
   va_list ap;
   va_start(ap, fmt);
   vsnprintf(buf, sizeof(buf), fmt, ap);
   va_end(ap);
   srv->hooks.log_msg(level, buf, srv->hooks.ctx);
}

/* --- PEM capture --- */

void ouro_tls_captured_pem_clear(ouro_tls_captured_pem_t *pem)
{
   if (!pem)
      return;
   if (pem->bytes)
   {
      OPENSSL_cleanse(pem->bytes, pem->len);
      free(pem->bytes);
   }
   memset(pem, 0, sizeof(*pem));
}

int ouro_tls_capture_pem_file(const char *path, size_t max_bytes, ouro_tls_captured_pem_t *out)
{
   if (!path || !path[0] || !out || max_bytes == 0)
      return -1;
   memset(out, 0, sizeof(*out));
   int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
   if (fd < 0)
      return -1;
   struct stat st;
   if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
       (size_t)st.st_size > max_bytes)
   {
      close(fd);
      return -1;
   }
   size_t len = (size_t)st.st_size;
   unsigned char *bytes = malloc(len + 1);
   if (!bytes)
   {
      close(fd);
      return -1;
   }
   size_t off = 0;
   while (off < len)
   {
      ssize_t n = read(fd, bytes + off, len - off);
      if (n < 0 && errno == EINTR)
         continue;
      if (n <= 0)
         break;
      off += (size_t)n;
   }
   unsigned char extra;
   ssize_t trailing;
   do
      trailing = read(fd, &extra, 1);
   while (trailing < 0 && errno == EINTR);
   close(fd);
   if (off != len || trailing != 0)
   {
      OPENSSL_cleanse(bytes, len);
      free(bytes);
      return -1;
   }
   bytes[len] = '\0';
   unsigned int hash_len = 0;
   if (EVP_Digest(bytes, len, out->hash, &hash_len, EVP_sha256(), NULL) != 1 || hash_len != 32)
   {
      OPENSSL_cleanse(bytes, len);
      free(bytes);
      return -1;
   }
   out->bytes = bytes;
   out->len = len;
   return 0;
}

int ouro_tls_capture_pem_mem(const char *value, size_t max_bytes, ouro_tls_captured_pem_t *out)
{
   if (!value || !value[0] || !out || max_bytes == 0)
      return -1;
   size_t len = strlen(value);
   if (len > max_bytes)
      return -1;
   memset(out, 0, sizeof(*out));
   unsigned char *bytes = malloc(len + 1);
   if (!bytes)
      return -1;
   memcpy(bytes, value, len + 1);
   unsigned int hash_len = 0;
   if (EVP_Digest(bytes, len, out->hash, &hash_len, EVP_sha256(), NULL) != 1 || hash_len != 32)
   {
      OPENSSL_cleanse(bytes, len + 1);
      free(bytes);
      return -1;
   }
   out->bytes = bytes;
   out->len = len;
   return 0;
}

/* --- X.509 helpers --- */

int ouro_tls_cert_has_exact_eku(X509 *cert, int required_nid)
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

int ouro_tls_cert_has_end_entity_ku(X509 *cert, int exact_digital_signature)
{
   int bc_pos = cert ? X509_get_ext_by_NID(cert, NID_basic_constraints, -1) : -1;
   int ku_pos = cert ? X509_get_ext_by_NID(cert, NID_key_usage, -1) : -1;
   if (bc_pos < 0 || ku_pos < 0 || X509_get_ext_by_NID(cert, NID_basic_constraints, bc_pos) >= 0 ||
       X509_get_ext_by_NID(cert, NID_key_usage, ku_pos) >= 0)
      return 0;
   BASIC_CONSTRAINTS *bc = X509_get_ext_d2i(cert, NID_basic_constraints, NULL, NULL);
   ASN1_BIT_STRING *ku = X509_get_ext_d2i(cert, NID_key_usage, NULL, NULL);
   int ok = bc && !bc->ca && ku && ASN1_BIT_STRING_get_bit(ku, 0);
   if (ok && exact_digital_signature)
      for (int bit = 1; bit <= 8; bit++)
         if (ASN1_BIT_STRING_get_bit(ku, bit))
            ok = 0;
   BASIC_CONSTRAINTS_free(bc);
   ASN1_BIT_STRING_free(ku);
   return ok;
}

int ouro_tls_ctx_use_private_key_pem(SSL_CTX *ctx, const char *pem)
{
   BIO *bio = pem ? BIO_new_mem_buf(pem, -1) : NULL;
   EVP_PKEY *key = bio ? PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL) : NULL;
   int ok = ctx && key && SSL_CTX_use_PrivateKey(ctx, key) == 1;
   EVP_PKEY_free(key);
   BIO_free(bio);
   return ok ? 0 : -1;
}

int ouro_tls_ctx_use_captured_chain(SSL_CTX *ctx, const ouro_tls_captured_pem_t *pem)
{
   if (!ctx || !pem || !pem->bytes || pem->len == 0)
      return -1;
   BIO *bio = BIO_new_mem_buf(pem->bytes, (int)pem->len);
   STACK_OF(X509_INFO) *info = bio ? PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL) : NULL;
   BIO_free(bio);
   if (!info || sk_X509_INFO_num(info) < 1)
   {
      sk_X509_INFO_pop_free(info, X509_INFO_free);
      return -1;
   }
   int ok = 1;
   for (int i = 0; ok && i < sk_X509_INFO_num(info); ++i)
   {
      X509_INFO *item = sk_X509_INFO_value(info, i);
      if (!item || !item->x509 || item->crl || item->x_pkey)
      {
         ok = 0;
         break;
      }
      if (i == 0)
         ok = SSL_CTX_use_certificate(ctx, item->x509) == 1;
      else
      {
         ok = X509_up_ref(item->x509) == 1;
         if (ok && SSL_CTX_add_extra_chain_cert(ctx, item->x509) != 1)
         {
            X509_free(item->x509);
            ok = 0;
         }
      }
   }
   sk_X509_INFO_pop_free(info, X509_INFO_free);
   return ok ? 0 : -1;
}

int ouro_tls_ctx_use_captured_key(SSL_CTX *ctx, const ouro_tls_captured_pem_t *pem)
{
   if (!ctx || !pem || !pem->bytes || pem->len == 0)
      return -1;
   BIO *bio = BIO_new_mem_buf(pem->bytes, (int)pem->len);
   EVP_PKEY *key = bio ? PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL) : NULL;
   int ok = key && SSL_CTX_use_PrivateKey(ctx, key) == 1;
   EVP_PKEY_free(key);
   BIO_free(bio);
   return ok ? 0 : -1;
}

int ouro_tls_ctx_use_captured_ca(SSL_CTX *ctx, const ouro_tls_captured_pem_t *pem)
{
   if (!ctx || !pem || !pem->bytes || pem->len == 0)
      return -1;
   BIO *bio = BIO_new_mem_buf(pem->bytes, (int)pem->len);
   STACK_OF(X509_INFO) *info = bio ? PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL) : NULL;
   BIO_free(bio);
   if (!info || sk_X509_INFO_num(info) != 1)
   {
      sk_X509_INFO_pop_free(info, X509_INFO_free);
      return -1;
   }
   X509_STORE *store = SSL_CTX_get_cert_store(ctx);
   int certs = 0, ok = store != NULL;
   for (int i = 0; ok && i < sk_X509_INFO_num(info); ++i)
   {
      X509_INFO *item = sk_X509_INFO_value(info, i);
      EVP_PKEY *ca_key = item && item->x509 ? X509_get_pubkey(item->x509) : NULL;
      int self_signed = item && item->x509 && ca_key &&
                        X509_check_issued(item->x509, item->x509) == X509_V_OK &&
                        X509_verify(item->x509, ca_key) == 1;
      EVP_PKEY_free(ca_key);
      if (!item || !item->x509 || item->crl || item->x_pkey || X509_check_ca(item->x509) <= 0 ||
          !self_signed || X509_STORE_add_cert(store, item->x509) != 1)
         ok = 0;
      else
         ++certs;
   }
   sk_X509_INFO_pop_free(info, X509_INFO_free);
   return ok && certs > 0 ? 0 : -1;
}

int ouro_tls_alpn_select_http11(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                                const unsigned char *in, unsigned int inlen, void *arg)
{
   (void)ssl;
   (void)arg;
   static const unsigned char http11[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
   if (SSL_select_next_proto((unsigned char **)out, outlen, http11, sizeof(http11), in, inlen) !=
       OPENSSL_NPN_NEGOTIATED)
      return SSL_TLSEXT_ERR_NOACK;
   return SSL_TLSEXT_ERR_OK;
}

/* --- Peer & local certificate inspection --- */

static X509 *get_peer_cert(SSL *ssl)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
   return SSL_get1_peer_certificate(ssl);
#else
   return SSL_get_peer_certificate(ssl);
#endif
}

static int extract_cn(const X509_NAME *subj, char *out, size_t cap)
{
   if (!subj || !out || cap == 0)
      return 0;
   int idx = X509_NAME_get_index_by_NID(subj, NID_commonName, -1);
   if (idx < 0)
      return 0;
   const X509_NAME_ENTRY *entry = X509_NAME_get_entry(subj, idx);
   const ASN1_STRING *data = entry ? X509_NAME_ENTRY_get_data(entry) : NULL;
   if (!data)
      return 0;
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
   int len = ASN1_STRING_get_length(data);
#else
   int len = ASN1_STRING_length(data);
#endif
   const unsigned char *bytes = ASN1_STRING_get0_data(data);
   if (!bytes || len <= 0)
      return 0;
   size_t copy = (size_t)len < cap - 1 ? (size_t)len : cap - 1;
   memcpy(out, bytes, copy);
   out[copy] = '\0';
   return 1;
}

int ouro_tls_peer_identity(SSL *ssl, char *cn_out, size_t cn_len, char *serial_out,
                           size_t serial_len)
{
   if (cn_out && cn_len)
      cn_out[0] = '\0';
   if (serial_out && serial_len)
      serial_out[0] = '\0';
   if (!ssl || SSL_get_verify_result(ssl) != X509_V_OK)
      return 0;
   X509 *cert = get_peer_cert(ssl);
   if (!cert)
      return 0;

   int ok = 0;
   const X509_NAME *subj = X509_get_subject_name(cert);
   if (subj && cn_out && cn_len && extract_cn(subj, cn_out, cn_len))
      ok = 1;
   if (ok && serial_out && serial_len)
   {
      const ASN1_INTEGER *sn = X509_get0_serialNumber(cert);
      BIGNUM *bn = sn ? ASN1_INTEGER_to_BN(sn, NULL) : NULL;
      char *hex = bn ? BN_bn2hex(bn) : NULL;
      if (hex)
      {
         snprintf(serial_out, serial_len, "%s", hex);
         OPENSSL_free(hex);
      }
      if (bn)
         BN_free(bn);
   }
   X509_free(cert);
   return ok;
}

int ouro_tls_peer_cert(SSL *ssl, const char *exporter_label, ouro_tls_peer_cert_t *out)
{
   if (!out)
      return 0;
   memset(out, 0, sizeof(*out));
   if (!ssl || SSL_get_verify_result(ssl) != X509_V_OK)
      return 0;
   X509 *cert = get_peer_cert(ssl);
   if (!cert)
      return 0;

   int ok = 0;
   char *issuer = NULL, *serial = NULL;
   unsigned char digest[32], binding[32];
   unsigned int digest_len = 0;
   const X509_NAME *subject = X509_get_subject_name(cert);
   const ASN1_INTEGER *asn_serial = X509_get0_serialNumber(cert);
   BIGNUM *bn = asn_serial ? ASN1_INTEGER_to_BN(asn_serial, NULL) : NULL;
   issuer = X509_NAME_oneline(X509_get_issuer_name(cert), NULL, 0);
   serial = bn ? BN_bn2hex(bn) : NULL;

   int want_binding = (exporter_label && exporter_label[0] != '\0');
   if (!subject || !extract_cn(subject, out->cn, sizeof(out->cn)) ||
       !issuer || strlen(issuer) >= sizeof(out->issuer) || !serial || !serial[0] ||
       strlen(serial) >= sizeof(out->serial_norm) ||
       X509_digest(cert, EVP_sha256(), digest, &digest_len) != 1 || digest_len != 32)
      goto done;

   if (want_binding &&
       SSL_export_keying_material(ssl, binding, sizeof(binding), exporter_label,
                                  strlen(exporter_label), NULL, 0, 0) != 1)
      goto done;

   snprintf(out->issuer, sizeof(out->issuer), "%s", issuer);
   for (size_t i = 0; serial[i]; i++)
      out->serial_norm[i] = (char)tolower((unsigned char)serial[i]);
   for (size_t i = 0; i < 32; i++)
      snprintf(out->fingerprint + i * 2, 3, "%02x", digest[i]);
   out->fingerprint[64] = '\0';
   if (want_binding)
   {
      for (size_t i = 0; i < 32; i++)
         snprintf(out->channel_binding + i * 2, 3, "%02x", binding[i]);
      out->channel_binding[64] = '\0';
   }
   ok = 1;

done:
   OPENSSL_free(serial);
   OPENSSL_free(issuer);
   BN_free(bn);
   X509_free(cert);
   if (!ok)
      memset(out, 0, sizeof(*out));
   return ok;
}

int ouro_tls_local_cert(SSL *ssl, ouro_tls_peer_cert_t *out)
{
   if (!out)
      return 0;
   memset(out, 0, sizeof(*out));
   X509 *cert = ssl ? SSL_get_certificate(ssl) : NULL;
   const ASN1_INTEGER *asn_serial = cert ? X509_get0_serialNumber(cert) : NULL;
   BIGNUM *bn = asn_serial ? ASN1_INTEGER_to_BN(asn_serial, NULL) : NULL;
   char *issuer = cert ? X509_NAME_oneline(X509_get_issuer_name(cert), NULL, 0) : NULL;
   char *serial = bn && !BN_is_negative(bn) ? BN_bn2hex(bn) : NULL;
   unsigned char md[32];
   unsigned int md_n = 0;
   int ok = issuer && issuer[0] && strlen(issuer) < sizeof(out->issuer) && serial && serial[0] &&
            strlen(serial) < sizeof(out->serial_norm) &&
            X509_digest(cert, EVP_sha256(), md, &md_n) == 1 && md_n == 32;
   if (ok)
   {
      snprintf(out->issuer, sizeof(out->issuer), "%s", issuer);
      for (size_t i = 0; serial[i]; ++i)
         out->serial_norm[i] = (char)tolower((unsigned char)serial[i]);
      for (size_t i = 0; i < sizeof(md); ++i)
         snprintf(out->fingerprint + i * 2, 3, "%02x", md[i]);
      out->fingerprint[64] = '\0';
   }
   OPENSSL_free(serial);
   OPENSSL_free(issuer);
   BN_free(bn);
   if (!ok)
      memset(out, 0, sizeof(*out));
   return ok;
}

/* --- Strict mTLS context & handshake --- */

SSL_CTX *ouro_server_tls_build_strict_mtls_ctx(const ouro_tls_captured_pem_t *cert,
                                               const ouro_tls_captured_pem_t *key,
                                               const ouro_tls_captured_pem_t *ca)
{
   SSL_CTX *ctx = ouro_tls_server_context();
   if (!ctx)
      return NULL;
   uint64_t options = SSL_OP_NO_TICKET | SSL_OP_NO_COMPRESSION;
#ifdef SSL_OP_NO_RENEGOTIATION
   options |= SSL_OP_NO_RENEGOTIATION;
#endif
   SSL_CTX_set_options(ctx, options);
   SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
   SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
   SSL_CTX_set_verify_depth(ctx, 6);
   SSL_CTX_set_security_level(ctx, 2);
   SSL_CTX_set_post_handshake_auth(ctx, 0);
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
   SSL_CTX_set_max_early_data(ctx, 0);
#endif
   SSL_CTX_set_alpn_select_cb(ctx, ouro_tls_alpn_select_http11, NULL);
   if (X509_VERIFY_PARAM_set_purpose(SSL_CTX_get0_param(ctx), X509_PURPOSE_SSL_CLIENT) != 1 ||
       ouro_tls_ctx_use_captured_ca(ctx, ca) != 0 ||
       ouro_tls_ctx_use_captured_chain(ctx, cert) != 0 ||
       ouro_tls_ctx_use_captured_key(ctx, key) != 0 || SSL_CTX_check_private_key(ctx) != 1 ||
       !ouro_tls_cert_has_exact_eku(SSL_CTX_get0_certificate(ctx), NID_server_auth) ||
       !ouro_tls_cert_has_end_entity_ku(SSL_CTX_get0_certificate(ctx), 0))
   {
      SSL_CTX_free(ctx);
      return NULL;
   }
   return ctx;
}

static SSL *accept_with_ssl(int fd, SSL *ssl, int timeout_sec)
{
   if (fd < 0 || !ssl)
      return NULL;
   if (timeout_sec > 0)
   {
      struct timeval tv = {.tv_sec = timeout_sec, .tv_usec = 0};
      (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
   }
   int one = 1;
   (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
   SSL_set_fd(ssl, fd);
   if (SSL_accept(ssl) != 1)
   {
      SSL_free(ssl);
      return NULL;
   }
   return ssl;
}

SSL *ouro_server_tls_accept_ctx(SSL_CTX *ctx, int fd, int timeout_sec)
{
   if (!ctx || fd < 0)
      return NULL;
   SSL *ssl = SSL_new(ctx);
   return accept_with_ssl(fd, ssl, timeout_sec);
}

/* --- Stateful server TLS manager --- */

static int mtls_verify_cb(int preverify_ok, X509_STORE_CTX *ctx)
{
   if (!preverify_ok)
      return 0;
   if (X509_STORE_CTX_get_error_depth(ctx) != 0)
      return 1;
   X509 *cert = X509_STORE_CTX_get_current_cert(ctx);
   if (!cert)
      return 1;
   if (!ouro_tls_cert_has_exact_eku(cert, NID_client_auth))
   {
      X509_STORE_CTX_set_error(ctx, X509_V_ERR_INVALID_PURPOSE);
      return 0;
   }

   SSL *ssl = X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
   SSL_CTX *sctx = ssl ? SSL_get_SSL_CTX(ssl) : NULL;
   ouro_server_tls_t *srv =
       (sctx && g_ex_idx >= 0) ? (ouro_server_tls_t *)SSL_CTX_get_ex_data(sctx, g_ex_idx) : NULL;
   if (srv && srv->hooks.is_revoked)
   {
      const ASN1_INTEGER *sn = X509_get0_serialNumber(cert);
      BIGNUM *bn = sn ? ASN1_INTEGER_to_BN(sn, NULL) : NULL;
      char *hex = bn ? BN_bn2hex(bn) : NULL;
      int revoked = hex ? srv->hooks.is_revoked(hex, srv->hooks.ctx) : 0;
      if (hex)
         OPENSSL_free(hex);
      if (bn)
         BN_free(bn);
      if (revoked)
      {
         X509_STORE_CTX_set_error(ctx, X509_V_ERR_CERT_REVOKED);
         return 0;
      }
   }
   return 1;
}

static SSL_CTX *build_ctx(ouro_server_tls_t *srv, const char *cert_path, const char *key_path,
                          int mtls_mode, const char *client_ca_path)
{
   SSL_CTX *ctx = ouro_tls_server_context();
   if (!ctx)
   {
      srv_log(srv, 2, "SSL_CTX_new failed");
      return NULL;
   }
   if (g_ex_idx >= 0)
      SSL_CTX_set_ex_data(ctx, g_ex_idx, srv);

   SSL_CTX_set_alpn_select_cb(ctx, ouro_tls_alpn_select_http11, NULL);
   SSL_CTX_set_session_id_context(ctx, (const unsigned char *)srv->session_id_ctx,
                                  (unsigned int)strlen(srv->session_id_ctx));

   int identity_ok = 0;
   if (key_path && key_path[0])
   {
      identity_ok = ouro_tls_use_identity_files(ctx, cert_path, key_path) == 0;
   }
   else if (srv->hooks.load_key_pem)
   {
      char key_pem[4096] = "";
      int key_ok = srv->hooks.load_key_pem(key_pem, sizeof(key_pem), srv->hooks.ctx) == 0 &&
                   ouro_tls_ctx_use_private_key_pem(ctx, key_pem) == 0;
      OPENSSL_cleanse(key_pem, sizeof(key_pem));
      identity_ok = key_ok && SSL_CTX_use_certificate_chain_file(ctx, cert_path) == 1 &&
                    SSL_CTX_check_private_key(ctx) == 1;
   }

   if (!identity_ok)
   {
      srv_log(srv, 2, "failed to load TLS cert/key (%s): %s", cert_path,
              ERR_error_string(ERR_get_error(), NULL));
      SSL_CTX_free(ctx);
      return NULL;
   }
   if (!ouro_tls_cert_has_exact_eku(SSL_CTX_get0_certificate(ctx), NID_server_auth))
   {
      srv_log(srv, 2, "TLS certificate must have only the serverAuth EKU: %s", cert_path);
      SSL_CTX_free(ctx);
      return NULL;
   }
   if (srv->hooks.validate_server_cert &&
       !srv->hooks.validate_server_cert(SSL_CTX_get0_certificate(ctx), srv->hooks.ctx))
   {
      srv_log(srv, 2, "TLS certificate rejected by validator: %s", cert_path);
      SSL_CTX_free(ctx);
      return NULL;
   }

   if (mtls_mode > 0)
   {
      if (!client_ca_path || !client_ca_path[0] || ouro_tls_trust_file(ctx, client_ca_path) != 0)
      {
         srv_log(srv, 2, "mtls enabled but client CA %s not loadable: %s — refusing TLS context",
                 client_ca_path ? client_ca_path : "(none)",
                 ERR_error_string(ERR_get_error(), NULL));
         SSL_CTX_free(ctx);
         return NULL;
      }
      SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, mtls_verify_cb);
      srv_log(srv, 1, "mTLS %s (client CA %s)",
              mtls_mode >= 2 ? "application-required" : "optional", client_ca_path);
   }

   return ctx;
}

ouro_server_tls_t *ouro_server_tls_create(const ouro_server_tls_hooks_t *hooks)
{
   pthread_once(&g_ex_idx_once, init_ex_idx);
   ouro_server_tls_t *srv = calloc(1, sizeof(*srv));
   if (!srv)
      return NULL;
   pthread_mutex_init(&srv->transition_mu, NULL);
   pthread_mutex_init(&srv->ctx_mu, NULL);
   if (hooks)
      srv->hooks = *hooks;
   const char *sid = (hooks && hooks->session_id_ctx && hooks->session_id_ctx[0])
                         ? hooks->session_id_ctx
                         : "ouroboros-tls";
   snprintf(srv->session_id_ctx, sizeof(srv->session_id_ctx), "%s", sid);
   return srv;
}

void ouro_server_tls_destroy(ouro_server_tls_t *srv)
{
   if (!srv)
      return;
   pthread_mutex_lock(&srv->ctx_mu);
   SSL_CTX_free(srv->ctx);
   srv->ctx = NULL;
   pthread_mutex_unlock(&srv->ctx_mu);
   pthread_mutex_destroy(&srv->ctx_mu);
   pthread_mutex_destroy(&srv->transition_mu);
   free(srv);
}

int ouro_server_tls_init(ouro_server_tls_t *srv, const char *cert_path, const char *key_path,
                         int mtls_mode, const char *client_ca_path)
{
   if (!srv || !cert_path || !cert_path[0])
      return -1;
   pthread_mutex_lock(&srv->ctx_mu);
   if (srv->ctx)
   {
      pthread_mutex_unlock(&srv->ctx_mu);
      return 0;
   }
   SSL_CTX *ctx = build_ctx(srv, cert_path, key_path, mtls_mode, client_ca_path);
   if (!ctx)
   {
      pthread_mutex_unlock(&srv->ctx_mu);
      return -1;
   }
   srv->ctx = ctx;
   int t1 = snprintf(srv->cert_path, sizeof(srv->cert_path), "%s", cert_path);
   int t2 = snprintf(srv->key_path, sizeof(srv->key_path), "%s", key_path ? key_path : "");
   snprintf(srv->client_ca_path, sizeof(srv->client_ca_path), "%s",
            client_ca_path ? client_ca_path : "");
   srv->mtls_mode = mtls_mode;
   if (t1 >= (int)sizeof(srv->cert_path) || t2 >= (int)sizeof(srv->key_path))
      srv_log(srv, 2, "TLS cert/key path too long to save — live cert reload may fail");
   pthread_mutex_unlock(&srv->ctx_mu);
   srv_log(srv, 1, "native TLS enabled (cert %s)", cert_path);
   return 0;
}

int ouro_server_tls_reload(ouro_server_tls_t *srv)
{
   if (!srv)
      return 0;
   pthread_mutex_lock(&srv->transition_mu);
   pthread_mutex_lock(&srv->ctx_mu);
   if (!srv->ctx)
   {
      pthread_mutex_unlock(&srv->ctx_mu);
      pthread_mutex_unlock(&srv->transition_mu);
      return 0;
   }
   char cert[OURO_TLS_PATH_MAX], key[OURO_TLS_PATH_MAX], ca[OURO_TLS_PATH_MAX];
   snprintf(cert, sizeof(cert), "%s", srv->cert_path);
   snprintf(key, sizeof(key), "%s", srv->key_path);
   snprintf(ca, sizeof(ca), "%s", srv->client_ca_path);
   int mtls = srv->mtls_mode;
   pthread_mutex_unlock(&srv->ctx_mu);

   SSL_CTX *nctx = build_ctx(srv, cert, key[0] ? key : NULL, mtls, ca[0] ? ca : NULL);
   if (!nctx)
   {
      srv_log(srv, 2, "TLS reload: new cert/key failed to load — keeping the current cert");
      pthread_mutex_unlock(&srv->transition_mu);
      return -1;
   }
   pthread_mutex_lock(&srv->ctx_mu);
   SSL_CTX *old = srv->ctx;
   srv->ctx = nctx;
   SSL_CTX_free(old);
   pthread_mutex_unlock(&srv->ctx_mu);
   pthread_mutex_unlock(&srv->transition_mu);
   srv_log(srv, 1, "TLS cert reloaded (cert %s)", cert);
   return 1;
}

int ouro_server_tls_mtls_mode(ouro_server_tls_t *srv)
{
   if (!srv)
      return 0;
   pthread_mutex_lock(&srv->ctx_mu);
   int mode = srv->mtls_mode;
   pthread_mutex_unlock(&srv->ctx_mu);
   return mode;
}

SSL_CTX *ouro_server_tls_prepare_required(ouro_server_tls_t *srv)
{
   if (!srv)
      return NULL;
   pthread_mutex_lock(&srv->transition_mu);
   pthread_mutex_lock(&srv->ctx_mu);
   if (!srv->ctx || srv->mtls_mode >= 2)
   {
      pthread_mutex_unlock(&srv->ctx_mu);
      pthread_mutex_unlock(&srv->transition_mu);
      return NULL;
   }
   char cert[OURO_TLS_PATH_MAX], key[OURO_TLS_PATH_MAX], ca[OURO_TLS_PATH_MAX];
   snprintf(cert, sizeof(cert), "%s", srv->cert_path);
   snprintf(key, sizeof(key), "%s", srv->key_path);
   snprintf(ca, sizeof(ca), "%s", srv->client_ca_path);
   pthread_mutex_unlock(&srv->ctx_mu);
   SSL_CTX *prepared = build_ctx(srv, cert, key[0] ? key : NULL, 2, ca[0] ? ca : NULL);
   if (!prepared)
      pthread_mutex_unlock(&srv->transition_mu);
   return prepared;
}

int ouro_server_tls_activate_required(ouro_server_tls_t *srv, SSL_CTX *prepared)
{
   if (!srv || !prepared)
      return -1;
   pthread_mutex_lock(&srv->ctx_mu);
   if (!srv->ctx)
   {
      pthread_mutex_unlock(&srv->ctx_mu);
      SSL_CTX_free(prepared);
      pthread_mutex_unlock(&srv->transition_mu);
      return -1;
   }
   if (srv->mtls_mode >= 2)
   {
      pthread_mutex_unlock(&srv->ctx_mu);
      SSL_CTX_free(prepared);
      pthread_mutex_unlock(&srv->transition_mu);
      return 0;
   }
   SSL_CTX *old = srv->ctx;
   srv->ctx = prepared;
   srv->mtls_mode = 2;
   SSL_CTX_free(old);
   pthread_mutex_unlock(&srv->ctx_mu);
   pthread_mutex_unlock(&srv->transition_mu);
   srv_log(srv, 1, "mTLS ramp advanced to required");
   return 1;
}

void ouro_server_tls_discard_prepared(ouro_server_tls_t *srv, SSL_CTX *prepared)
{
   if (srv && prepared)
   {
      SSL_CTX_free(prepared);
      pthread_mutex_unlock(&srv->transition_mu);
   }
}

SSL *ouro_server_tls_accept(ouro_server_tls_t *srv, int fd, int timeout_sec)
{
   if (!srv || fd < 0)
      return NULL;
   pthread_mutex_lock(&srv->ctx_mu);
   SSL *ssl = srv->ctx ? SSL_new(srv->ctx) : NULL;
   pthread_mutex_unlock(&srv->ctx_mu);
   return accept_with_ssl(fd, ssl, timeout_sec);
}
