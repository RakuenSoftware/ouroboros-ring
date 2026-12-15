#include "ouroboros/connection/pki.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct ouro_pki_ca
{
   pthread_mutex_t mu;
   EVP_PKEY *key;
   X509 *cert;
   char **revoked;
   int revoked_n;
   int revoked_cap;
};

/* --- crypto helpers --- */

static EVP_PKEY *gen_ec_key(void)
{
   return EVP_EC_gen("prime256v1");
}

static char *pem_private_key(EVP_PKEY *k)
{
   BIO *bio = BIO_new(BIO_s_mem());
   if (!bio)
      return NULL;
   char *out = NULL;
   if (PEM_write_bio_PrivateKey(bio, k, NULL, NULL, 0, NULL, NULL) == 1)
   {
      char *p = NULL;
      long n = BIO_get_mem_data(bio, &p);
      if (p && n > 0)
      {
         out = malloc((size_t)n + 1);
         if (out)
         {
            memcpy(out, p, (size_t)n);
            out[n] = '\0';
         }
      }
   }
   BIO_free(bio);
   return out;
}

static char *pem_cert(X509 *c)
{
   BIO *bio = BIO_new(BIO_s_mem());
   if (!bio)
      return NULL;
   char *out = NULL;
   if (PEM_write_bio_X509(bio, c) == 1)
   {
      char *p = NULL;
      long n = BIO_get_mem_data(bio, &p);
      if (p && n > 0)
      {
         out = malloc((size_t)n + 1);
         if (out)
         {
            memcpy(out, p, (size_t)n);
            out[n] = '\0';
         }
      }
   }
   BIO_free(bio);
   return out;
}

static EVP_PKEY *private_key_from_pem(const char *pem)
{
   BIO *bio = pem ? BIO_new_mem_buf(pem, -1) : NULL;
   EVP_PKEY *key = bio ? PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL) : NULL;
   BIO_free(bio);
   return key;
}

static int set_cert_subject_cn(X509 *cert, const char *cn, int also_issuer)
{
   X509_NAME *name = X509_NAME_new();
   if (!name)
      return -1;
   int ok = X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1,
                                       0) == 1 &&
            X509_set_subject_name(cert, name) == 1 &&
            (!also_issuer || X509_set_issuer_name(cert, name) == 1);
   X509_NAME_free(name);
   return ok ? 0 : -1;
}

static int add_ext(X509 *cert, X509 *issuer, int nid, const char *value)
{
   X509V3_CTX ctx;
   X509V3_set_ctx_nodb(&ctx);
   X509V3_set_ctx(&ctx, issuer ? issuer : cert, cert, NULL, NULL, 0);
   X509_EXTENSION *ex = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
   if (!ex)
      return -1;
   int rc = X509_add_ext(cert, ex, -1);
   X509_EXTENSION_free(ex);
   return rc == 1 ? 0 : -1;
}

static int set_random_serial(X509 *cert, char *hex_out, size_t hex_len)
{
   if (hex_out && hex_len)
      hex_out[0] = '\0';
   BIGNUM *bn = BN_new();
   if (!bn || !BN_rand(bn, 128, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY))
   {
      BN_free(bn);
      return -1;
   }
   ASN1_INTEGER *ai = BN_to_ASN1_INTEGER(bn, NULL);
   BN_free(bn);
   if (!ai)
      return -1;
   int set_ok = (X509_set_serialNumber(cert, ai) == 1);
   ASN1_INTEGER_free(ai);
   if (!set_ok)
      return -1;
   const ASN1_INTEGER *sn = X509_get0_serialNumber(cert);
   BIGNUM *back = sn ? ASN1_INTEGER_to_BN(sn, NULL) : NULL;
   char *hex = back ? BN_bn2hex(back) : NULL;
   int ok = 0;
   if (hex)
   {
      if (hex_out && hex_len)
         snprintf(hex_out, hex_len, "%s", hex);
      ok = 1;
      OPENSSL_free(hex);
   }
   if (back)
      BN_free(back);
   return ok ? 0 : -1;
}

/* --- SAN & CN helpers --- */

static const char *san_bare(const char *tok)
{
   if (strncmp(tok, "DNS:", 4) == 0)
      return tok + 4;
   if (strncmp(tok, "IP:", 3) == 0)
      return tok + 3;
   return tok;
}

static int san_is_ip(const char *tok)
{
   unsigned char ipbuf[16];
   return inet_pton(AF_INET, tok, ipbuf) == 1 || inet_pton(AF_INET6, tok, ipbuf) == 1;
}

void ouro_pki_resolve_server_cn(const char *cn_override, const char *extra_san,
                                const char *fallback_cn, char *out, size_t cap)
{
   if (!out || cap == 0)
      return;
   out[0] = '\0';

   if (cn_override && *cn_override)
   {
      snprintf(out, cap, "%s", cn_override);
      return;
   }

   if (extra_san && *extra_san)
   {
      char buf[512];
      snprintf(buf, sizeof(buf), "%s", extra_san);
      char *save = NULL;
      const char *first = NULL;
      for (char *tok = strtok_r(buf, ", ", &save); tok; tok = strtok_r(NULL, ", ", &save))
      {
         if (!*tok)
            continue;
         const char *bare = san_bare(tok);
         if (!*bare)
            continue;
         if (!first)
            first = bare;
         if (!san_is_ip(bare))
         {
            snprintf(out, cap, "%s", bare);
            return;
         }
      }
      if (first)
      {
         snprintf(out, cap, "%s", first);
         return;
      }
   }

   char host[256];
   if (gethostname(host, sizeof(host)) == 0 && host[0])
   {
      host[sizeof(host) - 1] = '\0';
      snprintf(out, cap, "%s", host);
      return;
   }
   snprintf(out, cap, "%s", (fallback_cn && *fallback_cn) ? fallback_cn : "localhost");
}

void ouro_pki_build_server_san(const char *cn, const char *extra, char *out, size_t cap)
{
   if (!out || cap == 0)
      return;
   const char *cnv = (cn && *cn) ? cn : "localhost";
   const char *cn_prefix = san_is_ip(cnv) ? "IP:" : "DNS:";
   int n = snprintf(out, cap, "%s%s,DNS:localhost,IP:127.0.0.1,IP:0:0:0:0:0:0:0:1", cn_prefix, cnv);
   if (n < 0 || (size_t)n >= cap)
   {
      out[cap - 1] = '\0';
      return;
   }
   if (!extra || !*extra)
      return;
   char buf[512];
   snprintf(buf, sizeof(buf), "%s", extra);
   char *save = NULL;
   for (char *tok = strtok_r(buf, ", ", &save); tok; tok = strtok_r(NULL, ", ", &save))
   {
      if (!*tok)
         continue;
      const char *prefix = "";
      if (strncmp(tok, "IP:", 3) != 0 && strncmp(tok, "DNS:", 4) != 0 &&
          strncmp(tok, "email:", 6) != 0 && strncmp(tok, "URI:", 4) != 0)
      {
         prefix = san_is_ip(tok) ? "IP:" : "DNS:";
      }
      size_t cur = strlen(out);
      int w = snprintf(out + cur, cap - cur, ",%s%s", prefix, tok);
      if (w < 0 || (size_t)w >= cap - cur)
      {
         out[cur] = '\0';
         break;
      }
   }
}

/* --- self-signed server cert & key file helpers --- */

int ouro_pki_generate_self_signed_server_cert(const char *cn, const char *san, int validity_days,
                                              char **cert_pem_out, char **key_pem_out)
{
   if (!cn || !cn[0] || !san || !san[0] || !cert_pem_out || !key_pem_out)
      return -1;
   *cert_pem_out = NULL;
   *key_pem_out = NULL;
   if (validity_days <= 0)
      validity_days = 3650;

   EVP_PKEY *key = gen_ec_key();
   if (!key)
      return -1;
   X509 *cert = X509_new();
   if (!cert)
   {
      EVP_PKEY_free(key);
      return -1;
   }

   int rc = -1;
   char serial[64] = "";
   X509_set_version(cert, 2);
   if (set_random_serial(cert, serial, sizeof(serial)) != 0 ||
       set_cert_subject_cn(cert, cn, 1) != 0 || !X509_gmtime_adj(X509_getm_notBefore(cert), 0) ||
       !X509_gmtime_adj(X509_getm_notAfter(cert), (long)validity_days * 24 * 3600) ||
       X509_set_pubkey(cert, key) != 1 ||
       add_ext(cert, NULL, NID_basic_constraints, "critical,CA:FALSE") != 0 ||
       add_ext(cert, NULL, NID_key_usage, "critical,digitalSignature,keyEncipherment") != 0 ||
       add_ext(cert, NULL, NID_ext_key_usage, "serverAuth") != 0 ||
       add_ext(cert, NULL, NID_subject_alt_name, san) != 0 ||
       X509_sign(cert, key, EVP_sha256()) == 0)
      goto done;

   char *kp = pem_private_key(key);
   char *cp = pem_cert(cert);
   if (!kp || !cp)
   {
      if (kp)
      {
         OPENSSL_cleanse(kp, strlen(kp));
         free(kp);
      }
      free(cp);
      goto done;
   }
   *cert_pem_out = cp;
   *key_pem_out = kp;
   rc = 0;

done:
   EVP_PKEY_free(key);
   X509_free(cert);
   return rc;
}

int ouro_pki_cert_matches_key_file(const char *cert_path, const char *key_pem)
{
   FILE *f = cert_path ? fopen(cert_path, "r") : NULL;
   X509 *cert = f ? PEM_read_X509(f, NULL, NULL, NULL) : NULL;
   if (f)
      fclose(f);
   EVP_PKEY *key = private_key_from_pem(key_pem);
   int ok = cert && key && X509_check_private_key(cert, key) == 1;
   EVP_PKEY_free(key);
   X509_free(cert);
   return ok ? 0 : -1;
}

int ouro_pki_private_keys_equal(const char *pem_a, const char *pem_b)
{
   EVP_PKEY *ka = private_key_from_pem(pem_a);
   EVP_PKEY *kb = private_key_from_pem(pem_b);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
   int equal = ka && kb && EVP_PKEY_eq(ka, kb) == 1;
#else
   int equal = ka && kb && EVP_PKEY_cmp(ka, kb) == 1;
#endif
   EVP_PKEY_free(ka);
   EVP_PKEY_free(kb);
   return equal;
}

int ouro_pki_read_bounded_key_file(const char *path, char *out, size_t cap)
{
   if (!path || !path[0] || !out || cap < 2)
      return -1;
   int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
   if (fd < 0)
      return -1;
   struct stat st;
   if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (size_t)st.st_size >= cap)
   {
      close(fd);
      return -1;
   }
   size_t off = 0, want = (size_t)st.st_size;
   while (off < want)
   {
      ssize_t n = read(fd, out + off, want - off);
      if (n < 0 && errno == EINTR)
         continue;
      if (n <= 0)
         break;
      off += (size_t)n;
   }
   close(fd);
   if (off != want)
   {
      OPENSSL_cleanse(out, cap);
      return -1;
   }
   out[off] = '\0';
   return 0;
}

int ouro_pki_erase_key_file(const char *path)
{
   if (!path || !path[0])
      return -1;
   int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
   if (fd < 0)
      return errno == ENOENT ? 0 : -1;
   struct stat st;
   if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_size < 0)
   {
      close(fd);
      return -1;
   }
   unsigned char zero[512] = {0};
   off_t left = st.st_size;
   while (left > 0)
   {
      size_t chunk = left > (off_t)sizeof(zero) ? sizeof(zero) : (size_t)left;
      ssize_t n = write(fd, zero, chunk);
      if (n < 0 && errno == EINTR)
         continue;
      if (n <= 0)
      {
         close(fd);
         return -1;
      }
      left -= n;
   }
   int rc = fsync(fd) == 0 && ftruncate(fd, 0) == 0 && fsync(fd) == 0 ? 0 : -1;
   close(fd);
   if (rc == 0 && unlink(path) != 0)
      rc = -1;
   return rc;
}

/* --- CA handle & issuance --- */

ouro_pki_ca_t *ouro_pki_ca_create(void)
{
   ouro_pki_ca_t *ca = calloc(1, sizeof(*ca));
   if (!ca)
      return NULL;
   pthread_mutex_init(&ca->mu, NULL);
   return ca;
}

void ouro_pki_ca_destroy(ouro_pki_ca_t *ca)
{
   if (!ca)
      return;
   pthread_mutex_lock(&ca->mu);
   EVP_PKEY_free(ca->key);
   X509_free(ca->cert);
   for (int i = 0; i < ca->revoked_n; i++)
      free(ca->revoked[i]);
   free(ca->revoked);
   ca->key = NULL;
   ca->cert = NULL;
   ca->revoked = NULL;
   ca->revoked_n = 0;
   ca->revoked_cap = 0;
   pthread_mutex_unlock(&ca->mu);
   pthread_mutex_destroy(&ca->mu);
   free(ca);
}

int ouro_pki_ca_is_loaded(ouro_pki_ca_t *ca)
{
   if (!ca)
      return 0;
   pthread_mutex_lock(&ca->mu);
   int loaded = (ca->key != NULL && ca->cert != NULL);
   pthread_mutex_unlock(&ca->mu);
   return loaded;
}

int ouro_pki_ca_load_cert_file_and_key_pem(ouro_pki_ca_t *ca, const char *cert_path,
                                           const char *key_pem)
{
   if (!ca || !cert_path || !cert_path[0] || !key_pem || !key_pem[0])
      return -1;
   EVP_PKEY *key = private_key_from_pem(key_pem);
   if (!key)
      return -1;
   FILE *f = fopen(cert_path, "r");
   X509 *cert = f ? PEM_read_X509(f, NULL, NULL, NULL) : NULL;
   if (f)
      fclose(f);
   if (!cert)
   {
      EVP_PKEY_free(key);
      return -1;
   }
   pthread_mutex_lock(&ca->mu);
   EVP_PKEY_free(ca->key);
   X509_free(ca->cert);
   ca->key = key;
   ca->cert = cert;
   pthread_mutex_unlock(&ca->mu);
   return 0;
}

int ouro_pki_ca_generate(ouro_pki_ca_t *ca, const char *cn, int validity_days, char **cert_pem_out,
                         char **key_pem_out)
{
   if (!ca || !cn || !cn[0] || !cert_pem_out || !key_pem_out)
      return -1;
   *cert_pem_out = NULL;
   *key_pem_out = NULL;
   if (validity_days <= 0)
      validity_days = 3650;

   EVP_PKEY *key = gen_ec_key();
   if (!key)
      return -1;
   X509 *cert = X509_new();
   if (!cert)
   {
      EVP_PKEY_free(key);
      return -1;
   }

   int rc = -1;
   char serial[64] = "";
   X509_set_version(cert, 2);
   if (set_random_serial(cert, serial, sizeof(serial)) != 0 ||
       set_cert_subject_cn(cert, cn, 1) != 0 || !X509_gmtime_adj(X509_getm_notBefore(cert), 0) ||
       !X509_gmtime_adj(X509_getm_notAfter(cert), (long)validity_days * 24 * 3600) ||
       X509_set_pubkey(cert, key) != 1 ||
       add_ext(cert, NULL, NID_basic_constraints, "critical,CA:TRUE") != 0 ||
       add_ext(cert, NULL, NID_key_usage, "critical,keyCertSign,cRLSign") != 0 ||
       X509_sign(cert, key, EVP_sha256()) == 0)
      goto done;

   char *kp = pem_private_key(key);
   char *cp = pem_cert(cert);
   if (!kp || !cp)
   {
      if (kp)
      {
         OPENSSL_cleanse(kp, strlen(kp));
         free(kp);
      }
      free(cp);
      goto done;
   }

   pthread_mutex_lock(&ca->mu);
   EVP_PKEY_free(ca->key);
   X509_free(ca->cert);
   ca->key = key;
   ca->cert = cert;
   key = NULL;
   cert = NULL;
   pthread_mutex_unlock(&ca->mu);

   *cert_pem_out = cp;
   *key_pem_out = kp;
   rc = 0;

done:
   EVP_PKEY_free(key);
   X509_free(cert);
   return rc;
}

int ouro_pki_ca_issue_client(ouro_pki_ca_t *ca, const char *cn, int validity_days, char *cert_pem,
                             size_t cert_len, char *key_pem, size_t key_len, char *serial_out,
                             size_t serial_len)
{
   if (!ca || !cn || !cn[0] || !cert_pem || !key_pem || !serial_out || cert_len == 0 ||
       key_len == 0 || serial_len == 0)
      return -1;
   if (validity_days <= 0)
      validity_days = 90;
   cert_pem[0] = key_pem[0] = serial_out[0] = '\0';

   pthread_mutex_lock(&ca->mu);
   int rc = -1;
   EVP_PKEY *key = NULL;
   X509 *cert = NULL;
   if (!ca->key || !ca->cert)
      goto done;

   key = gen_ec_key();
   cert = key ? X509_new() : NULL;
   char serial[64] = "";
   if (!cert)
      goto done;

   X509_set_version(cert, 2);
   if (set_random_serial(cert, serial, sizeof(serial)) != 0 ||
       set_cert_subject_cn(cert, cn, 0) != 0 ||
       X509_set_issuer_name(cert, X509_get_subject_name(ca->cert)) != 1 ||
       !X509_gmtime_adj(X509_getm_notBefore(cert), 0) ||
       !X509_gmtime_adj(X509_getm_notAfter(cert), (long)validity_days * 24 * 3600) ||
       X509_set_pubkey(cert, key) != 1 ||
       add_ext(cert, ca->cert, NID_basic_constraints, "critical,CA:FALSE") != 0 ||
       add_ext(cert, ca->cert, NID_key_usage, "critical,digitalSignature") != 0 ||
       add_ext(cert, ca->cert, NID_ext_key_usage, "clientAuth") != 0 ||
       X509_sign(cert, ca->key, EVP_sha256()) == 0)
      goto done;

   char *cp = pem_cert(cert);
   char *kp = pem_private_key(key);
   if (cp && kp && strlen(cp) < cert_len && strlen(kp) < key_len && strlen(serial) < serial_len)
   {
      snprintf(cert_pem, cert_len, "%s", cp);
      snprintf(key_pem, key_len, "%s", kp);
      snprintf(serial_out, serial_len, "%s", serial);
      rc = 0;
   }
   if (kp)
      OPENSSL_cleanse(kp, strlen(kp));
   free(cp);
   free(kp);

done:
   EVP_PKEY_free(key);
   X509_free(cert);
   pthread_mutex_unlock(&ca->mu);
   return rc;
}

int ouro_pki_ca_sign_client_csr(ouro_pki_ca_t *ca, const char *cn, int validity_days,
                                const char *csr_pem, char *cert_pem, size_t cert_len,
                                char *serial_out, size_t serial_len)
{
   if (!ca || !cn || !cn[0] || !csr_pem || !cert_pem || !serial_out || cert_len == 0 ||
       serial_len == 0)
      return -1;
   if (validity_days <= 0)
      validity_days = 90;
   cert_pem[0] = serial_out[0] = '\0';

   BIO *bio = BIO_new_mem_buf(csr_pem, -1);
   X509_REQ *req = bio ? PEM_read_bio_X509_REQ(bio, NULL, NULL, NULL) : NULL;
   if (bio)
      BIO_free(bio);
   EVP_PKEY *pub = req ? X509_REQ_get_pubkey(req) : NULL;
   if (!req || !pub || X509_REQ_verify(req, pub) != 1)
   {
      EVP_PKEY_free(pub);
      X509_REQ_free(req);
      return -1;
   }

   pthread_mutex_lock(&ca->mu);
   int rc = -1;
   X509 *cert = NULL;
   if (!ca->key || !ca->cert)
      goto done;

   cert = X509_new();
   char serial[64] = "";
   if (!cert || X509_set_version(cert, 2) != 1 ||
       set_random_serial(cert, serial, sizeof(serial)) != 0 ||
       set_cert_subject_cn(cert, cn, 0) != 0 ||
       X509_set_issuer_name(cert, X509_get_subject_name(ca->cert)) != 1 ||
       !X509_gmtime_adj(X509_getm_notBefore(cert), 0) ||
       !X509_gmtime_adj(X509_getm_notAfter(cert), (long)validity_days * 24 * 3600) ||
       X509_set_pubkey(cert, pub) != 1 ||
       add_ext(cert, ca->cert, NID_basic_constraints, "critical,CA:FALSE") != 0 ||
       add_ext(cert, ca->cert, NID_key_usage, "critical,digitalSignature") != 0 ||
       add_ext(cert, ca->cert, NID_ext_key_usage, "clientAuth") != 0 ||
       X509_sign(cert, ca->key, EVP_sha256()) == 0)
      goto done;

   char *cp = pem_cert(cert);
   if (cp && strlen(cp) < cert_len && strlen(serial) < serial_len)
   {
      snprintf(cert_pem, cert_len, "%s", cp);
      snprintf(serial_out, serial_len, "%s", serial);
      rc = 0;
   }
   free(cp);

done:
   X509_free(cert);
   pthread_mutex_unlock(&ca->mu);
   EVP_PKEY_free(pub);
   X509_REQ_free(req);
   return rc;
}

/* --- revocation snapshot --- */

void ouro_pki_ca_revoked_clear(ouro_pki_ca_t *ca)
{
   if (!ca)
      return;
   pthread_mutex_lock(&ca->mu);
   for (int i = 0; i < ca->revoked_n; i++)
      free(ca->revoked[i]);
   ca->revoked_n = 0;
   pthread_mutex_unlock(&ca->mu);
}

int ouro_pki_ca_revoked_add(ouro_pki_ca_t *ca, const char *serial)
{
   if (!ca || !serial || !serial[0])
      return -1;
   pthread_mutex_lock(&ca->mu);
   for (int i = 0; i < ca->revoked_n; i++)
   {
      if (strcmp(ca->revoked[i], serial) == 0)
      {
         pthread_mutex_unlock(&ca->mu);
         return 0;
      }
   }
   if (ca->revoked_n == ca->revoked_cap)
   {
      int cap = ca->revoked_cap ? ca->revoked_cap * 2 : 16;
      char **nb = realloc(ca->revoked, (size_t)cap * sizeof(char *));
      if (!nb)
      {
         pthread_mutex_unlock(&ca->mu);
         return -1;
      }
      ca->revoked = nb;
      ca->revoked_cap = cap;
   }
   char *dup = strdup(serial);
   if (!dup)
   {
      pthread_mutex_unlock(&ca->mu);
      return -1;
   }
   ca->revoked[ca->revoked_n++] = dup;
   pthread_mutex_unlock(&ca->mu);
   return 0;
}

int ouro_pki_ca_is_revoked(ouro_pki_ca_t *ca, const char *serial)
{
   if (!ca || !serial || !serial[0])
      return 0;
   int revoked = 0;
   pthread_mutex_lock(&ca->mu);
   for (int i = 0; i < ca->revoked_n; i++)
   {
      if (strcmp(ca->revoked[i], serial) == 0)
      {
         revoked = 1;
         break;
      }
   }
   pthread_mutex_unlock(&ca->mu);
   return revoked;
}
