#include "ouroboros/connection/pki.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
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

/* --- Stateless PEM-in/PEM-out RSA-2048 X.509 helpers --- */

static int pem_into_buf_x509(X509 *cert, char *out, size_t cap)
{
   BIO *bio = BIO_new(BIO_s_mem());
   if (!bio)
      return -1;
   int rc = -1;
   if (PEM_write_bio_X509(bio, cert) == 1)
   {
      BUF_MEM *bm = NULL;
      BIO_get_mem_ptr(bio, &bm);
      if (bm && bm->length > 0 && bm->length < cap)
      {
         memcpy(out, bm->data, bm->length);
         out[bm->length] = '\0';
         rc = 0;
      }
   }
   BIO_free(bio);
   return rc;
}

static int pem_into_buf_key(EVP_PKEY *key, char *out, size_t cap)
{
   BIO *bio = BIO_new(BIO_s_mem());
   if (!bio)
      return -1;
   int rc = -1;
   if (PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL) == 1)
   {
      BUF_MEM *bm = NULL;
      BIO_get_mem_ptr(bio, &bm);
      if (bm && bm->length > 0 && bm->length < cap)
      {
         memcpy(out, bm->data, bm->length);
         out[bm->length] = '\0';
         rc = 0;
      }
   }
   BIO_free(bio);
   return rc;
}

static X509 *x509_from_pem_str(const char *pem)
{
   if (!pem || !pem[0])
      return NULL;
   BIO *bio = BIO_new_mem_buf(pem, -1);
   if (!bio)
      return NULL;
   X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
   BIO_free(bio);
   return cert;
}

static int set_random_serial64(X509 *cert)
{
   unsigned char bytes[8];
   if (RAND_bytes(bytes, sizeof(bytes)) != 1)
      return 0;
   bytes[0] &= 0x7F;
   BIGNUM *bn = BN_bin2bn(bytes, sizeof(bytes), NULL);
   if (!bn)
      return 0;
   ASN1_INTEGER *serial = BN_to_ASN1_INTEGER(bn, NULL);
   BN_free(bn);
   if (!serial)
      return 0;
   int rc = X509_set_serialNumber(cert, serial);
   ASN1_INTEGER_free(serial);
   return rc == 1;
}

static int add_custom_octet_ext(X509 *cert, const char *oid_str, const char *val_str)
{
   ASN1_OBJECT *oid = OBJ_txt2obj(oid_str, 1);
   ASN1_OCTET_STRING *value = ASN1_OCTET_STRING_new();
   X509_EXTENSION *ext = NULL;
   int ok = oid && value &&
            ASN1_OCTET_STRING_set(value, (const unsigned char *)val_str, (int)strlen(val_str)) == 1 &&
            (ext = X509_EXTENSION_create_by_OBJ(NULL, oid, 0, value)) != NULL &&
            X509_add_ext(cert, ext, -1) == 1;
   X509_EXTENSION_free(ext);
   ASN1_OCTET_STRING_free(value);
   ASN1_OBJECT_free(oid);
   return ok;
}

static X509_REQ *rsa_csr_parse_verify(const char *csr_pem)
{
   if (!csr_pem || !csr_pem[0])
      return NULL;
   X509_REQ *req = NULL;
   BIO *bio = BIO_new_mem_buf(csr_pem, -1);
   if (bio)
   {
      req = PEM_read_bio_X509_REQ(bio, NULL, NULL, NULL);
      BIO_free(bio);
   }
   if (!req)
      return NULL;
   EVP_PKEY *pub = X509_REQ_get_pubkey(req);
   int ok = pub && X509_REQ_verify(req, pub) == 1 && EVP_PKEY_get_base_id(pub) == EVP_PKEY_RSA &&
            EVP_PKEY_get_bits(pub) >= 2048;
   EVP_PKEY_free(pub);
   if (!ok)
   {
      X509_REQ_free(req);
      return NULL;
   }
   return req;
}

int ouro_pki_rsa_ca_generate(const char *cn, long valid_secs, char *cert_pem_out, size_t cert_cap,
                             char *key_pem_out, size_t key_cap)
{
   if (!cn || !cn[0] || valid_secs <= 0 || !cert_pem_out || !key_pem_out || cert_cap < 2 ||
       key_cap < 2)
      return -1;
   cert_pem_out[0] = '\0';
   key_pem_out[0] = '\0';

   int rc = -1;
   EVP_PKEY *key = EVP_RSA_gen(2048);
   X509 *cert = X509_new();
   if (!key || !cert)
      goto done;

   X509_set_version(cert, 2);
   if (!set_random_serial64(cert))
      goto done;
   X509_gmtime_adj(X509_getm_notBefore(cert), 0);
   X509_gmtime_adj(X509_getm_notAfter(cert), valid_secs);
   if (X509_set_pubkey(cert, key) != 1)
      goto done;

   if (set_cert_subject_cn(cert, cn, 1) != 0)
      goto done;

   if (add_ext(cert, cert, NID_basic_constraints, "critical,CA:TRUE") != 0 ||
       add_ext(cert, cert, NID_key_usage, "critical,keyCertSign,cRLSign") != 0 ||
       add_ext(cert, cert, NID_subject_key_identifier, "hash") != 0 ||
       add_ext(cert, cert, NID_authority_key_identifier, "keyid:always") != 0)
      goto done;

   if (X509_sign(cert, key, EVP_sha256()) == 0)
      goto done;

   if (pem_into_buf_x509(cert, cert_pem_out, cert_cap) != 0 ||
       pem_into_buf_key(key, key_pem_out, key_cap) != 0)
      goto done;
   rc = 0;

done:
   if (rc != 0)
   {
      OPENSSL_cleanse(cert_pem_out, cert_cap);
      OPENSSL_cleanse(key_pem_out, key_cap);
   }
   X509_free(cert);
   EVP_PKEY_free(key);
   return rc;
}

int ouro_pki_cert_fingerprint_sha256(const char *cert_pem, char *hex_out, size_t cap)
{
   if (!hex_out || cap < OURO_PKI_FP_HEX_CAP)
      return -1;
   X509 *cert = x509_from_pem_str(cert_pem);
   if (!cert)
      return -1;
   unsigned char md[EVP_MAX_MD_SIZE];
   unsigned int mdlen = 0;
   int rc = -1;
   if (X509_digest(cert, EVP_sha256(), md, &mdlen) == 1 && mdlen == 32)
   {
      for (unsigned int i = 0; i < mdlen; i++)
         snprintf(hex_out + i * 2, 3, "%02x", md[i]);
      hex_out[mdlen * 2] = '\0';
      rc = 0;
   }
   X509_free(cert);
   return rc;
}

int ouro_pki_cert_metadata(const char *cert_pem, char *issuer_out, size_t issuer_cap,
                           char *serial_out, size_t serial_cap)
{
   if ((issuer_out && issuer_cap == 0) || (serial_out && serial_cap == 0))
      return -1;
   X509 *cert = x509_from_pem_str(cert_pem);
   if (!cert)
      return -1;
   int rc = -1;
   char *issuer = X509_NAME_oneline(X509_get_issuer_name(cert), NULL, 0);
   const ASN1_INTEGER *asn1_serial = X509_get0_serialNumber(cert);
   BIGNUM *bn = asn1_serial ? ASN1_INTEGER_to_BN(asn1_serial, NULL) : NULL;
   char *serial = bn ? BN_bn2hex(bn) : NULL;
   if (!issuer || !issuer[0] || !serial || !serial[0])
      goto done;
   if ((issuer_out && strlen(issuer) >= issuer_cap) || (serial_out && strlen(serial) >= serial_cap))
      goto done;
   if (issuer_out)
      memcpy(issuer_out, issuer, strlen(issuer) + 1);
   if (serial_out)
      memcpy(serial_out, serial, strlen(serial) + 1);
   rc = 0;
done:
   OPENSSL_free(serial);
   BN_free(bn);
   OPENSSL_free(issuer);
   X509_free(cert);
   return rc;
}

int ouro_pki_rsa_generate_csr(const char *subject_cn, char *csr_pem_out, size_t csr_cap,
                              char *key_pem_out, size_t key_cap)
{
   if (csr_pem_out && csr_cap)
      csr_pem_out[0] = '\0';
   if (key_pem_out && key_cap)
      key_pem_out[0] = '\0';
   if (!subject_cn || !subject_cn[0] || strlen(subject_cn) > 255 || !csr_pem_out || csr_cap < 2 ||
       !key_pem_out || key_cap < 2)
      return -1;

   int rc = -1;
   EVP_PKEY *key = EVP_RSA_gen(2048);
   X509_REQ *request = X509_REQ_new();
   BIO *bio = NULL;
   BUF_MEM *memory = NULL;
   if (!key || !request || X509_REQ_set_version(request, 0L) != 1)
      goto done;
   X509_NAME *subject = X509_NAME_new();
   int sub_ok = subject &&
                X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                                           (const unsigned char *)subject_cn, -1, -1, 0) == 1 &&
                X509_REQ_set_subject_name(request, subject) == 1;
   X509_NAME_free(subject);
   if (!sub_ok || X509_REQ_set_pubkey(request, key) != 1 ||
       X509_REQ_sign(request, key, EVP_sha256()) <= 0)
      goto done;
   bio = BIO_new(BIO_s_mem());
   if (!bio || PEM_write_bio_X509_REQ(bio, request) != 1 || BIO_get_mem_ptr(bio, &memory) <= 0 ||
       !memory || memory->length + 1 > csr_cap ||
       pem_into_buf_key(key, key_pem_out, key_cap) != 0)
      goto done;
   memcpy(csr_pem_out, memory->data, memory->length);
   csr_pem_out[memory->length] = '\0';
   rc = 0;

done:
   if (rc != 0)
   {
      if (csr_pem_out && csr_cap)
         csr_pem_out[0] = '\0';
      if (key_pem_out && key_cap)
         key_pem_out[0] = '\0';
   }
   BIO_free(bio);
   X509_REQ_free(request);
   EVP_PKEY_free(key);
   return rc;
}

int ouro_pki_rsa_csr_validate(const char *csr_pem)
{
   X509_REQ *req = rsa_csr_parse_verify(csr_pem);
   if (!req)
      return -1;
   X509_REQ_free(req);
   return 0;
}

int ouro_pki_rsa_issue_client_cert(const char *ca_cert_pem, const char *ca_key_pem,
                                   const char *subject_cn, long valid_secs, char *cert_pem_out,
                                   size_t cert_cap, char *key_pem_out, size_t key_cap)
{
   if (!ca_cert_pem || !ca_key_pem || !subject_cn || !subject_cn[0] || !cert_pem_out ||
       !key_pem_out || valid_secs <= 0)
      return -1;

   int rc = -1;
   EVP_PKEY *ca_key = private_key_from_pem(ca_key_pem);
   X509 *ca_cert = x509_from_pem_str(ca_cert_pem);
   EVP_PKEY *client_key = EVP_RSA_gen(2048);
   X509 *cert = X509_new();
   if (!ca_key || !ca_cert || !client_key || !cert)
      goto done;

   X509_set_version(cert, 2);
   if (!set_random_serial64(cert))
      goto done;
   X509_gmtime_adj(X509_getm_notBefore(cert), 0);
   X509_gmtime_adj(X509_getm_notAfter(cert), valid_secs);
   if (X509_set_pubkey(cert, client_key) != 1)
      goto done;

   if (set_cert_subject_cn(cert, subject_cn, 0) != 0 ||
       X509_set_issuer_name(cert, X509_get_subject_name(ca_cert)) != 1)
      goto done;

   if (add_ext(cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE") != 0 ||
       add_ext(cert, ca_cert, NID_key_usage, "critical,digitalSignature") != 0 ||
       add_ext(cert, ca_cert, NID_ext_key_usage, "clientAuth") != 0 ||
       add_ext(cert, ca_cert, NID_subject_key_identifier, "hash") != 0 ||
       add_ext(cert, ca_cert, NID_authority_key_identifier, "keyid:always") != 0)
      goto done;

   if (X509_sign(cert, ca_key, EVP_sha256()) == 0)
      goto done;

   if (pem_into_buf_x509(cert, cert_pem_out, cert_cap) != 0 ||
       pem_into_buf_key(client_key, key_pem_out, key_cap) != 0)
      goto done;
   rc = 0;

done:
   if (rc != 0)
   {
      if (cert_cap)
         cert_pem_out[0] = '\0';
      if (key_cap)
         key_pem_out[0] = '\0';
   }
   X509_free(cert);
   X509_free(ca_cert);
   EVP_PKEY_free(client_key);
   EVP_PKEY_free(ca_key);
   return rc;
}

int ouro_pki_rsa_issue_server_cert(const char *ca_cert_pem, const char *ca_key_pem,
                                   const char *host, long valid_secs, char *cert_pem_out,
                                   size_t cert_cap, char *key_pem_out, size_t key_cap)
{
   if (!ca_cert_pem || !ca_key_pem || !host || !host[0] || !cert_pem_out || !key_pem_out ||
       valid_secs <= 0)
      return -1;

   int rc = -1;
   EVP_PKEY *ca_key = private_key_from_pem(ca_key_pem);
   X509 *ca_cert = x509_from_pem_str(ca_cert_pem);
   EVP_PKEY *srv_key = EVP_RSA_gen(2048);
   X509 *cert = X509_new();
   if (!ca_key || !ca_cert || !srv_key || !cert)
      goto done;

   X509_set_version(cert, 2);
   if (!set_random_serial64(cert))
      goto done;
   X509_gmtime_adj(X509_getm_notBefore(cert), 0);
   X509_gmtime_adj(X509_getm_notAfter(cert), valid_secs);
   if (X509_set_pubkey(cert, srv_key) != 1)
      goto done;

   if (set_cert_subject_cn(cert, host, 0) != 0 ||
       X509_set_issuer_name(cert, X509_get_subject_name(ca_cert)) != 1)
      goto done;

   {
      const char *kind = san_is_ip(host) ? "IP" : "DNS";
      char san[300];
      int n = snprintf(san, sizeof(san), "%s:%s", kind, host);
      if (n < 0 || (size_t)n >= sizeof(san) ||
          add_ext(cert, ca_cert, NID_subject_alt_name, san) != 0)
         goto done;
   }

   if (add_ext(cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE") != 0 ||
       add_ext(cert, ca_cert, NID_key_usage, "critical,digitalSignature,keyEncipherment") != 0 ||
       add_ext(cert, ca_cert, NID_ext_key_usage, "serverAuth") != 0 ||
       add_ext(cert, ca_cert, NID_subject_key_identifier, "hash") != 0 ||
       add_ext(cert, ca_cert, NID_authority_key_identifier, "keyid:always") != 0)
      goto done;

   if (X509_sign(cert, ca_key, EVP_sha256()) == 0)
      goto done;

   if (pem_into_buf_x509(cert, cert_pem_out, cert_cap) != 0 ||
       pem_into_buf_key(srv_key, key_pem_out, key_cap) != 0)
      goto done;
   rc = 0;

done:
   if (rc != 0)
   {
      if (cert_cap)
         cert_pem_out[0] = '\0';
      if (key_cap)
         key_pem_out[0] = '\0';
   }
   X509_free(cert);
   X509_free(ca_cert);
   EVP_PKEY_free(srv_key);
   EVP_PKEY_free(ca_key);
   return rc;
}

int ouro_pki_rsa_sign_csr(const char *ca_cert_pem, const char *ca_key_pem, const char *csr_pem,
                          const char *subject_cn, long valid_secs, int is_server_auth,
                          const char *custom_oid, const char *custom_ext_value, char *cert_pem_out,
                          size_t cert_cap)
{
   if (!ca_cert_pem || !ca_key_pem || !subject_cn || !subject_cn[0] || !cert_pem_out ||
       valid_secs <= 0)
      return -1;

   int rc = -1;
   EVP_PKEY *ca_key = private_key_from_pem(ca_key_pem);
   X509 *ca_cert = x509_from_pem_str(ca_cert_pem);
   X509 *cert = X509_new();
   X509_REQ *req = rsa_csr_parse_verify(csr_pem);
   EVP_PKEY *req_pub = NULL;

   if (!ca_key || !ca_cert || !cert || !req)
      goto done;

   req_pub = X509_REQ_get_pubkey(req);
   if (!req_pub)
      goto done;

   X509_set_version(cert, 2);
   if (!set_random_serial64(cert))
      goto done;
   X509_gmtime_adj(X509_getm_notBefore(cert), 0);
   X509_gmtime_adj(X509_getm_notAfter(cert), valid_secs);
   if (X509_set_pubkey(cert, req_pub) != 1)
      goto done;

   if (set_cert_subject_cn(cert, subject_cn, 0) != 0 ||
       X509_set_issuer_name(cert, X509_get_subject_name(ca_cert)) != 1)
      goto done;

   if (is_server_auth)
   {
      const char *kind = san_is_ip(subject_cn) ? "IP" : "DNS";
      char san[300];
      int n = snprintf(san, sizeof(san), "%s:%s", kind, subject_cn);
      if (n < 0 || (size_t)n >= sizeof(san) ||
          add_ext(cert, ca_cert, NID_subject_alt_name, san) != 0)
         goto done;
   }

   if (custom_oid && custom_oid[0] && custom_ext_value && custom_ext_value[0])
   {
      if (!add_custom_octet_ext(cert, custom_oid, custom_ext_value))
         goto done;
   }

   const char *key_usage = is_server_auth ? "critical,digitalSignature,keyEncipherment"
                                          : "critical,digitalSignature";
   const char *eku = is_server_auth ? "serverAuth" : "clientAuth";
   if (add_ext(cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE") != 0 ||
       add_ext(cert, ca_cert, NID_key_usage, key_usage) != 0 ||
       add_ext(cert, ca_cert, NID_ext_key_usage, eku) != 0 ||
       add_ext(cert, ca_cert, NID_subject_key_identifier, "hash") != 0 ||
       add_ext(cert, ca_cert, NID_authority_key_identifier, "keyid:always") != 0)
      goto done;

   if (X509_sign(cert, ca_key, EVP_sha256()) == 0)
      goto done;

   if (pem_into_buf_x509(cert, cert_pem_out, cert_cap) != 0)
      goto done;
   rc = 0;

done:
   if (rc != 0 && cert_cap)
      cert_pem_out[0] = '\0';
   EVP_PKEY_free(req_pub);
   X509_REQ_free(req);
   X509_free(cert);
   X509_free(ca_cert);
   EVP_PKEY_free(ca_key);
   return rc;
}

int ouro_pki_rsa_sign_role_pair_csrs(const char *ca_cert_pem, const char *ca_key_pem,
                                     const char *client_csr_pem, const char *client_subject,
                                     const char *server_csr_pem, const char *server_subject,
                                     long valid_secs, char *client_cert_out,
                                     size_t client_cert_cap, char *server_cert_out,
                                     size_t server_cert_cap)
{
   if (client_cert_out && client_cert_cap)
      client_cert_out[0] = '\0';
   if (server_cert_out && server_cert_cap)
      server_cert_out[0] = '\0';
   if (!ca_cert_pem || !ca_key_pem || !client_csr_pem || !client_subject || !server_csr_pem ||
       !server_subject || !client_cert_out || !client_cert_cap || !server_cert_out ||
       !server_cert_cap)
      return -1;

   X509_REQ *client_req = rsa_csr_parse_verify(client_csr_pem);
   X509_REQ *server_req = rsa_csr_parse_verify(server_csr_pem);
   EVP_PKEY *client_key = client_req ? X509_REQ_get_pubkey(client_req) : NULL;
   EVP_PKEY *server_key = server_req ? X509_REQ_get_pubkey(server_req) : NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
   int distinct = client_key && server_key && EVP_PKEY_eq(client_key, server_key) == 0;
#else
   int distinct = client_key && server_key && EVP_PKEY_cmp(client_key, server_key) == 0;
#endif
   EVP_PKEY_free(client_key);
   EVP_PKEY_free(server_key);
   X509_REQ_free(client_req);
   X509_REQ_free(server_req);
   if (!distinct)
      return -1;

   if (ouro_pki_rsa_sign_csr(ca_cert_pem, ca_key_pem, client_csr_pem, client_subject, valid_secs, 0,
                             NULL, NULL, client_cert_out, client_cert_cap) != 0 ||
       ouro_pki_rsa_sign_csr(ca_cert_pem, ca_key_pem, server_csr_pem, server_subject, valid_secs, 1,
                             NULL, NULL, server_cert_out, server_cert_cap) != 0)
   {
      OPENSSL_cleanse(client_cert_out, client_cert_cap);
      OPENSSL_cleanse(server_cert_out, server_cert_cap);
      return -1;
   }
   return 0;
}

int ouro_pki_verify_cert_chain(const char *ca_cert_pem, const char *leaf_cert_pem)
{
   X509 *ca = x509_from_pem_str(ca_cert_pem);
   X509 *leaf = x509_from_pem_str(leaf_cert_pem);
   X509_STORE *store = NULL;
   X509_STORE_CTX *ctx = NULL;
   int trusted = 0;

   if (!ca || !leaf)
      goto done;
   store = X509_STORE_new();
   ctx = X509_STORE_CTX_new();
   if (!store || !ctx)
      goto done;
   if (X509_STORE_add_cert(store, ca) != 1)
      goto done;
   if (X509_STORE_CTX_init(ctx, store, leaf, NULL) != 1)
      goto done;
   trusted = (X509_verify_cert(ctx) == 1);

done:
   X509_STORE_CTX_free(ctx);
   X509_STORE_free(store);
   X509_free(leaf);
   X509_free(ca);
   return trusted ? 1 : 0;
}
