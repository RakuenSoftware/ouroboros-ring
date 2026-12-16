#include "pki_internal.h"

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>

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
