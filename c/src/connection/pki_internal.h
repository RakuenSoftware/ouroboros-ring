#ifndef OUROBOROS_CONNECTION_PKI_INTERNAL_H
#define OUROBOROS_CONNECTION_PKI_INTERNAL_H

#include "ouroboros/connection/pki.h"

#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <string.h>

static inline EVP_PKEY *private_key_from_pem(const char *pem)
{
   BIO *bio = pem ? BIO_new_mem_buf(pem, -1) : NULL;
   EVP_PKEY *key = bio ? PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL) : NULL;
   BIO_free(bio);
   return key;
}

static inline int set_cert_subject_cn(X509 *cert, const char *cn, int also_issuer)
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

static inline int add_ext(X509 *cert, X509 *issuer, int nid, const char *value)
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

static inline int san_is_ip(const char *tok)
{
   struct in_addr a4;
   struct in6_addr a6;
   return inet_pton(AF_INET, tok, &a4) == 1 || inet_pton(AF_INET6, tok, &a6) == 1;
}

#endif /* OUROBOROS_CONNECTION_PKI_INTERNAL_H */
