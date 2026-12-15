/* witness_signer.c: HKDF-SHA256 -> mlock'd Ed25519 deterministic signer. */
#include "ouroboros/connection/witness_signer.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/sha.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

static int derive_seed(const uint8_t kek[32], const char *seed_info, uint8_t seed[32])
{
    if (!seed_info || !seed_info[0])
        return -1;
    int rc = -1;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    size_t outlen = 32;
    if (c && EVP_PKEY_derive_init(c) == 1 &&
        EVP_PKEY_CTX_set_hkdf_md(c, EVP_sha256()) == 1 &&
        EVP_PKEY_CTX_set1_hkdf_key(c, kek, 32) == 1 &&
        EVP_PKEY_CTX_add1_hkdf_info(c, (const unsigned char *)seed_info,
                                    (int)strlen(seed_info)) == 1 &&
        EVP_PKEY_derive(c, seed, &outlen) == 1 && outlen == 32)
        rc = 0;
    EVP_PKEY_CTX_free(c);
    if (rc != 0)
        OPENSSL_cleanse(seed, 32);
    return rc;
}

static int key_id_from_pub(const char *id_label, const uint8_t pub[32], uint8_t key_id[16])
{
    if (!id_label)
        return -1;
    size_t label_len = strlen(id_label);
    if (label_len > 256)
        return -1;
    uint8_t buf[256 + 32];
    uint8_t full[32];
    memcpy(buf, id_label, label_len);
    memcpy(buf + label_len, pub, 32);
    SHA256(buf, label_len + 32, full);
    memcpy(key_id, full, 16);
    return 0;
}

int ouro_witness_signer_identity_from_kek(const uint8_t kek[32], const char *seed_info,
                                          const char *id_label, uint8_t pub[32],
                                          uint8_t key_id[16])
{
    if (!kek || !seed_info || !id_label || !pub || !key_id)
        return -1;
    OPENSSL_cleanse(pub, 32);
    OPENSSL_cleanse(key_id, 16);
    uint8_t seed[32];
    if (derive_seed(kek, seed_info, seed) != 0)
        return -1;
    (void)mlock(seed, sizeof(seed));
    int rc = -1;
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    if (pkey) {
        size_t publen = 32;
        if (EVP_PKEY_get_raw_public_key(pkey, pub, &publen) == 1 && publen == 32 &&
            key_id_from_pub(id_label, pub, key_id) == 0)
            rc = 0;
        EVP_PKEY_free(pkey);
    }
    OPENSSL_cleanse(seed, sizeof(seed));
    (void)munlock(seed, sizeof(seed));
    if (rc != 0) {
        OPENSSL_cleanse(pub, 32);
        OPENSSL_cleanse(key_id, 16);
    }
    return rc;
}

int ouro_witness_signer_sign_from_kek(const uint8_t kek[32], const char *seed_info,
                                      const uint8_t *msg, size_t msg_len, uint8_t sig[64])
{
    if (!kek || !seed_info || (!msg && msg_len) || !sig)
        return -1;
    OPENSSL_cleanse(sig, 64);
    uint8_t seed[32];
    if (derive_seed(kek, seed_info, seed) != 0)
        return -1;
    (void)mlock(seed, sizeof(seed));
    int rc = -1;
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (pkey && ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) == 1) {
        size_t siglen = 64;
        if (EVP_DigestSign(ctx, sig, &siglen, msg, msg_len) == 1 && siglen == 64)
            rc = 0;
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    OPENSSL_cleanse(seed, sizeof(seed));
    (void)munlock(seed, sizeof(seed));
    if (rc != 0)
        OPENSSL_cleanse(sig, 64);
    return rc;
}
