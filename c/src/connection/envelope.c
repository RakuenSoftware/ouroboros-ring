/* envelope.c: OpenSSL-backed envelope-encryption primitives. */
#include <ouroboros/connection/envelope.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <string.h>

int ouro_envelope_random(uint8_t *out, size_t n)
{
   if (!out && n != 0)
      return -1;
   if (n == 0)
      return 0;
   return RAND_bytes(out, (int)n) == 1 ? 0 : -1;
}

int ouro_envelope_hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt,
                              size_t salt_len, const uint8_t *info, size_t info_len,
                              uint8_t out[OURO_ENVELOPE_KEY_LEN])
{
   if (!out)
      return -1;
   memset(out, 0, OURO_ENVELOPE_KEY_LEN);
   if (!ikm || ikm_len == 0 || (!salt && salt_len) || salt_len == 0 || (!info && info_len))
      return -1;

   EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
   if (!pctx)
      return -1;

   int rc = -1;
   size_t outlen = OURO_ENVELOPE_KEY_LEN;
   if (EVP_PKEY_derive_init(pctx) == 1 && EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) == 1 &&
       EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt, (int)salt_len) == 1 &&
       EVP_PKEY_CTX_set1_hkdf_key(pctx, ikm, (int)ikm_len) == 1 &&
       (info_len == 0 || EVP_PKEY_CTX_add1_hkdf_info(pctx, info, (int)info_len) == 1) &&
       EVP_PKEY_derive(pctx, out, &outlen) == 1 && outlen == OURO_ENVELOPE_KEY_LEN)
      rc = 0;

   EVP_PKEY_CTX_free(pctx);
   if (rc != 0)
      OPENSSL_cleanse(out, OURO_ENVELOPE_KEY_LEN);
   return rc;
}

int ouro_envelope_scrypt(const uint8_t *password, size_t password_len, const uint8_t *salt,
                         size_t salt_len, uint64_t n, uint64_t r, uint64_t p, uint64_t maxmem,
                         uint8_t out[OURO_ENVELOPE_KEY_LEN])
{
   if (!out)
      return -1;
   memset(out, 0, OURO_ENVELOPE_KEY_LEN);
   if (!password || (!salt && salt_len) || salt_len == 0)
      return -1;

   if (EVP_PBE_scrypt((const char *)password, password_len, salt, salt_len, n, r, p, maxmem, out,
                      OURO_ENVELOPE_KEY_LEN) != 1)
   {
      OPENSSL_cleanse(out, OURO_ENVELOPE_KEY_LEN);
      return -1;
   }
   return 0;
}

int ouro_envelope_dek_wrap(const uint8_t kek[OURO_ENVELOPE_KEY_LEN],
                           const uint8_t dek[OURO_ENVELOPE_KEY_LEN],
                           uint8_t wrapped[OURO_ENVELOPE_WRAPPED_KEY_LEN])
{
   if (!kek || !dek || !wrapped)
      return -1;
   memset(wrapped, 0, OURO_ENVELOPE_WRAPPED_KEY_LEN);

   EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
   if (!ctx)
      return -1;
   EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);

   int rc = -1;
   int outl = 0, finl = 0;
   if (EVP_EncryptInit_ex(ctx, EVP_aes_256_wrap(), NULL, kek, NULL) == 1 &&
       EVP_EncryptUpdate(ctx, wrapped, &outl, dek, OURO_ENVELOPE_KEY_LEN) == 1 &&
       EVP_EncryptFinal_ex(ctx, wrapped + outl, &finl) == 1 &&
       outl + finl == OURO_ENVELOPE_WRAPPED_KEY_LEN)
      rc = 0;

   EVP_CIPHER_CTX_free(ctx);
   if (rc != 0)
      OPENSSL_cleanse(wrapped, OURO_ENVELOPE_WRAPPED_KEY_LEN);
   return rc;
}

int ouro_envelope_dek_unwrap(const uint8_t kek[OURO_ENVELOPE_KEY_LEN],
                             const uint8_t wrapped[OURO_ENVELOPE_WRAPPED_KEY_LEN],
                             uint8_t dek[OURO_ENVELOPE_KEY_LEN])
{
   if (!kek || !wrapped || !dek)
      return -1;
   memset(dek, 0, OURO_ENVELOPE_KEY_LEN);

   EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
   if (!ctx)
      return -1;
   EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);

   int rc = -1;
   int outl = 0, finl = 0;
   if (EVP_DecryptInit_ex(ctx, EVP_aes_256_wrap(), NULL, kek, NULL) == 1 &&
       EVP_DecryptUpdate(ctx, dek, &outl, wrapped, OURO_ENVELOPE_WRAPPED_KEY_LEN) == 1 &&
       EVP_DecryptFinal_ex(ctx, dek + outl, &finl) == 1 && outl + finl == OURO_ENVELOPE_KEY_LEN)
      rc = 0;

   EVP_CIPHER_CTX_free(ctx);
   if (rc != 0)
      OPENSSL_cleanse(dek, OURO_ENVELOPE_KEY_LEN);
   return rc;
}

int ouro_envelope_aead_encrypt(const uint8_t dek[OURO_ENVELOPE_KEY_LEN], const uint8_t *aad,
                               size_t aad_len, const uint8_t *plaintext, size_t pt_len,
                               uint8_t nonce[OURO_ENVELOPE_GCM_NONCE_LEN], uint8_t *ciphertext,
                               uint8_t tag[OURO_ENVELOPE_GCM_TAG_LEN])
{
   if (!dek || !nonce || !tag || (pt_len && (!plaintext || !ciphertext)) || (aad_len && !aad))
      return -1;

   if (ouro_envelope_random(nonce, OURO_ENVELOPE_GCM_NONCE_LEN) != 0)
      return -1;

   EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
   if (!ctx)
      return -1;

   int rc = -1;
   int outl = 0, finl = 0, aoutl = 0;
   if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
       EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, OURO_ENVELOPE_GCM_NONCE_LEN, NULL) == 1 &&
       EVP_EncryptInit_ex(ctx, NULL, NULL, dek, nonce) == 1 &&
       (aad_len == 0 || EVP_EncryptUpdate(ctx, NULL, &aoutl, aad, (int)aad_len) == 1) &&
       (pt_len == 0 || EVP_EncryptUpdate(ctx, ciphertext, &outl, plaintext, (int)pt_len) == 1) &&
       EVP_EncryptFinal_ex(ctx, ciphertext + outl, &finl) == 1 &&
       EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, OURO_ENVELOPE_GCM_TAG_LEN, tag) == 1 &&
       (size_t)(outl + finl) == pt_len)
      rc = 0;

   EVP_CIPHER_CTX_free(ctx);
   if (rc != 0)
   {
      if (ciphertext && pt_len)
         OPENSSL_cleanse(ciphertext, pt_len);
      OPENSSL_cleanse(nonce, OURO_ENVELOPE_GCM_NONCE_LEN);
      OPENSSL_cleanse(tag, OURO_ENVELOPE_GCM_TAG_LEN);
   }
   return rc;
}

int ouro_envelope_aead_decrypt(const uint8_t dek[OURO_ENVELOPE_KEY_LEN], const uint8_t *aad,
                               size_t aad_len, const uint8_t nonce[OURO_ENVELOPE_GCM_NONCE_LEN],
                               const uint8_t *ciphertext, size_t ct_len,
                               const uint8_t tag[OURO_ENVELOPE_GCM_TAG_LEN], uint8_t *plaintext)
{
   if (!dek || !nonce || !tag || (ct_len && (!ciphertext || !plaintext)) || (aad_len && !aad))
      return -1;

   EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
   if (!ctx)
      return -1;

   int rc = -1;
   int outl = 0, finl = 0, aoutl = 0;
   if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
       EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, OURO_ENVELOPE_GCM_NONCE_LEN, NULL) == 1 &&
       EVP_DecryptInit_ex(ctx, NULL, NULL, dek, nonce) == 1 &&
       (aad_len == 0 || EVP_DecryptUpdate(ctx, NULL, &aoutl, aad, (int)aad_len) == 1) &&
       (ct_len == 0 || EVP_DecryptUpdate(ctx, plaintext, &outl, ciphertext, (int)ct_len) == 1) &&
       EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, OURO_ENVELOPE_GCM_TAG_LEN, (void *)tag) ==
           1 &&
       EVP_DecryptFinal_ex(ctx, plaintext + outl, &finl) == 1 && (size_t)(outl + finl) == ct_len)
      rc = 0;

   EVP_CIPHER_CTX_free(ctx);
   if (rc != 0 && plaintext && ct_len)
      OPENSSL_cleanse(plaintext, ct_len);
   return rc;
}
