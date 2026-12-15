/* test_connection_envelope.c: unit tests for HKDF, scrypt, AES-KW, and AES-GCM. */
#include <ouroboros/connection/envelope.h>

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
   uint8_t root[32], salt[16], kek[32], dek[32], wrapped[40], unwrapped[32];
   assert(ouro_envelope_random(root, sizeof(root)) == 0);
   assert(ouro_envelope_random(salt, sizeof(salt)) == 0);
   assert(ouro_envelope_random(dek, sizeof(dek)) == 0);

   const uint8_t info[] = "ouro-envelope-test-v1";
   assert(ouro_envelope_hkdf_sha256(root, sizeof(root), salt, sizeof(salt), info, sizeof(info) - 1,
                                    kek) == 0);

   assert(ouro_envelope_dek_wrap(kek, dek, wrapped) == 0);
   assert(ouro_envelope_dek_unwrap(kek, wrapped, unwrapped) == 0);
   assert(memcmp(dek, unwrapped, sizeof(dek)) == 0);

   /* Tampered wrap must fail closed. */
   wrapped[0] ^= 0x01;
   assert(ouro_envelope_dek_unwrap(kek, wrapped, unwrapped) == -1);

   /* AES-256-GCM roundtrip + AAD tamper check. */
   const uint8_t aad[] = "slot-binding";
   const uint8_t pt[] = "super-secret-value";
   uint8_t nonce[OURO_ENVELOPE_GCM_NONCE_LEN], tag[OURO_ENVELOPE_GCM_TAG_LEN];
   uint8_t ct[sizeof(pt)], dec[sizeof(pt)];
   assert(ouro_envelope_aead_encrypt(dek, aad, sizeof(aad) - 1, pt, sizeof(pt) - 1, nonce, ct,
                                     tag) == 0);
   assert(ouro_envelope_aead_decrypt(dek, aad, sizeof(aad) - 1, nonce, ct, sizeof(pt) - 1, tag,
                                     dec) == 0);
   assert(memcmp(pt, dec, sizeof(pt) - 1) == 0);

   /* Wrong AAD must fail closed. */
   assert(ouro_envelope_aead_decrypt(dek, (const uint8_t *)"other", 5, nonce, ct, sizeof(pt) - 1,
                                     tag, dec) == -1);

   /* Fast scrypt parameters for unit test. */
   uint8_t skek[32];
   assert(ouro_envelope_scrypt((const uint8_t *)"pass", 4, salt, sizeof(salt), 1024, 8, 1,
                               64ULL * 1024 * 1024, skek) == 0);

   puts("test_connection_envelope: ok");
   return 0;
}
