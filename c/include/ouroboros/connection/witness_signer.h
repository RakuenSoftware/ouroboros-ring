/*
 * ouroboros/connection/witness_signer.h — Deterministic HKDF-SHA256 -> Ed25519
 * identity derivation and signing from a 32-byte KEK.
 *
 * Pins the derived seed in memory with mlock (best-effort) and wipes it with
 * OPENSSL_cleanse immediately after key derivation/signing.
 */
#ifndef OUROBOROS_CONNECTION_WITNESS_SIGNER_H
#define OUROBOROS_CONNECTION_WITNESS_SIGNER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Derive a 32-byte Ed25519 public key and 16-byte SHA-256(id_label || pub)
 * key identifier from a 32-byte KEK using HKDF-SHA256(ikm=kek, info=seed_info). */
int ouro_witness_signer_identity_from_kek(const uint8_t kek[32], const char *seed_info,
                                          const char *id_label, uint8_t pub[32],
                                          uint8_t key_id[16]);

/* Sign msg[0..msg_len) with the Ed25519 key deterministically derived from kek
 * using HKDF-SHA256(ikm=kek, info=seed_info). Writes 64-byte signature to sig. */
int ouro_witness_signer_sign_from_kek(const uint8_t kek[32], const char *seed_info,
                                      const uint8_t *msg, size_t msg_len, uint8_t sig[64]);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CONNECTION_WITNESS_SIGNER_H */
