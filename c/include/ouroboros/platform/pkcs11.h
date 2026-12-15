/*
 * ouroboros/platform/pkcs11.h — Optional PKCS#11 HSM key-custody backend
 * (enabled with OURO_WITH_PKCS11=ON; fail-closed stub when OFF).
 */
#ifndef OUROBOROS_PLATFORM_PKCS11_H
#define OUROBOROS_PLATFORM_PKCS11_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_PKCS11_KEK_LEN 32

typedef struct ouro_pkcs11_config {
    const char *module_path; /* NULL/empty defaults to "/usr/lib/softhsm/libsofthsm2.so" */
    int has_slot_index;      /* 0 -> first available slot; 1 -> slots[slot_index] */
    unsigned long slot_index;
    const char *pin;         /* required user PIN for C_Login */
    const char *key_label;   /* CKA_LABEL of the 32-byte KEK secret object */
} ouro_pkcs11_config_t;

typedef struct ouro_pkcs11 ouro_pkcs11_t;

/* Returns 1 if compiled with OURO_WITH_PKCS11, 0 otherwise. */
int ouro_pkcs11_available(void);

ouro_pkcs11_t *ouro_pkcs11_create(void);
void ouro_pkcs11_destroy(ouro_pkcs11_t *ctx);

int ouro_pkcs11_open(ouro_pkcs11_t *ctx, const ouro_pkcs11_config_t *cfg);
int ouro_pkcs11_get_kek(ouro_pkcs11_t *ctx, const ouro_pkcs11_config_t *cfg,
                        uint8_t out[OURO_PKCS11_KEK_LEN]);
int ouro_pkcs11_is_sealed(ouro_pkcs11_t *ctx);
int ouro_pkcs11_seal(ouro_pkcs11_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_PKCS11_H */
