/*
 * ouroboros/platform/tpm2.h — Optional Linux TPM 2.0 ESAPI anti-rollback key
 * custody provider (enabled with OURO_WITH_TPM2=ON; fail-closed stub when OFF).
 */
#ifndef OUROBOROS_PLATFORM_TPM2_H
#define OUROBOROS_PLATFORM_TPM2_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_TPM2_KEK_LEN          32
#define OURO_TPM2_ROOT_KEY_LEN     32
#define OURO_TPM2_OPERATION_ID_LEN 16
#define OURO_TPM2_AUTH_SECRET_MAX  4096

typedef enum {
    OURO_TPM2_LOCAL_AVAILABLE_SEALED = 0,
    OURO_TPM2_LOCAL_AVAILABLE_UNSEALED = 1,
    OURO_TPM2_LOCAL_UNAVAILABLE = 2,
    OURO_TPM2_LOCAL_MALFORMED = 3
} ouro_tpm2_local_status_t;

typedef enum {
    OURO_TPM2_AUTHORIZED = 0,
    OURO_TPM2_AUTH_WRONG_SECRET = 1,
    OURO_TPM2_AUTH_BACKEND_UNAVAILABLE = 2,
    OURO_TPM2_AUTH_INTEGRITY_FAILURE = 3,
    OURO_TPM2_AUTH_UNSUPPORTED = 4
} ouro_tpm2_auth_result_t;

typedef enum {
    OURO_TPM2_RESEAL_ABSENT = 0,
    OURO_TPM2_RESEAL_PREPARED,
    OURO_TPM2_RESEAL_NV_ADVANCED,
    OURO_TPM2_RESEAL_INSTALLED,
    OURO_TPM2_RESEAL_CLEANED,
    OURO_TPM2_RESEAL_CONFLICT,
    OURO_TPM2_RESEAL_CORRUPT
} ouro_tpm2_reseal_status_t;

typedef enum {
    OURO_TPM2_RESEAL_OK = 0,
    OURO_TPM2_RESEAL_ERR = -1,
    OURO_TPM2_RESEAL_NOT_BUILT = -2,
    OURO_TPM2_RESEAL_BUSY = -3,
    OURO_TPM2_RESEAL_INTEGRITY = -4
} ouro_tpm2_reseal_result_t;

typedef enum {
    OURO_TPM2_CLEANUP_TERMINAL_COMPLETED = 1
} ouro_tpm2_cleanup_authorization_t;

typedef struct ouro_tpm2_reseal_receipt {
    uint8_t operation_id[OURO_TPM2_OPERATION_ID_LEN];
    uint64_t old_generation;
    uint64_t new_generation;
    uint8_t predecessor_digest[32];
    uint8_t capsule_digest[32];
    uint8_t future_digest[32];
    uint8_t new_kek_digest[32];
    uint8_t manifest_digest[32];
} ouro_tpm2_reseal_receipt_t;

/* Host-supplied callbacks so TPM2 custody stays decoupled from app config/KDF. */
typedef struct ouro_tpm2_hooks {
    /* Resolve TCTI string, sealed-blob path, and NV index (returns 0 on success). */
    int (*resolve_config)(char *tcti_out, size_t tcti_cap, char *blob_path_out,
                          size_t blob_path_cap, uint32_t *nv_index_out);
    /* Derive a 32-byte authValue from a 32-byte root + salt (returns 0 on success). */
    int (*derive_auth)(const uint8_t *root, size_t root_len, const uint8_t *salt, size_t salt_len,
                       uint8_t out[OURO_TPM2_KEK_LEN]);
} ouro_tpm2_hooks_t;

/* Returns 1 if compiled with OURO_WITH_TPM2, 0 otherwise. */
int ouro_tpm2_available(void);

/* Register config + KDF hooks before first TPM2 operation. */
void ouro_tpm2_set_hooks(const ouro_tpm2_hooks_t *hooks);

/* Core custody operations. */
int ouro_tpm2_get_kek(uint8_t kek[OURO_TPM2_KEK_LEN]);
int ouro_tpm2_is_sealed(void);
int ouro_tpm2_unseal(const void *params, size_t len);
int ouro_tpm2_seal(void);
int ouro_tpm2_local_status(unsigned timeout_ms);
void ouro_tpm2_after_fork_child(void);
int ouro_tpm2_authorization_preflight(const void *secret, size_t secret_len,
                                      uint64_t expected_generation);
int ouro_tpm2_typed_unseal(const void *secret, size_t secret_len);
int ouro_tpm2_authorization_preflight_current(const void *secret, size_t secret_len,
                                              uint64_t *generation);

/* Provisioning, anti-rollback reseal, and NV counter introspection. */
int ouro_tpm2_provision(const uint8_t kek[OURO_TPM2_KEK_LEN], const char *secret, char *errbuf,
                        size_t errlen);
int ouro_tpm2_reseal(const uint8_t new_kek[OURO_TPM2_KEK_LEN], const char *secret);
int ouro_tpm2_nv_generation(const char *secret, uint64_t *out_gen);

/* Prepared reseal state machine. */
int ouro_tpm2_reseal_prepare(const uint8_t operation_id[OURO_TPM2_OPERATION_ID_LEN],
                             uint64_t expected_old_generation,
                             const uint8_t new_kek[OURO_TPM2_KEK_LEN], const char *secret,
                             ouro_tpm2_reseal_receipt_t *out);
int ouro_tpm2_reseal_discover(const uint8_t operation_id[OURO_TPM2_OPERATION_ID_LEN],
                              uint64_t expected_old_generation, const char *secret,
                              ouro_tpm2_reseal_receipt_t *receipt,
                              ouro_tpm2_reseal_status_t *status);
int ouro_tpm2_reseal_recover_kek(const ouro_tpm2_reseal_receipt_t *receipt, const char *secret,
                                 uint8_t new_kek[OURO_TPM2_KEK_LEN]);
int ouro_tpm2_reseal_status(const ouro_tpm2_reseal_receipt_t *receipt, const char *secret,
                            ouro_tpm2_reseal_status_t *out);
int ouro_tpm2_reseal_commit(const ouro_tpm2_reseal_receipt_t *receipt, const char *secret,
                            ouro_tpm2_reseal_status_t *out);
int ouro_tpm2_reseal_abort(const ouro_tpm2_reseal_receipt_t *receipt, const char *secret);
int ouro_tpm2_reseal_cleanup(const ouro_tpm2_reseal_receipt_t *receipt, const char *secret,
                             ouro_tpm2_cleanup_authorization_t authorization);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_TPM2_H */
