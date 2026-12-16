#ifndef OURO_WITH_TPM2

#include "ouroboros/platform/tpm2.h"
#include <string.h>

void ouro_tpm2_set_hooks(const ouro_tpm2_hooks_t *hooks)
{
   (void)hooks;
}

static void tpm2_set_err(char *errbuf, size_t errlen, const char *msg)
{
   if (errbuf && errlen)
   {
      strncpy(errbuf, msg, errlen - 1);
      errbuf[errlen - 1] = '\0';
   }
}


static const char TPM2_NO_SUPPORT_MSG[] = "ouroboros-platform built without TPM2 support (rebuild with OURO_WITH_TPM2=ON)";

int ouro_tpm2_available(void)
{
   return 0;
}

int ouro_tpm2_get_kek(uint8_t kek[OURO_TPM2_KEK_LEN])
{
   if (kek)
      memset(kek, 0, OURO_TPM2_KEK_LEN);
   return -1;
}

int ouro_tpm2_is_sealed(void)
{
   return 1;
}

int ouro_tpm2_unseal(const void *params, size_t len)
{
   (void)params;
   (void)len;
   return -1;
}

int ouro_tpm2_seal(void)
{
   return 0;
}

int ouro_tpm2_local_status(unsigned timeout_ms)
{
   (void)timeout_ms;
   return OURO_TPM2_LOCAL_UNAVAILABLE;
}

void ouro_tpm2_after_fork_child(void)
{
}

int ouro_tpm2_authorization_preflight(const void *secret, size_t secret_len,
                                      uint64_t expected_generation)
{
   (void)secret;
   (void)secret_len;
   (void)expected_generation;
   return OURO_TPM2_AUTH_UNSUPPORTED;
}

int ouro_tpm2_typed_unseal(const void *secret, size_t secret_len)
{
   (void)secret;
   (void)secret_len;
   return OURO_TPM2_AUTH_UNSUPPORTED;
}

int ouro_tpm2_authorization_preflight_current(const void *secret, size_t secret_len,
                                              uint64_t *generation)
{
   (void)secret;
   (void)secret_len;
   if (generation)
      *generation = 0;
   return OURO_TPM2_AUTH_UNSUPPORTED;
}

int ouro_tpm2_provision(const uint8_t kek[OURO_TPM2_KEK_LEN], const char *secret, char *errbuf,
                        size_t errlen)
{
   (void)kek;
   (void)secret;
   tpm2_set_err(errbuf, errlen, TPM2_NO_SUPPORT_MSG);
   return -1;
}

int ouro_tpm2_reseal(const uint8_t new_kek[OURO_TPM2_KEK_LEN], const char *secret)
{
   (void)new_kek;
   (void)secret;
   return -1;
}

int ouro_tpm2_reseal_prepare(const uint8_t operation_id[OURO_TPM2_OPERATION_ID_LEN],
                             uint64_t expected_old_generation,
                             const uint8_t new_kek[OURO_TPM2_KEK_LEN], const char *secret,
                             ouro_tpm2_reseal_receipt_t *out)
{
   (void)operation_id;
   (void)expected_old_generation;
   (void)new_kek;
   (void)secret;
   if (out)
      memset(out, 0, sizeof(*out));
   return OURO_TPM2_RESEAL_NOT_BUILT;
}

int ouro_tpm2_reseal_discover(const uint8_t operation_id[OURO_TPM2_OPERATION_ID_LEN],
                              uint64_t expected_old_generation, const char *secret,
                              ouro_tpm2_reseal_receipt_t *receipt,
                              ouro_tpm2_reseal_status_t *status)
{
   (void)operation_id;
   (void)expected_old_generation;
   (void)secret;
   if (receipt)
      memset(receipt, 0, sizeof(*receipt));
   if (status)
      *status = OURO_TPM2_RESEAL_ABSENT;
   return OURO_TPM2_RESEAL_NOT_BUILT;
}

int ouro_tpm2_reseal_recover_kek(const ouro_tpm2_reseal_receipt_t *receipt, const char *secret,
                                 uint8_t new_kek[OURO_TPM2_KEK_LEN])
{
   (void)receipt;
   (void)secret;
   if (new_kek)
      memset(new_kek, 0, OURO_TPM2_KEK_LEN);
   return OURO_TPM2_RESEAL_NOT_BUILT;
}

int ouro_tpm2_reseal_status(const ouro_tpm2_reseal_receipt_t *receipt, const char *secret,
                            ouro_tpm2_reseal_status_t *out)
{
   (void)receipt;
   (void)secret;
   if (out)
      *out = OURO_TPM2_RESEAL_ABSENT;
   return OURO_TPM2_RESEAL_NOT_BUILT;
}

int ouro_tpm2_reseal_commit(const ouro_tpm2_reseal_receipt_t *receipt, const char *secret,
                            ouro_tpm2_reseal_status_t *out)
{
   return ouro_tpm2_reseal_status(receipt, secret, out);
}

int ouro_tpm2_reseal_abort(const ouro_tpm2_reseal_receipt_t *receipt, const char *secret)
{
   (void)receipt;
   (void)secret;
   return OURO_TPM2_RESEAL_NOT_BUILT;
}

int ouro_tpm2_reseal_cleanup(const ouro_tpm2_reseal_receipt_t *receipt, const char *secret,
                             ouro_tpm2_cleanup_authorization_t authorization)
{
   (void)receipt;
   (void)secret;
   return authorization == OURO_TPM2_CLEANUP_TERMINAL_COMPLETED ? OURO_TPM2_RESEAL_NOT_BUILT
                                                                : OURO_TPM2_RESEAL_ERR;
}

int ouro_tpm2_nv_generation(const char *secret, uint64_t *out_gen)
{
   (void)secret;
   (void)out_gen;
   return -1;
}

#endif /* !OURO_WITH_TPM2 */
