#include "ouroboros/platform/hook_token.h"

#include <assert.h>
#include <string.h>

#ifdef OURO_TEST_UNIX
#include "ouroboros/platform/pkcs11.h"
#include "ouroboros/platform/runtime_secret.h"
#include "ouroboros/platform/tcp_forwarder.h"
#endif
#ifdef OURO_TEST_LINUX
#include "ouroboros/platform/tpm2.h"
#endif

int main(void)
{
    /* Portable hook_token registry */
    ouro_hook_token_registry_reset();
    char tok[OURO_HOOK_TOKEN_CAP];
    time_t exp = 0;
    assert(ouro_hook_token_mint("sess-1", "cli", "alice", tok, &exp) == 0);
    assert(strlen(tok) == OURO_HOOK_TOKEN_HEX_LEN);
    assert(ouro_hook_token_verify("sess-1", "cli", "alice", tok) == 1);
    assert(ouro_hook_token_verify("sess-1", "cli", "bob", tok) == 0);
    ouro_hook_token_revoke("sess-1", "cli", "alice");
    assert(ouro_hook_token_verify("sess-1", "cli", "alice", tok) == 0);

#ifdef OURO_TEST_UNIX
    /* runtime_secret */
    ouro_runtime_secret_clear();
    assert(ouro_runtime_secret_store("TEST_KEY", "s3cr3t") == 0);
    assert(ouro_runtime_secret_has("TEST_KEY") == 1);
    char out[64];
    assert(ouro_runtime_secret_get("TEST_KEY", out, sizeof(out)) == 1);
    assert(strcmp(out, "s3cr3t") == 0);
    ouro_runtime_secret_remove("TEST_KEY");
    assert(ouro_runtime_secret_has("TEST_KEY") == 0);
    ouro_runtime_secret_wipe(out, sizeof(out));

    /* pkcs11 fail-closed default */
    ouro_pkcs11_t *p11 = ouro_pkcs11_create();
    assert(p11 != NULL);
    assert(ouro_pkcs11_is_sealed(p11) == 1);
    ouro_pkcs11_destroy(p11);

    /* tcp_forwarder invalid config rejected */
    ouro_tcp_forwarder_config_t bad = {.listen_port = 0, .uds_path = ""};
    assert(ouro_tcp_forwarder_run(&bad) != 0);
#endif

#ifdef OURO_TEST_LINUX
    /* tpm2 fail-closed default */
    assert(ouro_tpm2_is_sealed() == 1);
    uint8_t kek[OURO_TPM2_KEK_LEN];
    assert(ouro_tpm2_get_kek(kek) != 0);
#endif
    return 0;
}
