#include "ouroboros/platform/pkcs11.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#ifdef OURO_WITH_PKCS11
#include <dlfcn.h>
#include <p11-kit/pkcs11.h>

struct ouro_pkcs11 {
    pthread_mutex_t mu;
    void *dl;
    CK_FUNCTION_LIST_PTR f;
    CK_SESSION_HANDLE s;
    int sealed;
};

int ouro_pkcs11_available(void)
{
    return 1;
}

ouro_pkcs11_t *ouro_pkcs11_create(void)
{
    ouro_pkcs11_t *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    pthread_mutex_init(&c->mu, NULL);
    c->sealed = 1;
    return c;
}

void ouro_pkcs11_destroy(ouro_pkcs11_t *c)
{
    if (!c)
        return;
    pthread_mutex_destroy(&c->mu);
    free(c);
}

static int open_token_locked(ouro_pkcs11_t *c, const ouro_pkcs11_config_t *cfg)
{
    if (!c || !cfg || !cfg->pin || !cfg->pin[0])
        return -1;
    const char *mod = (cfg->module_path && cfg->module_path[0])
                          ? cfg->module_path
                          : "/usr/lib/softhsm/libsofthsm2.so";
    c->dl = dlopen(mod, RTLD_NOW | RTLD_LOCAL);
    if (!c->dl)
        return -1;
    CK_C_GetFunctionList get = (CK_C_GetFunctionList)dlsym(c->dl, "C_GetFunctionList");
    if (!get || get(&c->f) != CKR_OK)
        return -1;
    if (c->f->C_Initialize(NULL_PTR) != CKR_OK)
        return -1;
    CK_ULONG n = 8;
    CK_SLOT_ID slots[8];
    if (c->f->C_GetSlotList(CK_TRUE, slots, &n) != CKR_OK || !n)
        return -1;
    if (cfg->has_slot_index && cfg->slot_index >= n)
        return -1;
    CK_SLOT_ID slot = cfg->has_slot_index ? slots[cfg->slot_index] : slots[0];
    if (c->f->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &c->s) != CKR_OK)
        return -1;
    CK_RV login_rc = c->f->C_Login(c->s, CKU_USER, (CK_UTF8CHAR_PTR)cfg->pin,
                                   (CK_ULONG)strlen(cfg->pin));
    if (login_rc != CKR_OK)
        return -1;
    c->sealed = 0;
    return 0;
}

int ouro_pkcs11_open(ouro_pkcs11_t *c, const ouro_pkcs11_config_t *cfg)
{
    if (!c)
        return -1;
    pthread_mutex_lock(&c->mu);
    int r = open_token_locked(c, cfg);
    pthread_mutex_unlock(&c->mu);
    return r;
}

int ouro_pkcs11_get_kek(ouro_pkcs11_t *c, const ouro_pkcs11_config_t *cfg,
                        uint8_t out[OURO_PKCS11_KEK_LEN])
{
    if (!c || !cfg || !out)
        return -1;
    pthread_mutex_lock(&c->mu);
    if (c->sealed && open_token_locked(c, cfg) != 0) {
        pthread_mutex_unlock(&c->mu);
        return -1;
    }
    const char *label = (cfg->key_label && cfg->key_label[0]) ? cfg->key_label : "kek";
    size_t ll = strlen(label);
    if (ll > 128) {
        pthread_mutex_unlock(&c->mu);
        return -1;
    }
    CK_UTF8CHAR lab[128];
    memcpy(lab, label, ll);
    CK_ATTRIBUTE q = {CKA_LABEL, lab, (CK_ULONG)ll};
    if (c->f->C_FindObjectsInit(c->s, &q, 1) != CKR_OK) {
        pthread_mutex_unlock(&c->mu);
        return -1;
    }
    CK_OBJECT_HANDLE o = 0;
    CK_ULONG n = 0;
    CK_RV r = c->f->C_FindObjects(c->s, &o, 1, &n);
    c->f->C_FindObjectsFinal(c->s);
    if (r != CKR_OK || n != 1) {
        pthread_mutex_unlock(&c->mu);
        return -1;
    }
    CK_ULONG len = OURO_PKCS11_KEK_LEN;
    CK_ATTRIBUTE a = {CKA_VALUE, out, len};
    r = c->f->C_GetAttributeValue(c->s, o, &a, 1);
    pthread_mutex_unlock(&c->mu);
    return (r == CKR_OK && a.ulValueLen == OURO_PKCS11_KEK_LEN) ? 0 : -1;
}

int ouro_pkcs11_is_sealed(ouro_pkcs11_t *c)
{
    if (!c)
        return 1;
    pthread_mutex_lock(&c->mu);
    int s = c->sealed;
    pthread_mutex_unlock(&c->mu);
    return s;
}

int ouro_pkcs11_seal(ouro_pkcs11_t *c)
{
    if (!c)
        return -1;
    pthread_mutex_lock(&c->mu);
    c->sealed = 1;
    pthread_mutex_unlock(&c->mu);
    return 0;
}

#else

struct ouro_pkcs11 {
    int sealed;
};

int ouro_pkcs11_available(void)
{
    return 0;
}

ouro_pkcs11_t *ouro_pkcs11_create(void)
{
    ouro_pkcs11_t *c = calloc(1, sizeof(*c));
    if (c)
        c->sealed = 1;
    return c;
}

void ouro_pkcs11_destroy(ouro_pkcs11_t *c)
{
    free(c);
}

int ouro_pkcs11_open(ouro_pkcs11_t *c, const ouro_pkcs11_config_t *cfg)
{
    (void)c;
    (void)cfg;
    return -1;
}

int ouro_pkcs11_get_kek(ouro_pkcs11_t *c, const ouro_pkcs11_config_t *cfg,
                        uint8_t out[OURO_PKCS11_KEK_LEN])
{
    (void)c;
    (void)cfg;
    (void)out;
    return -1;
}

int ouro_pkcs11_is_sealed(ouro_pkcs11_t *c)
{
    (void)c;
    return 1;
}

int ouro_pkcs11_seal(ouro_pkcs11_t *c)
{
    (void)c;
    return -1;
}

#endif
