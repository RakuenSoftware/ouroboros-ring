#include "ouroboros/platform/hook_token.h"
#include "ouroboros/platform/random.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#include <unistd.h>
#endif

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

#define OURO_HOOK_TOKEN_SLOTS 512
#define OURO_HOOK_TOKEN_TTL   (24 * 60 * 60)

typedef struct {
    int used;
    char session_id[64];
    char client[32];
    char principal[128];
    char token[OURO_HOOK_TOKEN_CAP];
    time_t expires_at;
} ouro_hook_token_slot_t;

struct ouro_hook_token_registry {
    ouro_hook_token_slot_t tokens[OURO_HOOK_TOKEN_SLOTS];
#ifdef _WIN32
    SRWLOCK mu;
#else
    pthread_mutex_t mu;
#endif
};

static struct ouro_hook_token_registry g_default_registry = {
#ifdef _WIN32
    .mu = SRWLOCK_INIT,
#else
    .mu = PTHREAD_MUTEX_INITIALIZER,
#endif
};

static void registry_lock(ouro_hook_token_registry_t *reg)
{
#ifdef _WIN32
    AcquireSRWLockExclusive(&reg->mu);
#else
    pthread_mutex_lock(&reg->mu);
#endif
}

static void registry_unlock(ouro_hook_token_registry_t *reg)
{
#ifdef _WIN32
    ReleaseSRWLockExclusive(&reg->mu);
#else
    pthread_mutex_unlock(&reg->mu);
#endif
}

static void wipe_bytes(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--)
        *p++ = 0;
}

static int safe_component(const char *value, size_t max_len)
{
    if (!value || !value[0] || strlen(value) > max_len)
        return 0;
    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' || *p == '.'))
            return 0;
    }
    return 1;
}

static int token_shape_valid(const char *token)
{
    if (!token || strlen(token) != OURO_HOOK_TOKEN_HEX_LEN)
        return 0;
    for (const unsigned char *p = (const unsigned char *)token; *p; p++) {
        if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')))
            return 0;
    }
    return 1;
}

static int token_equal(const char *a, const char *b)
{
    unsigned char different = 0;
    for (size_t i = 0; i < OURO_HOOK_TOKEN_HEX_LEN; i++)
        different |= (unsigned char)a[i] ^ (unsigned char)b[i];
    return different == 0;
}

static int binding_valid(const char *session_id, const char *client, const char *principal)
{
    return safe_component(session_id, 63) && safe_component(client, 31) &&
           principal && principal[0] && strlen(principal) < 128;
}

ouro_hook_token_registry_t *ouro_hook_token_registry_create(void)
{
    ouro_hook_token_registry_t *reg = calloc(1, sizeof(*reg));
    if (!reg)
        return NULL;
#ifdef _WIN32
    InitializeSRWLock(&reg->mu);
#else
    if (pthread_mutex_init(&reg->mu, NULL) != 0) {
        free(reg);
        return NULL;
    }
#endif
    return reg;
}

void ouro_hook_token_registry_destroy(ouro_hook_token_registry_t *reg)
{
    if (!reg)
        return;
    registry_lock(reg);
    wipe_bytes(reg->tokens, sizeof(reg->tokens));
    registry_unlock(reg);
#ifndef _WIN32
    pthread_mutex_destroy(&reg->mu);
#endif
    free(reg);
}

int ouro_hook_token_registry_mint(ouro_hook_token_registry_t *reg, const char *session_id,
                                  const char *client, const char *principal,
                                  char out[OURO_HOOK_TOKEN_CAP], time_t *expires_at)
{
    if (out)
        out[0] = '\0';
    if (!reg || !out || !binding_valid(session_id, client, principal) ||
        ouro_random_hex(out, OURO_HOOK_TOKEN_HEX_LEN) != 0)
        return -1;

    time_t now = time(NULL);
    time_t expiry = now + OURO_HOOK_TOKEN_TTL;
    registry_lock(reg);
    int chosen = -1;
    int oldest = 0;
    for (int i = 0; i < OURO_HOOK_TOKEN_SLOTS; i++) {
        if (reg->tokens[i].used && reg->tokens[i].expires_at <= now) {
            wipe_bytes(&reg->tokens[i], sizeof(reg->tokens[i]));
            if (chosen < 0)
                chosen = i;
        }
        if (reg->tokens[i].used && !strcmp(reg->tokens[i].session_id, session_id) &&
            !strcmp(reg->tokens[i].client, client) &&
            !strcmp(reg->tokens[i].principal, principal)) {
            chosen = i;
            break;
        }
        if (!reg->tokens[i].used && chosen < 0)
            chosen = i;
        if (reg->tokens[i].expires_at < reg->tokens[oldest].expires_at)
            oldest = i;
    }
    if (chosen < 0)
        chosen = oldest;
    ouro_hook_token_slot_t *slot = &reg->tokens[chosen];
    wipe_bytes(slot, sizeof(*slot));
    slot->used = 1;
    snprintf(slot->session_id, sizeof(slot->session_id), "%s", session_id);
    snprintf(slot->client, sizeof(slot->client), "%s", client);
    snprintf(slot->principal, sizeof(slot->principal), "%s", principal);
    snprintf(slot->token, sizeof(slot->token), "%s", out);
    slot->expires_at = expiry;
    registry_unlock(reg);
    if (expires_at)
        *expires_at = expiry;
    return 0;
}

int ouro_hook_token_registry_verify(ouro_hook_token_registry_t *reg, const char *session_id,
                                    const char *client, const char *principal, const char *token)
{
    if (!reg || !binding_valid(session_id, client, principal) || !token_shape_valid(token))
        return 0;
    int valid = 0;
    time_t now = time(NULL);
    registry_lock(reg);
    for (int i = 0; i < OURO_HOOK_TOKEN_SLOTS; i++) {
        ouro_hook_token_slot_t *slot = &reg->tokens[i];
        if (slot->used && slot->expires_at <= now) {
            wipe_bytes(slot, sizeof(*slot));
            continue;
        }
        if (slot->used && !strcmp(slot->session_id, session_id) &&
            !strcmp(slot->client, client) && !strcmp(slot->principal, principal)) {
            valid = token_equal(slot->token, token);
            break;
        }
    }
    registry_unlock(reg);
    return valid;
}

void ouro_hook_token_registry_revoke(ouro_hook_token_registry_t *reg, const char *session_id,
                                     const char *client, const char *principal)
{
    if (!reg || !binding_valid(session_id, client, principal))
        return;
    registry_lock(reg);
    for (int i = 0; i < OURO_HOOK_TOKEN_SLOTS; i++) {
        if (reg->tokens[i].used && !strcmp(reg->tokens[i].session_id, session_id) &&
            !strcmp(reg->tokens[i].client, client) &&
            !strcmp(reg->tokens[i].principal, principal))
            wipe_bytes(&reg->tokens[i], sizeof(reg->tokens[i]));
    }
    registry_unlock(reg);
}

void ouro_hook_token_registry_clear(ouro_hook_token_registry_t *reg)
{
    if (!reg)
        return;
    registry_lock(reg);
    wipe_bytes(reg->tokens, sizeof(reg->tokens));
    registry_unlock(reg);
}

int ouro_hook_token_mint(const char *session_id, const char *client, const char *principal,
                         char out[OURO_HOOK_TOKEN_CAP], time_t *expires_at)
{
    return ouro_hook_token_registry_mint(&g_default_registry, session_id, client, principal, out,
                                         expires_at);
}

int ouro_hook_token_verify(const char *session_id, const char *client, const char *principal,
                           const char *token)
{
    return ouro_hook_token_registry_verify(&g_default_registry, session_id, client, principal,
                                           token);
}

void ouro_hook_token_revoke(const char *session_id, const char *client, const char *principal)
{
    ouro_hook_token_registry_revoke(&g_default_registry, session_id, client, principal);
}

void ouro_hook_token_registry_reset(void)
{
    ouro_hook_token_registry_clear(&g_default_registry);
}

static int token_path(char *out, size_t cap, const char *home, const char *session_id,
                      const char *client, int directory)
{
    if (!out || !home || !home[0] || !safe_component(session_id, 63) || !safe_component(client, 31))
        return -1;
    int n = directory ? snprintf(out, cap, "%s/hook-tokens", home)
                      : snprintf(out, cap, "%s/hook-tokens/%s.%s", home, session_id, client);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

int ouro_hook_token_store(const char *home, const char *session_id, const char *client,
                          const char *token)
{
    if (!token_shape_valid(token))
        return -1;
    char dir[4096], path[4096], tmp[4096], rnd[17];
    if (token_path(dir, sizeof(dir), home, session_id, client, 1) != 0 ||
        token_path(path, sizeof(path), home, session_id, client, 0) != 0)
        return -1;
    if (ouro_random_hex(rnd, 16) != 0)
        return -1;
#ifdef _WIN32
    if (snprintf(tmp, sizeof(tmp), "%s.tmp.%lu.%s", path, (unsigned long)GetCurrentProcessId(),
                 rnd) >= (int)sizeof(tmp))
        return -1;
    if (!CreateDirectoryA(dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
        return -1;
    HANDLE h = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                           FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return -1;
    DWORD wrote = 0;
    size_t len = strlen(token);
    int ok = WriteFile(h, token, (DWORD)len, &wrote, NULL) && wrote == (DWORD)len &&
             WriteFile(h, "\n", 1, &wrote, NULL) && wrote == 1 && FlushFileBuffers(h);
    if (!CloseHandle(h))
        ok = 0;
    if (ok && !MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        ok = 0;
    if (!ok) {
        DeleteFileA(tmp);
        return -1;
    }
    return 0;
#else
    if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld.%s", path, (long)getpid(), rnd) >= (int)sizeof(tmp))
        return -1;
    if (mkdir(dir, 0700) != 0 && errno != EEXIST)
        return -1;
    if (chmod(dir, 0700) != 0)
        return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -1;
    size_t len = strlen(token);
    int ok = write(fd, token, len) == (ssize_t)len && write(fd, "\n", 1) == 1 &&
             fsync(fd) == 0 && close(fd) == 0 && rename(tmp, path) == 0;
    if (!ok) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    return chmod(path, 0600) == 0 ? 0 : -1;
#endif
}

int ouro_hook_token_load(const char *home, const char *session_id, const char *client,
                         char out[OURO_HOOK_TOKEN_CAP])
{
    if (out)
        out[0] = '\0';
    char path[4096];
    if (!out || token_path(path, sizeof(path), home, session_id, client, 0) != 0)
        return -1;
#ifdef _WIN32
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return -1;
    BY_HANDLE_FILE_INFORMATION info;
    char buf[OURO_HOOK_TOKEN_CAP + 2];
    DWORD n = 0;
    int safe = GetFileInformationByHandle(h, &info) &&
               !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
               info.nFileSizeHigh == 0 &&
               info.nFileSizeLow <= OURO_HOOK_TOKEN_HEX_LEN + 1;
    int read_ok = safe && ReadFile(h, buf, sizeof(buf) - 1, &n, NULL);
    CloseHandle(h);
    if (!read_ok || n > OURO_HOOK_TOKEN_HEX_LEN + 1)
        return -1;
#else
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    struct stat st;
    char buf[OURO_HOOK_TOKEN_CAP + 2];
    ssize_t n = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && !(st.st_mode & 0077)
                    ? read(fd, buf, sizeof(buf) - 1)
                    : -1;
    close(fd);
    if (n < 0 || n > OURO_HOOK_TOKEN_HEX_LEN + 1)
        return -1;
#endif
    buf[n] = '\0';
    buf[strcspn(buf, "\r\n")] = '\0';
    if (!token_shape_valid(buf))
        return -1;
    memcpy(out, buf, OURO_HOOK_TOKEN_HEX_LEN);
    out[OURO_HOOK_TOKEN_HEX_LEN] = '\0';
    wipe_bytes(buf, sizeof(buf));
    return 0;
}

int ouro_hook_token_delete(const char *home, const char *session_id, const char *client)
{
    char path[4096];
    if (token_path(path, sizeof(path), home, session_id, client, 0) != 0)
        return -1;
#ifdef _WIN32
    return DeleteFileA(path) || GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : -1;
#else
    return unlink(path) == 0 || errno == ENOENT ? 0 : -1;
#endif
}
