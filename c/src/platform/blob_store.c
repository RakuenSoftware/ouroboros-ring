/* blob_store.c: content-addressed SHA-256 sharded POSIX filesystem blob store. */
#include "ouroboros/platform/blob_store.h"
#include "ouroboros/platform/random.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int blob_path(const char *root, const char *sha, char *out, size_t cap)
{
    if (!root || !root[0] || !sha || strlen(sha) != OURO_BLOB_HASH_HEX_LEN)
        return -1;
    for (const char *p = sha; *p; p++) {
        if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')))
            return -1;
    }
    int n = snprintf(out, cap, "%s/%c%c/%s", root, sha[0], sha[1], sha);
    if (n <= 0 || (size_t)n >= cap)
        return -1;
    return 0;
}

static int ensure_dir(const char *path)
{
    if (mkdir(path, 0700) == 0)
        return 0;
    if (errno == EEXIST) {
        struct stat st;
        if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode))
            return 0;
        return -1;
    }
    return -1;
}

static void fsync_dir(const char *path)
{
    int dfd = open(path, O_RDONLY | O_DIRECTORY);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
}

int ouro_blob_store_put_hex(const char *root, const char *sha_hex, const void *bytes, size_t n)
{
    if (!root || !root[0] || (!bytes && n > 0))
        return -1;
    char final[4256];
    if (blob_path(root, sha_hex, final, sizeof(final)) != 0)
        return -1;
    if (ensure_dir(root) != 0)
        return -1;

    char shard[4128];
    int sn = snprintf(shard, sizeof(shard), "%s/%c%c", root, sha_hex[0], sha_hex[1]);
    if (sn <= 0 || (size_t)sn >= sizeof(shard))
        return -1;
    if (ensure_dir(shard) != 0)
        return -1;

    if (access(final, F_OK) == 0)
        return 0;

    char rand_hex[17] = {0};
    if (ouro_random_hex(rand_hex, 16) != 0)
        return -1;
    char tmp[4320];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%d.%s", final, (int)getpid(), rand_hex);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp))
        return -1;

    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return -1;
    size_t off = 0;
    const char *p = (const char *)bytes;
    int ok = 1;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            ok = 0;
            break;
        }
        off += (size_t)w;
    }
    if (ok && fsync(fd) != 0)
        ok = 0;
    close(fd);
    if (!ok) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, final) != 0) {
        if (access(final, F_OK) == 0) {
            unlink(tmp);
            return 0;
        }
        unlink(tmp);
        return -1;
    }
    fsync_dir(shard);
    return 0;
}

long long ouro_blob_store_size(const char *root, const char *sha_hex)
{
    char path[4256];
    if (blob_path(root, sha_hex, path, sizeof(path)) != 0)
        return -1;
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;
    return (long long)st.st_size;
}

int ouro_blob_store_exists(const char *root, const char *sha_hex)
{
    char path[4256];
    if (blob_path(root, sha_hex, path, sizeof(path)) != 0)
        return -1;
    return access(path, F_OK) == 0 ? 1 : 0;
}

int ouro_blob_store_read(const char *root, const char *sha_hex, void **out, size_t *n_out)
{
    if (out)
        *out = NULL;
    if (n_out)
        *n_out = 0;
    if (!out || !n_out)
        return -1;
    char path[4256];
    if (blob_path(root, sha_hex, path, sizeof(path)) != 0)
        return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        close(fd);
        return -1;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz ? sz : 1);
    if (!buf) {
        close(fd);
        return -1;
    }
    size_t off = 0;
    int ok = 1;
    while (off < sz) {
        ssize_t r = read(fd, buf + off, sz - off);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            ok = 0;
            break;
        }
        if (r == 0)
            break;
        off += (size_t)r;
    }
    close(fd);
    if (!ok || off != sz) {
        free(buf);
        return -1;
    }
    *out = buf;
    *n_out = sz;
    return 0;
}

int ouro_blob_store_unlink(const char *root, const char *sha_hex)
{
    char path[4256];
    if (blob_path(root, sha_hex, path, sizeof(path)) != 0)
        return -1;
    if (unlink(path) == 0 || errno == ENOENT)
        return 0;
    return -1;
}

long long ouro_blob_store_foreach(const char *root, ouro_blob_visit_fn fn, void *ctx)
{
    if (!root || !root[0] || !fn)
        return -1;
    DIR *rd = opendir(root);
    if (!rd)
        return errno == ENOENT ? 0 : -1;
    long long visited = 0;
    struct dirent *shard;
    int stop = 0;
    while (!stop && (shard = readdir(rd)) != NULL) {
        if (shard->d_name[0] == '.' || strlen(shard->d_name) != 2)
            continue;
        char shardpath[4128];
        int sn = snprintf(shardpath, sizeof(shardpath), "%s/%.2s", root, shard->d_name);
        if (sn <= 0 || (size_t)sn >= sizeof(shardpath))
            continue;
        DIR *sd = opendir(shardpath);
        if (!sd)
            continue;
        struct dirent *e;
        while ((e = readdir(sd)) != NULL) {
            if (strlen(e->d_name) != OURO_BLOB_HASH_HEX_LEN)
                continue;
            char fp[4256];
            int fn_len = snprintf(fp, sizeof(fp), "%s/%.64s", shardpath, e->d_name);
            if (fn_len <= 0 || (size_t)fn_len >= sizeof(fp))
                continue;
            struct stat st;
            if (stat(fp, &st) != 0 || !S_ISREG(st.st_mode))
                continue;
            visited++;
            if (fn(e->d_name, (long long)st.st_size, (long long)st.st_mtime, ctx) != 0) {
                stop = 1;
                break;
            }
        }
        closedir(sd);
    }
    closedir(rd);
    return visited;
}
