/*
 * ouroboros/platform/blob_store.h — Content-addressed SHA-256 sharded POSIX
 * filesystem blob store.
 *
 * Stores blobs under <root>/<ab>/<64-char-lower-hex-sha256> with 0700/0600
 * permissions, symlink rejection (lstat), atomic temp + fsync + rename, and
 * directory fsync.
 */
#ifndef OUROBOROS_PLATFORM_BLOB_STORE_H
#define OUROBOROS_PLATFORM_BLOB_STORE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_BLOB_HASH_HEX_LEN 64

typedef int (*ouro_blob_visit_fn)(const char *sha_hex, long long size_bytes, long long mtime_sec,
                                  void *ctx);

/* Store bytes under <root>/<sha[0..1]>/<sha>. sha_hex must be 64 lowercase hex chars.
 * Deduplicates if already present. Returns 0 on success, -1 on error. */
int ouro_blob_store_put_hex(const char *root, const char *sha_hex, const void *bytes, size_t n);

/* Returns file size in bytes, or -1 if absent/not a regular file/invalid sha. */
long long ouro_blob_store_size(const char *root, const char *sha_hex);

/* Returns 1 if blob exists, 0 if absent, -1 on invalid root/sha. */
int ouro_blob_store_exists(const char *root, const char *sha_hex);

/* Read entire blob into a malloc'd buffer (*out, *n_out). Returns 0 or -1. */
int ouro_blob_store_read(const char *root, const char *sha_hex, void **out, size_t *n_out);

/* Remove blob (idempotent: ENOENT returns 0). Returns 0 or -1. */
int ouro_blob_store_unlink(const char *root, const char *sha_hex);

/* Visit all valid regular blob files under root. Returns count visited (>=0),
 * or -1 on error. Stops early if fn returns non-zero. */
long long ouro_blob_store_foreach(const char *root, ouro_blob_visit_fn fn, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_BLOB_STORE_H */
