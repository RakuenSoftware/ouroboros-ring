/* fnv.h: portable FNV-1a 64-bit hashing and bounded file content inspection. */
#ifndef OUROBOROS_CODEC_FNV_H
#define OUROBOROS_CODEC_FNV_H 1

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

   /* Compute FNV-1a 64-bit hash of a byte buffer. */
   uint64_t ouro_fnv1a64(const void *data, size_t len);

   /* Compute FNV-1a 64-bit hash of a file's full contents (0 on open failure). */
   uint64_t ouro_file_fnv1a64(const char *path);

   /* Return 1 if file at path (up to max_bytes, or 64 MiB if 0) contains needle. */
   int ouro_file_contains_substring(const char *path, const char *needle, size_t max_bytes);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_FNV_H */
