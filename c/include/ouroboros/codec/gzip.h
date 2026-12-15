/* gzip.h: optional bounded RFC 1952 gzip compression and decompression. */
#ifndef OUROBOROS_CODEC_GZIP_H
#define OUROBOROS_CODEC_GZIP_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

   /* Returns 1 when built with zlib support, 0 otherwise. */
   int ouro_gzip_available(void);

   /* Compress |input| into a heap-allocated gzip buffer. Returns 0 or -1. */
   int ouro_gzip_compress(const void *input, size_t input_len, unsigned char **output,
                          size_t *output_len);

   /* Decompress |input| bounded by |max_output| and |max_ratio| (zip-bomb guard).
    * Output is NUL-terminated. Returns 0 on success, -2 on limit violation, -1 on error. */
   int ouro_gzip_decompress(const void *input, size_t input_len, size_t max_output,
                            size_t max_ratio, unsigned char **output, size_t *output_len);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_GZIP_H */
