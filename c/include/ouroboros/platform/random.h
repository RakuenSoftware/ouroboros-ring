/* random.h: portable cryptographic random number generation. */
#ifndef OUROBOROS_PLATFORM_RANDOM_H
#define OUROBOROS_PLATFORM_RANDOM_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

   /* Fill |buf| with |len| cryptographically random bytes.
    * Linux: getrandom(2) with /dev/urandom fallback.
    * Other POSIX: /dev/urandom.
    * Windows: BCryptGenRandom.
    * Returns 0 on success, -1 on error. */
   int ouro_random_bytes(void *buf, size_t len);

   /* Generate a lowercase hex-encoded random string of |hex_len| characters
    * (must be even and at most 512). |out| must have room for hex_len + 1 bytes.
    * Returns 0 on success, -1 on error. */
   int ouro_random_hex(char *out, size_t hex_len);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_RANDOM_H */
