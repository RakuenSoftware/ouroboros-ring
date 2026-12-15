/* time.h: portable ISO-8601 UTC timestamp formatting and parsing. */
#ifndef OUROBOROS_CODEC_TIME_H
#define OUROBOROS_CODEC_TIME_H 1

#include <stddef.h>
#include <time.h>

#ifdef __cplusplus
extern "C"
{
#endif

   /* Write current UTC time as YYYY-MM-DDTHH:MM:SSZ into |buf|. */
   void ouro_now_utc(char *buf, size_t len);

   /* Parse YYYY-MM-DD, YYYY-MM-DDTHH:MM:SS[Z], or YYYY-MM-DD HH:MM:SS into epoch seconds.
    * Returns 0 on invalid input. */
   time_t ouro_parse_utc_ts(const char *s);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_TIME_H */
