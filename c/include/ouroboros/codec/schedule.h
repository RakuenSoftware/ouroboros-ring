/*
 * ouroboros/codec/schedule.h — 5-field cron and interval schedule matcher.
 *
 * Matches standard 5-field cron expressions (minute hour dom month dow)
 * supporting '*', 'n', '*\/step', 'a-b', comma lists, and Sunday=0|7,
 * plus human shorthand intervals ('every 10m', 'every 2h', 'every 1d').
 * Pure C11 libc; zero external dependencies.
 */
#ifndef OUROBOROS_CODEC_SCHEDULE_H
#define OUROBOROS_CODEC_SCHEDULE_H

#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 1 if tm matches the 5-field cron expression, 0 if not, -1 on parse error. */
int ouro_cron_matches(const char *expr, const struct tm *tm);

/* Returns 1 if tm matches 'every Nm/Nh/Nd', 0 if not, -1 if not an interval expr or invalid. */
int ouro_interval_schedule_matches(const char *expr, const struct tm *tm);

/* Tries interval syntax first, then 5-field cron. Returns 1 match, 0 no match, -1 parse error. */
int ouro_schedule_matches(const char *expr, const struct tm *tm);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_SCHEDULE_H */
