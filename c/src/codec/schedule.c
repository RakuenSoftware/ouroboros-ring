/* schedule.c: 5-field cron and human interval schedule matcher. */
#include "ouroboros/codec/schedule.h"

#include <stdlib.h>
#include <string.h>

static int field_matches(const char *field, int val, int min, int max)
{
    const char *comma = strchr(field, ',');
    if (comma) {
        char tok[64];
        size_t len = (size_t)(comma - field);
        if (len == 0 || len >= sizeof(tok))
            return -1;
        memcpy(tok, field, len);
        tok[len] = '\0';
        int r = field_matches(tok, val, min, max);
        if (r != 0)
            return r;
        return field_matches(comma + 1, val, min, max);
    }

    if (strcmp(field, "*") == 0)
        return 1;

    if (strncmp(field, "*/", 2) == 0) {
        char *end = NULL;
        long step = strtol(field + 2, &end, 10);
        if (!end || *end != '\0' || step <= 0)
            return -1;
        return ((val - min) % (int)step == 0) ? 1 : 0;
    }

    const char *dash = strchr(field, '-');
    if (dash) {
        char abuf[32];
        size_t alen = (size_t)(dash - field);
        if (alen == 0 || alen >= sizeof(abuf))
            return -1;
        memcpy(abuf, field, alen);
        abuf[alen] = '\0';
        char *ea = NULL, *eb = NULL;
        long a = strtol(abuf, &ea, 10);
        long b = strtol(dash + 1, &eb, 10);
        if (!ea || *ea != '\0' || !eb || *eb != '\0')
            return -1;
        if (a < min || b > max || a > b)
            return -1;
        return (val >= (int)a && val <= (int)b) ? 1 : 0;
    }

    char *end = NULL;
    long n = strtol(field, &end, 10);
    if (!end || *end != '\0')
        return -1;
    if (max == 7 && n == 7)
        return val == 0 ? 1 : 0;
    return (val == (int)n) ? 1 : 0;
}

int ouro_cron_matches(const char *expr, const struct tm *tm)
{
    if (!expr || !tm)
        return -1;

    char buf[256];
    size_t n = strlen(expr);
    if (n == 0 || n >= sizeof(buf))
        return -1;
    memcpy(buf, expr, n + 1);

    static const int fmin[5] = {0, 0, 1, 1, 0};
    static const int fmax[5] = {59, 23, 31, 12, 7};

    int vals[5];
    vals[0] = tm->tm_min;
    vals[1] = tm->tm_hour;
    vals[2] = tm->tm_mday;
    vals[3] = tm->tm_mon + 1;
    vals[4] = tm->tm_wday;

    char *p = buf;
    for (int i = 0; i < 5; i++) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '\0')
            return -1;

        char *tok = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        if (*p) {
            *p = '\0';
            p++;
        }

        int r = field_matches(tok, vals[i], fmin[i], fmax[i]);
        if (r != 1)
            return r;
    }

    return 1;
}

int ouro_interval_schedule_matches(const char *expr, const struct tm *tm)
{
    if (!expr || !tm)
        return -1;

    const char *p = expr;
    while (*p == ' ' || *p == '\t')
        p++;
    if (strncmp(p, "every", 5) != 0 || (p[5] != ' ' && p[5] != '\t'))
        return -1;
    p += 5;
    while (*p == ' ' || *p == '\t')
        p++;

    char *end = NULL;
    long count = strtol(p, &end, 10);
    if (!end || end == p || count <= 0)
        return -1;

    char unit = *end;
    if (unit != 'm' && unit != 'h' && unit != 'd')
        return -1;
    if (unit == 'm' && count > 24 * 60)
        return -1;
    if (unit == 'h' && count > 24)
        return -1;
    if (unit == 'd' && count > 366)
        return -1;
    end++;

    while (*end == ' ' || *end == '\t')
        end++;
    if (*end != '\0')
        return -1;

    if (unit == 'm') {
        int minutes_since_midnight = tm->tm_hour * 60 + tm->tm_min;
        return (minutes_since_midnight % (int)count) == 0 ? 1 : 0;
    }
    if (unit == 'h')
        return tm->tm_min == 0 && (tm->tm_hour % (int)count) == 0 ? 1 : 0;

    struct tm copy = *tm;
    time_t ts = mktime(&copy);
    if (ts == (time_t)-1)
        return -1;
    return tm->tm_hour == 0 && tm->tm_min == 0 && (copy.tm_yday % (int)count) == 0 ? 1 : 0;
}

int ouro_schedule_matches(const char *expr, const struct tm *tm)
{
    int r = ouro_interval_schedule_matches(expr, tm);
    if (r != -1)
        return r;
    return ouro_cron_matches(expr, tm);
}
