#include "ouroboros/codec/semver.h"

#include <ctype.h>
#include <stdlib.h>

void ouro_semver_parse(const char *s, long out[3])
{
    if (!out)
        return;
    out[0] = out[1] = out[2] = 0;
    if (!s)
        return;
    if (*s == 'v' || *s == 'V')
        s++;
    for (int i = 0; i < 3 && *s; i++) {
        char *end = NULL;
        long v = strtol(s, &end, 10);
        if (end == s)
            break;
        out[i] = v;
        s = end;
        if (*s != '.')
            break;
        s++;
    }
}

int ouro_semver_compare(const char *a, const char *b)
{
    long va[3], vb[3];
    ouro_semver_parse(a, va);
    ouro_semver_parse(b, vb);
    for (int i = 0; i < 3; i++) {
        if (va[i] < vb[i])
            return -1;
        if (va[i] > vb[i])
            return 1;
    }
    return 0;
}

int ouro_semver_is_semver(const char *s)
{
    if (!s)
        return 0;
    if (*s == 'v' || *s == 'V')
        s++;
    return *s >= '0' && *s <= '9';
}

int ouro_semver_is_safe(const char *s)
{
    if (!s || !s[0])
        return 0;
    for (const char *p = s; *p; p++) {
        if (!(isalnum((unsigned char)*p) || *p == '.' || *p == '_' || *p == '-'))
            return 0;
    }
    return 1;
}
