/* html_text.c: HTML-to-text stripper and query-window extractive selector. */
#include "ouroboros/codec/html_text.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OURO_WEBREAD_CTX         220
#define OURO_WEBREAD_SNAP        48
#define OURO_WEBREAD_MAX_MATCHES 4096

static int ascii_strncasecmp(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        int la = tolower(ca);
        int lb = tolower(cb);
        if (la != lb)
            return la - lb;
        if (ca == '\0')
            return 0;
    }
    return 0;
}

static const char *ascii_strcasestr(const char *haystack, const char *needle)
{
    size_t nlen = strlen(needle);
    if (nlen == 0)
        return haystack;
    for (const char *p = haystack; *p; p++) {
        if (ascii_strncasecmp(p, needle, nlen) == 0)
            return p;
    }
    return NULL;
}

static void decode_entities(char *s)
{
    static const struct {
        const char *ent;
        char ch;
    } ents[] = {{"&amp;", '&'},  {"&lt;", '<'},   {"&gt;", '>'},
                {"&quot;", '"'}, {"&#39;", '\''}, {"&nbsp;", ' '}};
    for (size_t i = 0; i < sizeof(ents) / sizeof(ents[0]); i++) {
        char *m;
        size_t elen = strlen(ents[i].ent);
        while ((m = strstr(s, ents[i].ent)) != NULL) {
            *m = ents[i].ch;
            memmove(m + 1, m + elen, strlen(m + elen) + 1);
        }
    }
}

char *ouro_html_to_text(const char *html)
{
    if (!html)
        return NULL;
    size_t n = strlen(html);
    char *out = (char *)malloc(n + 1);
    if (!out)
        return NULL;
    size_t o = 0;
    int in_tag = 0, in_ws = 1;
    for (size_t i = 0; i < n;) {
        if (html[i] == '<' && (ascii_strncasecmp(html + i, "<script", 7) == 0 ||
                               ascii_strncasecmp(html + i, "<style", 6) == 0)) {
            const char *close =
                (ascii_strncasecmp(html + i, "<script", 7) == 0) ? "</script" : "</style";
            const char *end = ascii_strcasestr(html + i, close);
            if (!end)
                break;
            i = (size_t)(end - html);
            const char *gt = strchr(html + i, '>');
            i = gt ? (size_t)(gt - html) + 1 : n;
            continue;
        }
        char c = html[i++];
        if (c == '<') {
            in_tag = 1;
            if (!in_ws) {
                out[o++] = ' ';
                in_ws = 1;
            }
            continue;
        }
        if (c == '>') {
            in_tag = 0;
            continue;
        }
        if (in_tag)
            continue;
        if (isspace((unsigned char)c)) {
            if (!in_ws) {
                out[o++] = (c == '\n') ? '\n' : ' ';
                in_ws = 1;
            }
            continue;
        }
        out[o++] = c;
        in_ws = 0;
    }
    out[o] = '\0';
    decode_entities(out);
    return out;
}

int ouro_query_needles(const char *query, char needles[][64], int max)
{
    if (!query || !needles || max <= 0)
        return 0;
    int c = 0;
    if (query[0] && strlen(query) < 64)
        snprintf(needles[c++], 64, "%s", query);
    const char *p = query;
    while (*p && c < max) {
        while (*p && !(isalnum((unsigned char)*p) || *p == '_'))
            p++;
        const char *s = p;
        while (*p && (isalnum((unsigned char)*p) || *p == '_' || *p == '.' || *p == '-'))
            p++;
        size_t len = (size_t)(p - s);
        if (len >= 2 && len < 64) {
            int idlike = (len >= 5);
            for (size_t k = 0; k < len; k++) {
                if (s[k] == '_' || isdigit((unsigned char)s[k]))
                    idlike = 1;
            }
            if (idlike) {
                snprintf(needles[c], 64, "%.*s", (int)len, s);
                c++;
            }
        }
    }
    return c;
}

static int find_matches(const char *text, size_t n, char needles[][64], int nn, size_t *out,
                        int max)
{
    int c = 0;
    for (int k = 0; k < nn && c < max; k++) {
        size_t nl = strlen(needles[k]);
        if (nl == 0 || nl > n)
            continue;
        for (size_t i = 0; i + nl <= n && c < max; i++) {
            if (ascii_strncasecmp(text + i, needles[k], nl) == 0)
                out[c++] = i;
        }
    }
    for (int i = 1; i < c; i++) {
        size_t v = out[i];
        int j = i - 1;
        while (j >= 0 && out[j] > v) {
            out[j + 1] = out[j];
            j--;
        }
        out[j + 1] = v;
    }
    return c;
}

static void snap_window(const char *text, size_t n, size_t off, size_t *ws, size_t *we)
{
    size_t start = off > OURO_WEBREAD_CTX ? off - OURO_WEBREAD_CTX : 0;
    size_t end = off + OURO_WEBREAD_CTX < n ? off + OURO_WEBREAD_CTX : n;

    size_t limit = start > OURO_WEBREAD_SNAP ? start - OURO_WEBREAD_SNAP : 0;
    while (start > limit && !isspace((unsigned char)text[start - 1]))
        start--;
    limit = end + OURO_WEBREAD_SNAP < n ? end + OURO_WEBREAD_SNAP : n;
    while (end < limit && !isspace((unsigned char)text[end]))
        end++;

    while (start < n && isspace((unsigned char)text[start]))
        start++;
    while (end > start && isspace((unsigned char)text[end - 1]))
        end--;
    *ws = start;
    *we = end;
}

static int window_coverage(const char *text, size_t ws, size_t we, char needles[][64], int nn)
{
    int c = 0;
    for (int k = 0; k < nn; k++) {
        size_t nl = strlen(needles[k]);
        if (nl == 0 || nl > we - ws)
            continue;
        for (size_t i = ws; i + nl <= we; i++) {
            if (ascii_strncasecmp(text + i, needles[k], nl) == 0) {
                c++;
                break;
            }
        }
    }
    return c;
}

int ouro_extract_windows(const char *text, size_t text_len, const char *query,
                         ouro_text_window_t *windows_out, int max_windows,
                         int *total_matches_out)
{
    if (!text || !windows_out || max_windows <= 0)
        return -1;
    if (total_matches_out)
        *total_matches_out = 0;

    char needles[16][64];
    int nn = (query && query[0]) ? ouro_query_needles(query, needles, 16) : 0;

    size_t *offs = (size_t *)malloc(OURO_WEBREAD_MAX_MATCHES * sizeof(*offs));
    if (!offs)
        return -1;

    int nm = nn > 0 ? find_matches(text, text_len, needles, nn, offs, OURO_WEBREAD_MAX_MATCHES) : 0;
    if (total_matches_out)
        *total_matches_out = nm;

    int nw = 0;
    for (int i = 0; i < nm; i++) {
        size_t ws, we;
        snap_window(text, text_len, offs[i], &ws, &we);
        if (we <= ws)
            continue;
        if (nw > 0 && ws <= windows_out[nw - 1].end) {
            if (we > windows_out[nw - 1].end)
                windows_out[nw - 1].end = we;
            windows_out[nw - 1].matches++;
            continue;
        }
        if (nw >= max_windows)
            break;
        windows_out[nw].start = ws;
        windows_out[nw].end = we;
        windows_out[nw].matches = 1;
        windows_out[nw].coverage = 0;
        nw++;
    }
    free(offs);

    if (nw == 0 && text_len > 0) {
        size_t ws, we;
        snap_window(text, text_len, 0, &ws, &we);
        windows_out[0].start = ws;
        windows_out[0].end = we;
        windows_out[0].matches = 0;
        windows_out[0].coverage = 0;
        nw = 1;
    }

    for (int i = 0; i < nw; i++)
        windows_out[i].coverage =
            nn > 0 ? window_coverage(text, windows_out[i].start, windows_out[i].end, needles, nn)
                   : 0;

    return nw;
}

int ouro_select_windows(const ouro_text_window_t *windows, int n_windows, size_t budget,
                        unsigned char *taken_out)
{
    if (!windows || !taken_out || n_windows <= 0)
        return 0;
    memset(taken_out, 0, (size_t)n_windows);

    int npick = 0;
    size_t used = 0;
    for (;;) {
        int best = -1;
        for (int i = 0; i < n_windows; i++) {
            if (taken_out[i])
                continue;
            if (used + (windows[i].end - windows[i].start) > budget)
                continue;
            if (best < 0 || windows[i].coverage > windows[best].coverage ||
                (windows[i].coverage == windows[best].coverage &&
                 windows[i].matches > windows[best].matches))
                best = i;
        }
        if (best < 0)
            break;
        taken_out[best] = 1;
        used += windows[best].end - windows[best].start;
        npick++;
    }
    return npick;
}
