/*
 * ouroboros/codec/html_text.h — Deterministic HTML-to-text stripper and
 * query-window extractive span selector.
 *
 * Pure C11 libc; zero external dependencies.
 */
#ifndef OUROBOROS_CODEC_HTML_TEXT_H
#define OUROBOROS_CODEC_HTML_TEXT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    size_t start;
    size_t end;
    int matches;
    int coverage;
} ouro_text_window_t;

/* Strip HTML to visible text: drops <script>/<style> bodies and tags,
 * collapses whitespace, decodes common HTML entities.
 * Returns a malloc'd NUL-terminated string, or NULL on OOM/NULL input. */
char *ouro_html_to_text(const char *html);

/* Extract identifier-shaped needles (len>=5 or containing '_' or digit)
 * plus the whole query as a phrase (if len<64). Returns count <= max. */
int ouro_query_needles(const char *query, char needles[][64], int max);

/* Find query matches in text, widen to whitespace-snapped non-overlapping
 * windows, and compute distinct-needle coverage for each window.
 * Writes up to max_windows into windows_out. Returns window count (>= 0),
 * or -1 on bad arguments/OOM. If total_matches_out is non-NULL, stores total
 * raw match count. */
int ouro_extract_windows(const char *text, size_t text_len, const char *query,
                         ouro_text_window_t *windows_out, int max_windows,
                         int *total_matches_out);

/* Select the highest-coverage (then highest-match-count) subset of windows
 * that fits within byte `budget`, marking selected entries with taken_out[i]=1.
 * Returns number of selected windows. */
int ouro_select_windows(const ouro_text_window_t *windows, int n_windows, size_t budget,
                        unsigned char *taken_out);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_HTML_TEXT_H */
