/* pdf_bbox.c: poppler `pdftotext -bbox-layout` XHTML parser, normalizer, chunker. */
#include "ouroboros/codec/pdf_bbox.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#define OURO_PDF_MAX_PAGES 20000
#define OURO_PDF_MAX_LINES 500000

static int attr_double(const char *s, const char *e, const char *name, double *out)
{
    size_t nlen = strlen(name);
    for (const char *p = s; p && p + nlen + 2 < e; p++) {
        if ((p == s || isspace((unsigned char)p[-1])) && strncmp(p, name, nlen) == 0 &&
            p[nlen] == '=' && p[nlen + 1] == '"') {
            const char *v = p + nlen + 2;
            char *endp = NULL;
            double d = strtod(v, &endp);
            if (endp && endp > v) {
                *out = d;
                return 1;
            }
            return 0;
        }
    }
    return 0;
}

static void append_decoded(char **dst, size_t *len, size_t *cap, const char *s, const char *e)
{
    for (const char *p = s; p < e;) {
        char ch;
        size_t adv = 1;
        if (*p == '&') {
            if (e - p >= 5 && strncmp(p, "&amp;", 5) == 0) {
                ch = '&';
                adv = 5;
            } else if (e - p >= 4 && strncmp(p, "&lt;", 4) == 0) {
                ch = '<';
                adv = 4;
            } else if (e - p >= 4 && strncmp(p, "&gt;", 4) == 0) {
                ch = '>';
                adv = 4;
            } else if (e - p >= 6 && strncmp(p, "&quot;", 6) == 0) {
                ch = '"';
                adv = 6;
            } else if (e - p >= 6 && strncmp(p, "&apos;", 6) == 0) {
                ch = '\'';
                adv = 6;
            } else if (e - p >= 5 && strncmp(p, "&#39;", 5) == 0) {
                ch = '\'';
                adv = 5;
            } else if (e - p >= 5 && strncmp(p, "&#34;", 5) == 0) {
                ch = '"';
                adv = 5;
            } else {
                ch = '&';
                adv = 1;
            }
        } else {
            ch = *p;
        }
        if (*len + 2 > *cap) {
            size_t ncap = *cap ? *cap * 2 : 64;
            char *nb = (char *)realloc(*dst, ncap);
            if (!nb)
                return;
            *dst = nb;
            *cap = ncap;
        }
        (*dst)[(*len)++] = ch;
        p += adv;
    }
    if (*dst)
        (*dst)[*len] = '\0';
}

static int page_add_line(ouro_pdf_page_t *pg, int page_no, double x0, double y0, double x1,
                         double y1, char *text)
{
    if (pg->n_lines >= pg->cap_lines) {
        int ncap = pg->cap_lines ? pg->cap_lines * 2 : 16;
        ouro_pdf_line_t *nl = (ouro_pdf_line_t *)realloc(pg->lines, (size_t)ncap * sizeof(*nl));
        if (!nl)
            return -1;
        pg->lines = nl;
        pg->cap_lines = ncap;
    }
    ouro_pdf_line_t *ln = &pg->lines[pg->n_lines++];
    ln->page_no = page_no;
    ln->x0 = x0;
    ln->y0 = y0;
    ln->x1 = x1;
    ln->y1 = y1;
    ln->text = text;
    return 0;
}

static char *collect_words(const char *s, const char *e)
{
    char *buf = NULL;
    size_t len = 0, cap = 0;
    const char *p = s;
    int first = 1;
    while (p < e) {
        const char *w = strstr(p, "<word");
        if (!w || w >= e)
            break;
        const char *gt = (const char *)memchr(w, '>', (size_t)(e - w));
        if (!gt)
            break;
        const char *close = strstr(gt + 1, "</word>");
        if (!close || close > e)
            break;
        if (!first) {
            if (len + 2 > cap) {
                size_t ncap = cap ? cap * 2 : 64;
                char *nb = (char *)realloc(buf, ncap);
                if (!nb) {
                    free(buf);
                    return NULL;
                }
                buf = nb;
                cap = ncap;
            }
            buf[len++] = ' ';
        }
        first = 0;
        append_decoded(&buf, &len, &cap, gt + 1, close);
        p = close + 7;
    }
    if (!buf) {
        buf = (char *)malloc(1);
        if (buf)
            buf[0] = '\0';
    }
    return buf;
}

int ouro_pdf_parse_bbox_layout(const char *xhtml, ouro_pdf_doc_t *out)
{
    if (!out)
        return -1;
    memset(out, 0, sizeof(*out));
    if (!xhtml)
        return 0;

    int total_lines = 0;
    const char *p = xhtml;
    while (1) {
        const char *pg_open = strstr(p, "<page");
        if (!pg_open)
            break;
        const char *pg_tag_end = strchr(pg_open, '>');
        if (!pg_tag_end)
            break;
        const char *pg_close = strstr(pg_tag_end, "</page>");
        const char *pg_body_end = pg_close ? pg_close : (xhtml + strlen(xhtml));

        if (out->n_pages >= OURO_PDF_MAX_PAGES)
            break;
        if (out->n_pages >= out->cap_pages) {
            int ncap = out->cap_pages ? out->cap_pages * 2 : 8;
            ouro_pdf_page_t *np =
                (ouro_pdf_page_t *)realloc(out->pages, (size_t)ncap * sizeof(*np));
            if (!np) {
                ouro_pdf_free_doc(out);
                return -1;
            }
            out->pages = np;
            out->cap_pages = ncap;
        }
        ouro_pdf_page_t *pg = &out->pages[out->n_pages];
        memset(pg, 0, sizeof(*pg));
        int page_no = out->n_pages + 1;
        out->n_pages++;

        if (!attr_double(pg_open, pg_tag_end, "width", &pg->width))
            pg->width = 0;
        if (!attr_double(pg_open, pg_tag_end, "height", &pg->height))
            pg->height = 0;

        const char *lp = pg_tag_end;
        int saw_line = 0;
        while (lp < pg_body_end) {
            const char *ln_open = strstr(lp, "<line");
            if (!ln_open || ln_open >= pg_body_end)
                break;
            const char *ln_tag_end = strchr(ln_open, '>');
            if (!ln_tag_end || ln_tag_end >= pg_body_end)
                break;
            const char *ln_close = strstr(ln_tag_end, "</line>");
            const char *ln_body_end =
                (ln_close && ln_close < pg_body_end) ? ln_close : pg_body_end;
            saw_line = 1;

            double x0 = 0, y0 = 0, x1 = 0, y1 = 0;
            attr_double(ln_open, ln_tag_end, "xMin", &x0);
            attr_double(ln_open, ln_tag_end, "yMin", &y0);
            attr_double(ln_open, ln_tag_end, "xMax", &x1);
            attr_double(ln_open, ln_tag_end, "yMax", &y1);

            char *text = collect_words(ln_tag_end + 1, ln_body_end);
            if (text && text[0] && total_lines < OURO_PDF_MAX_LINES) {
                if (page_add_line(pg, page_no, x0, y0, x1, y1, text) != 0) {
                    free(text);
                    ouro_pdf_free_doc(out);
                    return -1;
                }
                total_lines++;
            } else {
                free(text);
            }
            lp = ln_close ? ln_close + 7 : pg_body_end;
        }

        if (!saw_line) {
            const char *wp = pg_tag_end;
            while (wp < pg_body_end && total_lines < OURO_PDF_MAX_LINES) {
                const char *w = strstr(wp, "<word");
                if (!w || w >= pg_body_end)
                    break;
                const char *gt = (const char *)memchr(w, '>', (size_t)(pg_body_end - w));
                if (!gt)
                    break;
                const char *close = strstr(gt + 1, "</word>");
                if (!close || close > pg_body_end)
                    break;
                double x0 = 0, y0 = 0, x1 = 0, y1 = 0;
                attr_double(w, gt, "xMin", &x0);
                attr_double(w, gt, "yMin", &y0);
                attr_double(w, gt, "xMax", &x1);
                attr_double(w, gt, "yMax", &y1);
                char *text = NULL;
                size_t tl = 0, tc = 0;
                append_decoded(&text, &tl, &tc, gt + 1, close);
                if (text && text[0]) {
                    if (page_add_line(pg, page_no, x0, y0, x1, y1, text) != 0) {
                        free(text);
                        ouro_pdf_free_doc(out);
                        return -1;
                    }
                    total_lines++;
                } else {
                    free(text);
                }
                wp = close + 7;
            }
        }

        if (!pg_close)
            break;
        p = pg_close + 7;
    }
    return 0;
}

static double clamp01(double v)
{
    if (v < 0)
        return 0;
    if (v > 1)
        return 1;
    return v;
}

void ouro_pdf_normalize(ouro_pdf_doc_t *doc)
{
    if (!doc || doc->normalized)
        return;
    for (int i = 0; i < doc->n_pages; i++) {
        ouro_pdf_page_t *pg = &doc->pages[i];
        double w = pg->width, h = pg->height;
        for (int j = 0; j < pg->n_lines; j++) {
            ouro_pdf_line_t *ln = &pg->lines[j];
            if (w > 0 && h > 0) {
                ln->x0 = clamp01(ln->x0 / w);
                ln->y0 = clamp01(ln->y0 / h);
                ln->x1 = clamp01(ln->x1 / w);
                ln->y1 = clamp01(ln->y1 / h);
            } else {
                ln->x0 = ln->y0 = ln->x1 = ln->y1 = 0;
            }
        }
    }
    doc->normalized = 1;
}

static int count_tokens(const char *s)
{
    int n = 0, in = 0;
    for (; s && *s; s++) {
        if (isspace((unsigned char)*s))
            in = 0;
        else if (!in) {
            in = 1;
            n++;
        }
    }
    return n;
}

static int finalize_chunk(ouro_pdf_chunk_t *c)
{
    size_t total = 1;
    for (int i = 0; i < c->n_lines; i++)
        total += strlen(c->lines[i]->text) + 1;
    c->content = (char *)malloc(total);
    if (!c->content)
        return -1;
    size_t off = 0;
    for (int i = 0; i < c->n_lines; i++) {
        if (i)
            c->content[off++] = '\n';
        size_t l = strlen(c->lines[i]->text);
        memcpy(c->content + off, c->lines[i]->text, l);
        off += l;
    }
    c->content[off] = '\0';
    c->token_count = count_tokens(c->content);
    return 0;
}

int ouro_pdf_chunk(const ouro_pdf_doc_t *doc, ouro_pdf_chunk_t **chunks_out, int *n_chunks_out)
{
    if (!doc || !chunks_out || !n_chunks_out)
        return -1;
    *chunks_out = NULL;
    *n_chunks_out = 0;

    ouro_pdf_chunk_t *chunks = NULL;
    int n = 0, cap = 0;
    ouro_pdf_chunk_t cur;
    memset(&cur, 0, sizeof(cur));
    int have_cur = 0;
    int global_idx = 0;
    int cur_page = -1;

    for (int pi = 0; pi < doc->n_pages; pi++) {
        const ouro_pdf_page_t *pg = &doc->pages[pi];
        for (int li = 0; li < pg->n_lines; li++) {
            const ouro_pdf_line_t *ln = &pg->lines[li];
            if (have_cur && (ln->page_no != cur_page || cur.n_lines >= OURO_PDF_MAX_CHUNK_LINES)) {
                if (finalize_chunk(&cur) != 0)
                    goto oom;
                if (n >= cap) {
                    int ncap = cap ? cap * 2 : 8;
                    ouro_pdf_chunk_t *nc =
                        (ouro_pdf_chunk_t *)realloc(chunks, (size_t)ncap * sizeof(*nc));
                    if (!nc)
                        goto oom;
                    chunks = nc;
                    cap = ncap;
                }
                chunks[n++] = cur;
                memset(&cur, 0, sizeof(cur));
                have_cur = 0;
            }
            if (!have_cur) {
                have_cur = 1;
                cur_page = ln->page_no;
                cur.line_start = global_idx;
                cur.page_start = ln->page_no;
                cur.page_end = ln->page_no;
            }
            {
                const ouro_pdf_line_t **nl = (const ouro_pdf_line_t **)realloc(
                    (void *)cur.lines, (size_t)(cur.n_lines + 1) * sizeof(*cur.lines));
                if (!nl)
                    goto oom;
                cur.lines = nl;
                cur.lines[cur.n_lines++] = ln;
            }
            cur.line_end = global_idx;
            if (ln->page_no < cur.page_start)
                cur.page_start = ln->page_no;
            if (ln->page_no > cur.page_end)
                cur.page_end = ln->page_no;
            global_idx++;
        }
    }
    if (have_cur) {
        if (finalize_chunk(&cur) != 0)
            goto oom;
        if (n >= cap) {
            int ncap = cap ? cap * 2 : 8;
            ouro_pdf_chunk_t *nc =
                (ouro_pdf_chunk_t *)realloc(chunks, (size_t)ncap * sizeof(*nc));
            if (!nc)
                goto oom;
            chunks = nc;
            cap = ncap;
        }
        chunks[n++] = cur;
        memset(&cur, 0, sizeof(cur));
    }

    *chunks_out = chunks;
    *n_chunks_out = n;
    return n;

oom:
    free(cur.content);
    free((void *)cur.lines);
    ouro_pdf_free_chunks(chunks, n);
    return -1;
}

void ouro_pdf_free_chunks(ouro_pdf_chunk_t *chunks, int n_chunks)
{
    if (!chunks)
        return;
    for (int i = 0; i < n_chunks; i++) {
        free(chunks[i].content);
        free((void *)chunks[i].lines);
    }
    free(chunks);
}

void ouro_pdf_free_doc(ouro_pdf_doc_t *doc)
{
    if (!doc)
        return;
    for (int i = 0; i < doc->n_pages; i++) {
        for (int j = 0; j < doc->pages[i].n_lines; j++)
            free(doc->pages[i].lines[j].text);
        free(doc->pages[i].lines);
    }
    free(doc->pages);
    memset(doc, 0, sizeof(*doc));
}
