/*
 * ouroboros/codec/pdf_bbox.h — Poppler `pdftotext -bbox-layout` XHTML parser,
 * coordinate normalizer, and page-boundary line chunker.
 *
 * Pure C11 libc; zero external dependencies.
 */
#ifndef OUROBOROS_CODEC_PDF_BBOX_H
#define OUROBOROS_CODEC_PDF_BBOX_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_PDF_MAX_CHUNK_LINES 100

typedef struct {
    int page_no; /* 1-based */
    double x0, y0, x1, y1;
    char *text;
} ouro_pdf_line_t;

typedef struct {
    double width, height;
    ouro_pdf_line_t *lines;
    int n_lines, cap_lines;
} ouro_pdf_page_t;

typedef struct {
    ouro_pdf_page_t *pages;
    int n_pages, cap_pages;
    int normalized;
} ouro_pdf_doc_t;

typedef struct {
    char *content;
    const ouro_pdf_line_t **lines;
    int n_lines;
    int line_start, line_end;
    int page_start, page_end;
    int token_count;
} ouro_pdf_chunk_t;

int ouro_pdf_parse_bbox_layout(const char *xhtml, ouro_pdf_doc_t *out);
void ouro_pdf_normalize(ouro_pdf_doc_t *doc);
int ouro_pdf_chunk(const ouro_pdf_doc_t *doc, ouro_pdf_chunk_t **chunks_out, int *n_chunks_out);
void ouro_pdf_free_doc(ouro_pdf_doc_t *doc);
void ouro_pdf_free_chunks(ouro_pdf_chunk_t *chunks, int n_chunks);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_PDF_BBOX_H */
