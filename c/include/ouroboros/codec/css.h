/*
 * ouroboros/codec/css.h — Bounded plain-CSS structural parser, selector
 * specificity calculator, and static markup class-token extractor.
 *
 * Pure C11 libc; zero external dependencies.
 */
#ifndef OUROBOROS_CODEC_CSS_H
#define OUROBOROS_CODEC_CSS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_CSS_SELECTOR_MAX    1024
#define OURO_CSS_PROPERTY_MAX    128
#define OURO_CSS_VALUE_MAX       1024
#define OURO_CSS_ATCONTEXT_MAX   256
#define OURO_CSS_CLASS_TOKEN_MAX 128

typedef struct {
    char property[OURO_CSS_PROPERTY_MAX];
    char value[OURO_CSS_VALUE_MAX];
    int important;
} ouro_css_declaration_t;

typedef struct {
    char selector[OURO_CSS_SELECTOR_MAX];
    int spec_a;
    int spec_b;
    int spec_c;
    int specificity_uncertain;
    char at_context[OURO_CSS_ATCONTEXT_MAX];
    int line;
    ouro_css_declaration_t *decls;
    int decl_count;
} ouro_css_rule_t;

typedef struct ouro_css_stylesheet {
    ouro_css_rule_t *rules;
    int rule_count;
    int truncated;
} ouro_css_stylesheet_t;

ouro_css_stylesheet_t *ouro_css_analyze(const char *text, size_t len);
void ouro_css_stylesheet_free(ouro_css_stylesheet_t *ss);
int ouro_css_extract_class_tokens(const char *text, size_t len,
                                  char (*out)[OURO_CSS_CLASS_TOKEN_MAX], int max);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_CSS_H */
