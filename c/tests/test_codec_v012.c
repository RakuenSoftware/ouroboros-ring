/* test_codec_v012.c: unit tests for v0.12.0 ouroboros-codec additions. */
#include "ouroboros/codec/css.h"
#include "ouroboros/codec/graph.h"
#include "ouroboros/codec/html_text.h"
#include "ouroboros/codec/mdl.h"
#include "ouroboros/codec/pdf_bbox.h"
#include "ouroboros/codec/schedule.h"
#include "ouroboros/codec/sketch.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_sketch(void)
{
    uint64_t h1 = ouro_sketch_fnv1a("hello", 5);
    uint64_t h2 = ouro_sketch_fnv1a("world", 5);
    assert(h1 != h2);

    ouro_sketch_bloom_t *b = (ouro_sketch_bloom_t *)malloc(sizeof(*b));
    assert(b != NULL);
    ouro_sketch_bloom_init(b);
    assert(!ouro_sketch_bloom_test_hash(b, h1));
    ouro_sketch_bloom_add_hash(b, h1);
    assert(ouro_sketch_bloom_test_hash(b, h1));
    free(b);

    ouro_sketch_minhash_t m1, m2;
    ouro_sketch_minhash_init(&m1);
    ouro_sketch_minhash_init(&m2);
    ouro_sketch_minhash_add_text(&m1, "the quick brown fox", 4);
    ouro_sketch_minhash_add_text(&m2, "the quick brown fox", 4);
    assert(ouro_sketch_minhash_jaccard(&m1, &m2) > 0.99);
    assert(ouro_sketch_lsh_band_hash(&m1, 0) == ouro_sketch_lsh_band_hash(&m2, 0));

    ouro_sketch_count_min_t *cm = (ouro_sketch_count_min_t *)malloc(sizeof(*cm));
    assert(cm != NULL);
    ouro_sketch_count_min_init(cm);
    ouro_sketch_count_min_add_hash(cm, h1, 7);
    assert(ouro_sketch_count_min_estimate_hash(cm, h1) >= 7);
    free(cm);

    ouro_sketch_hll_t *hll = (ouro_sketch_hll_t *)malloc(sizeof(*hll));
    assert(hll != NULL);
    ouro_sketch_hll_init(hll);
    for (uint64_t i = 0; i < 100; i++)
        ouro_sketch_hll_add_hash(hll, ouro_sketch_fnv1a(&i, sizeof(i)));
    double est = ouro_sketch_hll_estimate(hll);
    assert(est > 50.0 && est < 200.0);
    free(hll);
}

static void test_mdl(void)
{
    const char *cands[] = {"short", "a much longer candidate string that repeats repeats"};
    ouro_mdl_score_t scores[2];
    int winner = ouro_mdl_select(cands, 2, "evidence text", scores);
    assert(winner == 0 || winner == 1);
    assert(scores[winner].rank_in_cluster == 1);
}

static void test_schedule(void)
{
    struct tm tm = {0};
    tm.tm_year = 126;
    tm.tm_mon = 0; /* Jan */
    tm.tm_mday = 15;
    tm.tm_hour = 14;
    tm.tm_min = 30;
    tm.tm_wday = 4;

    assert(ouro_cron_matches("30 14 15 1 *", &tm) == 1);
    assert(ouro_cron_matches("*/15 * * * *", &tm) == 1);
    assert(ouro_cron_matches("0 14 * * *", &tm) == 0);
    assert(ouro_cron_matches("bad", &tm) == -1);
    assert(ouro_interval_schedule_matches("every 30m", &tm) == 1);
    assert(ouro_schedule_matches("every 10m", &tm) == 1);
}

static void test_css(void)
{
    const char *css = "#app .btn:hover { color: red !important; }";
    ouro_css_stylesheet_t *ss = ouro_css_analyze(css, strlen(css));
    assert(ss != NULL);
    assert(ss->rule_count == 1);
    assert(ss->rules[0].spec_a == 1);
    assert(ss->rules[0].spec_b == 2);
    assert(ss->rules[0].decl_count == 1);
    assert(ss->rules[0].decls[0].important == 1);
    ouro_css_stylesheet_free(ss);

    char tokens[8][OURO_CSS_CLASS_TOKEN_MAX];
    const char *tsx = "<div className=\"foo bar foo\" />";
    int n = ouro_css_extract_class_tokens(tsx, strlen(tsx), tokens, 8);
    assert(n == 2);
}

static void test_graph(void)
{
    ouro_graph_edge_t edges[3];
    memset(edges, 0, sizeof(edges));
    snprintf(edges[0].source, sizeof(edges[0].source), "a");
    snprintf(edges[0].target, sizeof(edges[0].target), "b");
    edges[0].weight = 1;
    snprintf(edges[1].source, sizeof(edges[1].source), "b");
    snprintf(edges[1].target, sizeof(edges[1].target), "c");
    edges[1].weight = 1;
    snprintf(edges[2].source, sizeof(edges[2].source), "b");
    snprintf(edges[2].target, sizeof(edges[2].target), "d");
    edges[2].weight = 1;

    ouro_graph_hub_t hubs[4];
    int nh = ouro_graph_hubs(edges, 3, hubs, 4);
    assert(nh == 4);
    assert(strcmp(hubs[0].node, "b") == 0);
    assert(hubs[0].degree == 3);
    assert(ouro_graph_shortest_hops(edges, 3, "a", "c") == 2);
}

static void test_pdf_bbox(void)
{
    const char *xhtml =
        "<doc><page width=\"100\" height=\"200\">"
        "<line xMin=\"10\" yMin=\"20\" xMax=\"50\" yMax=\"40\">"
        "<word xMin=\"10\" yMin=\"20\" xMax=\"30\" yMax=\"40\">Hello</word>"
        "<word xMin=\"35\" yMin=\"20\" xMax=\"50\" yMax=\"40\">A&amp;B</word>"
        "</line></page></doc>";
    ouro_pdf_doc_t doc;
    assert(ouro_pdf_parse_bbox_layout(xhtml, &doc) == 0);
    assert(doc.n_pages == 1);
    assert(doc.pages[0].n_lines == 1);
    assert(strcmp(doc.pages[0].lines[0].text, "Hello A&B") == 0);
    ouro_pdf_normalize(&doc);
    assert(doc.pages[0].lines[0].x0 > 0.09 && doc.pages[0].lines[0].x0 < 0.11);
    ouro_pdf_chunk_t *chunks = NULL;
    int nc = 0;
    assert(ouro_pdf_chunk(&doc, &chunks, &nc) == 1);
    assert(nc == 1 && strcmp(chunks[0].content, "Hello A&B") == 0);
    ouro_pdf_free_chunks(chunks, nc);
    ouro_pdf_free_doc(&doc);
}

static void test_html_text(void)
{
    char *txt = ouro_html_to_text("<html><script>bad()</script><p>Hello &amp; world</p></html>");
    assert(txt != NULL);
    assert(strstr(txt, "Hello & world") != NULL);
    assert(strstr(txt, "bad") == NULL);

    ouro_text_window_t win[8];
    int matches = 0;
    int nw = ouro_extract_windows(txt, strlen(txt), "Hello", win, 8, &matches);
    assert(nw == 1 && matches >= 1);
    unsigned char taken[8];
    assert(ouro_select_windows(win, nw, 1024, taken) == 1);
    free(txt);
}

int main(void)
{
    test_sketch();
    test_mdl();
    test_schedule();
    test_css();
    test_graph();
    test_pdf_bbox();
    test_html_text();
    printf("test_codec_v012: PASS\n");
    return 0;
}
