/*
 * ouroboros/codec/mdl.h — Two-part Minimum Description Length (MDL) scorer.
 *
 * L(S)   = compressed size of candidate under reference coder (zstd-3 when
 *          OURO_WITH_ZSTD is enabled, raw byte length fallback otherwise).
 * L(E|S) = compressed(S || SEP || E) - L(S) - len(SEP), clamped >= 0.
 * total  = L(S) + L(E|S). Lower total = preferred candidate.
 */
#ifndef OUROBOROS_CODEC_MDL_H
#define OUROBOROS_CODEC_MDL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_MDL_MAX_CANDIDATES 32

typedef struct {
    double l_candidate;
    double l_residual;
    double total;
    int rank_in_cluster;
} ouro_mdl_score_t;

int ouro_mdl_score(const char *candidate, const char *evidence, ouro_mdl_score_t *out);

int ouro_mdl_select(const char *const *candidates, int n, const char *evidence,
                    ouro_mdl_score_t *scores);

int ouro_mdl_select_agreed_cluster(const char *const *candidates, const char *const *clusters,
                                   int n, const char *evidence, int min_agreement,
                                   ouro_mdl_score_t *scores);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_MDL_H */
