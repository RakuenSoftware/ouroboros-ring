/*
 * ouroboros/codec/graph.h — Deterministic in-memory graph analytics suite.
 *
 * Degree/weighted-degree hubs, undirected BFS shortest hops, surprising-link
 * filtering, exact-integer Louvain community detection, Tarjan SCC + bounded
 * cycle enumeration, Brandes betweenness bridges, conductance cohesion,
 * cross-generation community remap, and structural snapshot diff.
 *
 * Pure C11 libc; zero external dependencies.
 */
#ifndef OUROBOROS_CODEC_GRAPH_H
#define OUROBOROS_CODEC_GRAPH_H

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_GRAPH_NODE_MAX            512
#define OURO_GRAPH_BFS_MAX_NODES       4096
#define OURO_GRAPH_COMMUNITY_MAX_PASSES 64
#define OURO_GRAPH_COMMUNITY_MAX_TWO_M 3037000499LL
#define OURO_GRAPH_CYCLE_MAX_LEN       32
#define OURO_GRAPH_CYCLE_CAP           100
#define OURO_GRAPH_BRIDGE_EXACT_MAX    1500
#define OURO_GRAPH_BRIDGE_SAMPLE       256

typedef struct {
    char source[OURO_GRAPH_NODE_MAX];
    char target[OURO_GRAPH_NODE_MAX];
    int weight;
} ouro_graph_edge_t;

typedef struct {
    char source[OURO_GRAPH_NODE_MAX];
    char relation[64];
    char target[OURO_GRAPH_NODE_MAX];
} ouro_graph_reledge_t;

typedef struct {
    char node[OURO_GRAPH_NODE_MAX];
    int in_degree;
    int out_degree;
    int degree;
    int weighted_degree;
} ouro_graph_hub_t;

typedef struct {
    char a[OURO_GRAPH_NODE_MAX];
    char b[OURO_GRAPH_NODE_MAX];
    double cosine;
} ouro_graph_pair_t;

typedef struct {
    char a[OURO_GRAPH_NODE_MAX];
    char b[OURO_GRAPH_NODE_MAX];
    double cosine;
    int hops;
} ouro_graph_surprising_t;

typedef struct {
    char node[OURO_GRAPH_NODE_MAX];
    char community[OURO_GRAPH_NODE_MAX];
} ouro_graph_community_t;

typedef enum {
    OURO_HUB_TOP = 0,
    OURO_HUB_BOTTOM = 1,
    OURO_HUB_BOTTOM_NOHUB = 2
} ouro_hub_mode_t;

typedef struct {
    char files[OURO_GRAPH_CYCLE_MAX_LEN][OURO_GRAPH_NODE_MAX];
    int len;
} ouro_graph_cycle_t;

typedef struct {
    char node[OURO_GRAPH_NODE_MAX];
    double betweenness;
} ouro_graph_bridge_t;

typedef struct {
    char community[OURO_GRAPH_NODE_MAX];
    double conductance;
    int size;
} ouro_graph_cohesion_t;

typedef enum {
    OURO_DIFF_NODE_ADDED = 0,
    OURO_DIFF_NODE_REMOVED,
    OURO_DIFF_NODE_RENAMED,
    OURO_DIFF_EDGE_ADDED,
    OURO_DIFF_EDGE_REMOVED,
    OURO_DIFF_NEW_ORPHAN,
    OURO_DIFF_NEW_CROSS_COMMUNITY,
    OURO_DIFF_NEW_CYCLE_MEMBER
} ouro_graph_diff_kind_t;

typedef struct {
    ouro_graph_diff_kind_t kind;
    char a[OURO_GRAPH_NODE_MAX];
    char b[OURO_GRAPH_NODE_MAX];
    char relation[64];
} ouro_graph_diff_entry_t;

int ouro_graph_hubs(const ouro_graph_edge_t *edges, int n_edges, ouro_graph_hub_t *out, int max);
int ouro_graph_hubs_ranked(const ouro_graph_edge_t *edges, int n_edges, ouro_graph_hub_t *out,
                           int max, ouro_hub_mode_t mode);
int ouro_graph_is_container(const char *node);

int ouro_graph_shortest_hops(const ouro_graph_edge_t *edges, int n_edges, const char *src,
                             const char *dst);
int ouro_graph_surprising(const ouro_graph_edge_t *edges, int n_edges,
                          const ouro_graph_pair_t *pairs, int n_pairs, double sim_percentile,
                          int d_min, ouro_graph_surprising_t *out, int max);
int ouro_graph_surprising_precision_suppress(int judged, int confirmed, int min_samples,
                                             double floor);

int ouro_graph_communities(const ouro_graph_edge_t *edges, int n_edges,
                           ouro_graph_community_t *out, int max);
int ouro_graph_cycles(const ouro_graph_reledge_t *edges, int n_edges, ouro_graph_cycle_t *out,
                      int max, int *truncated);
int ouro_graph_bridges(const ouro_graph_edge_t *edges, int n_edges, ouro_graph_bridge_t *out,
                       int max, int *approximate);
int ouro_graph_cohesion(const ouro_graph_edge_t *edges, int n_edges,
                        const ouro_graph_community_t *comm, int n_comm, int min_size,
                        ouro_graph_cohesion_t *out, int max);
int ouro_graph_community_remap(const ouro_graph_community_t *old_comm, int n_old,
                               const ouro_graph_community_t *new_comm, int n_new,
                               ouro_graph_community_t *out, int max);
int ouro_graph_diff(const ouro_graph_reledge_t *old_edges, int n_old_edges,
                    const ouro_graph_community_t *old_comm, int n_old_comm,
                    const ouro_graph_reledge_t *new_edges, int n_new_edges,
                    const ouro_graph_community_t *new_comm, int n_new_comm,
                    ouro_graph_diff_entry_t *out, int max, int *truncated);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_GRAPH_H */
