/*
 * ouroboros/codec/sketch.h — Streaming approximate sketch primitives.
 *
 * Provides FNV-1a 64-bit hashing (unseeded and seeded), Bloom filter,
 * MinHash + LSH band hashing, Count-Min Sketch, and HyperLogLog.
 * Pure C11 + libm; zero external dependencies.
 */
#ifndef OUROBOROS_CODEC_SKETCH_H
#define OUROBOROS_CODEC_SKETCH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_SKETCH_BLOOM_M_BITS (1u << 20)
#define OURO_SKETCH_BLOOM_K      7
#define OURO_SKETCH_BLOOM_BYTES  (OURO_SKETCH_BLOOM_M_BITS / 8)

#define OURO_SKETCH_MINHASH_PERMUTATIONS 128
#define OURO_SKETCH_LSH_BANDS            32
#define OURO_SKETCH_LSH_ROWS_PER_BAND    4
#define OURO_SKETCH_COUNT_MIN_WIDTH      65536
#define OURO_SKETCH_COUNT_MIN_DEPTH      4
#define OURO_SKETCH_HLL_PRECISION        12
#define OURO_SKETCH_HLL_REGISTERS        (1u << OURO_SKETCH_HLL_PRECISION)

typedef struct {
    uint8_t bits[OURO_SKETCH_BLOOM_BYTES];
    uint64_t item_count;
} ouro_sketch_bloom_t;

typedef struct {
    uint64_t values[OURO_SKETCH_MINHASH_PERMUTATIONS];
} ouro_sketch_minhash_t;

typedef struct {
    uint32_t counters[OURO_SKETCH_COUNT_MIN_DEPTH][OURO_SKETCH_COUNT_MIN_WIDTH];
    uint64_t item_count;
} ouro_sketch_count_min_t;

typedef struct {
    uint8_t registers[OURO_SKETCH_HLL_REGISTERS];
    uint64_t item_count;
} ouro_sketch_hll_t;

uint64_t ouro_sketch_fnv1a(const void *data, size_t len);
uint64_t ouro_sketch_fnv1a_seeded(const void *data, size_t len, uint64_t seed);

void ouro_sketch_bloom_init(ouro_sketch_bloom_t *b);
void ouro_sketch_bloom_add_hash(ouro_sketch_bloom_t *b, uint64_t h);
int ouro_sketch_bloom_test_hash(const ouro_sketch_bloom_t *b, uint64_t h);

void ouro_sketch_minhash_init(ouro_sketch_minhash_t *sig);
void ouro_sketch_minhash_add_hash(ouro_sketch_minhash_t *sig, uint64_t h);
void ouro_sketch_minhash_add_text(ouro_sketch_minhash_t *sig, const char *text, size_t shingle_len);
double ouro_sketch_minhash_jaccard(const ouro_sketch_minhash_t *a, const ouro_sketch_minhash_t *b);
uint64_t ouro_sketch_lsh_band_hash(const ouro_sketch_minhash_t *sig, int band);

void ouro_sketch_count_min_init(ouro_sketch_count_min_t *cm);
void ouro_sketch_count_min_add_hash(ouro_sketch_count_min_t *cm, uint64_t h, uint32_t count);
uint32_t ouro_sketch_count_min_estimate_hash(const ouro_sketch_count_min_t *cm, uint64_t h);

void ouro_sketch_hll_init(ouro_sketch_hll_t *hll);
void ouro_sketch_hll_add_hash(ouro_sketch_hll_t *hll, uint64_t h);
double ouro_sketch_hll_estimate(const ouro_sketch_hll_t *hll);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_SKETCH_H */
