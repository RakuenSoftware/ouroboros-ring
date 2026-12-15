/* merkle.h: portable 64-bit Sparse Merkle Tree (SHA-256, zero external deps). */
#ifndef OUROBOROS_CODEC_MERKLE_H
#define OUROBOROS_CODEC_MERKLE_H 1

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_SMT_DEPTH       64
#define OURO_SMT_MAX_LEAVES  (1u << 20)
#define OURO_SMT_LABEL_MAX   128

   typedef struct
   {
      uint8_t key[8];
      uint8_t hash[32];
   } ouro_smt_leaf_t;

   /* Domain-separation labels for internal nodes and empty leaf hashes. */
   typedef struct
   {
      const char *node_label;
      const char *empty_label;
   } ouro_smt_labels_t;

   /* Compute the depth-64 SMT root over |n| leaves sorted strictly ascending by key.
    * Returns 0 on success, -1 on invalid/unsorted/duplicate input. */
   int ouro_smt_root(const ouro_smt_labels_t *labels, const ouro_smt_leaf_t *leaves, size_t n,
                     uint8_t root[32]);

   /* Generate the depth-64 inclusion proof for leaves[index].
    * Returns 0 on success, -1 on invalid input. */
   int ouro_smt_proof(const ouro_smt_labels_t *labels, const ouro_smt_leaf_t *leaves, size_t n,
                      size_t index, uint8_t proof[OURO_SMT_DEPTH][32]);

   /* Constant-time verification that (key, leaf_hash) reproduces |root| via |proof|.
    * Returns 1 if valid, 0 otherwise. */
   int ouro_smt_verify(const ouro_smt_labels_t *labels, const uint8_t key[8],
                       const uint8_t leaf_hash[32], const uint8_t proof[OURO_SMT_DEPTH][32],
                       const uint8_t root[32]);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_MERKLE_H */
