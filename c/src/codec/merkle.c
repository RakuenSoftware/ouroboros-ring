/* merkle.c: portable 64-bit Sparse Merkle Tree using ouroboros-codec SHA-256. */
#include <ouroboros/codec/merkle.h>
#include <ouroboros/codec/sha256.h>

#include <string.h>

static int labels_valid(const ouro_smt_labels_t *labels, size_t *node_len, size_t *empty_len)
{
   if (!labels || !labels->node_label || !labels->empty_label)
      return 0;
   size_t nl = strlen(labels->node_label);
   size_t el = strlen(labels->empty_label);
   if (nl == 0 || el == 0 || nl > OURO_SMT_LABEL_MAX || el > OURO_SMT_LABEL_MAX)
      return 0;
   *node_len = nl;
   *empty_len = el;
   return 1;
}

static int key_bit(const uint8_t key[8], unsigned i)
{
   return (key[i / 8] >> (7 - (i % 8))) & 1;
}

static void node_hash(const char *node_label, size_t node_len, const uint8_t left[32],
                      const uint8_t right[32], uint8_t out[32])
{
   uint8_t buf[OURO_SMT_LABEL_MAX + 64];
   memcpy(buf, node_label, node_len);
   memcpy(buf + node_len, left, 32);
   memcpy(buf + node_len + 32, right, 32);
   ouro_sha256_raw(buf, node_len + 64, out);
}

static void compute_empty(const char *node_label, size_t node_len, const char *empty_label,
                          size_t empty_len, uint8_t empty[OURO_SMT_DEPTH + 1][32])
{
   ouro_sha256_raw(empty_label, empty_len, empty[0]);
   for (unsigned l = 1; l <= OURO_SMT_DEPTH; l++)
      node_hash(node_label, node_len, empty[l - 1], empty[l - 1], empty[l]);
}

static int leaves_ok(const ouro_smt_leaf_t *leaves, size_t n)
{
   for (size_t i = 1; i < n; i++)
      if (memcmp(leaves[i - 1].key, leaves[i].key, 8) >= 0)
         return 0;
   return 1;
}

static void root_rec(const char *node_label, size_t node_len, const ouro_smt_leaf_t *leaves,
                     size_t lo, size_t hi, unsigned level,
                     const uint8_t empty[OURO_SMT_DEPTH + 1][32], const uint8_t *target,
                     uint8_t proof[OURO_SMT_DEPTH][32], uint8_t out[32])
{
   if (lo == hi)
   {
      memcpy(out, empty[level], 32);
      return;
   }
   if (level == 0)
   {
      memcpy(out, leaves[lo].hash, 32);
      return;
   }
   unsigned disc = OURO_SMT_DEPTH - level;
   size_t split = lo;
   while (split < hi && key_bit(leaves[split].key, disc) == 0)
      split++;

   uint8_t lroot[32], rroot[32];
   const uint8_t *ltarget = NULL, *rtarget = NULL;
   if (target)
   {
      if (key_bit(target, disc) == 0)
         ltarget = target;
      else
         rtarget = target;
   }
   root_rec(node_label, node_len, leaves, lo, split, level - 1, empty, ltarget, proof, lroot);
   root_rec(node_label, node_len, leaves, split, hi, level - 1, empty, rtarget, proof, rroot);
   if (target)
      memcpy(proof[disc], target == ltarget ? rroot : lroot, 32);
   node_hash(node_label, node_len, lroot, rroot, out);
}

static int ct_equal32(const uint8_t a[32], const uint8_t b[32])
{
   volatile uint8_t diff = 0;
   for (size_t i = 0; i < 32; i++)
      diff |= (uint8_t)(a[i] ^ b[i]);
   return diff == 0;
}

int ouro_smt_root(const ouro_smt_labels_t *labels, const ouro_smt_leaf_t *leaves, size_t n,
                  uint8_t root[32])
{
   if (!root)
      return -1;
   memset(root, 0, 32);
   size_t nl = 0, el = 0;
   if (!labels_valid(labels, &nl, &el) || n > OURO_SMT_MAX_LEAVES || (n && !leaves) ||
       !leaves_ok(leaves, n))
      return -1;

   uint8_t empty[OURO_SMT_DEPTH + 1][32];
   compute_empty(labels->node_label, nl, labels->empty_label, el, empty);
   root_rec(labels->node_label, nl, leaves, 0, n, OURO_SMT_DEPTH, empty, NULL, NULL, root);
   return 0;
}

int ouro_smt_proof(const ouro_smt_labels_t *labels, const ouro_smt_leaf_t *leaves, size_t n,
                   size_t index, uint8_t proof[OURO_SMT_DEPTH][32])
{
   if (!proof)
      return -1;
   memset(proof, 0, sizeof(uint8_t[OURO_SMT_DEPTH][32]));
   size_t nl = 0, el = 0;
   if (!labels_valid(labels, &nl, &el) || !leaves || index >= n || n > OURO_SMT_MAX_LEAVES ||
       !leaves_ok(leaves, n))
      return -1;

   uint8_t empty[OURO_SMT_DEPTH + 1][32];
   compute_empty(labels->node_label, nl, labels->empty_label, el, empty);
   uint8_t root[32];
   root_rec(labels->node_label, nl, leaves, 0, n, OURO_SMT_DEPTH, empty, leaves[index].key, proof,
            root);
   memset(root, 0, sizeof(root));
   return 0;
}

int ouro_smt_verify(const ouro_smt_labels_t *labels, const uint8_t key[8],
                    const uint8_t leaf_hash[32], const uint8_t proof[OURO_SMT_DEPTH][32],
                    const uint8_t root[32])
{
   size_t nl = 0, el = 0;
   if (!labels_valid(labels, &nl, &el) || !key || !leaf_hash || !proof || !root)
      return 0;
   uint8_t acc[32];
   memcpy(acc, leaf_hash, 32);
   for (int b = OURO_SMT_DEPTH - 1; b >= 0; b--)
   {
      if (key_bit(key, (unsigned)b) == 0)
         node_hash(labels->node_label, nl, acc, proof[b], acc);
      else
         node_hash(labels->node_label, nl, proof[b], acc, acc);
   }
   return ct_equal32(acc, root);
}
