#include "ouroboros/audit/witness.h"

#include <openssl/crypto.h>
#include <string.h>

static const ouro_witness_profile_t *use_prof(const ouro_witness_profile_t *p)
{
    return p ? p : ouro_witness_profile_default();
}

ouro_witness_chain_result_t ouro_witness_verify_chain(const ouro_witness_profile_t *prof,
                                                      const ouro_witness_record_t *records,
                                                      size_t n, size_t *break_index)
{
    if (break_index)
        *break_index = 0;
    if (n == 0 || !records)
        return OURO_WITNESS_CHAIN_EMPTY;

    uint8_t prev_digest[32];
    for (size_t i = 0; i < n; i++) {
        const ouro_witness_record_t *r = &records[i];
        uint8_t digest[32];
        if (ouro_witness_record_digest(prof, r, digest) != 0) {
            if (break_index)
                *break_index = i;
            return OURO_WITNESS_CHAIN_BAD_RECORD;
        }
        if (i == 0) {
            if (!r->is_first_in_shard) {
                if (break_index)
                    *break_index = 0;
                return OURO_WITNESS_CHAIN_BAD_GENESIS;
            }
        } else {
            const ouro_witness_record_t *p = &records[i - 1];
            if (strcmp(r->tenant, p->tenant) != 0 || strcmp(r->provider, p->provider) != 0) {
                if (break_index)
                    *break_index = i;
                return OURO_WITNESS_CHAIN_SHARD_MISMATCH;
            }
            if (r->shard_seq != p->shard_seq + 1) {
                if (break_index)
                    *break_index = i;
                return OURO_WITNESS_CHAIN_SEQ_GAP;
            }
            if (CRYPTO_memcmp(r->witness_pred_hash, prev_digest, 32) != 0) {
                if (break_index)
                    *break_index = i;
                return OURO_WITNESS_CHAIN_BROKEN_LINK;
            }
        }
        memcpy(prev_digest, digest, 32);
    }
    OPENSSL_cleanse(prev_digest, sizeof prev_digest);
    return OURO_WITNESS_CHAIN_OK;
}

int ouro_witness_verify_inclusion(const ouro_witness_profile_t *prof, const char *tenant,
                                  const char *provider, uint64_t sequence,
                                  const uint8_t head_hash[32],
                                  const uint8_t proof[OURO_SMT_DEPTH][32], const uint8_t root[32])
{
    prof = use_prof(prof);
    if (!tenant || !provider || !head_hash || !proof || !root)
        return 0;
    uint8_t key[8], leaf[32];
    if (ouro_witness_shard_key_hash(tenant, provider, key) != 0 ||
        ouro_witness_leaf_hash(prof, tenant, provider, sequence, head_hash, leaf) != 0)
        return 0;
    ouro_smt_labels_t labels = {
        .node_label = prof->smt_node_label,
        .empty_label = prof->smt_empty_label,
    };
    return ouro_smt_verify(&labels, key, leaf, proof, root);
}

ouro_witness_continuity_t ouro_witness_verify_checkpoint_run(
    const ouro_witness_profile_t *prof, const ouro_witness_checkpoint_t *checkpoints, size_t n,
    size_t *gap_after_index)
{
    if (gap_after_index)
        *gap_after_index = 0;
    if (n <= 1 || !checkpoints)
        return OURO_WITNESS_CONTINUITY_OK;

    int saw_gap = 0, gap_recorded = 0;
    for (size_t i = 1; i < n; i++) {
        uint8_t prev_digest[32];
        if (ouro_witness_checkpoint_digest(prof, &checkpoints[i - 1], prev_digest) != 0) {
            if (gap_after_index)
                *gap_after_index = i - 1;
            return OURO_WITNESS_CONTINUITY_BROKEN;
        }
        ouro_witness_continuity_t c =
            ouro_witness_checkpoint_continuity(&checkpoints[i], prev_digest);
        OPENSSL_cleanse(prev_digest, sizeof prev_digest);

        if (c != OURO_WITNESS_CONTINUITY_OK) {
            if (!checkpoints[i].has_predecessor) {
                if (gap_after_index)
                    *gap_after_index = i - 1;
                return OURO_WITNESS_CONTINUITY_BROKEN;
            }
            saw_gap = 1;
            if (gap_after_index && !gap_recorded) {
                *gap_after_index = i - 1;
                gap_recorded = 1;
            }
        }
    }
    return saw_gap ? OURO_WITNESS_CONTINUITY_UNPROVEN : OURO_WITNESS_CONTINUITY_OK;
}
