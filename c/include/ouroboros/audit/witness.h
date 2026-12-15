/*
 * ouroboros/audit/witness.h — Tamper-evident witness log records, Ed25519-signed
 * sparse-Merkle checkpoints, inclusion proofs, deterministic export framing,
 * and offline stream auditor.
 */
#ifndef OUROBOROS_AUDIT_WITNESS_H
#define OUROBOROS_AUDIT_WITNESS_H

#include "ouroboros/codec/merkle.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- Domain-separation & wire-magic profile --- */

typedef struct ouro_witness_profile {
    uint8_t record_magic[8];
    uint8_t proof_magic[8];
    uint8_t export_magic[8];
    const char *digest_label;
    const char *genesis_label;
    const char *checkpoint_label;
    const char *smt_leaf_label;
    const char *smt_node_label;
    const char *smt_empty_label;
    uint32_t shard_ceiling; /* 0 defaults to 65536 */
} ouro_witness_profile_t;

/* Default profile ("OUROWTN1", "OUROWPR1", "OUROWEX1", "ouroboros-witness-*"). */
const ouro_witness_profile_t *ouro_witness_profile_default(void);

/* --- Witness Record --- */

typedef enum {
    OURO_WITNESS_SRC_AUDIT = 0,
    OURO_WITNESS_SRC_REWRAP = 1,
    OURO_WITNESS_SRC_OPEN = 2
} ouro_witness_source_t;

#define OURO_WITNESS_TENANT_MAX        128
#define OURO_WITNESS_PROVIDER_MAX      128
#define OURO_WITNESS_SOURCE_ID_MAX     256
#define OURO_WITNESS_REQUEST_ID_MAX    200
#define OURO_WITNESS_PRINCIPAL_MAX     575
#define OURO_WITNESS_PROVIDER_CRED_MAX 256
#define OURO_WITNESS_GROUP_ID_MAX      256
#define OURO_WITNESS_TIMESTAMP_MAX     40
#define OURO_WITNESS_RECORD_MAX        2048

typedef struct ouro_witness_record {
    ouro_witness_source_t source;
    uint64_t seal_epoch;
    uint64_t fencing_token;
    uint64_t shard_seq;
    int has_source_pred;
    int is_first_in_shard;
    uint8_t source_hash[32];
    uint8_t source_pred_hash[32];
    uint8_t witness_pred_hash[32];
    char source_id[OURO_WITNESS_SOURCE_ID_MAX + 1];
    char tenant[OURO_WITNESS_TENANT_MAX + 1];
    char provider[OURO_WITNESS_PROVIDER_MAX + 1];
    char request_id[OURO_WITNESS_REQUEST_ID_MAX + 1];
    char principal[OURO_WITNESS_PRINCIPAL_MAX + 1];
    char provider_cred[OURO_WITNESS_PROVIDER_CRED_MAX + 1];
    char group_id[OURO_WITNESS_GROUP_ID_MAX + 1];
    char timestamp[OURO_WITNESS_TIMESTAMP_MAX + 1];
} ouro_witness_record_t;

int ouro_witness_shard_key_hash(const char *tenant, const char *provider, uint8_t out[8]);
int ouro_witness_genesis_sentinel(const ouro_witness_profile_t *prof, const char *tenant,
                                  const char *provider, uint8_t out[32]);
int ouro_witness_leaf_hash(const ouro_witness_profile_t *prof, const char *tenant,
                           const char *provider, uint64_t sequence, const uint8_t head_hash[32],
                           uint8_t out[32]);

int ouro_witness_record_digest(const ouro_witness_profile_t *prof, const ouro_witness_record_t *r,
                               uint8_t digest[32]);
int ouro_witness_record_encode(const ouro_witness_profile_t *prof, const ouro_witness_record_t *r,
                               uint8_t *out, size_t cap, size_t *out_len);
int ouro_witness_record_decode(const ouro_witness_profile_t *prof, const uint8_t *wire,
                               size_t wire_len, ouro_witness_record_t *r);
int ouro_witness_record_equal(const ouro_witness_profile_t *prof, const ouro_witness_record_t *a,
                              const ouro_witness_record_t *b);

/* --- Signed Checkpoint --- */

#define OURO_WITNESS_SIGNER_KEY_ID_LEN   16
#define OURO_WITNESS_ED25519_SIG_LEN     64
#define OURO_WITNESS_ED25519_PUB_LEN     32
#define OURO_WITNESS_ED25519_PRIV_LEN    32
#define OURO_WITNESS_CP_CREATED_AT_MAX   40
#define OURO_WITNESS_CHECKPOINT_WIRE_MAX 640

typedef enum {
    OURO_WITNESS_SIG_ED25519 = 1
} ouro_witness_sig_alg_t;

typedef struct ouro_witness_checkpoint {
    uint16_t version;
    uint64_t seq;
    uint8_t root[32];
    int has_predecessor;
    uint8_t predecessor_digest[32];
    uint64_t shard_count;
    uint8_t leaf_snapshot_digest[32];
    uint8_t signer_key_id[OURO_WITNESS_SIGNER_KEY_ID_LEN];
    uint16_t sig_alg;
    uint16_t sig_version;
    char created_at[OURO_WITNESS_CP_CREATED_AT_MAX + 1];
    uint8_t signature[OURO_WITNESS_ED25519_SIG_LEN];
} ouro_witness_checkpoint_t;

typedef struct ouro_witness_anchor {
    uint8_t key_id[OURO_WITNESS_SIGNER_KEY_ID_LEN];
    uint8_t ed25519_pub[OURO_WITNESS_ED25519_PUB_LEN];
    int revoked;
} ouro_witness_anchor_t;

typedef enum {
    OURO_WITNESS_CP_OK = 0,
    OURO_WITNESS_CP_MALFORMED,
    OURO_WITNESS_CP_UNKNOWN_KEY,
    OURO_WITNESS_CP_REVOKED_KEY,
    OURO_WITNESS_CP_BAD_SIG
} ouro_witness_cp_verdict_t;

typedef enum {
    OURO_WITNESS_CONTINUITY_OK = 0,
    OURO_WITNESS_CONTINUITY_UNPROVEN,
    OURO_WITNESS_CONTINUITY_BROKEN
} ouro_witness_continuity_t;

int ouro_witness_checkpoint_signable(const ouro_witness_profile_t *prof,
                                     const ouro_witness_checkpoint_t *cp, uint8_t *out, size_t cap,
                                     size_t *out_len);
int ouro_witness_checkpoint_digest(const ouro_witness_profile_t *prof,
                                   const ouro_witness_checkpoint_t *cp, uint8_t digest[32]);
int ouro_witness_checkpoint_encode(const ouro_witness_profile_t *prof,
                                   const ouro_witness_checkpoint_t *cp, uint8_t *out, size_t cap,
                                   size_t *out_len);
int ouro_witness_checkpoint_decode(const ouro_witness_profile_t *prof, const uint8_t *wire,
                                   size_t wire_len, ouro_witness_checkpoint_t *cp);
int ouro_witness_checkpoint_sign_ed25519(const ouro_witness_profile_t *prof,
                                         ouro_witness_checkpoint_t *cp,
                                         const uint8_t priv[OURO_WITNESS_ED25519_PRIV_LEN]);
ouro_witness_cp_verdict_t ouro_witness_checkpoint_verify(const ouro_witness_profile_t *prof,
                                                         const ouro_witness_checkpoint_t *cp,
                                                         const ouro_witness_anchor_t *anchors,
                                                         size_t n_anchors);
ouro_witness_continuity_t ouro_witness_checkpoint_continuity(const ouro_witness_checkpoint_t *cp,
                                                             const uint8_t *expected_predecessor);

/* --- Inclusion Proof --- */

#define OURO_WITNESS_PROOF_WIRE_MAX \
    (32 + 2 + OURO_WITNESS_TENANT_MAX + 2 + OURO_WITNESS_PROVIDER_MAX + 8 + 32 + OURO_SMT_DEPTH * 32)

typedef struct ouro_witness_proof {
    uint64_t checkpoint_seq;
    char tenant[OURO_WITNESS_TENANT_MAX + 1];
    char provider[OURO_WITNESS_PROVIDER_MAX + 1];
    uint64_t sequence;
    uint8_t head_hash[32];
    uint8_t path[OURO_SMT_DEPTH][32];
} ouro_witness_proof_t;

int ouro_witness_proof_encode(const ouro_witness_profile_t *prof, const ouro_witness_proof_t *p,
                              uint8_t *out, size_t cap, size_t *out_len);
int ouro_witness_proof_decode(const ouro_witness_profile_t *prof, const uint8_t *wire,
                              size_t wire_len, ouro_witness_proof_t *p);
int ouro_witness_proof_verify(const ouro_witness_profile_t *prof, const ouro_witness_proof_t *p,
                              const uint8_t root[32]);

/* --- Chain & Run Verification --- */

typedef enum {
    OURO_WITNESS_CHAIN_OK = 0,
    OURO_WITNESS_CHAIN_EMPTY,
    OURO_WITNESS_CHAIN_BAD_RECORD,
    OURO_WITNESS_CHAIN_BAD_GENESIS,
    OURO_WITNESS_CHAIN_SEQ_GAP,
    OURO_WITNESS_CHAIN_SHARD_MISMATCH,
    OURO_WITNESS_CHAIN_BROKEN_LINK
} ouro_witness_chain_result_t;

ouro_witness_chain_result_t ouro_witness_verify_chain(const ouro_witness_profile_t *prof,
                                                      const ouro_witness_record_t *records,
                                                      size_t n, size_t *break_index);
int ouro_witness_verify_inclusion(const ouro_witness_profile_t *prof, const char *tenant,
                                  const char *provider, uint64_t sequence,
                                  const uint8_t head_hash[32],
                                  const uint8_t proof[OURO_SMT_DEPTH][32], const uint8_t root[32]);
ouro_witness_continuity_t ouro_witness_verify_checkpoint_run(
    const ouro_witness_profile_t *prof, const ouro_witness_checkpoint_t *checkpoints, size_t n,
    size_t *gap_after_index);

/* --- Deterministic Export Framing --- */

#define OURO_WITNESS_EXPORT_VERSION    1
#define OURO_WITNESS_EXPORT_HEADER_LEN 16

typedef enum {
    OURO_WITNESS_EXPORT_RECORD = 0,
    OURO_WITNESS_EXPORT_CHECKPOINT = 1,
    OURO_WITNESS_EXPORT_PROOF = 2,
    OURO_WITNESS_EXPORT_SNAPSHOT = 3
} ouro_witness_export_kind_t;

typedef enum {
    OURO_WITNESS_EXPORT_PARSE_OK = 0,
    OURO_WITNESS_EXPORT_PARSE_MALFORMED,
    OURO_WITNESS_EXPORT_PARSE_VERSION_MISMATCH
} ouro_witness_export_parse_t;

int ouro_witness_export_frame(const ouro_witness_profile_t *prof, ouro_witness_export_kind_t kind,
                              const uint8_t *payload, size_t payload_len, uint8_t *out, size_t cap,
                              size_t *out_len);
ouro_witness_export_parse_t ouro_witness_export_parse(const ouro_witness_profile_t *prof,
                                                      const uint8_t *frame, size_t frame_len,
                                                      ouro_witness_export_kind_t *kind,
                                                      const uint8_t **payload, size_t *payload_len);

/* --- Offline Stream Verifier --- */

typedef struct ouro_witness_offline_report {
    size_t frames, records, checkpoints, proofs, unknown_frames;
    size_t shards_ok, shards_broken;
    size_t records_duplicate;
    size_t records_conflict;
    size_t checkpoints_ok;
    size_t checkpoints_bad_sig;
    size_t checkpoints_unknown_key;
    size_t checkpoints_revoked;
    size_t checkpoints_duplicate;
    size_t checkpoints_conflict;
    ouro_witness_continuity_t continuity;
    size_t proofs_ok, proofs_unmatched, proofs_bad;
    size_t snapshots;
    size_t snapshots_ok;
    size_t snapshots_unmatched;
    size_t snapshots_bad;
    size_t snapshots_root_mismatch;
    int malformed;
    int any_tamper;
} ouro_witness_offline_report_t;

int ouro_witness_offline_verify(const ouro_witness_profile_t *prof, const uint8_t *stream,
                                size_t stream_len, const ouro_witness_anchor_t *anchors,
                                size_t n_anchors, ouro_witness_offline_report_t *report);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_AUDIT_WITNESS_H */
