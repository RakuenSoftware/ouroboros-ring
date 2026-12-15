#include "ouroboros/audit/witness.h"

#include <assert.h>
#include <openssl/evp.h>
#include <string.h>

int main(void)
{
    const ouro_witness_profile_t *prof = ouro_witness_profile_default();

    /* Record encode/decode + chain verification */
    ouro_witness_record_t recs[2];
    memset(recs, 0, sizeof(recs));

    recs[0].source = OURO_WITNESS_SRC_REWRAP;
    recs[0].shard_seq = 1;
    recs[0].is_first_in_shard = 1;
    strcpy(recs[0].source_id, "evt-1");
    strcpy(recs[0].tenant, "t1");
    strcpy(recs[0].provider, "p1");
    strcpy(recs[0].timestamp, "2026-01-01T00:00:00Z");
    assert(ouro_witness_genesis_sentinel(prof, "t1", "p1", recs[0].witness_pred_hash) == 0);

    uint8_t r0_wire[OURO_WITNESS_RECORD_MAX];
    size_t r0_len = 0;
    assert(ouro_witness_record_encode(prof, &recs[0], r0_wire, sizeof(r0_wire), &r0_len) == 0);
    ouro_witness_record_t r0_dec;
    assert(ouro_witness_record_decode(prof, r0_wire, r0_len, &r0_dec) == 0);
    assert(ouro_witness_record_equal(prof, &recs[0], &r0_dec) == 1);

    uint8_t d0[32];
    assert(ouro_witness_record_digest(prof, &recs[0], d0) == 0);

    recs[1] = recs[0];
    recs[1].shard_seq = 2;
    recs[1].is_first_in_shard = 0;
    strcpy(recs[1].source_id, "evt-2");
    memcpy(recs[1].witness_pred_hash, d0, 32);

    size_t brk = 99;
    assert(ouro_witness_verify_chain(prof, recs, 2, &brk) == OURO_WITNESS_CHAIN_OK);

    /* Ed25519 checkpoint sign + verify + export frame + offline verify */
    EVP_PKEY *kp = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    assert(kp != NULL);
    uint8_t priv[32], pub[32];
    size_t priv_len = 32, pub_len = 32;
    assert(EVP_PKEY_get_raw_private_key(kp, priv, &priv_len) == 1);
    assert(EVP_PKEY_get_raw_public_key(kp, pub, &pub_len) == 1);
    EVP_PKEY_free(kp);

    ouro_witness_checkpoint_t cp;
    memset(&cp, 0, sizeof(cp));
    cp.version = 1;
    cp.seq = 1;
    cp.shard_count = 1;
    cp.sig_alg = OURO_WITNESS_SIG_ED25519;
    cp.sig_version = 1;
    memcpy(cp.signer_key_id, "key-0123456789ab", 16);
    strcpy(cp.created_at, "2026-01-01T00:00:01Z");
    assert(ouro_witness_checkpoint_sign_ed25519(prof, &cp, priv) == 0);

    ouro_witness_anchor_t anchor;
    memset(&anchor, 0, sizeof(anchor));
    memcpy(anchor.key_id, cp.signer_key_id, 16);
    memcpy(anchor.ed25519_pub, pub, 32);
    assert(ouro_witness_checkpoint_verify(prof, &cp, &anchor, 1) == OURO_WITNESS_CP_OK);

    /* Frame r0 + cp and run offline verifier */
    uint8_t cp_wire[OURO_WITNESS_CHECKPOINT_WIRE_MAX];
    size_t cp_len = 0;
    assert(ouro_witness_checkpoint_encode(prof, &cp, cp_wire, sizeof(cp_wire), &cp_len) == 0);

    uint8_t stream[4096];
    size_t f1 = 0, f2 = 0;
    assert(ouro_witness_export_frame(prof, OURO_WITNESS_EXPORT_RECORD, r0_wire, r0_len,
                                     stream, sizeof(stream), &f1) == 0);
    assert(ouro_witness_export_frame(prof, OURO_WITNESS_EXPORT_CHECKPOINT, cp_wire, cp_len,
                                     stream + f1, sizeof(stream) - f1, &f2) == 0);

    ouro_witness_offline_report_t rep;
    assert(ouro_witness_offline_verify(prof, stream, f1 + f2, &anchor, 1, &rep) == 0);
    assert(rep.any_tamper == 0);
    assert(rep.shards_ok == 1);
    assert(rep.checkpoints_ok == 1);
    return 0;
}
