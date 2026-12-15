#include "ouroboros/audit/witness.h"

#include <openssl/crypto.h>
#include <string.h>

static const ouro_witness_profile_t *use_prof(const ouro_witness_profile_t *p)
{
    return p ? p : ouro_witness_profile_default();
}

#define OFF_MAGIC       0
#define OFF_VERSION     8
#define OFF_KIND        10
#define OFF_RESERVED    11
#define OFF_PAYLOAD_LEN 12

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static int kind_known(ouro_witness_export_kind_t k)
{
    return k == OURO_WITNESS_EXPORT_RECORD || k == OURO_WITNESS_EXPORT_CHECKPOINT ||
           k == OURO_WITNESS_EXPORT_PROOF || k == OURO_WITNESS_EXPORT_SNAPSHOT;
}

int ouro_witness_export_frame(const ouro_witness_profile_t *prof, ouro_witness_export_kind_t kind,
                              const uint8_t *payload, size_t payload_len, uint8_t *out, size_t cap,
                              size_t *out_len)
{
    prof = use_prof(prof);
    if (!out || !out_len)
        return -1;
    *out_len = 0;
    if (!kind_known(kind) || (payload_len && !payload) || payload_len > 0xFFFFFFFFu) {
        if (cap)
            OPENSSL_cleanse(out, cap);
        return -1;
    }
    size_t need = OURO_WITNESS_EXPORT_HEADER_LEN + payload_len;
    if (need < payload_len || cap < need) {
        if (cap)
            OPENSSL_cleanse(out, cap);
        return -1;
    }
    memcpy(out + OFF_MAGIC, prof->export_magic, 8);
    put_u16(out + OFF_VERSION, OURO_WITNESS_EXPORT_VERSION);
    out[OFF_KIND] = (uint8_t)kind;
    out[OFF_RESERVED] = 0;
    put_u32(out + OFF_PAYLOAD_LEN, (uint32_t)payload_len);
    if (payload_len)
        memcpy(out + OURO_WITNESS_EXPORT_HEADER_LEN, payload, payload_len);
    *out_len = need;
    return 0;
}

ouro_witness_export_parse_t ouro_witness_export_parse(const ouro_witness_profile_t *prof,
                                                      const uint8_t *frame, size_t frame_len,
                                                      ouro_witness_export_kind_t *kind,
                                                      const uint8_t **payload, size_t *payload_len)
{
    prof = use_prof(prof);
    if (!frame || !kind || !payload || !payload_len)
        return OURO_WITNESS_EXPORT_PARSE_MALFORMED;
    if (frame_len < OURO_WITNESS_EXPORT_HEADER_LEN ||
        CRYPTO_memcmp(frame + OFF_MAGIC, prof->export_magic, 8) != 0)
        return OURO_WITNESS_EXPORT_PARSE_MALFORMED;
    if (get_u16(frame + OFF_VERSION) != OURO_WITNESS_EXPORT_VERSION)
        return OURO_WITNESS_EXPORT_PARSE_VERSION_MISMATCH;
    if (frame[OFF_RESERVED] != 0)
        return OURO_WITNESS_EXPORT_PARSE_MALFORMED;
    ouro_witness_export_kind_t k = (ouro_witness_export_kind_t)frame[OFF_KIND];
    if (!kind_known(k))
        return OURO_WITNESS_EXPORT_PARSE_MALFORMED;
    size_t plen = get_u32(frame + OFF_PAYLOAD_LEN);
    if (plen != frame_len - OURO_WITNESS_EXPORT_HEADER_LEN)
        return OURO_WITNESS_EXPORT_PARSE_MALFORMED;
    *kind = k;
    *payload = plen ? frame + OURO_WITNESS_EXPORT_HEADER_LEN : NULL;
    *payload_len = plen;
    return OURO_WITNESS_EXPORT_PARSE_OK;
}
