#include "ouroboros/codec/aws_eventstream.h"
#include "ouroboros/codec/aws_sigv4.h"
#include "ouroboros/codec/fnv.h"
#include "ouroboros/codec/rrf.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_aws_sigv4(void)
{
   char hex[65];
   ouro_aws_sha256_hex((const unsigned char *)"", 0, hex);
   assert(strcmp(hex, OURO_AWS_SIGV4_EMPTY_BODY_SHA256) == 0);

   ouro_aws_sigv4_kv_t hdrs[] = {
       {"Host", "sts.amazonaws.com"},
       {"X-Amz-Date", "20150830T123600Z"},
   };
   ouro_aws_sigv4_request_t req;
   memset(&req, 0, sizeof(req));
   req.method = "POST";
   req.raw_path = "/";
   req.headers = hdrs;
   req.n_headers = 2;
   req.payload_hash = OURO_AWS_SIGV4_EMPTY_BODY_SHA256;
   req.amz_date = "20150830T123600Z";
   req.date = "20150830";
   req.region = "us-east-1";
   req.service = "sts";
   req.access_key_id = "AKIDEXAMPLE";
   req.access_key_id_len = strlen(req.access_key_id);
   req.secret_access_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
   req.secret_access_key_len = strlen(req.secret_access_key);

   ouro_aws_sigv4_result_t res;
   assert(ouro_aws_sigv4_sign(&req, &res) == 0);
   assert(strlen(res.signature) == 64);
   assert(strstr(res.authorization, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/sts/aws4_request") != NULL);
}

static void wr_u32be(uint8_t *p, uint32_t v)
{
   p[0] = (uint8_t)(v >> 24);
   p[1] = (uint8_t)(v >> 16);
   p[2] = (uint8_t)(v >> 8);
   p[3] = (uint8_t)v;
}

static void test_aws_eventstream(void)
{
   assert(ouro_aws_es_crc32((const uint8_t *)"123456789", 9) == 0xCBF43926u);

   /* Minimal valid message: 0 headers, 2-byte payload "hi" -> total_length = 18 */
   uint8_t frame[18];
   wr_u32be(frame, 18);
   wr_u32be(frame + 4, 0);
   wr_u32be(frame + 8, ouro_aws_es_crc32(frame, 8));
   frame[12] = 'h';
   frame[13] = 'i';
   wr_u32be(frame + 14, ouro_aws_es_crc32(frame, 14));

   ouro_aws_es_message_t msg;
   size_t consumed = 0;
   assert(ouro_aws_es_decode(frame, sizeof(frame), &msg, &consumed) == OURO_AWS_ES_OK);
   assert(consumed == 18);
   assert(msg.payload.len == 2 && memcmp(msg.payload.ptr, "hi", 2) == 0);
}

static void test_rrf_and_fnv(void)
{
   ouro_rrf_item_t a[] = {{"doc1", 1}, {"doc2", 1}};
   ouro_rrf_item_t b[] = {{"doc2", 2}, {"doc3", 1}};
   ouro_rrf_signal_t sigs[] = {
       {a, 2, 1.0, "s1"},
       {b, 2, 1.0, "s2"},
   };
   ouro_rrf_result_t out[4];
   int n = ouro_rrf_fuse(sigs, 2, OURO_RRF_DEFAULT_K, out, 4);
   assert(n == 3);
   assert(strcmp(out[0].id, "doc2") == 0);
   assert(out[0].signal_hits == 2);

   uint64_t h1 = ouro_fnv1a64("hello", 5);
   uint64_t h2 = ouro_fnv1a64("world", 5);
   assert(h1 != h2 && h1 != 0);
}

int main(void)
{
   test_aws_sigv4();
   test_aws_eventstream();
   test_rrf_and_fnv();
   return 0;
}
