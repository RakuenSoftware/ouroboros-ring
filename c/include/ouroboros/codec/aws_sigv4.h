/* aws_sigv4.h: portable offline AWS Signature Version 4 request signer.
 *
 * Pure transform: canonical request -> string-to-sign -> HMAC-SHA256 signing
 * key chain -> signature -> Authorization header. Zero OpenSSL/network/clock
 * dependencies (uses ouroboros/codec/sha256.h). */
#ifndef OUROBOROS_CODEC_AWS_SIGV4_H
#define OUROBOROS_CODEC_AWS_SIGV4_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_AWS_SIGV4_EMPTY_BODY_SHA256                                                           \
   "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
#define OURO_AWS_SIGV4_UNSIGNED_PAYLOAD "UNSIGNED-PAYLOAD"

#define OURO_AWS_SIGV4_MAX_HEADERS     32
#define OURO_AWS_SIGV4_MAX_QUERY       32
#define OURO_AWS_SIGV4_CANONICAL_MAX   8192
#define OURO_AWS_SIGV4_STS_MAX         512
#define OURO_AWS_SIGV4_SIGNED_HDRS_MAX 1024
#define OURO_AWS_SIGV4_AUTH_MAX        2048
#define OURO_AWS_SIGV4_TOKEN_MAX       8192

   typedef struct
   {
      const char *name;
      const char *value;
   } ouro_aws_sigv4_kv_t;

   typedef struct
   {
      const char *method;
      const char *raw_path;
      const ouro_aws_sigv4_kv_t *query;
      size_t n_query;
      const ouro_aws_sigv4_kv_t *headers;
      size_t n_headers;
      const char *payload_hash;
      const char *amz_date;
      const char *date;
      const char *region;
      const char *service;
      const char *access_key_id;
      size_t access_key_id_len;
      const char *secret_access_key;
      size_t secret_access_key_len;
      const char *session_token;
      size_t session_token_len;
   } ouro_aws_sigv4_request_t;

   typedef struct
   {
      char canonical_request[OURO_AWS_SIGV4_CANONICAL_MAX];
      char string_to_sign[OURO_AWS_SIGV4_STS_MAX];
      char canonical_request_hash[65];
      char signature[65];
      char signed_headers[OURO_AWS_SIGV4_SIGNED_HDRS_MAX];
      char authorization[OURO_AWS_SIGV4_AUTH_MAX];
      char amz_date[32];
      char security_token[OURO_AWS_SIGV4_TOKEN_MAX];
      int has_security_token;
   } ouro_aws_sigv4_result_t;

   void ouro_aws_sha256_hex(const unsigned char *data, size_t len, char out[65]);
   int ouro_aws_uri_encode(const char *in, int encode_slash, char *out, size_t cap);
   int ouro_aws_sigv4_sign(const ouro_aws_sigv4_request_t *req, ouro_aws_sigv4_result_t *out);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_AWS_SIGV4_H */
