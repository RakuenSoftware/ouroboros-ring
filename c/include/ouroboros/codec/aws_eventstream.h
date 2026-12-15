/* aws_eventstream.h: portable zero-copy AWS EventStream binary framing decoder. */
#ifndef OUROBOROS_CODEC_AWS_EVENTSTREAM_H
#define OUROBOROS_CODEC_AWS_EVENTSTREAM_H 1

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_AWS_ES_MAX_MESSAGE      (16 * 1024 * 1024)
#define OURO_AWS_ES_FRAMING_OVERHEAD 16
#define OURO_AWS_ES_MAX_HEADERS      32

   typedef enum
   {
      OURO_AWS_ES_OK = 0,
      OURO_AWS_ES_NEED_MORE,
      OURO_AWS_ES_ERROR
   } ouro_aws_es_status_t;

   typedef enum
   {
      OURO_AWS_ES_MSG_EVENT = 0,
      OURO_AWS_ES_MSG_EXCEPTION,
      OURO_AWS_ES_MSG_ERROR,
      OURO_AWS_ES_MSG_UNKNOWN
   } ouro_aws_es_msg_type_t;

   typedef enum
   {
      OURO_AWS_ES_HDR_BOOL_TRUE = 0,
      OURO_AWS_ES_HDR_BOOL_FALSE = 1,
      OURO_AWS_ES_HDR_INT8 = 2,
      OURO_AWS_ES_HDR_INT16 = 3,
      OURO_AWS_ES_HDR_INT32 = 4,
      OURO_AWS_ES_HDR_INT64 = 5,
      OURO_AWS_ES_HDR_BYTES = 6,
      OURO_AWS_ES_HDR_STRING = 7,
      OURO_AWS_ES_HDR_TIMESTAMP = 8,
      OURO_AWS_ES_HDR_UUID = 9
   } ouro_aws_es_hdr_type_t;

   typedef struct
   {
      const uint8_t *ptr;
      size_t len;
   } ouro_aws_es_view_t;

   typedef struct
   {
      ouro_aws_es_view_t name;
      uint8_t value_type;
      int64_t int_value;
      ouro_aws_es_view_t value;
   } ouro_aws_es_header_t;

   typedef struct
   {
      size_t n_headers;
      ouro_aws_es_header_t headers[OURO_AWS_ES_MAX_HEADERS];
      int headers_truncated;
      ouro_aws_es_view_t payload;
      ouro_aws_es_msg_type_t msg_type;
      const ouro_aws_es_header_t *message_type;
      const ouro_aws_es_header_t *event_type;
      const ouro_aws_es_header_t *content_type;
      const ouro_aws_es_header_t *exception_type;
      const ouro_aws_es_header_t *error_code;
      const ouro_aws_es_header_t *error_message;
   } ouro_aws_es_message_t;

   uint32_t ouro_aws_es_crc32(const uint8_t *buf, size_t len);
   ouro_aws_es_status_t ouro_aws_es_decode(const uint8_t *buf, size_t len,
                                           ouro_aws_es_message_t *out, size_t *consumed);
   const char *ouro_aws_es_status_str(ouro_aws_es_status_t st);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_AWS_EVENTSTREAM_H */
