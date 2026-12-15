/* text.h: portable UTF-8 validation/sanitization and search tokenization helpers. */
#ifndef OUROBOROS_CODEC_TEXT_H
#define OUROBOROS_CODEC_TEXT_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

   /* Drop a trailing partial UTF-8 character in place (undoing byte truncation). */
   void ouro_utf8_trim_partial(char *s);

   /* Replace invalid UTF-8 bytes with '?' in place. Returns count of replaced bytes. */
   size_t ouro_utf8_sanitize(char *s);

   /* Return 1 if |s| is valid UTF-8 (or NULL), 0 otherwise. */
   int ouro_utf8_is_valid(const char *s);

   /* Return largest prefix length <= max_bytes of |s| (length |remaining|) ending
    * on a UTF-8 code-point boundary. */
   size_t ouro_utf8_chunk_len(const char *s, size_t remaining, size_t max_bytes);

   /* Split camelCase / snake_case into heap-allocated parts (caller frees each). */
   int ouro_split_camel_case(const char *s, char **out, int max_parts);

   /* Tokenize |text| for search: lowercase, strip English stopwords & short tokens,
    * split camelCase. Caller frees each out[i]. Returns token count. */
   int ouro_tokenize_for_search(const char *text, char **out, int max_tokens);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_TEXT_H */
