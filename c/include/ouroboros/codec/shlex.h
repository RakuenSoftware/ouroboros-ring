/* shlex.h: shell tokenization, quoting, and identifier sanitization. */
#ifndef OUROBOROS_CODEC_SHLEX_H
#define OUROBOROS_CODEC_SHLEX_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

   /* Split a shell command line into tokens (caller frees each out[i]).
    * Returns number of tokens produced (up to max_tokens). */
   int ouro_shlex_split(const char *command, char **out, int max_tokens);

   /* Return 1 if |s| contains POSIX shell metacharacters, 0 otherwise. */
   int ouro_has_shell_metachar(const char *s);

   /* POSIX single-quote |raw|. Caller frees returned string. Returns NULL on OOM/overflow. */
   char *ouro_shell_quote(const char *raw);

   /* Replace characters outside [A-Za-z0-9._-] with '_' in place. */
   void ouro_sanitize_shell_token(char *s);

   /* Return 1 if |s| is a non-empty [A-Za-z0-9_-] identifier of length <= 128. */
   int ouro_is_safe_id(const char *s);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_SHLEX_H */
