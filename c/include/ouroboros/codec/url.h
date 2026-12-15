/* url.h: canonical git/remote URL normalization and transport classification. */
#ifndef OUROBOROS_CODEC_URL_H
#define OUROBOROS_CODEC_URL_H 1

#ifdef __cplusplus
extern "C"
{
#endif

   /* Normalize a git remote URL to canonical https://host/path form.
    * Caller frees the returned string. Returns NULL on malformed/unsupported URL. */
   char *ouro_url_normalize(const char *url);

   /* Return immediate parent URL of an https:// URL (e.g. https://host/a/b/c ->
    * https://host/a/b), or NULL at host root / non-https / local: scopes. */
   char *ouro_url_workspace_parent(const char *url);

   /* Report whether |url| names an SSH transport (ssh:// or scp-like user@host:path). */
   int ouro_url_is_ssh(const char *url);

   /* Report whether |url| names a recognized remote transport (http(s), ssh, git, scp). */
   int ouro_url_is_remote(const char *url);

   /* Report whether a lowercased host uses case-insensitive path routing. */
   int ouro_url_host_is_case_insensitive(const char *host);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_URL_H */
