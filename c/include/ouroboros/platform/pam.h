/* pam.h: optional Linux PAM credential verification. */
#ifndef OUROBOROS_PLATFORM_PAM_H
#define OUROBOROS_PLATFORM_PAM_H 1

#ifdef __cplusplus
extern "C"
{
#endif

   /* Verify |user|/|password| against the PAM |service| stack.
    * Returns 1 if authenticated and account is valid, 0 otherwise
    * (including when built without PAM support). */
   int ouro_pam_check_credentials(const char *service, const char *user, const char *password);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_PAM_H */
