/* pam.c: optional Linux PAM credential verification. */
#include <ouroboros/platform/pam.h>

#include <stdlib.h>
#include <string.h>

#if defined(__linux__) && defined(OURO_WITH_PAM)
#include <security/pam_appl.h>

static int pam_conversation(int num_msg, const struct pam_message **msg, struct pam_response **resp,
                            void *appdata_ptr)
{
   const char *password = (const char *)appdata_ptr;
   struct pam_response *reply = calloc((size_t)num_msg, sizeof(struct pam_response));
   if (!reply)
      return PAM_BUF_ERR;
   for (int i = 0; i < num_msg; i++)
   {
      if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF || msg[i]->msg_style == PAM_PROMPT_ECHO_ON)
         reply[i].resp = strdup(password);
   }
   *resp = reply;
   return PAM_SUCCESS;
}

int ouro_pam_check_credentials(const char *service, const char *user, const char *password)
{
   if (!service || !service[0] || !user || !password)
      return 0;
   struct pam_conv conv = {pam_conversation, (void *)password};
   pam_handle_t *pamh = NULL;
   int rc = pam_start(service, user, &conv, &pamh);
   if (rc != PAM_SUCCESS)
      return 0;
   rc = pam_authenticate(pamh, PAM_SILENT);
   int ok = (rc == PAM_SUCCESS);
   if (ok)
      rc = pam_acct_mgmt(pamh, PAM_SILENT);
   ok = ok && (rc == PAM_SUCCESS);
   pam_end(pamh, rc);
   return ok;
}
#else
int ouro_pam_check_credentials(const char *service, const char *user, const char *password)
{
   (void)service;
   (void)user;
   (void)password;
   return 0;
}
#endif
