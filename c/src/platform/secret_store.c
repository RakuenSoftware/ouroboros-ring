#include "ouroboros/platform/secret_store.h"

#include <stdio.h>
#include <string.h>

#if defined(OURO_WITH_LIBSECRET)
#include <libsecret/secret.h>

static SecretSchema make_schema(const char *schema_name)
{
   SecretSchema s = {
       .name = (schema_name && schema_name[0]) ? schema_name : "com.ouroboros.secret",
       .flags = SECRET_SCHEMA_NONE,
       .attributes = {{"service", SECRET_SCHEMA_ATTRIBUTE_STRING},
                      {"key", SECRET_SCHEMA_ATTRIBUTE_STRING}},
   };
   return s;
}

int ouro_secret_libsecret_store(const char *schema_name, const char *label_prefix,
                                const char *service, const char *key, const char *value)
{
   if (!service || !key || !value)
      return -1;
   SecretSchema schema = make_schema(schema_name);
   GError *err = NULL;
   char label[256];
   snprintf(label, sizeof(label), "%s %s/%s",
            (label_prefix && label_prefix[0]) ? label_prefix : "ouroboros", service, key);
   gboolean ok = secret_password_store_sync(&schema, SECRET_COLLECTION_DEFAULT, label, value, NULL,
                                            &err, "service", service, "key", key, NULL);
   if (err)
      g_error_free(err);
   return ok ? 0 : -1;
}

int ouro_secret_libsecret_load(const char *schema_name, const char *service, const char *key,
                               char *buf, size_t len)
{
   if (!service || !key || !buf || len == 0)
      return -1;
   SecretSchema schema = make_schema(schema_name);
   GError *err = NULL;
   gchar *pw =
       secret_password_lookup_sync(&schema, NULL, &err, "service", service, "key", key, NULL);
   if (err)
      g_error_free(err);
   if (!pw)
      return -1;
   snprintf(buf, len, "%s", pw);
   secret_password_free(pw);
   return 0;
}

int ouro_secret_libsecret_remove(const char *schema_name, const char *service, const char *key)
{
   if (!service || !key)
      return -1;
   SecretSchema schema = make_schema(schema_name);
   GError *err = NULL;
   gboolean ok =
       secret_password_clear_sync(&schema, NULL, &err, "service", service, "key", key, NULL);
   if (err)
      g_error_free(err);
   return ok ? 0 : -1;
}

int ouro_secret_libsecret_probe(const char *schema_name, const char *probe_service,
                                const char *probe_key)
{
   SecretSchema schema = make_schema(schema_name);
   const char *svc = (probe_service && probe_service[0]) ? probe_service : "ouroboros";
   const char *key = (probe_key && probe_key[0]) ? probe_key : "__ouro_probe";
   GError *err = NULL;
   gchar *pw =
       secret_password_lookup_sync(&schema, NULL, &err, "service", svc, "key", "_test", NULL);
   if (!err)
   {
      if (pw)
         secret_password_free(pw);
      const char *probe_val = "1";
      gboolean ok =
          secret_password_store_sync(&schema, SECRET_COLLECTION_DEFAULT, "ouroboros probe",
                                     probe_val, NULL, &err, "service", svc, "key", key, NULL);
      if (ok && !err)
      {
         gchar *read_back =
             secret_password_lookup_sync(&schema, NULL, &err, "service", svc, "key", key, NULL);
         if (!err && read_back && strcmp(read_back, probe_val) == 0)
         {
            secret_password_free(read_back);
            g_clear_error(&err);
            return 1;
         }
         if (read_back)
            secret_password_free(read_back);
      }
      secret_password_clear_sync(&schema, NULL, NULL, "service", svc, "key", key, NULL);
      g_clear_error(&err);
   }
   if (err)
      g_error_free(err);
   return 0;
}

#else

int ouro_secret_libsecret_store(const char *schema_name, const char *label_prefix,
                                const char *service, const char *key, const char *value)
{
   (void)schema_name;
   (void)label_prefix;
   (void)service;
   (void)key;
   (void)value;
   return -1;
}

int ouro_secret_libsecret_load(const char *schema_name, const char *service, const char *key,
                               char *buf, size_t len)
{
   (void)schema_name;
   (void)service;
   (void)key;
   (void)buf;
   (void)len;
   return -1;
}

int ouro_secret_libsecret_remove(const char *schema_name, const char *service, const char *key)
{
   (void)schema_name;
   (void)service;
   (void)key;
   return -1;
}

int ouro_secret_libsecret_probe(const char *schema_name, const char *probe_service,
                                const char *probe_key)
{
   (void)schema_name;
   (void)probe_service;
   (void)probe_key;
   return 0;
}

#endif
