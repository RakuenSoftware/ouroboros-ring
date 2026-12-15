/* test_platform_v09.c: unit tests for random, path, process, proc_mgr, and pam. */
#include <ouroboros/platform/path.h>
#include <ouroboros/platform/random.h>
#ifndef _WIN32
#include <ouroboros/platform/pam.h>
#include <ouroboros/platform/proc_mgr.h>
#include <ouroboros/platform/process.h>
#endif

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

static void test_random(void)
{
   unsigned char a[32], b[32];
   assert(ouro_random_bytes(a, sizeof(a)) == 0);
   assert(ouro_random_bytes(b, sizeof(b)) == 0);
   assert(memcmp(a, b, sizeof(a)) != 0);

   char hex[33];
   assert(ouro_random_hex(hex, 32) == 0);
   assert(strlen(hex) == 32);
   assert(ouro_random_hex(hex, 31) == -1);
}

static void test_path(void)
{
   assert(ouro_path_sep() == '/' || ouro_path_sep() == '\\');
   assert(ouro_getppid() > 0);
#ifndef _WIN32
   char tmpl[] = "/tmp/ouro_path_XXXXXX";
   char *dir = mkdtemp(tmpl);
   assert(dir != NULL);
   char sub[256];
   snprintf(sub, sizeof(sub), "%s/a/b", dir);
   assert(ouro_mkdir_p(sub, 0700) == 0);
   assert(ouro_path_is_beneath(dir, sub) == 1);
   assert(ouro_path_is_beneath(sub, dir) == 0);
   rmdir(sub);
   snprintf(sub, sizeof(sub), "%s/a", dir);
   rmdir(sub);
   rmdir(dir);
#endif
}

#ifndef _WIN32
static void test_process(void)
{
   char *out = NULL;
   size_t out_len = 0;
   assert(ouro_exec_capture("echo hello_proc", &out, &out_len, 5000) == 0);
   assert(out && strstr(out, "hello_proc") != NULL);
   free(out);

   out = NULL;
   assert(ouro_exec_pipe("cat", "piped_data", 10, &out, &out_len, 5000) == 0);
   assert(out && out_len == 10 && memcmp(out, "piped_data", 10) == 0);
   free(out);

   const char *argv[] = {"/bin/echo", "argv_ok", NULL};
   out = NULL;
   assert(ouro_exec_capture_argv(argv, NULL, NULL, &out, 1024, 5000, -1, -1) == 0);
   assert(out && strstr(out, "argv_ok") != NULL);
   free(out);

   char exe[512];
   assert(ouro_get_exe_path(exe, sizeof(exe)) == 0);
   assert(exe[0] == '/');
}

static void test_proc_mgr(void)
{
   char err[128] = {0};
   int id = ouro_proc_start("echo line_one; sleep 5", NULL, err, sizeof(err));
   assert(id > 0);
   char list[512];
   assert(ouro_proc_list(list, sizeof(list)) == 0);
   assert(strstr(list, "\"status\":\"running\"") != NULL);
   assert(ouro_proc_kill(id) == 0);
   ouro_proc_cleanup_all();
}

static void test_pam(void)
{
   /* Without PAM or with invalid creds, must fail closed (0). */
   assert(ouro_pam_check_credentials("", "u", "p") == 0);
}
#endif

int main(void)
{
   test_random();
   test_path();
#ifndef _WIN32
   test_process();
   test_proc_mgr();
   test_pam();
#endif
   puts("test_platform_v09: ok");
   return 0;
}
