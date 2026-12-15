#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef OURO_TEST_UNIX
#include "ouroboros/platform/log.h"
#include <unistd.h>
#endif

#ifdef OURO_TEST_LINUX
#include "ouroboros/platform/sandbox.h"
#endif

#ifdef OURO_TEST_UNIX
static void test_log_basic(void)
{
   ouro_log_level_t lvl = OURO_LOG_ERROR;
   assert(ouro_log_parse_level("warn", &lvl) == 0 && lvl == OURO_LOG_WARN);
   assert(ouro_log_parse_level("DEBUG", &lvl) == 0 && lvl == OURO_LOG_DEBUG);
   assert(ouro_log_parse_level("bogus", &lvl) == -1);

   ouro_log_init(OURO_LOG_INFO, NULL);
   assert(ouro_log_get_level() == OURO_LOG_INFO);
   ouro_log_set_level(OURO_LOG_WARN);
   assert(ouro_log_get_level() == OURO_LOG_WARN);

   char esc[64];
   ouro_log_json_escape(esc, sizeof(esc), "a\"b\\c\nd");
   assert(strcmp(esc, "a\\\"b\\\\c\\nd") == 0);

   char utc[32];
   ouro_log_format_utc(utc, sizeof(utc));
   assert(strlen(utc) == 20 && utc[4] == '-' && utc[10] == 'T' && utc[19] == 'Z');

   char path[128], rot0[144];
   snprintf(path, sizeof(path), "/tmp/ouro_test_log_%ld.log", (long)getpid());
   snprintf(rot0, sizeof(rot0), "%s.0", path);
   unlink(path);
   unlink(rot0);

   FILE *f = fopen(path, "w");
   assert(f != NULL);
   for (int i = 0; i < 64; i++)
      fputs("0123456789abcdef", f);
   fclose(f);

   ouro_log_rotate_file(path, 128, 2);
   assert(access(rot0, F_OK) == 0);
   unlink(path);
   unlink(rot0);
}
#endif

#ifdef OURO_TEST_LINUX
static void test_sandbox_helpers(void)
{
   ouro_sandbox_config_t cfg;
   memset(&cfg, 0, sizeof(cfg));
   cfg.mode = OURO_SANDBOX_MODE_WORKSPACE_ONLY;
   assert(ouro_sandbox_effective_mode(&cfg) == OURO_SANDBOX_MODE_WORKSPACE_ONLY);

   char prog[64];
   ouro_sandbox_command_program("  FOO=1 /usr/bin/echo hi", prog, sizeof(prog));
   assert(strcmp(prog, "echo") == 0);

   const char *reason = NULL;
   int avail = ouro_sandbox_available(&reason);
   assert(avail == 0 || avail == 1);
}
#endif

int main(void)
{
#ifdef OURO_TEST_UNIX
   test_log_basic();
#endif
#ifdef OURO_TEST_LINUX
   test_sandbox_helpers();
#endif
   return 0;
}
