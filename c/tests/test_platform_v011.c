#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef OURO_TEST_UNIX
#include "ouroboros/platform/forensics.h"
#include "ouroboros/platform/hardware.h"
#include "ouroboros/platform/secret_store.h"
#include <signal.h>
#include <unistd.h>
#endif

#ifdef OURO_TEST_UNIX
static void test_platform_v011(void)
{
   /* Hardware CSV parser */
   ouro_hardware_gpu_list_t gpus;
   int n = ouro_hardware_parse_gpu_csv_list("0, NVIDIA RTX 4090, 24564, nvidia\n1, Radeon, 16384, amd\n",
                                            NULL, &gpus);
   assert(n == 2);
   assert(gpus.gpus[0].index == 0 && gpus.gpus[0].vram_mb == 24564);
   assert(strcmp(gpus.gpus[0].vendor, "nvidia") == 0);
   assert(gpus.gpus[1].index == 1 && strcmp(gpus.gpus[1].vendor, "amd") == 0);

   /* Forensics snapshot + write + list */
   char dir[128];
   snprintf(dir, sizeof(dir), "/tmp/ouro_forensics_%ld", (long)getpid());
   setenv("OURO_TEST_FORENSICS_DIR", dir, 1);
   ouro_forensics_configure("OURO_TEST_FORENSICS_DIR", ".cache/ouro-test/forensics");
   assert(strcmp(ouro_forensics_dir(), dir) == 0);

   ouro_shutdown_ctx_t ctx;
   ouro_forensics_snapshot(&ctx, "testd", SIGTERM, NULL, time(NULL) - 5, 1, 2, 3);
   assert(strcmp(ctx.signal_name, "SIGTERM") == 0);
   assert(ouro_forensics_write_record(&ctx) == 0);

   ouro_shutdown_ctx_t rows[4];
   int got = ouro_forensics_list_recent(rows, 4);
   assert(got >= 1);
   assert(strcmp(rows[0].daemon, "testd") == 0);

   char summary[256];
   ouro_forensics_format_summary(&rows[0], summary, sizeof(summary));
   assert(strstr(summary, "testd") != NULL);

   /* Secret store stub/probe compiles and returns 0/1 */
   int probed = ouro_secret_libsecret_probe("com.ouroboros.test", "test", "__probe");
   assert(probed == 0 || probed == 1);
}
#endif

int main(void)
{
#ifdef OURO_TEST_UNIX
   test_platform_v011();
#endif
   return 0;
}
